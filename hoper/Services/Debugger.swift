import Foundation
import Combine

// 交互式调试器：通过管道驱动 /usr/bin/lldb（--no-use-colors）。
// launch/attach/gdb-remote/断点/单步/寄存器/线程/调用栈/内存读写
// 都翻译为 lldb 命令；输出异步解析后在主队列更新 @Published 状态。
//
// isRunning 语义：调试会话中目标进程存在（已 launch/attach/connect
// 且未退出、未 stop），停在断点/entry 时仍为 true。
// slide 为主模块加载地址推导的 ASLR 偏移（加载地址 >= 0x100000000
// 时减去该典型 Mach-O 基址，否则取加载地址本身），供 UI 做
// 静态地址 <-> 运行时地址换算；断点地址按传入值原样下发给 lldb
// （lldb 的 breakpoint set --address 按模块文件地址解析）。
// lldb 不存在时只往 consoleLines 报错，不崩溃。

public final class DebuggerSession: ObservableObject {
    @Published public var isRunning: Bool = false
    @Published public var registers: [(name: String, value: UInt64)] = []
    @Published public var threads: [String] = []
    @Published public var callstack: [String] = []
    @Published public var consoleLines: [String] = []
    @Published public var currentPC: Address? = nil
    @Published public var slide: UInt64 = 0

    public var baseAddress: Address = 0x100000000

    private var process: Process?
    private var stdinHandle: FileHandle?
    private var stdoutHandle: FileHandle?
    private var stderrHandle: FileHandle?
    private var outputBuffer = Data()
    private let lock = NSLock()

    private var breakpointAddresses: Set<Address> = []
    private var breakpointIDs: [Address: Int] = [:]
    private var pendingBreakpointQueue: [Address] = []

    private enum Section { case none, registers, threads, callstack, images }
    private var section: Section = .none
    private var sectionRegisters: [(name: String, value: UInt64)] = []
    private var sectionThreads: [String] = []
    private var sectionCallstack: [String] = []
    private var sawFirstImage = false

    private var pendingMemoryAddress: Address?
    private var pendingMemoryCount: Int = 0
    private var pendingMemoryBytes: [UInt8] = []
    private var pendingMemorySemaphore: DispatchSemaphore?

    public init() {}

    deinit {
        stdoutHandle?.readabilityHandler = nil
        stderrHandle?.readabilityHandler = nil
        try? stdinHandle?.close()
        if let process, process.isRunning {
            process.terminate()
        }
    }

    // MARK: - 会话生命周期

    public func launch(path: String, args: [String], disableASLR: Bool, stopAtEntry: Bool) {
        guard ensureLLDB() else { return }
        send("target create \(quoted(path))")
        send("settings set target.disable-aslr \(disableASLR ? "true" : "false")")
        applyStoredBreakpoints()
        var command = "process launch"
        if stopAtEntry { command += " --stop-at-entry" }
        if !args.isEmpty {
            command += " -- " + args.map { quoted($0) }.joined(separator: " ")
        }
        send(command)
        publish { self.isRunning = true }
        refresh(includeImages: true)
    }

    public func attach(pid: Int32, executable: String?) {
        guard ensureLLDB() else { return }
        if let executable, !executable.isEmpty {
            send("target create \(quoted(executable))")
        }
        send("process attach --pid \(pid)")
        applyStoredBreakpoints()
        publish { self.isRunning = true }
        refresh(includeImages: true)
    }

    public func connectRemote(url: String, plugin: String) {
        guard ensureLLDB() else { return }
        let hostPort = sanitizeRemoteEndpoint(stripScheme(url))
        guard !hostPort.isEmpty else {
            appendConsole("[hoper] 无效的远程调试地址：包含非法字符或为空")
            return
        }
        if plugin.lowercased().contains("kdp") {
            send("kdp-remote \(hostPort)")
        } else {
            send("gdb-remote \(hostPort)")
        }
        applyStoredBreakpoints()
        publish { self.isRunning = true }
        refresh(includeImages: true)
    }

    public func stop() {
        if process?.isRunning == true {
            send("process kill")
            send("quit")
        }
        publish {
            self.isRunning = false
            self.currentPC = nil
        }
    }

    // MARK: - 执行控制

    public func continueExecution() {
        send("process continue")
    }

    public func stepInto() {
        send("thread step-inst")
        refresh(includeImages: false)
    }

    public func stepOver() {
        send("thread step-inst-over")
        refresh(includeImages: false)
    }

    public func stepOut() {
        send("thread step-out")
        refresh(includeImages: false)
    }

    public func interrupt() {
        send("process interrupt")
        refresh(includeImages: false)
    }

    // MARK: - 断点

    public func setBreakpoint(address: Address) {
        lock.lock()
        breakpointAddresses.insert(address)
        pendingBreakpointQueue.append(address)
        lock.unlock()
        if process?.isRunning == true {
            send("breakpoint set --address \(hexAddr(address))")
        }
    }

    public func removeBreakpoint(address: Address) {
        lock.lock()
        breakpointAddresses.remove(address)
        let id = breakpointIDs.removeValue(forKey: address)
        lock.unlock()
        if let id {
            send("breakpoint delete \(id)")
        } else if process?.isRunning == true {
            send("breakpoint clear --address \(hexAddr(address))")
        }
    }

    private func applyStoredBreakpoints() {
        lock.lock()
        let addresses = breakpointAddresses.sorted()
        pendingBreakpointQueue.append(contentsOf: addresses)
        lock.unlock()
        for address in addresses {
            send("breakpoint set --address \(hexAddr(address))")
        }
    }

    // MARK: - 命令 / 内存 / 寄存器

    public func executeCommand(_ command: String) {
        let trimmed = command.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        appendConsole("(lldb) \(trimmed)")
        send(trimmed)
        if trimmed.hasPrefix("process continue") || trimmed == "continue" || trimmed == "c" {
            publish { self.isRunning = true }
        }
    }

    /// 同步等待 lldb memory read 输出（最多约 2 秒）；无会话返回空。
    public func readMemory(address: Address, length: Int) -> [UInt8] {
        guard length > 0 else { return [] }
        guard process?.isRunning == true else {
            appendConsole("[hoper] readMemory：调试会话未运行")
            return []
        }
        let semaphore = DispatchSemaphore(value: 0)
        lock.lock()
        pendingMemoryAddress = address
        pendingMemoryCount = length
        pendingMemoryBytes = []
        pendingMemorySemaphore = semaphore
        lock.unlock()
        send("memory read --count \(length) --format hex --size 1 \(hexAddr(address))")
        _ = semaphore.wait(timeout: .now() + 2.0)
        lock.lock()
        let result = pendingMemoryBytes
        pendingMemoryAddress = nil
        pendingMemoryCount = 0
        pendingMemoryBytes = []
        pendingMemorySemaphore = nil
        lock.unlock()
        return Array(result.prefix(length))
    }

    public func setRegister(name: String, value: UInt64) {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              trimmed.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "_" }) else {
            appendConsole("[hoper] 无效寄存器名：\(name)")
            return
        }
        send("register write \(trimmed) \(hexAddr(value))")
        refresh(includeImages: false)
    }

    // MARK: - lldb 进程

    private func ensureLLDB() -> Bool {
        lock.lock()
        let running = process?.isRunning == true
        lock.unlock()
        if running { return true }

        let candidates = [
            "/usr/bin/lldb",
            "/Library/Developer/CommandLineTools/usr/bin/lldb",
            "/Applications/Xcode.app/Contents/Developer/usr/bin/lldb",
        ]
        guard let lldbPath = candidates.first(where: {
            FileManager.default.isExecutableFile(atPath: $0)
        }) else {
            appendConsole("[hoper] 未找到 lldb（/usr/bin/lldb 不存在），请安装 Xcode Command Line Tools")
            publish { self.isRunning = false }
            return false
        }

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: lldbPath)
        proc.arguments = ["--no-use-colors"]
        var env = ProcessInfo.processInfo.environment
        env["TERM"] = "dumb"
        proc.environment = env

        let stdinPipe = Pipe()
        let stdoutPipe = Pipe()
        let stderrPipe = Pipe()
        proc.standardInput = stdinPipe
        proc.standardOutput = stdoutPipe
        proc.standardError = stderrPipe

        stdoutPipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            if data.isEmpty {
                handle.readabilityHandler = nil
                return
            }
            self?.consumeOutput(data)
        }
        stderrPipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            if data.isEmpty {
                handle.readabilityHandler = nil
                return
            }
            self?.consumeOutput(data)
        }
        proc.terminationHandler = { [weak self] _ in
            guard let self else { return }
            self.lock.lock()
            self.process = nil
            self.stdinHandle = nil
            self.lock.unlock()
            self.appendConsole("[hoper] lldb 会话已结束")
            self.publish {
                self.isRunning = false
                self.currentPC = nil
            }
        }

        do {
            try proc.run()
        } catch {
            appendConsole("[hoper] 启动 lldb 失败：\(error.localizedDescription)")
            publish { self.isRunning = false }
            return false
        }
        lock.lock()
        process = proc
        stdinHandle = stdinPipe.fileHandleForWriting
        stdoutHandle = stdoutPipe.fileHandleForReading
        stderrHandle = stderrPipe.fileHandleForReading
        lock.unlock()
        appendConsole("[hoper] lldb 已启动（\(lldbPath)）")
        return true
    }

    private func send(_ command: String) {
        lock.lock()
        let handle = stdinHandle
        let running = process?.isRunning == true
        lock.unlock()
        guard running, let handle else {
            appendConsole("[hoper] 调试会话未运行，命令未发送：\(command)")
            return
        }
        handle.write(Data((command + "\n").utf8))
    }

    private func refresh(includeImages: Bool) {
        // 用 script print 打标记，解析器据此分段收集各命令输出。
        send("script print(\"__HOPER_REGISTERS__\")")
        send("register read")
        send("script print(\"__HOPER_THREADS__\")")
        send("thread list")
        send("script print(\"__HOPER_CALLSTACK__\")")
        send("bt")
        if includeImages {
            send("script print(\"__HOPER_IMAGES__\")")
            send("image list")
        }
        send("script print(\"__HOPER_DONE__\")")
    }

    // MARK: - 输出解析

    private func consumeOutput(_ data: Data) {
        lock.lock()
        outputBuffer.append(data)
        var lines: [String] = []
        while let newline = outputBuffer.firstIndex(of: 0x0A) {
            let lineData = outputBuffer.subdata(in: outputBuffer.startIndex..<newline)
            outputBuffer.removeSubrange(outputBuffer.startIndex...newline)
            if let line = String(data: lineData, encoding: .utf8) {
                lines.append(line)
            }
        }
        lock.unlock()
        for line in lines {
            handleLine(line)
        }
    }

    private func handleLine(_ rawLine: String) {
        var line = rawLine
        if line.hasPrefix("(lldb) ") {
            line = String(line.dropFirst("(lldb) ".count))
        }
        let trimmed = line.trimmingCharacters(in: .whitespaces)

        // 分段标记
        switch trimmed {
        case "__HOPER_REGISTERS__":
            flushSection()
            lock.lock(); section = .registers; sectionRegisters = []; lock.unlock()
            return
        case "__HOPER_THREADS__":
            flushSection()
            lock.lock(); section = .threads; sectionThreads = []; lock.unlock()
            return
        case "__HOPER_CALLSTACK__":
            flushSection()
            lock.lock(); section = .callstack; sectionCallstack = []; lock.unlock()
            return
        case "__HOPER_IMAGES__":
            flushSection()
            lock.lock(); section = .images; sawFirstImage = false; lock.unlock()
            return
        case "__HOPER_DONE__":
            flushSection()
            lock.lock(); section = .none; lock.unlock()
            return
        default:
            break
        }

        if !trimmed.isEmpty {
            appendConsole(line)
        }

        // 内存读取结果：0x1000: 0x48 0x89 ...
        if parseMemoryLine(trimmed) { return }

        // 断点创建确认：Breakpoint 1: where = ...
        if trimmed.hasPrefix("Breakpoint "), let colon = trimmed.firstIndex(of: ":") {
            let head = trimmed[trimmed.startIndex..<colon]
            if let id = Int(head.dropFirst("Breakpoint ".count)) {
                lock.lock()
                if !pendingBreakpointQueue.isEmpty {
                    let address = pendingBreakpointQueue.removeFirst()
                    breakpointIDs[address] = id
                }
                lock.unlock()
            }
            return
        }

        // 进程状态
        if trimmed.contains("exited with status") || trimmed.contains("Process") && trimmed.contains("exited") {
            publish {
                self.isRunning = false
                self.currentPC = nil
            }
            return
        }
        // 注意 thread list 行也含 "stop reason"，须排除以免刷新死循环。
        let isStopEvent = (trimmed.contains(", stop reason") && !trimmed.contains("tid ="))
            || (trimmed.hasPrefix("Process") && trimmed.contains("stopped"))
        if isStopEvent {
            publish { self.isRunning = true }
            refresh(includeImages: true)
            return
        }
        if trimmed.hasPrefix("Process") && (trimmed.contains("launched") || trimmed.contains("attached")) {
            publish { self.isRunning = true }
            return
        }

        lock.lock()
        let currentSection = section
        lock.unlock()
        switch currentSection {
        case .registers:
            if let reg = parseRegisterLine(trimmed) {
                lock.lock(); sectionRegisters.append(reg); lock.unlock()
            }
        case .threads:
            if trimmed.contains("thread #") {
                lock.lock(); sectionThreads.append(trimmed); lock.unlock()
                if trimmed.hasPrefix("*"), let pc = parseThreadPC(trimmed) {
                    publish { self.currentPC = pc }
                }
            }
        case .callstack:
            if trimmed.hasPrefix("frame #") || trimmed.hasPrefix("* frame #") {
                lock.lock(); sectionCallstack.append(trimmed); lock.unlock()
            }
        case .images:
            if trimmed.hasPrefix("["), let loadAddress = firstHexValue(in: trimmed) {
                lock.lock()
                let isFirst = !sawFirstImage
                sawFirstImage = true
                lock.unlock()
                if isFirst {
                    let refBase = self.baseAddress
                    let computed: UInt64 = (refBase > 0 && loadAddress >= refBase)
                        ? loadAddress - refBase
                        : loadAddress
                    publish { self.slide = computed }
                }
            }
        case .none:
            // 无标记时也尝试解析寄存器行（用户手动 register read）。
            if let reg = parseRegisterLine(trimmed) {
                publish {
                    if let index = self.registers.firstIndex(where: { $0.name == reg.name }) {
                        self.registers[index] = reg
                    } else {
                        self.registers.append(reg)
                    }
                    if reg.name == "pc" || reg.name == "rip" || reg.name == "eip" {
                        self.currentPC = reg.value
                    }
                }
            }
        }
    }

    private func flushSection() {
        lock.lock()
        let finished = section
        let regs = sectionRegisters
        let threadLines = sectionThreads
        let frames = sectionCallstack
        lock.unlock()
        switch finished {
        case .registers where !regs.isEmpty:
            publish {
                self.registers = regs
                if let pc = regs.first(where: { $0.name == "pc" || $0.name == "rip" || $0.name == "eip" }) {
                    self.currentPC = pc.value
                }
            }
        case .threads where !threadLines.isEmpty:
            publish { self.threads = threadLines }
        case .callstack where !frames.isEmpty:
            publish { self.callstack = frames }
        default:
            break
        }
    }

    private func parseRegisterLine(_ line: String) -> (name: String, value: UInt64)? {
        // 形如 "rax = 0x0000000100003f50" 或 "pc = 0x0000000100003f50  prog`main"
        let parts = line.split(separator: "=", maxSplits: 1).map {
            $0.trimmingCharacters(in: .whitespaces)
        }
        guard parts.count == 2 else { return nil }
        let name = parts[0]
        guard !name.isEmpty, !name.contains(" "),
              name.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "_" }) else { return nil }
        guard let valueToken = parts[1].split(separator: " ").first,
              valueToken.hasPrefix("0x"),
              let value = UInt64(valueToken.dropFirst(2), radix: 16) else { return nil }
        return (name: name, value: value)
    }

    private func parseThreadPC(_ line: String) -> Address? {
        // "* thread #1: tid = 0x1234, 0x0000000100003f50 prog`main + 16, ..."
        guard let comma = line.firstIndex(of: ",") else { return nil }
        let rest = String(line[line.index(after: comma)...])
        return firstHexValue(in: rest)
    }

    private func firstHexValue(in text: String) -> UInt64? {
        guard let range = text.range(of: "0x") else { return nil }
        var digits = ""
        for ch in text[range.upperBound...] {
            if ch.isHexDigit {
                digits.append(ch)
            } else {
                break
            }
        }
        guard !digits.isEmpty else { return nil }
        return UInt64(digits, radix: 16)
    }

    @discardableResult
    private func parseMemoryLine(_ line: String) -> Bool {
        lock.lock()
        let pending = pendingMemoryAddress != nil
        lock.unlock()
        guard pending else { return false }
        // 形如 "0x0000000100003f50: 0x48 0x89 0xe5 ..."
        guard let colon = line.firstIndex(of: ":"),
              line.hasPrefix("0x") else { return false }
        let rest = line[line.index(after: colon)...]
        var bytes: [UInt8] = []
        for token in rest.split(separator: " ") {
            if token.hasPrefix("0x"), let byte = UInt8(token.dropFirst(2), radix: 16) {
                bytes.append(byte)
            }
        }
        guard !bytes.isEmpty else { return false }
        lock.lock()
        pendingMemoryBytes.append(contentsOf: bytes)
        let complete = pendingMemoryBytes.count >= pendingMemoryCount
        let semaphore = pendingMemorySemaphore
        lock.unlock()
        if complete {
            semaphore?.signal()
        }
        return true
    }

    // MARK: - 工具

    private func quoted(_ text: String) -> String {
        let sanitized = text
            .replacingOccurrences(of: "\r", with: "")
            .replacingOccurrences(of: "\n", with: "")
            .replacingOccurrences(of: "\0", with: "")
        let escaped = sanitized
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        return "\"\(escaped)\""
    }

    private func sanitizeRemoteEndpoint(_ endpoint: String) -> String {
        let trimmed = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              trimmed.allSatisfy({ $0.isLetter || $0.isNumber || ".:-[]_".contains($0) }) else {
            return ""
        }
        return trimmed
    }

    private func stripScheme(_ url: String) -> String {
        var result = url.trimmingCharacters(in: .whitespacesAndNewlines)
        for scheme in ["connect://", "gdb-remote://", "tcp://", "http://", "https://"] {
            if result.hasPrefix(scheme) {
                result = String(result.dropFirst(scheme.count))
                break
            }
        }
        return result
    }

    private func publish(_ update: @escaping () -> Void) {
        if Thread.isMainThread {
            update()
        } else {
            DispatchQueue.main.async(execute: update)
        }
    }

    private func appendConsole(_ line: String) {
        publish {
            self.consoleLines.append(line)
            if self.consoleLines.count > 2000 {
                self.consoleLines.removeFirst(self.consoleLines.count - 2000)
            }
        }
    }
}

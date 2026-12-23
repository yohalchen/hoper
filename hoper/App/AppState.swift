import Foundation
import SwiftUI
import AppKit

// MARK: - 全局枚举

public enum ViewMode: String, CaseIterable, Identifiable {
    case assembly, cfg, pseudo, hex
    public var id: String { rawValue }
    public var title: String {
        switch self {
        case .assembly: return "汇编"
        case .cfg: return "控制流图"
        case .pseudo: return "伪代码"
        case .hex: return "十六进制"
        }
    }
    public var shortTitle: String {
        switch self {
        case .assembly: return "ASM"
        case .cfg: return "CFG"
        case .pseudo: return "Pseudo"
        case .hex: return "Hex"
        }
    }
}

public enum SidebarTab: String, CaseIterable, Identifiable {
    case labels, procedures, strings, imports, exports
    public var id: String { rawValue }
    public var title: String {
        switch self {
        case .labels: return "标签"
        case .procedures: return "过程"
        case .strings: return "字符串"
        case .imports: return "导入"
        case .exports: return "导出"
        }
    }
}

public enum DrawerTab: String, CaseIterable, Identifiable {
    case log, python, debugger, problems
    public var id: String { rawValue }
    public var title: String {
        switch self {
        case .log: return "日志"
        case .python: return "Python 控制台"
        case .debugger: return "调试控制台"
        case .problems: return "问题"
        }
    }
}

public enum SheetKind: String, Identifiable {
    case slicePicker, loadOptions, gotoAddress, find, palette, segments, rebase
    case typeEditor, signature, locals, makeArray, callGraph, problems
    case preferences, scriptEditor, debugger, binDiff, patchList
    case produceExecutable, about, rename, comment, xrefs, assemble
    case switchHint, renameVariable, hexEdit, cfgNodeEdit, importsExports
    public var id: String { rawValue }
}

// MARK: - 命令（菜单 / 命令面板 / 快捷键共用）

public struct HoperCommand: Identifiable {
    public var id: String
    public var title: String
    public var defaultShortcut: String // 描述符格式，如 "d"、"cmd+shift+p"、"f5"
    public var shortcutLabel: String
    public init(_ id: String, _ title: String, _ shortcut: String = "", _ label: String = "") {
        self.id = id; self.title = title
        self.defaultShortcut = shortcut; self.shortcutLabel = label
    }
}

// MARK: - 通用小工具

public func parseHexUInt(_ text: String) -> UInt64? {
    var s = text.trimmingCharacters(in: .whitespaces)
    if s.hasPrefix("0x") || s.hasPrefix("0X") { s = String(s.dropFirst(2)) }
    if s.isEmpty { return nil }
    return UInt64(s, radix: 16)
}

public func parseNumber(_ text: String) -> UInt64? {
    let s = text.trimmingCharacters(in: .whitespaces)
    if s.hasPrefix("0x") || s.hasPrefix("0X") { return parseHexUInt(s) }
    if let v = UInt64(s) { return v }
    return parseHexUInt(s)
}

public extension Color {
    init(argb: UInt32) {
        let a = Double((argb >> 24) & 0xFF) / 255.0
        let r = Double((argb >> 16) & 0xFF) / 255.0
        let g = Double((argb >> 8) & 0xFF) / 255.0
        let b = Double(argb & 0xFF) / 255.0
        self.init(.sRGB, red: r, green: g, blue: b, opacity: a == 0 ? 1 : a)
    }
}

public func byteTypeColor(_ t: ByteType) -> Color {
    switch t {
    case .code: return Color.blue
    case .procedure: return Color.yellow
    case .ascii, .unicode: return Color.green
    case .int8, .int16, .int32, .int64, .structure: return Color.purple
    case .align: return Color.orange
    case .undefined, .next: return Color.gray
    case .outside: return Color.black
    }
}

public func appSupportDirectory() -> URL {
    let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
        ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
    let dir = base.appendingPathComponent("hoper", isDirectory: true)
    try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    return dir
}

public func scriptsDirectory() -> URL {
    let dir = appSupportDirectory().appendingPathComponent("Scripts", isDirectory: true)
    try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    return dir
}

public func copyToPasteboard(_ text: String) {
    let pb = NSPasteboard.general
    pb.clearContents()
    pb.setString(text, forType: .string)
}

// MARK: - AppState

public final class AppState: ObservableObject {
    // 文档与导航
    @Published public var doc: Document? = nil
    @Published public var docVersion: Int = 0
    @Published public var currentAddress: Address = 0
    @Published public var viewMode: ViewMode = .assembly
    @Published public var sidebarTab: SidebarTab = .labels
    @Published public var drawerTab: DrawerTab = .log
    @Published public var showSidebar: Bool = true
    @Published public var showInspector: Bool = true
    @Published public var showDrawer: Bool = false
    @Published public var navigationStack: [Address] = []
    @Published public var navigationIndex: Int = -1
    @Published public var breakpoints: Set<Address> = []
    @Published public var searchResults: [Address] = []
    @Published public var searchIndex: Int = -1
    @Published public var highlightedWord: String? = nil
    @Published public var scrollToken: Int = 0
    @Published public var statusMessage: String = "就绪"

    // 日志与分析进度
    @Published public var logLines: [String] = []
    @Published public var pythonLines: [String] = []
    @Published public var analysisProgress: Double? = nil
    @Published public var analysisStage: String = ""
    public var isAnalyzing: Bool { analysisProgress != nil }

    // 弹窗与载荷
    @Published public var sheet: SheetKind? = nil
    public var pendingFileURL: URL? = nil
    public var pendingFileData: Data? = nil
    public var pendingDetect: String = ""
    public var pendingSlices: [FatSlice] = []
    public var pendingMembers: [ARMember] = []
    public var pendingImages: [String] = []
    public var renameAddress: Address = 0
    public var commentFocusPrefix: Bool = false
    public var hexEditAddress: Address = 0
    public var cfgNodeAddress: Address = 0
    public var renameVariableOld: String = ""
    @Published public var lastProducedPath: String? = nil
    @Published public var cfgExportRequest: String? = nil
    @Published public var cfgExportToken: Int = 0

    public let debugger = DebuggerSession()

    // 偏好（UserDefaults 持久化）
    @Published public var attSyntax: Bool { didSet { UserDefaults.standard.set(attSyntax, forKey: "hoper.attSyntax") } }
    @Published public var showEncodingBytes: Bool { didSet { UserDefaults.standard.set(showEncodingBytes, forKey: "hoper.showEncodingBytes") } }
    @Published public var hexColumns: Int { didSet { UserDefaults.standard.set(hexColumns, forKey: "hoper.hexColumns") } } // 0=自适应
    @Published public var fuzzySearch: Bool { didSet { UserDefaults.standard.set(fuzzySearch, forKey: "hoper.fuzzySearch") } }
    @Published public var themeDark: Bool { didSet { UserDefaults.standard.set(themeDark, forKey: "hoper.themeDark") } }
    @Published public var themeFollowSystem: Bool { didSet { UserDefaults.standard.set(themeFollowSystem, forKey: "hoper.themeFollowSystem") } }
    @Published public var fontSize: Double { didSet { UserDefaults.standard.set(fontSize, forKey: "hoper.fontSize") } }
    @Published public var decompilerOptions: DecompilerOptions {
        didSet {
            let d = UserDefaults.standard
            d.set(decompilerOptions.removeDeadCode, forKey: "hoper.dec.removeDeadCode")
            d.set(decompilerOptions.showAddresses, forKey: "hoper.dec.showAddresses")
            d.set(decompilerOptions.hideARCCalls, forKey: "hoper.dec.hideARCCalls")
            d.set(decompilerOptions.showCasts, forKey: "hoper.dec.showCasts")
        }
    }
    @Published public var analysisOptions: AnalysisOptions {
        didSet {
            let d = UserDefaults.standard
            d.set(analysisOptions.parseObjectiveC, forKey: "hoper.an.objc")
            d.set(analysisOptions.parseSwift, forKey: "hoper.an.swift")
            d.set(analysisOptions.parseExceptions, forKey: "hoper.an.exceptions")
            d.set(analysisOptions.onlyProcedures, forKey: "hoper.an.onlyProcedures")
            d.set(analysisOptions.branchAlwaysStopsProcedures, forKey: "hoper.an.branchStops")
        }
    }
    @Published public var customShortcuts: [String: String] = [:] {
        didSet {
            if let data = try? JSONEncoder().encode(customShortcuts) {
                UserDefaults.standard.set(data, forKey: "hoper.customShortcuts")
            }
        }
    }

    private var keyMonitor: Any? = nil
    private var didHandleLaunchArgs = false

    public init() {
        let d = UserDefaults.standard
        attSyntax = d.bool(forKey: "hoper.attSyntax")
        showEncodingBytes = d.object(forKey: "hoper.showEncodingBytes") == nil ? true : d.bool(forKey: "hoper.showEncodingBytes")
        hexColumns = d.object(forKey: "hoper.hexColumns") == nil ? 0 : d.integer(forKey: "hoper.hexColumns")
        fuzzySearch = d.object(forKey: "hoper.fuzzySearch") == nil ? true : d.bool(forKey: "hoper.fuzzySearch")
        themeDark = d.object(forKey: "hoper.themeDark") == nil ? true : d.bool(forKey: "hoper.themeDark")
        themeFollowSystem = d.object(forKey: "hoper.themeFollowSystem") == nil ? false : d.bool(forKey: "hoper.themeFollowSystem")
        fontSize = d.object(forKey: "hoper.fontSize") == nil ? 13 : d.double(forKey: "hoper.fontSize")
        var dec = DecompilerOptions()
        if d.object(forKey: "hoper.dec.removeDeadCode") != nil {
            dec.removeDeadCode = d.bool(forKey: "hoper.dec.removeDeadCode")
            dec.showAddresses = d.bool(forKey: "hoper.dec.showAddresses")
            dec.hideARCCalls = d.bool(forKey: "hoper.dec.hideARCCalls")
            dec.showCasts = d.bool(forKey: "hoper.dec.showCasts")
        }
        decompilerOptions = dec
        var an = AnalysisOptions()
        if d.object(forKey: "hoper.an.objc") != nil {
            an.parseObjectiveC = d.bool(forKey: "hoper.an.objc")
            an.parseSwift = d.bool(forKey: "hoper.an.swift")
            an.parseExceptions = d.bool(forKey: "hoper.an.exceptions")
            an.onlyProcedures = d.bool(forKey: "hoper.an.onlyProcedures")
            an.branchAlwaysStopsProcedures = d.bool(forKey: "hoper.an.branchStops")
        }
        analysisOptions = an
        if let data = d.data(forKey: "hoper.customShortcuts"),
           let decoded = try? JSONDecoder().decode([String: String].self, from: data) {
            customShortcuts = decoded
        }
        log("hoper 已启动")
    }

    // MARK: 基础

    public func log(_ message: String) {
        let stamp = DateFormatter.localizedString(from: Date(), dateStyle: .none, timeStyle: .medium)
        logLines.append("[\(stamp)] \(message)")
        if logLines.count > 5000 { logLines.removeFirst(logLines.count - 5000) }
        statusMessage = message
    }

    public func bumpDoc() {
        docVersion &+= 1
    }

    public var currentSegment: Segment? { doc?.segment(containing: currentAddress) }
    public var currentProcedure: Procedure? { doc?.procedure(containing: currentAddress) }
    public var currentInstruction: DecodedInstruction? { doc?.instruction(at: currentAddress) }

    public var monoFont: Font { Font.system(size: CGFloat(fontSize), design: .monospaced) }
    public var monoFontSmall: Font { Font.system(size: CGFloat(max(9, fontSize - 1)), design: .monospaced) }

    // MARK: 导航

    public func navigate(to address: Address, pushHistory: Bool = true) {
        guard address != BAD_ADDRESS else { return }
        currentAddress = address
        scrollToken &+= 1
        updateHighlightedWord()
        if pushHistory {
            if navigationIndex >= 0 && navigationIndex < navigationStack.count
                && navigationStack[navigationIndex] == address {
                return
            }
            if navigationIndex < navigationStack.count - 1 {
                navigationStack = Array(navigationStack.prefix(navigationIndex + 1))
            }
            navigationStack.append(address)
            if navigationStack.count > 500 { navigationStack.removeFirst() }
            navigationIndex = navigationStack.count - 1
        }
    }

    /// 只移动光标、不压导航栈（点击行、方向键）
    public func setCurrent(_ address: Address) {
        currentAddress = address
        updateHighlightedWord()
    }

    public var canGoBack: Bool { navigationIndex > 0 }
    public var canGoForward: Bool { navigationIndex >= 0 && navigationIndex < navigationStack.count - 1 }

    public func goBack() {
        guard canGoBack else { return }
        navigationIndex -= 1
        currentAddress = navigationStack[navigationIndex]
        scrollToken &+= 1
        updateHighlightedWord()
    }

    public func goForward() {
        guard canGoForward else { return }
        navigationIndex += 1
        currentAddress = navigationStack[navigationIndex]
        scrollToken &+= 1
        updateHighlightedWord()
    }

    public func updateHighlightedWord() {
        guard let doc else { highlightedWord = nil; return }
        if let label = doc.displayLabel(at: currentAddress) {
            highlightedWord = label
            return
        }
        if let ins = doc.instruction(at: currentAddress) {
            // 取操作数中第一个标识符样式的词（符号/寄存器）
            let tokens = ins.operandsText.split(whereSeparator: { !$0.isLetter && !$0.isNumber && $0 != "_" && $0 != "$" })
            if let first = tokens.first(where: { $0.count >= 2 && $0.first?.isLetter == true }) {
                highlightedWord = String(first)
                return
            }
            highlightedWord = ins.mnemonic
            return
        }
        highlightedWord = nil
    }

    /// 跟随当前指令的引用（Enter / 双击）
    @discardableResult
    public func followReference() -> Bool {
        guard let doc else { return false }
        if let ins = doc.instruction(at: currentAddress) {
            if let target = ins.branchTarget {
                navigate(to: target)
                return true
            }
            if let ref = ins.memRefs.first {
                navigate(to: ref)
                return true
            }
        }
        // 数据处若是指针，跳到指向处
        if let ptr = doc.readPointer(at: currentAddress), doc.segment(containing: ptr) != nil {
            navigate(to: ptr)
            return true
        }
        return false
    }

    public func moveCursorDown() {
        guard let doc, let seg = doc.segment(containing: currentAddress) else { return }
        let step: Int
        if let ins = doc.instruction(at: currentAddress) {
            step = max(1, ins.length)
        } else if let range = objectRange(at: currentAddress) {
            step = max(1, range.length)
        } else {
            step = 1
        }
        let next = currentAddress &+ Address(step)
        if next < seg.end { setCurrent(next); scrollToken &+= 1 }
    }

    public func moveCursorUp() {
        guard let doc, let seg = doc.segment(containing: currentAddress),
              currentAddress > seg.start else { return }
        // 向前回扫寻找上一条指令起点
        var probe = currentAddress
        let limit = max(seg.start, currentAddress &- 32)
        while probe > limit {
            probe &-= 1
            if let ins = doc.instruction(at: probe), ins.nextAddress == currentAddress {
                setCurrent(probe); scrollToken &+= 1; return
            }
        }
        let step = doc.arch.fixedInstructionLength ?? 1
        setCurrent(currentAddress &- Address(step))
        scrollToken &+= 1
    }

    /// 当前地址处语义对象的范围（指令/字符串/整数/数组/结构体）
    public func objectRange(at address: Address) -> (start: Address, length: Int)? {
        guard let doc, let seg = doc.segment(containing: address),
              let offset = seg.offset(of: address) else { return nil }
        // 落在 next 字节里时回退到对象起点
        var startOffset = offset
        while startOffset > 0 && seg.byteTypes[startOffset] == .next { startOffset -= 1 }
        let start = seg.start &+ Address(startOffset)
        if let ins = seg.instructions[start] { return (start, max(1, ins.length)) }
        if let meta = seg.arrays[start] { return (start, max(1, meta.elementSize * meta.count)) }
        if let typeName = seg.structsAt[start], let def = doc.typeLibrary[typeName], def.size > 0 {
            return (start, def.size)
        }
        let t = seg.byteTypes[startOffset]
        if let len = t.objectLength { return (start, len) }
        if t == .ascii {
            var i = startOffset
            while i < seg.bytes.count && seg.bytes[i] != 0 && i - startOffset < 8192 { i += 1 }
            return (start, max(1, i - startOffset + (i < seg.bytes.count ? 1 : 0)))
        }
        if t == .unicode {
            var i = startOffset
            while i + 1 < seg.bytes.count && !(seg.bytes[i] == 0 && seg.bytes[i + 1] == 0)
                    && i - startOffset < 16384 { i += 2 }
            return (start, max(2, i - startOffset + 2))
        }
        return (start, 1)
    }

    // MARK: 断点 / 书签

    public func toggleBreakpoint(at address: Address) {
        if breakpoints.contains(address) {
            breakpoints.remove(address)
            if debugger.isRunning { debugger.removeBreakpoint(address: address) }
            log("移除断点 \(hexAddr(address))")
        } else {
            breakpoints.insert(address)
            if debugger.isRunning { debugger.setBreakpoint(address: address) }
            log("设置断点 \(hexAddr(address))")
        }
        if let doc, let seg = doc.segment(containing: address), let o = seg.offset(of: address) {
            if breakpoints.contains(address) { seg.byteFlags[o] |= ByteFlags.hasBreakpoint }
            else { seg.byteFlags[o] &= ~ByteFlags.hasBreakpoint }
        }
        bumpDoc()
    }

    public func toggleBookmark(at address: Address) {
        guard let doc else { return }
        if doc.bookmarks[address] != nil {
            doc.bookmarks[address] = nil
            log("移除书签 \(hexAddr(address))")
        } else {
            let name = doc.displayLabel(at: address) ?? hexAddr(address)
            doc.bookmarks[address] = name
            log("添加书签 \(name) @ \(hexAddr(address))")
        }
        doc.dirty = true
        bumpDoc()
    }

    // MARK: 标记动作（D/A/C/P/U）

    public func markData() {
        guard let doc else { return }
        let current = doc.byteType(at: currentAddress)
        let next: ByteType
        switch current {
        case .int8: next = .int16
        case .int16: next = .int32
        case .int32: next = .int64
        case .int64: next = .int8
        default: next = .int8
        }
        Analyzer.markAsData(doc: doc, at: currentAddress, type: next)
        log("\(hexAddr(currentAddress)) 标记为 \(next.displayName)")
        bumpDoc()
    }

    public func markString(unicode: Bool) {
        guard let doc else { return }
        Analyzer.markAsString(doc: doc, at: currentAddress, unicode: unicode)
        log("\(hexAddr(currentAddress)) 标记为 \(unicode ? "Unicode" : "ASCII") 字符串")
        bumpDoc()
    }

    public func markCode() {
        guard let doc else { return }
        Analyzer.markAsCode(doc: doc, at: currentAddress)
        log("\(hexAddr(currentAddress)) 标记为代码")
        bumpDoc()
    }

    public func markProcedure() {
        guard let doc else { return }
        Analyzer.createProcedure(doc: doc, at: currentAddress)
        log("\(hexAddr(currentAddress)) 创建过程")
        bumpDoc()
    }

    public func markUndefined() {
        guard let doc else { return }
        let length = objectRange(at: currentAddress)?.length ?? 1
        Analyzer.markUndefined(doc: doc, at: currentAddress, length: length)
        log("\(hexAddr(currentAddress)) 取消定义（\(length) 字节）")
        bumpDoc()
    }

    public func undo() {
        guard let doc, let label = doc.performUndo() else { return }
        log("撤销：\(label)")
        bumpDoc()
    }

    public func redo() {
        guard let doc, let label = doc.performRedo() else { return }
        log("重做：\(label)")
        bumpDoc()
    }

    /// 字节被修改后失效重叠指令
    public func invalidateInstructions(overlapping address: Address, length: Int) {
        guard let doc, let seg = doc.segment(containing: address) else { return }
        let end = address &+ Address(max(1, length))
        let doomed = seg.instructions.keys.filter { start in
            guard let ins = seg.instructions[start] else { return false }
            return start < end && ins.nextAddress > address
        }
        for start in doomed {
            if let ins = seg.instructions[start], let o = seg.offset(of: start) {
                for i in 0..<ins.length where o + i < seg.byteTypes.count {
                    if seg.byteTypes[o + i] == .code || seg.byteTypes[o + i] == .procedure
                        || seg.byteTypes[o + i] == .next {
                        seg.byteTypes[o + i] = .undefined
                    }
                }
            }
            seg.instructions[start] = nil
        }
        if !doomed.isEmpty { log("已失效 \(doomed.count) 条重叠指令") }
    }

    public func nopCurrent() {
        guard let doc else { return }
        let length = doc.instruction(at: currentAddress)?.length
            ?? doc.arch.fixedInstructionLength ?? 1
        let thumb = doc.isThumb(at: currentAddress)
        var bytes: [UInt8] = []
        while bytes.count < length {
            bytes += CPU.nopBytes(arch: doc.arch, thumb: thumb)
        }
        if bytes.isEmpty { log("当前架构不支持 NOP"); return }
        doc.writeBytes(at: currentAddress, Array(bytes.prefix(length)))
        invalidateInstructions(overlapping: currentAddress, length: length)
        Analyzer.markAsCode(doc: doc, at: currentAddress)
        log("\(hexAddr(currentAddress)) 已 NOP（\(length) 字节）")
        bumpDoc()
    }

    public func invertBranchCurrent() {
        guard let doc else { return }
        let length = doc.instruction(at: currentAddress)?.length ?? 16
        let bytes = doc.bytes(at: currentAddress, count: length)
        guard let inverted = CPU.invertBranch(bytes: bytes, at: currentAddress,
                                              arch: doc.arch, thumb: doc.isThumb(at: currentAddress)) else {
            log("当前指令不是可反转的条件跳转")
            return
        }
        doc.writeBytes(at: currentAddress, inverted)
        invalidateInstructions(overlapping: currentAddress, length: inverted.count)
        Analyzer.markAsCode(doc: doc, at: currentAddress)
        log("\(hexAddr(currentAddress)) 已反转跳转条件")
        bumpDoc()
    }

    @discardableResult
    public func applyAssemble(text: String) -> Bool {
        guard let doc else { return false }
        var symbols: [String: Address] = [:]
        for item in doc.allLabels { symbols[item.name] = item.address }
        guard let bytes = CPU.assemble(text, at: currentAddress, arch: doc.arch,
                                       thumb: doc.isThumb(at: currentAddress), symbols: symbols),
              !bytes.isEmpty else {
            log("汇编失败：\(text)")
            return false
        }
        doc.writeBytes(at: currentAddress, bytes)
        invalidateInstructions(overlapping: currentAddress, length: bytes.count)
        Analyzer.markAsCode(doc: doc, at: currentAddress)
        log("\(hexAddr(currentAddress)) 汇编写入 \(bytes.count) 字节：\(text)")
        bumpDoc()
        return true
    }

    // MARK: 打开 / 加载 / 分析

    public func openFilePanel() {
        let panel = NSOpenPanel()
        panel.title = "打开可执行文件或数据库"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK, let url = panel.url {
            openFile(url: url)
        }
    }

    public func openFile(url: URL) {
        if url.pathExtension.lowercased() == "hop" {
            openDatabase(url: url)
            return
        }
        let data: Data
        do {
            data = try Data(contentsOf: url)
        } catch {
            log("读取文件失败：\(error.localizedDescription)")
            return
        }
        let detected = Loader.detect(data: data)
        pendingFileURL = url
        pendingFileData = data
        pendingDetect = detected
        pendingSlices = Loader.fatSlices(data: data)
        pendingMembers = Loader.arMembers(data: data)
        pendingImages = Loader.dyldImages(data: data)
        log("打开 \(url.lastPathComponent)：识别为 \(detected)，\(data.count) 字节")
        if pendingSlices.count > 1 {
            sheet = .slicePicker
            return
        }
        if pendingMembers.count > 1 {
            sheet = .slicePicker
            return
        }
        let upper = detected.uppercased()
        if (upper.contains("DYLD") || upper.contains("CACHE")) && !pendingImages.isEmpty {
            sheet = .slicePicker
            return
        }
        if upper.contains("RAW") || upper.contains("UNKNOWN") || detected.contains("未知") {
            sheet = .loadOptions
            return
        }
        var options = LoadOptions()
        if pendingSlices.count == 1 { options.sliceIndex = pendingSlices[0].index }
        if pendingMembers.count == 1 { options.memberIndex = pendingMembers[0].index }
        loadPending(options: options)
    }

    /// 强制走加载选项弹窗（菜单「以高级选项打开」）
    public func openFileWithOptionsPanel() {
        let panel = NSOpenPanel()
        panel.title = "以高级选项打开"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        if panel.runModal() == .OK, let url = panel.url {
            guard let data = try? Data(contentsOf: url) else {
                log("读取文件失败：\(url.path)")
                return
            }
            pendingFileURL = url
            pendingFileData = data
            pendingDetect = Loader.detect(data: data)
            pendingSlices = Loader.fatSlices(data: data)
            pendingMembers = Loader.arMembers(data: data)
            pendingImages = Loader.dyldImages(data: data)
            sheet = .loadOptions
        }
    }

    /// 用给定选项加载 pending 文件（后台加载+分析，完成后发布 doc）
    public func loadPending(options: LoadOptions, nameOverride: String? = nil) {
        guard let data = pendingFileData, let url = pendingFileURL else { return }
        let name = nameOverride ?? url.lastPathComponent
        let path = url.path
        let analysis = analysisOptions
        analysisProgress = 0
        analysisStage = "加载中…"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            do {
                let loaded = try Loader.load(data: data, name: name, options: options)
                loaded.executablePath = path
                DispatchQueue.main.async {
                    self.analysisStage = "分析中…"
                }
                Analyzer.analyze(doc: loaded, options: analysis) { progress, stage in
                    DispatchQueue.main.async {
                        self.analysisProgress = progress
                        self.analysisStage = stage
                    }
                }
                DispatchQueue.main.async {
                    self.doc = loaded
                    self.breakpoints = []
                    self.navigationStack = []
                    self.navigationIndex = -1
                    self.searchResults = []
                    self.analysisProgress = nil
                    self.analysisStage = ""
                    let start = self.preferredStartAddress(of: loaded)
                    self.navigate(to: start)
                    self.bumpDoc()
                    self.log("加载完成：\(loaded.name)（\(loaded.arch.displayName)，\(loaded.allProcedures.count) 个过程，\(loaded.allLabels.count) 个标签）")
                    if !loaded.problems.isEmpty {
                        self.log("分析发现 \(loaded.problems.count) 个问题，见底部「问题」页签")
                    }
                }
            } catch {
                DispatchQueue.main.async {
                    self.analysisProgress = nil
                    self.analysisStage = ""
                    self.log("加载失败：\(error.localizedDescription)")
                }
            }
        }
    }

    public func preferredStartAddress(of document: Document) -> Address {
        if document.entryPoint != 0, document.segment(containing: document.entryPoint) != nil {
            return document.entryPoint
        }
        if let main = document.address(forLabel: "_main") { return main }
        if let first = document.allProcedures.first { return first.entry }
        if let seg = document.segments.first { return seg.start }
        return 0
    }

    /// 对当前文档重新分析（分析期间主界面显示进度，隔离并发读写）
    public func analyzeInBackground() {
        guard let doc, !isAnalyzing else { return }
        let analysis = analysisOptions
        analysisProgress = 0
        analysisStage = "重新分析中…"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            Analyzer.analyze(doc: doc, options: analysis) { progress, stage in
                DispatchQueue.main.async {
                    self.analysisProgress = progress
                    self.analysisStage = stage
                }
            }
            DispatchQueue.main.async {
                self.analysisProgress = nil
                self.analysisStage = ""
                self.bumpDoc()
                self.log("分析完成：\(doc.allProcedures.count) 个过程")
            }
        }
    }

    /// 附加加载第二个文件到当前文档
    public func attachLoadPanel() {
        guard doc != nil else { log("请先打开主文件"); return }
        let panel = NSOpenPanel()
        panel.title = "附加加载文件"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        if panel.runModal() == .OK, let url = panel.url {
            attachLoad(url: url)
        }
    }

    public func attachLoad(url: URL) {
        guard let doc else { return }
        guard let data = try? Data(contentsOf: url) else {
            log("读取文件失败：\(url.path)")
            return
        }
        let analysis = analysisOptions
        analysisProgress = 0
        analysisStage = "附加加载中…"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            do {
                try Loader.loadAdditional(into: doc, data: data,
                                          name: url.lastPathComponent, options: LoadOptions())
                Analyzer.analyze(doc: doc, options: analysis) { progress, stage in
                    DispatchQueue.main.async {
                        self.analysisProgress = progress
                        self.analysisStage = stage
                    }
                }
                DispatchQueue.main.async {
                    self.analysisProgress = nil
                    self.analysisStage = ""
                    self.bumpDoc()
                    self.log("附加加载完成：\(url.lastPathComponent)")
                }
            } catch {
                DispatchQueue.main.async {
                    self.analysisProgress = nil
                    self.analysisStage = ""
                    self.log("附加加载失败：\(error.localizedDescription)")
                }
            }
        }
    }

    // MARK: 数据库 / 导出

    public func openDatabasePanel() {
        let panel = NSOpenPanel()
        panel.title = "打开 hoper 数据库（.hop）"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        if panel.runModal() == .OK, let url = panel.url {
            openDatabase(url: url)
        }
    }

    public func openDatabase(url: URL) {
        analysisProgress = 0
        analysisStage = "打开数据库…"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            do {
                let loaded = try HopDatabase.load(from: url)
                DispatchQueue.main.async {
                    self.doc = loaded
                    self.breakpoints = []
                    self.navigationStack = []
                    self.navigationIndex = -1
                    self.analysisProgress = nil
                    self.analysisStage = ""
                    self.navigate(to: self.preferredStartAddress(of: loaded))
                    self.bumpDoc()
                    self.log("数据库已打开：\(url.lastPathComponent)")
                }
            } catch {
                DispatchQueue.main.async {
                    self.analysisProgress = nil
                    self.analysisStage = ""
                    self.log("打开数据库失败：\(error.localizedDescription)")
                }
            }
        }
    }

    public func saveDatabasePanel() {
        guard let doc else { log("没有打开的文档"); return }
        let panel = NSSavePanel()
        panel.title = "保存 hoper 数据库"
        panel.nameFieldStringValue = doc.name + ".hop"
        if panel.runModal() == .OK, let url = panel.url {
            saveDatabase(to: url)
        }
    }

    public func saveDatabase(to url: URL) {
        guard let doc else { return }
        do {
            try HopDatabase.save(doc: doc, to: url)
            doc.databasePath = url.path
            doc.dirty = false
            log("数据库已保存：\(url.path)")
            bumpDoc()
        } catch {
            log("保存数据库失败：\(error.localizedDescription)")
        }
    }

    public func produceExecutable(to url: URL, removeSignature: Bool) {
        guard let doc else { return }
        do {
            let data = try Patcher.produceExecutable(doc: doc, removeSignature: removeSignature)
            try data.write(to: url)
            // 保持可执行权限
            try? FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: url.path)
            lastProducedPath = url.path
            log("已产生新可执行文件：\(url.path)（\(data.count) 字节，补丁 \(doc.patchedByteCount) 字节）")
        } catch {
            log("产生可执行文件失败：\(error.localizedDescription)")
        }
    }

    public func exportObjCHeaderPanel() {
        guard let doc else { log("没有打开的文档"); return }
        let panel = NSSavePanel()
        panel.title = "导出 Objective-C 头文件"
        panel.nameFieldStringValue = doc.name + ".h"
        if panel.runModal() == .OK, let url = panel.url {
            let header = Analyzer.generateObjCHeader(doc: doc, classFilter: nil)
            do {
                try header.write(to: url, atomically: true, encoding: .utf8)
                log("Objective-C 头文件已导出：\(url.path)")
            } catch {
                log("导出失败：\(error.localizedDescription)")
            }
        }
    }

    // MARK: 脚本

    public func runScript(_ script: String) {
        guard let doc else {
            log("脚本运行失败：没有打开的文档")
            pythonLines.append("错误：没有打开的文档")
            return
        }
        log("运行 Python 脚本…")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            PythonScripting.run(script: script, doc: doc) { line in
                DispatchQueue.main.async {
                    guard let self else { return }
                    self.pythonLines.append(line)
                    if self.pythonLines.count > 5000 {
                        self.pythonLines.removeFirst(self.pythonLines.count - 5000)
                    }
                    self.log("[脚本] \(line)")
                }
            }
            DispatchQueue.main.async { [weak self] in
                self?.bumpDoc()
                self?.log("脚本运行结束")
            }
        }
    }

    // MARK: 命令表与分发

    public static let allCommands: [HoperCommand] = [
        HoperCommand("open", "打开文件…", "cmd+o", "⌘O"),
        HoperCommand("openOptions", "以高级选项打开…"),
        HoperCommand("openDatabase", "打开数据库…"),
        HoperCommand("saveDatabase", "保存数据库…", "cmd+s", "⌘S"),
        HoperCommand("attachLoad", "附加加载文件…"),
        HoperCommand("produce", "产生新可执行文件…"),
        HoperCommand("exportObjC", "导出 Objective-C 头文件…"),
        HoperCommand("exportCFG_PDF", "导出 CFG 为 PDF…"),
        HoperCommand("exportCFG_SVG", "导出 CFG 为 SVG…"),
        HoperCommand("undo", "撤销", "cmd+z", "⌘Z"),
        HoperCommand("redo", "重做", "cmd+shift+z", "⇧⌘Z"),
        HoperCommand("find", "查找…", "cmd+f", "⌘F"),
        HoperCommand("goto", "转到地址/符号…", "g", "G"),
        HoperCommand("palette", "命令面板…", "cmd+shift+p", "⇧⌘P"),
        HoperCommand("viewAssembly", "汇编视图"),
        HoperCommand("viewCFG", "控制流图视图"),
        HoperCommand("viewPseudo", "伪代码视图"),
        HoperCommand("viewHex", "十六进制视图"),
        HoperCommand("cycleView", "切换视图（汇编/CFG/伪代码）", "tab", "Tab"),
        HoperCommand("toggleSidebar", "显示/隐藏侧栏"),
        HoperCommand("toggleInspector", "显示/隐藏检查器"),
        HoperCommand("toggleDrawer", "显示/隐藏底部抽屉"),
        HoperCommand("markData", "标记为数据（D 循环 int8→64）", "d", "D"),
        HoperCommand("markASCII", "标记为 ASCII 字符串", "a", "A"),
        HoperCommand("markUnicode", "标记为 Unicode 字符串", "shift+a", "⇧A"),
        HoperCommand("markCode", "标记为代码", "c", "C"),
        HoperCommand("markProcedure", "创建过程", "p", "P"),
        HoperCommand("markUndefined", "取消定义", "u", "U"),
        HoperCommand("rename", "重命名…", "n", "N"),
        HoperCommand("commentInline", "编辑内联注释…", ";", ";"),
        HoperCommand("commentPrefix", "编辑前置注释…", "shift+;", "⇧;"),
        HoperCommand("xrefs", "查看交叉引用…", "x", "X"),
        HoperCommand("bookmark", "切换书签", "cmd+b", "⌘B"),
        HoperCommand("breakpoint", "切换断点"),
        HoperCommand("assemble", "原位汇编…", "alt+a", "⌥A"),
        HoperCommand("nop", "NOP 当前指令", "alt+n", "⌥N"),
        HoperCommand("invertBranch", "反转条件跳转"),
        HoperCommand("makeArray", "创建数组…"),
        HoperCommand("segments", "段/节管理…"),
        HoperCommand("rebase", "重定位基址（Rebase）…"),
        HoperCommand("typeEditor", "类型编辑器…"),
        HoperCommand("signature", "编辑方法签名…"),
        HoperCommand("locals", "编辑局部变量…"),
        HoperCommand("switchHint", "Switch/Case 提示…"),
        HoperCommand("callGraph", "调用图…"),
        HoperCommand("problems", "问题列表…"),
        HoperCommand("importsExports", "导入/导出符号…"),
        HoperCommand("patchList", "补丁列表…"),
        HoperCommand("reanalyze", "重新分析"),
        HoperCommand("analysisOptions", "分析选项…"),
        HoperCommand("debugger", "调试器…"),
        HoperCommand("debugContinue", "调试：继续", "f5", "F5"),
        HoperCommand("debugStepInto", "调试：单步进入", "f7", "F7"),
        HoperCommand("debugStepOver", "调试：单步越过", "f8", "F8"),
        HoperCommand("debugStepOut", "调试：单步跳出"),
        HoperCommand("debugInterrupt", "调试：中断"),
        HoperCommand("debugStop", "调试：停止"),
        HoperCommand("scriptEditor", "脚本编辑器…"),
        HoperCommand("binDiff", "二进制对比（BinDiff）…"),
        HoperCommand("preferences", "偏好设置…", "cmd+,", "⌘,"),
        HoperCommand("about", "关于 hoper"),
        HoperCommand("goBack", "导航后退", "esc", "Esc"),
        HoperCommand("goForward", "导航前进"),
        HoperCommand("follow", "跟随引用", "enter", "Enter"),
        HoperCommand("copyAddress", "复制当前地址"),
    ]

    public func shortcutLabel(for command: HoperCommand) -> String {
        if let custom = customShortcuts[command.id], !custom.isEmpty { return custom }
        return command.shortcutLabel
    }

    public func setCustomShortcut(_ descriptor: String, for commandID: String) {
        let cleaned = descriptor.trimmingCharacters(in: .whitespaces).lowercased()
        if cleaned.isEmpty {
            customShortcuts[commandID] = nil
        } else {
            customShortcuts[commandID] = cleaned
        }
    }

    public func executeCommand(_ id: String) {
        switch id {
        case "open": openFilePanel()
        case "openOptions": openFileWithOptionsPanel()
        case "openDatabase": openDatabasePanel()
        case "saveDatabase": saveDatabasePanel()
        case "attachLoad": attachLoadPanel()
        case "produce": sheet = .produceExecutable
        case "exportObjC": exportObjCHeaderPanel()
        case "exportCFG_PDF":
            viewMode = .cfg; cfgExportRequest = "pdf"; cfgExportToken &+= 1
        case "exportCFG_SVG":
            viewMode = .cfg; cfgExportRequest = "svg"; cfgExportToken &+= 1
        case "undo": undo()
        case "redo": redo()
        case "find": sheet = .find
        case "goto": sheet = .gotoAddress
        case "palette": sheet = .palette
        case "viewAssembly": viewMode = .assembly
        case "viewCFG": viewMode = .cfg
        case "viewPseudo": viewMode = .pseudo
        case "viewHex": viewMode = .hex
        case "cycleView":
            switch viewMode {
            case .assembly: viewMode = .cfg
            case .cfg: viewMode = .pseudo
            case .pseudo, .hex: viewMode = .assembly
            }
        case "toggleSidebar": showSidebar.toggle()
        case "toggleInspector": showInspector.toggle()
        case "toggleDrawer": showDrawer.toggle()
        case "markData": markData()
        case "markASCII": markString(unicode: false)
        case "markUnicode": markString(unicode: true)
        case "markCode": markCode()
        case "markProcedure": markProcedure()
        case "markUndefined": markUndefined()
        case "rename":
            if viewMode == .pseudo {
                renameVariableOld = ""
                sheet = .renameVariable
            } else {
                renameAddress = currentAddress
                sheet = .rename
            }
        case "commentInline":
            commentFocusPrefix = false; sheet = .comment
        case "commentPrefix":
            commentFocusPrefix = true; sheet = .comment
        case "xrefs": sheet = .xrefs
        case "bookmark": toggleBookmark(at: currentAddress)
        case "breakpoint": toggleBreakpoint(at: currentAddress)
        case "assemble": sheet = .assemble
        case "nop": nopCurrent()
        case "invertBranch": invertBranchCurrent()
        case "makeArray": sheet = .makeArray
        case "segments": sheet = .segments
        case "rebase": sheet = .rebase
        case "typeEditor": sheet = .typeEditor
        case "signature": sheet = .signature
        case "locals": sheet = .locals
        case "switchHint": sheet = .switchHint
        case "callGraph": sheet = .callGraph
        case "problems": sheet = .problems
        case "importsExports": sheet = .importsExports
        case "patchList": sheet = .patchList
        case "reanalyze": analyzeInBackground()
        case "analysisOptions": sheet = .preferences
        case "debugger": sheet = .debugger
        case "debugContinue":
            if debugger.isRunning { debugger.continueExecution() } else { sheet = .debugger }
        case "debugStepInto": if debugger.isRunning { debugger.stepInto() }
        case "debugStepOver": if debugger.isRunning { debugger.stepOver() }
        case "debugStepOut": if debugger.isRunning { debugger.stepOut() }
        case "debugInterrupt": if debugger.isRunning { debugger.interrupt() }
        case "debugStop": if debugger.isRunning { debugger.stop() }
        case "scriptEditor": sheet = .scriptEditor
        case "binDiff": sheet = .binDiff
        case "preferences": sheet = .preferences
        case "about": sheet = .about
        case "goBack": goBack()
        case "goForward": goForward()
        case "follow": _ = followReference()
        case "copyAddress": copyToPasteboard(hexAddr(currentAddress))
        default: log("未知命令：\(id)")
        }
    }

    // MARK: 键盘（NSEvent 本地监听，保守实现）

    public func installKeyMonitorIfNeeded() {
        guard keyMonitor == nil else { return }
        keyMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
            guard let self else { return event }
            return self.handleKeyEvent(event) ? nil : event
        }
    }

    private func descriptor(for event: NSEvent) -> String {
        let flags = event.modifierFlags.intersection(.deviceIndependentFlagsMask)
        var parts: [String] = []
        if flags.contains(.command) { parts.append("cmd") }
        if flags.contains(.option) { parts.append("alt") }
        if flags.contains(.control) { parts.append("ctrl") }
        if flags.contains(.shift) { parts.append("shift") }
        let key: String
        switch event.keyCode {
        case 53: key = "esc"
        case 51: key = "backspace"
        case 48: key = "tab"
        case 36, 76: key = "enter"
        case 96: key = "f5"
        case 97: key = "f6"
        case 98: key = "f7"
        case 100: key = "f8"
        case 101: key = "f9"
        case 126: key = "up"
        case 125: key = "down"
        case 123: key = "left"
        case 124: key = "right"
        case 116: key = "pageup"
        case 121: key = "pagedown"
        case 115: key = "home"
        case 119: key = "end"
        default:
            let chars = (event.charactersIgnoringModifiers ?? "").lowercased()
            key = chars
        }
        // shift+; 在 charactersIgnoringModifiers 中是 ":"，统一成 ";"
        var normalizedKey = key
        if key == ":" && parts.contains("shift") { normalizedKey = ";" }
        if normalizedKey.isEmpty { return "" }
        parts.append(normalizedKey)
        return parts.joined(separator: "+")
    }

    /// 返回 true 表示已消费该按键
    public func handleKeyEvent(_ event: NSEvent) -> Bool {
        if sheet != nil { return false }
        // 文本编辑中不拦截（字段编辑器/文本编辑器都是 NSTextView 子类）
        if let responder = NSApp.keyWindow?.firstResponder,
           responder is NSTextView || responder is NSTextField {
            return false
        }
        let desc = descriptor(for: event)
        if desc.isEmpty { return false }

        // 自定义快捷键优先查表
        for (commandID, custom) in customShortcuts where custom == desc {
            executeCommand(commandID)
            return true
        }
        // 若该命令已被自定义改键，其默认键失效
        let remapped = Set(customShortcuts.keys)

        switch desc {
        case "up": moveCursorUp(); return true
        case "down": moveCursorDown(); return true
        case "left":
            if currentAddress > 0 { setCurrent(currentAddress - 1); scrollToken &+= 1 }
            return true
        case "right":
            setCurrent(currentAddress &+ 1); scrollToken &+= 1
            return true
        case "pageup":
            setCurrent(currentAddress &- 0x100); scrollToken &+= 1; return true
        case "pagedown":
            setCurrent(currentAddress &+ 0x100); scrollToken &+= 1; return true
        case "backspace":
            goBack(); return true
        case "shift+tab":
            switch viewMode {
            case .assembly: viewMode = .pseudo
            case .cfg: viewMode = .assembly
            case .pseudo, .hex: viewMode = .cfg
            }
            return true
        default:
            break
        }

        if let command = AppState.allCommands.first(where: {
            $0.defaultShortcut == desc && !remapped.contains($0.id)
        }) {
            executeCommand(command.id)
            return true
        }
        return false
    }

    // MARK: 启动参数（--open / --demo）

    public func handleLaunchArguments() {
        guard !didHandleLaunchArgs else { return }
        didHandleLaunchArgs = true
        installKeyMonitorIfNeeded()
        let args = ProcessInfo.processInfo.arguments
        if let index = args.firstIndex(of: "--open"), index + 1 < args.count {
            let path = args[index + 1]
            log("启动参数打开：\(path)")
            openFile(url: URL(fileURLWithPath: path))
        } else if args.contains("--demo") {
            log("演示模式：打开 /bin/ls")
            openFile(url: URL(fileURLWithPath: "/bin/ls"))
        }
    }
}

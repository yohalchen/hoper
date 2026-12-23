import Foundation

// 静态分析引擎（规格第 6 节 8 阶段）：种子 → ObjC/Swift 元数据 → 递归下降反汇编 →
// Procedure/BasicBlock（含 switch 跳转表恢复）→ XREF/CallGraph → 字符串 → 栈帧/局部变量 → problems。
// 重复 analyze 幂等：清旧 instructions/procedures/xrefs/stringsIndex/byteTypes，保留用户 label/comment。

private let anInstrLimitPerSegment = 2_000_000

// MARK: - 操作数文本解析小工具

private func anSplitOperands(_ s: String) -> [String] {
    var out: [String] = []
    var cur = ""
    var depth = 0
    for c in s {
        if c == "[" || c == "(" || c == "{" { depth += 1 }
        if c == "]" || c == ")" || c == "}" { depth = max(0, depth - 1) }
        if c == ",", depth == 0 {
            out.append(cur.trimmingCharacters(in: .whitespaces))
            cur = ""
        } else {
            cur.append(c)
        }
    }
    let last = cur.trimmingCharacters(in: .whitespaces)
    if !last.isEmpty { out.append(last) }
    return out
}

/// 解析立即数：#0x10 / #-16 / $0x10 / 0x10 / -0x10 / 16，失败 nil
private func anParseImm(_ token: String) -> Int64? {
    var t = token.trimmingCharacters(in: .whitespaces)
    if t.hasPrefix("#") || t.hasPrefix("$") { t.removeFirst() }
    t = t.trimmingCharacters(in: .whitespaces)
    var sign: Int64 = 1
    if t.hasPrefix("-") { sign = -1; t.removeFirst() }
    else if t.hasPrefix("+") { t.removeFirst() }
    if t.hasPrefix("0x") || t.hasPrefix("0X") {
        let hex = String(t.dropFirst(2).prefix(while: { $0.isHexDigit }))
        guard !hex.isEmpty, let v = UInt64(hex, radix: 16), v <= UInt64(Int64.max) else { return nil }
        return sign * Int64(v)
    }
    let digits = String(t.prefix(while: { $0.isNumber }))
    guard !digits.isEmpty, digits.count == t.count, let v = Int64(digits) else { return nil }
    return sign * v
}

/// 提取文本中所有 0x… 数值（带符号上下文由调用方判断）
private func anHexNumbers(_ s: String) -> [UInt64] {
    var out: [UInt64] = []
    let chars = Array(s)
    var i = 0
    while i + 2 < chars.count {
        if chars[i] == "0", chars[i + 1] == "x" || chars[i + 1] == "X" {
            var j = i + 2
            var hex = ""
            while j < chars.count, chars[j].isHexDigit { hex.append(chars[j]); j += 1 }
            if let v = UInt64(hex, radix: 16) { out.append(v) }
            i = j
        } else {
            i += 1
        }
    }
    return out
}

private func anRegName(_ token: String) -> String {
    token.trimmingCharacters(in: .whitespaces).lowercased()
}

// MARK: - 分析引擎（单次 analyze 的状态）

private final class ANEngine {
    let doc: Document
    let options: AnalysisOptions
    var seeds: Set<Address> = []
    var owner: [Address: Address] = [:]          // 指令地址 → 所属过程入口
    var switchCases: [Address: [Address]] = [:]  // 间接跳转地址 → case 目标
    var decodeFailures: [Address] = []
    var unresolvedIndirect: [Address] = []
    var limitHitSegments: Set<Int> = []
    var instrCountBySegment: [Int: Int] = [:]
    var oldProcedures: [Address: Procedure] = [:]

    init(doc: Document, options: AnalysisOptions) {
        self.doc = doc
        self.options = options
    }

    func inDataInCode(_ a: Address) -> Bool {
        doc.dataInCodeRanges.contains { a >= $0.start && a < $0.start &+ $0.length }
    }

    func normalized(_ a: Address) -> Address {
        // Thumb 目标地址最低位是模式位
        if doc.arch == .arm || doc.arch == .armThumb { return a & ~1 }
        return a
    }

    func isExecAddress(_ a: Address) -> Bool {
        guard let seg = doc.segment(containing: a) else { return false }
        if doc.segments.contains(where: { $0.isExecutable }) { return seg.isExecutable }
        return true
    }

    // 递归下降解码：worklist 为 (地址, 所属过程入口)
    func decode(worklist initial: [(Address, Address)]) {
        var stack = initial
        while let (rawAddr, procEntry) = stack.popLast() {
            let addr = normalized(rawAddr)
            if owner[addr] != nil { continue }
            if inDataInCode(addr) { continue }
            guard let seg = doc.segment(containing: addr), isExecAddress(addr),
                  let off = seg.offset(of: addr) else { continue }
            if (instrCountBySegment[seg.id] ?? 0) >= anInstrLimitPerSegment {
                limitHitSegments.insert(seg.id)
                continue
            }
            // 已有指令（手动标记/上一轮 switch 补解码）直接复用并沿图传播
            if let existing = seg.instructions[addr] {
                owner[addr] = procEntry
                enqueueSuccessors(of: existing, owner: procEntry, into: &stack)
                continue
            }
            let bytes = Array(seg.bytes[off..<min(seg.bytes.count, off + 16)])
            let thumb = doc.arch == .armThumb || doc.isThumb(at: addr) || (rawAddr & 1 == 1 && doc.arch == .arm)
            guard let ins = CPU.decode(bytes: bytes, at: addr, arch: doc.arch, thumb: thumb),
                  ins.length >= 1, ins.length <= 16, off + ins.length <= seg.bytes.count else {
                if !decodeFailures.contains(addr) { decodeFailures.append(addr) }
                continue
            }
            var stored = ins
            stored.address = addr
            seg.instructions[addr] = stored
            owner[addr] = procEntry
            instrCountBySegment[seg.id, default: 0] += 1
            markCodeBytes(seg: seg, addr: addr, length: ins.length, isEntry: addr == procEntry)
            enqueueSuccessors(of: stored, owner: procEntry, into: &stack)
        }
    }

    private func markCodeBytes(seg: Segment, addr: Address, length: Int, isEntry: Bool) {
        guard let off = seg.offset(of: addr) else { return }
        for i in 0..<length where off + i < seg.byteTypes.count {
            if i == 0 {
                seg.byteTypes[off] = isEntry ? .procedure : .code
            } else if seg.byteTypes[off + i] != .procedure {
                seg.byteTypes[off + i] = .next
            }
        }
    }

    private func enqueueSuccessors(of ins: DecodedInstruction, owner procEntry: Address,
                                   into stack: inout [(Address, Address)]) {
        let fall = ins.nextAddress
        switch ins.branchKind {
        case .call:
            if let t = ins.branchTarget {
                let nt = normalized(t)
                if isExecAddress(nt), !inDataInCode(nt) {
                    seeds.insert(nt)
                    stack.append((t, nt))
                }
            }
            if ins.fallsThrough { stack.append((fall, procEntry)) }
        case .conditional:
            if let t = ins.branchTarget {
                let nt = normalized(t)
                if seeds.contains(nt), nt != procEntry {
                    stack.append((t, nt)) // 跳到已知函数入口：尾调用式
                } else {
                    stack.append((t, procEntry))
                }
            }
            stack.append((fall, procEntry))
        case .unconditional:
            if let t = ins.branchTarget {
                let nt = normalized(t)
                let isTail = seeds.contains(nt) && nt != procEntry
                if options.branchAlwaysStopsProcedures, nt != procEntry, nt != fall {
                    seeds.insert(nt)
                    stack.append((t, nt))
                } else if isTail {
                    stack.append((t, nt))
                } else {
                    stack.append((t, procEntry))
                }
            }
        case .indirect:
            if switchCases[ins.address] == nil, !unresolvedIndirect.contains(ins.address) {
                unresolvedIndirect.append(ins.address)
            }
            for c in switchCases[ins.address] ?? [] { stack.append((c, procEntry)) }
        case .ret, .trap:
            break
        case .none:
            stack.append((fall, procEntry))
        }
    }

    // MARK: ADRP+ADD/LDR 折叠与 RIP-rel xref 提取

    /// 模拟一段指令序列的寄存器常量值，返回每条指令处的 memRef 目标
    func foldAddressRefs(instrs: [DecodedInstruction]) -> [Address: [Address]] {
        var out: [Address: [Address]] = [:]
        var regVal: [String: UInt64] = [:]
        var adrpRegs: Set<String> = []
        let branchTargets = Set(instrs.compactMap { $0.branchTarget.map { normalized($0) } })
        for ins in instrs {
            if branchTargets.contains(ins.address) {
                regVal.removeAll(); adrpRegs.removeAll()
            }
            let mnem = ins.mnemonic.lowercased()
            let ops = anSplitOperands(ins.operandsText)
            var refs: [Address] = []
            func addRef(_ v: UInt64) {
                if doc.segment(containing: v) != nil, !refs.contains(v) { refs.append(v) }
            }
            switch mnem {
            case "adrp":
                if ops.count >= 2, let imm = anParseImm(ops[1]) {
                    let page = ins.address & ~UInt64(0xFFF)
                    let val: UInt64
                    if imm >= 0x10_0000 {
                        val = UInt64(imm) & ~UInt64(0xFFF)          // 绝对页地址
                    } else if imm > -0x1000, imm < 0x1000 {
                        val = UInt64(bitPattern: Int64(bitPattern: page) &+ (imm << 12))
                    } else {
                        val = UInt64(bitPattern: Int64(bitPattern: page) &+ imm)
                    }
                    regVal[anRegName(ops[0])] = val
                    adrpRegs.insert(anRegName(ops[0]))
                }
            case "adr":
                if ops.count >= 2, let imm = anParseImm(ops[1]) {
                    let val = imm >= 0x10_0000 ? UInt64(imm)
                        : UInt64(bitPattern: Int64(bitPattern: ins.address) &+ imm)
                    regVal[anRegName(ops[0])] = val
                    adrpRegs.insert(anRegName(ops[0]))
                    addRef(val)
                }
            case "add", "sub":
                if ops.count >= 3 {
                    let rd = anRegName(ops[0]), rn = anRegName(ops[1])
                    if let base = regVal[rn], let imm = anParseImm(ops[2]) {
                        let val = UInt64(bitPattern: Int64(bitPattern: base) &+ (mnem == "add" ? imm : -imm))
                        regVal[rd] = val
                        if adrpRegs.contains(rn) { adrpRegs.insert(rd); addRef(val) }
                    } else {
                        regVal[rd] = nil; adrpRegs.remove(rd)
                    }
                }
            case "mov", "movz", "movn", "movk", "lea":
                if mnem == "lea" {
                    if let v = ripRelativeTarget(ins) { addRef(v); if !ops.isEmpty { regVal[anRegName(ops[0])] = v } }
                } else if ops.count >= 2 {
                    let rd = anRegName(ops[0])
                    if let imm = anParseImm(ops[1]), imm > 0 {
                        regVal[rd] = UInt64(imm)
                    } else if let src = regVal[anRegName(ops[1])] {
                        regVal[rd] = src
                        if adrpRegs.contains(anRegName(ops[1])) { adrpRegs.insert(rd) }
                    } else {
                        regVal[rd] = nil; adrpRegs.remove(rd)
                    }
                }
            default:
                // ldr/str/ldrb/… [rn, #imm] 与 x86 [rip+disp]
                if mnem.hasPrefix("ldr") || mnem.hasPrefix("str") || mnem.hasPrefix("ldp") || mnem.hasPrefix("stp")
                    || mnem.hasPrefix("mov") || mnem.hasPrefix("cmp") || mnem.hasPrefix("test")
                    || mnem.hasPrefix("call") || mnem.hasPrefix("jmp") || mnem.hasPrefix("push") {
                    if let v = ripRelativeTarget(ins) { addRef(v) }
                    if let bracket = ops.first(where: { $0.contains("[") }) {
                        let inner = bracket
                            .replacingOccurrences(of: "[", with: " ")
                            .replacingOccurrences(of: "]", with: " ")
                        let parts = anSplitOperands(inner)
                        if let first = parts.first {
                            let rn = anRegName(first)
                            if let base = regVal[rn], adrpRegs.contains(rn) {
                                var disp: Int64 = 0
                                if parts.count >= 2, let d = anParseImm(parts[1]) { disp = d }
                                addRef(UInt64(bitPattern: Int64(bitPattern: base) &+ disp))
                            }
                        }
                    }
                }
                for w in ins.writesRegs {
                    regVal[anRegName(w)] = nil
                    adrpRegs.remove(anRegName(w))
                }
            }
            if mnem == "bl" || mnem == "call" || ins.branchKind == .call {
                // 调用破坏 caller-saved 寄存器常量
                for r in ["x0","x1","x2","x3","x4","x5","x6","x7","x8","x9","x10","x11","x12","x13","x14","x15","x16","x17",
                          "rax","rcx","rdx","rsi","rdi","r8","r9","r10","r11","eax","ecx","edx","esi","edi"] {
                    regVal[r] = nil; adrpRegs.remove(r)
                }
            }
            if !refs.isEmpty { out[ins.address] = refs }
            if ins.branchKind != .none {
                regVal.removeAll(); adrpRegs.removeAll()
            }
        }
        return out
    }

    func ripRelativeTarget(_ ins: DecodedInstruction) -> Address? {
        let text = ins.operandsText.lowercased()
        guard text.contains("rip") else { return nil }
        // 形如 [rip + 0x1234] / [rip-0x10] / qword ptr [rip + 0x...]
        guard let ripRange = text.range(of: "rip") else { return nil }
        let rest = String(text[ripRange.upperBound...])
        var sign: Int64 = 1
        var numText = ""
        var seenSign = false
        for c in rest {
            if !seenSign, c == "+" || c == "-" {
                sign = c == "-" ? -1 : 1
                seenSign = true
            } else if c.isHexDigit || c == "x" {
                numText.append(c)
            } else if !numText.isEmpty {
                break
            }
        }
        guard let imm = anParseImm(numText) else { return nil }
        let v = Int64(bitPattern: ins.nextAddress) &+ sign * imm
        let addr = UInt64(bitPattern: v)
        return doc.segment(containing: addr) != nil ? addr : nil
    }

    func applyFoldedRefs() {
        // 按过程分组模拟，避免跨函数串扰
        var byOwner: [Address: [DecodedInstruction]] = [:]
        for seg in doc.segments {
            for ins in seg.instructions.values {
                byOwner[owner[ins.address] ?? ins.address, default: []].append(ins)
            }
        }
        for (_, instrs) in byOwner {
            let sorted = instrs.sorted { $0.address < $1.address }
            let refs = foldAddressRefs(instrs: sorted)
            for (addr, targets) in refs {
                guard let seg = doc.segment(containing: addr), var ins = seg.instructions[addr] else { continue }
                for t in targets where !ins.memRefs.contains(t) { ins.memRefs.append(t) }
                seg.instructions[addr] = ins
            }
        }
        // 无 owner 的线性扫描指令也补 RIP-rel
        for seg in doc.segments {
            for ins in seg.instructions.values where owner[ins.address] == nil {
                if let v = ripRelativeTarget(ins), !ins.memRefs.contains(v) {
                    var copy = ins
                    copy.memRefs.append(v)
                    seg.instructions[ins.address] = copy
                }
            }
        }
    }

    // MARK: Switch 跳转表恢复

    /// 扫描间接跳转，尝试恢复跳转表；返回新发现的 case 目标（需补解码）
    func recoverSwitches() -> [(Address, Address)] {
        var newWork: [(Address, Address)] = []
        for seg in doc.segments {
            for ins in seg.instructions.values where ins.branchKind == .indirect {
                if switchCases[ins.address] != nil { continue }
                guard let procEntry = owner[ins.address] else { continue }
                if let cases = detectSwitchTable(at: ins, procEntry: procEntry), !cases.isEmpty {
                    switchCases[ins.address] = cases
                    unresolvedIndirect.removeAll { $0 == ins.address }
                    for c in cases where owner[c] == nil { newWork.append((c, procEntry)) }
                }
            }
        }
        return newWork
    }

    private func procInstrs(_ procEntry: Address) -> [DecodedInstruction] {
        var out: [DecodedInstruction] = []
        for seg in doc.segments {
            for ins in seg.instructions.values where owner[ins.address] == procEntry {
                out.append(ins)
            }
        }
        return out.sorted { $0.address < $1.address }
    }

    private func detectSwitchTable(at jump: DecodedInstruction, procEntry: Address) -> [Address]? {
        let instrs = procInstrs(procEntry)
        guard let idx = instrs.firstIndex(where: { $0.address == jump.address }) else { return nil }
        let window = Array(instrs[max(0, idx - 12)..<idx])
        var table: Address? = nil
        var entrySize = doc.is64Bit ? 8 : 4
        var relative = false
        var countHint: Int? = nil

        // cmp reg, #N → case 数 N+1
        for ins in window {
            let m = ins.mnemonic.lowercased()
            if m == "cmp" || m == "subs" {
                let ops = anSplitOperands(ins.operandsText)
                if let last = ops.last, let v = anParseImm(last), v >= 1, v <= 4096 {
                    countHint = Int(v) + 1
                }
            }
        }

        if doc.arch == .aarch64 || doc.arch == .arm || doc.arch == .armThumb {
            // 找 ldrsw/ldr [base, idx, lsl #2/#3]，再向前追 base 的 adrp/adr/add 定义
            var baseReg: String? = nil
            for ins in window.reversed() {
                let m = ins.mnemonic.lowercased()
                if m.hasPrefix("ldr") {
                    let ops = anSplitOperands(ins.operandsText)
                    if let bracket = ops.first(where: { $0.contains("[") }) {
                        let inner = bracket.replacingOccurrences(of: "[", with: " ")
                            .replacingOccurrences(of: "]", with: " ")
                        let parts = anSplitOperands(inner)
                        if parts.count >= 2 {
                            baseReg = anRegName(parts[0])
                            entrySize = (m == "ldrsw" || m.hasPrefix("ldr w") || (ops.first?.lowercased().hasPrefix("w") ?? false)) ? 4 : 8
                            if m == "ldrsw" { relative = true }
                            break
                        }
                    }
                }
            }
            // add brReg, tableReg, offsetReg → 相对表
            for ins in window where ins.mnemonic.lowercased() == "add" {
                let ops = anSplitOperands(ins.operandsText)
                if ops.count >= 3, anParseImm(ops[2]) == nil { relative = true }
            }
            if let baseReg {
                // 用折叠模拟求 baseReg 在跳转前的值：逐条重放 adrp/adr/add/mov
                var regVal: [String: UInt64] = [:]
                for ins in window {
                    let m = ins.mnemonic.lowercased()
                    let ops = anSplitOperands(ins.operandsText)
                    if m == "adrp", ops.count >= 2, let imm = anParseImm(ops[1]) {
                        let page = ins.address & ~UInt64(0xFFF)
                        regVal[anRegName(ops[0])] = imm >= 0x10_0000 ? UInt64(imm) & ~UInt64(0xFFF)
                            : UInt64(bitPattern: Int64(bitPattern: page) &+ (imm > -0x1000 && imm < 0x1000 ? imm << 12 : imm))
                    } else if m == "adr", ops.count >= 2, let imm = anParseImm(ops[1]) {
                        regVal[anRegName(ops[0])] = imm >= 0x10_0000 ? UInt64(imm)
                            : UInt64(bitPattern: Int64(bitPattern: ins.address) &+ imm)
                    } else if m == "add", ops.count >= 3,
                              let base = regVal[anRegName(ops[1])], let imm = anParseImm(ops[2]) {
                        regVal[anRegName(ops[0])] = UInt64(bitPattern: Int64(bitPattern: base) &+ imm)
                    } else if m == "mov", ops.count >= 2, let src = regVal[anRegName(ops[1])] {
                        regVal[anRegName(ops[0])] = src
                    }
                }
                table = regVal[baseReg]
            }
        } else {
            // x86: jmp [base + reg*scale] / jmp qword [reg*8 + 0x…] / lea reg,[rip+…] 后 jmp [reg+reg*8]
            let text = jump.operandsText
            if text.contains("[") {
                if let biggest = anHexNumbers(text).max(), biggest >= 0x1000,
                   doc.segment(containing: biggest) != nil {
                    table = biggest
                } else {
                    // lea 追踪
                    for ins in window.reversed() where ins.mnemonic.lowercased() == "lea" {
                        if let v = ripRelativeTarget(ins) { table = v; break }
                        let ops = anSplitOperands(ins.operandsText)
                        if ops.count >= 2, let imm = anParseImm(ops[1]), imm > 0x1000 {
                            table = UInt64(imm); break
                        }
                    }
                }
                entrySize = doc.is64Bit ? 8 : 4
                if text.lowercased().contains("dword") { entrySize = 4 }
            }
        }
        guard let tableAddr = table, doc.segment(containing: tableAddr) != nil else { return nil }
        return readSwitchEntries(table: tableAddr, count: countHint ?? 256,
                                 entrySize: entrySize, relative: relative,
                                 strictCount: countHint != nil)
    }

    func readSwitchEntries(table: Address, count: Int, entrySize: Int,
                           relative: Bool, strictCount: Bool) -> [Address] {
        var out: [Address] = []
        let cap = min(max(count, 0), 4096)
        for i in 0..<cap {
            let entryAddr = table &+ Address(i * entrySize)
            guard let raw = doc.readUInt(at: entryAddr, size: entrySize) else { break }
            var target: Address? = nil
            if relative {
                let signed: Int64 = entrySize == 4 ? Int64(Int32(bitPattern: UInt32(truncatingIfNeeded: raw)))
                    : Int64(bitPattern: raw)
                let t = UInt64(bitPattern: Int64(bitPattern: table) &+ signed)
                if isExecAddress(normalized(t)) { target = normalized(t) }
            }
            if target == nil, isExecAddress(normalized(raw)) {
                target = normalized(raw)
            }
            if target == nil, !relative, entrySize == 4 {
                // 32 位相对偏移兜底（x86 PIC 跳转表）
                let signed = Int64(Int32(bitPattern: UInt32(truncatingIfNeeded: raw)))
                let t = UInt64(bitPattern: Int64(bitPattern: table) &+ signed)
                if isExecAddress(normalized(t)) { target = normalized(t) }
            }
            guard let t = target else {
                if strictCount { continue }
                break
            }
            // 对齐校验
            if (doc.arch == .aarch64 || doc.arch == .arm) && t % 4 != 0 {
                if strictCount { continue }
                break
            }
            if !out.contains(t) { out.append(t) }
        }
        return out
    }
}

// MARK: - 过程构建 / XREF / 字符串 / 局部变量

extension ANEngine {
    func buildProcedures() {
        var byOwner: [Address: [DecodedInstruction]] = [:]
        for seg in doc.segments {
            for ins in seg.instructions.values {
                if let o = owner[ins.address] { byOwner[o, default: []].append(ins) }
            }
        }
        // 种子中未解码出指令的（桩/导入）也建空过程占位？仅当有 label 时建，避免噪声
        for seed in seeds where byOwner[seed] == nil {
            if doc.label(at: seed) != nil, isExecAddress(seed) { byOwner[seed] = [] }
        }
        for (entry, instrs) in byOwner {
            guard let seg = doc.segment(containing: entry) else { continue }
            let sorted = instrs.sorted { $0.address < $1.address }
            let addrSet = Set(sorted.map { $0.address })
            var leaders: Set<Address> = [entry]
            for ins in sorted {
                switch ins.branchKind {
                case .conditional, .unconditional:
                    if let t = ins.branchTarget, addrSet.contains(normalized(t)) {
                        leaders.insert(normalized(t))
                    }
                    if ins.branchKind == .conditional, addrSet.contains(ins.nextAddress) {
                        leaders.insert(ins.nextAddress)
                    }
                case .indirect:
                    for c in switchCases[ins.address] ?? [] where addrSet.contains(c) {
                        leaders.insert(c)
                    }
                case .ret, .trap:
                    if addrSet.contains(ins.nextAddress) { leaders.insert(ins.nextAddress) }
                case .call, .none:
                    break
                }
            }
            // 切块：连续指令且块首在 leaders 中
            var blocks: [BasicBlock] = []
            var current: [DecodedInstruction] = []
            func flush() {
                guard let first = current.first, let last = current.last else { return }
                blocks.append(BasicBlock(start: first.address, end: last.nextAddress))
                current = []
            }
            var prevNext: Address? = nil
            for ins in sorted {
                if leaders.contains(ins.address), !current.isEmpty { flush() }
                if let pn = prevNext, ins.address != pn, !current.isEmpty { flush() }
                current.append(ins)
                prevNext = ins.nextAddress
            }
            flush()
            // 后继
            let blockStarts = Set(blocks.map { $0.start })
            let insByAddr = Dictionary(uniqueKeysWithValues: sorted.map { ($0.address, $0) })
            for i in blocks.indices {
                // 块内最后一条指令
                var lastAddr = blocks[i].start
                var a = blocks[i].start
                var guardCount = 0
                while let ins = insByAddr[a], a < blocks[i].end, guardCount < 1_000_000 {
                    guardCount += 1
                    lastAddr = a
                    a = ins.nextAddress
                }
                guard let last = insByAddr[lastAddr] else { continue }
                var succ: [Address] = []
                func addSucc(_ t: Address) {
                    let nt = normalized(t)
                    if blockStarts.contains(nt), !succ.contains(nt) { succ.append(nt) }
                }
                switch last.branchKind {
                case .conditional:
                    if let t = last.branchTarget { addSucc(t) }
                    addSucc(last.nextAddress)
                case .unconditional:
                    if let t = last.branchTarget { addSucc(t) }
                case .indirect:
                    for c in switchCases[last.address] ?? [] { addSucc(c) }
                case .ret, .trap:
                    break
                case .call, .none:
                    addSucc(last.nextAddress)
                }
                blocks[i].successors = succ
            }
            let blockIdxByStart = Dictionary(uniqueKeysWithValues: blocks.enumerated().map { ($0.element.start, $0.offset) })
            for i in blocks.indices {
                for s in blocks[i].successors {
                    if let j = blockIdxByStart[s],
                       !blocks[j].predecessors.contains(blocks[i].start) {
                        blocks[j].predecessors.append(blocks[i].start)
                    }
                }
            }
            let end = sorted.map { $0.nextAddress }.max() ?? entry
            var name = doc.displayLabel(at: entry) ?? "sub_" + String(entry, radix: 16)
            if doc.label(at: entry) == nil, !sorted.isEmpty {
                seg.labels[entry] = name
                if let off = seg.offset(of: entry) { seg.byteFlags[off] |= ByteFlags.hasLabel }
            }
            var proc = Procedure(entry: entry, end: end, name: name)
            proc.blocks = blocks
            if let old = oldProcedures[entry] {
                proc.signature = old.signature
                proc.locals = old.locals
                proc.tags = old.tags
                proc.registerOverrides = old.registerOverrides
                proc.localLabels = old.localLabels
                if !old.name.hasPrefix("sub_") { proc.name = old.name; name = old.name }
            }
            if entry == doc.entryPoint, !proc.tags.contains("entrypoint") {
                proc.tags.append("entrypoint")
            }
            // ObjC 方法打类名 Tag：-[Class sel:] / +[Class sel:]
            if (name.hasPrefix("-[") || name.hasPrefix("+[")),
               let space = name.firstIndex(of: " ") {
                let cls = String(name[name.index(name.startIndex, offsetBy: 2)..<space])
                if !cls.isEmpty, !proc.tags.contains(cls) { proc.tags.append(cls) }
            }
            seg.procedures[entry] = proc
            if let off = seg.offset(of: entry), !sorted.isEmpty {
                seg.byteTypes[off] = .procedure
            }
        }
    }

    func buildXRefs() {
        for seg in doc.segments {
            for ins in seg.instructions.values {
                if let t = ins.branchTarget {
                    let nt = normalized(t)
                    let kind: String
                    switch ins.branchKind {
                    case .call:
                        let lbl = doc.label(at: nt) ?? ""
                        kind = lbl.contains("objc_msgSend") ? "objc" : "call"
                    case .conditional: kind = "condJump"
                    case .unconditional, .indirect: kind = "jump"
                    default: kind = "jump"
                    }
                    doc.addXRef(XRef(from: ins.address, to: nt, kind: kind))
                }
                for c in switchCases[ins.address] ?? [] {
                    doc.addXRef(XRef(from: ins.address, to: c, kind: "jump"))
                }
                for ref in ins.memRefs where ref != ins.branchTarget {
                    let kind = isStringAddress(ref) ? "string" : "data"
                    doc.addXRef(XRef(from: ins.address, to: ref, kind: kind))
                }
            }
        }
        // 数据段指针表：对齐的指针值指向已映射地址 → data xref
        let ptrSize = doc.is64Bit ? 8 : 4
        for seg in doc.segments where !seg.isExecutable {
            if seg.bytes.count > 64 * 1024 * 1024 { continue } // 超大段跳过防卡死
            var off = 0
            while off + ptrSize <= seg.bytes.count {
                let addr = seg.start &+ Address(off)
                if let v = doc.readUInt(at: addr, size: ptrSize), v != 0,
                   doc.segment(containing: normalized(v)) != nil,
                   seg.byteTypes[off] != .ascii, seg.byteTypes[off] != .unicode {
                    doc.addXRef(XRef(from: addr, to: normalized(v), kind: "data"))
                }
                off += ptrSize
            }
        }
    }

    func isStringAddress(_ a: Address) -> Bool {
        guard let seg = doc.segment(containing: a) else { return false }
        if seg.stringsIndex.contains(a) { return true }
        if let sec = seg.section(containing: a),
           sec.name.contains("cstring") || sec.name.contains("rodata") || sec.name.contains("rdata") {
            return doc.readCString(at: a) != nil
        }
        return false
    }

    func scanStrings() {
        for seg in doc.segments where !seg.isExecutable {
            var found: [Address] = []
            let bytes = seg.bytes
            var i = 0
            while i < bytes.count {
                // UTF-16LE：(printable,0) 重复 ≥4，以 00 00 结尾
                if i + 8 <= bytes.count, bytes[i] >= 0x20, bytes[i] < 0x7F, bytes[i + 1] == 0 {
                    var j = i
                    var chars = 0
                    while j + 1 < bytes.count, bytes[j] >= 0x20, bytes[j] < 0x7F, bytes[j + 1] == 0 {
                        j += 2; chars += 1
                    }
                    if chars >= 4, j + 1 < bytes.count, bytes[j] == 0, bytes[j + 1] == 0 {
                        markString(seg: seg, offset: i, length: (j - i) + 2, type: .unicode)
                        found.append(seg.start &+ Address(i))
                        i = j + 2
                        continue
                    }
                }
                // ASCII/UTF-8：可打印（含 \t）≥4，以 0 结尾
                if isPrintable(bytes[i]) {
                    var j = i
                    while j < bytes.count, isPrintable(bytes[j]) { j += 1 }
                    let len = j - i
                    if len >= 4, j < bytes.count, bytes[j] == 0 {
                        markString(seg: seg, offset: i, length: len + 1, type: .ascii)
                        found.append(seg.start &+ Address(i))
                        i = j + 1
                        continue
                    }
                    i = max(j, i + 1)
                    continue
                }
                i += 1
            }
            seg.stringsIndex = Array(Set(seg.stringsIndex + found)).sorted()
        }
    }

    private func isPrintable(_ b: UInt8) -> Bool {
        b == 0x09 || (b >= 0x20 && b < 0x7F) || b >= 0x80
    }

    private func markString(seg: Segment, offset: Int, length: Int, type: ByteType) {
        for k in 0..<length where offset + k < seg.byteTypes.count {
            let cur = seg.byteTypes[offset + k]
            if cur == .code || cur == .procedure { return } // 不覆盖代码标记
        }
        for k in 0..<length where offset + k < seg.byteTypes.count {
            seg.byteTypes[offset + k] = k == 0 ? type : .next
        }
        let addr = seg.start &+ Address(offset)
        if seg.labels[addr] == nil {
            seg.labels[addr] = "str_" + String(addr, radix: 16)
            if offset < seg.byteFlags.count { seg.byteFlags[offset] |= ByteFlags.hasLabel }
        }
    }

    func analyzeStackFrames() {
        for seg in doc.segments {
            for entry in Array(seg.procedures.keys) {
                guard var proc = seg.procedures[entry] else { continue }
                let instrs = procInstrs(entry)
                var stackSize = 0
                var pushes = 0
                var localsByDisp: [Int: LocalVariable] = [:]
                for old in proc.locals { localsByDisp[old.displacement] = old }
                var found: [Int: String] = [:] // displacement -> 默认名
                for ins in instrs {
                    let m = ins.mnemonic.lowercased()
                    let ops = anSplitOperands(ins.operandsText)
                    if m == "sub", ops.count >= 3 {
                        let dst = anRegName(ops[0])
                        if dst == "sp" || dst == "rsp" || dst == "esp",
                           let imm = anParseImm(ops[2]), imm > 0, imm < 0x10_0000 {
                            stackSize = max(stackSize, Int(imm))
                        }
                    }
                    if m == "push" { pushes += 1 }
                    // 栈引用：[rbp-0x10] [x29,#-16] [sp,#0x20] [rsp+0x8]
                    for op in ops where op.contains("[") {
                        let inner = op.replacingOccurrences(of: "[", with: " ")
                            .replacingOccurrences(of: "]", with: " ")
                            .replacingOccurrences(of: "#", with: " ")
                        let lower = inner.lowercased()
                        if lower.contains("rbp") || lower.contains("ebp") || lower.contains("x29") {
                            if let disp = stackDisplacement(inner) {
                                let name = disp < 0 ? "var_" + String(-disp, radix: 16)
                                    : "arg_" + String(disp, radix: 16)
                                found[disp] = name
                            }
                        } else if lower.contains("rsp") || lower.contains("esp") || lower.hasPrefix(" sp") || lower.contains(" sp ") || lower.contains(" sp,") {
                            if let disp = stackDisplacement(inner), disp >= 0 {
                                // sp 相对偏移换算为帧内负位移（未知帧大小时直接用偏移）
                                let frameDisp = stackSize > 0 ? disp - stackSize : -disp
                                if frameDisp < 0 {
                                    found[frameDisp] = "var_" + String(-frameDisp, radix: 16)
                                }
                            }
                        }
                    }
                }
                if stackSize == 0, pushes > 0 { stackSize = pushes * (doc.is64Bit ? 8 : 4) }
                proc.stackSize = stackSize
                var locals: [LocalVariable] = []
                for (disp, defName) in found.sorted(by: { $0.key < $1.key }) {
                    if let old = localsByDisp[disp] {
                        locals.append(old)
                    } else {
                        locals.append(LocalVariable(name: defName, displacement: disp))
                    }
                }
                // 保留用户手动添加但本次未扫到的局部变量
                for old in proc.locals where found[old.displacement] == nil {
                    locals.append(old)
                }
                proc.locals = locals.sorted { $0.displacement < $1.displacement }
                seg.procedures[entry] = proc
            }
        }
    }

    private func stackDisplacement(_ inner: String) -> Int? {
        // 提取带符号的最后一个数值
        let parts = anSplitOperands(inner)
        for part in parts.reversed() {
            if let v = anParseImm(part) { return Int(v) }
        }
        // x86 形式 rbp-0x10（无逗号）
        let lower = inner.lowercased()
        for reg in ["rbp", "ebp", "rsp", "esp"] {
            if let r = lower.range(of: reg) {
                let rest = String(lower[r.upperBound...]).trimmingCharacters(in: .whitespaces)
                if rest.hasPrefix("-") || rest.hasPrefix("+") {
                    let sign: Int64 = rest.hasPrefix("-") ? -1 : 1
                    let num = String(rest.dropFirst().prefix(while: { $0.isHexDigit || $0 == "x" }))
                    if let v = anParseImm(num) { return Int(sign * v) }
                }
                return 0
            }
        }
        return nil
    }

    /// onlyProcedures：未覆盖代码区线性扫描补 code 标记并识别 align 填充
    func linearSweepUncovered() {
        for seg in doc.segments where seg.isExecutable {
            var off = 0
            var count = instrCountBySegment[seg.id] ?? 0
            while off < seg.bytes.count {
                let addr = seg.start &+ Address(off)
                if seg.byteTypes[off] != .undefined || inDataInCode(addr) {
                    off += 1
                    continue
                }
                if count >= anInstrLimitPerSegment {
                    limitHitSegments.insert(seg.id)
                    break
                }
                // 对齐填充识别：连续 0x00 / 0xCC(int3) / 0x90(nop) / ARM64 nop
                if let padLen = paddingLength(seg: seg, offset: off) {
                    for k in 0..<padLen where off + k < seg.byteTypes.count {
                        seg.byteTypes[off + k] = .align
                    }
                    off += padLen
                    continue
                }
                let bytes = Array(seg.bytes[off..<min(seg.bytes.count, off + 16)])
                let thumb = doc.arch == .armThumb || doc.isThumb(at: addr)
                guard let ins = CPU.decode(bytes: bytes, at: addr, arch: doc.arch, thumb: thumb),
                      ins.length >= 1, ins.length <= 16, off + ins.length <= seg.bytes.count,
                      ins.mnemonic.lowercased() != ".word", ins.mnemonic.lowercased() != ".byte" else {
                    off += (doc.arch.fixedInstructionLength ?? 1)
                    continue
                }
                var stored = ins
                stored.address = addr
                seg.instructions[addr] = stored
                count += 1
                markCodeBytes(seg: seg, addr: addr, length: ins.length, isEntry: false)
                off += ins.length
            }
            instrCountBySegment[seg.id] = count
        }
    }

    private func paddingLength(seg: Segment, offset: Int) -> Int? {
        let b = seg.bytes[offset]
        // ARM64 nop: 1f 20 03 d5；udf/brk 填充不算
        if doc.arch == .aarch64, offset + 4 <= seg.bytes.count,
           seg.bytes[offset] == 0x1F, seg.bytes[offset + 1] == 0x20,
           seg.bytes[offset + 2] == 0x03, seg.bytes[offset + 3] == 0xD5 {
            var n = 0
            while offset + n + 4 <= seg.bytes.count,
                  seg.bytes[offset + n] == 0x1F, seg.bytes[offset + n + 1] == 0x20,
                  seg.bytes[offset + n + 2] == 0x03, seg.bytes[offset + n + 3] == 0xD5 {
                n += 4
            }
            return n >= 8 ? n : nil // 单个 nop 可能是真指令
        }
        if b == 0x00 || b == 0xCC || b == 0x90 {
            var n = 0
            while offset + n < seg.bytes.count, seg.bytes[offset + n] == b { n += 1 }
            // 0x00 串多为填充；int3/nop 串 ≥2 视为填充
            if b == 0x00 { return n >= 4 ? n : nil }
            return n >= 2 ? n : nil
        }
        return nil
    }
}

// MARK: - 公开 API

public enum Analyzer {
    public static func analyze(doc: Document, options: AnalysisOptions,
                               progress: @escaping (Double, String) -> Void) {
        let engine = ANEngine(doc: doc, options: options)

        // 幂等重置（保留 label/comment/patched/thumb/breakpoint 标志）
        for seg in doc.segments {
            for (entry, proc) in seg.procedures { engine.oldProcedures[entry] = proc }
            seg.instructions = [:]
            seg.procedures = [:]
            seg.xrefsTo = [:]
            seg.xrefsFrom = [:]
            seg.stringsIndex = []
            seg.byteTypes = [ByteType](repeating: .undefined, count: seg.bytes.count)
            for i in seg.byteFlags.indices {
                seg.byteFlags[i] &= ~(ByteFlags.hasXrefTo | ByteFlags.hasXrefFrom)
            }
        }
        doc.problems = []

        // Stage 1 种子
        progress(0.05, "收集种子（入口/导出/函数表）")
        if doc.entryPoint != 0 { engine.seeds.insert(engine.normalized(doc.entryPoint)) }
        for sym in doc.exports where sym.address != 0 {
            engine.seeds.insert(engine.normalized(sym.address))
        }
        for a in doc.functionStarts where a != 0 {
            engine.seeds.insert(engine.normalized(a))
        }
        for seg in doc.segments where seg.isExecutable {
            for (addr, name) in seg.labels {
                // 已有 label 的函数（符号表函数、用户命名）作种子；排除 loc_/str_ 等数据标号
                if name.hasPrefix("loc_") || name.hasPrefix("str_") || name.hasPrefix("off_") { continue }
                engine.seeds.insert(engine.normalized(addr))
            }
        }
        for sym in doc.imports where sym.kind == "stub" || sym.kind == "function" {
            if sym.address != 0, engine.isExecAddress(engine.normalized(sym.address)) {
                engine.seeds.insert(engine.normalized(sym.address))
            }
        }

        // Stage 2/3 元数据
        progress(0.15, "解析 Objective-C 元数据")
        if options.parseObjectiveC {
            ObjCMetadata.parse(doc: doc)
            for cls in doc.objcClasses {
                for m in cls.methods where m.imp != 0 {
                    engine.seeds.insert(engine.normalized(m.imp))
                }
            }
        }
        progress(0.25, "解析 Swift 元数据")
        if options.parseSwift {
            SwiftMetadata.parse(doc: doc)
        }
        // Swift 符号 demangle 兜底
        for seg in doc.segments {
            for (addr, name) in seg.labels where seg.demangledLabels[addr] == nil {
                if name.contains("$s") || name.hasPrefix("_T") {
                    if let dem = Demangler.demangle(name) {
                        seg.demangledLabels[addr] = dem
                    }
                }
            }
        }
        if options.parseExceptions {
            // 异常表函数区间由 loader 汇入 functionStarts（Stage 1 已作种子）；
            // 此处仅确认 unwind/eh_frame 节存在，不重复解析。
            _ = doc.segments.contains { seg in
                seg.sections.contains { $0.name.contains("unwind") || $0.name.contains("eh_frame") }
            }
        }

        // Stage 4 递归下降反汇编
        progress(0.40, "递归下降反汇编")
        let work = engine.seeds.filter { engine.isExecAddress($0) && !engine.inDataInCode($0) }
            .sorted().map { ($0, $0) }
        engine.decode(worklist: work)
        if options.onlyProcedures {
            progress(0.55, "线性扫描未覆盖代码区")
            engine.linearSweepUncovered()
        }
        engine.applyFoldedRefs()

        // Stage 5 过程/基本块（含 switch 恢复迭代）
        progress(0.65, "构建过程与基本块")
        for _ in 0..<3 {
            let newWork = engine.recoverSwitches()
            if newWork.isEmpty { break }
            engine.decode(worklist: newWork)
            engine.applyFoldedRefs()
        }
        engine.buildProcedures()

        // Stage 6 XREF / CallGraph（索引在 buildXRefs 内，callGraph 按需 BFS）
        progress(0.78, "构建交叉引用")
        engine.buildXRefs()

        // Stage 7 字符串
        progress(0.88, "识别字符串")
        engine.scanStrings()
        // 字符串识别后补 string 类 xref（memRef 指向字符串且尚无 xref）
        for seg in doc.segments {
            for ins in seg.instructions.values {
                for ref in ins.memRefs where seg.stringsIndex.contains(ref)
                    || doc.segment(containing: ref)?.stringsIndex.contains(ref) == true {
                    let exists = doc.xrefs(from: ins.address).contains { $0.to == ref }
                    if !exists {
                        doc.addXRef(XRef(from: ins.address, to: ref, kind: "string"))
                    }
                }
            }
        }

        // Stage 8 栈帧/局部变量 + problems
        progress(0.95, "分析栈帧与局部变量")
        engine.analyzeStackFrames()
        var problems: [String] = []
        if doc.isEncrypted {
            problems.append("文件含加密段（cryptid=1），加密区代码无法静态分析")
        }
        for segId in engine.limitHitSegments.sorted() {
            let name = doc.segments.first { $0.id == segId }?.name ?? "\(segId)"
            problems.append("段 \(name) 指令数超过上限 \(anInstrLimitPerSegment)，已截断分析")
        }
        for addr in engine.unresolvedIndirect.sorted().prefix(50) {
            problems.append("\(hexAddr(addr))：未解析的间接跳转（可用 Switch Hint 手动指定跳转表）")
        }
        if engine.unresolvedIndirect.count > 50 {
            problems.append("…另有 \(engine.unresolvedIndirect.count - 50) 处未解析间接跳转")
        }
        for addr in engine.decodeFailures.sorted().prefix(50) {
            problems.append("\(hexAddr(addr))：指令解码失败（显示为 .word/.byte）")
        }
        if engine.decodeFailures.count > 50 {
            problems.append("…另有 \(engine.decodeFailures.count - 50) 处解码失败")
        }
        doc.problems = problems
        doc.dirty = true
        progress(1.0, "分析完成")
    }

    // MARK: 手动标记（带 Undo）

    private struct ANSnapshot {
        var byteTypes: [ByteType]
        var byteFlags: [UInt8]
        var procedures: [Address: Procedure]
        var instructions: [Address: DecodedInstruction]
        var arrays: [Address: ArrayMeta]
        var stringsIndex: [Address]
        var labels: [Address: String]
        var xrefsTo: [Address: [XRef]]
        var xrefsFrom: [Address: [XRef]]
    }

    private static func snapshot(_ seg: Segment) -> ANSnapshot {
        ANSnapshot(byteTypes: seg.byteTypes, byteFlags: seg.byteFlags,
                   procedures: seg.procedures, instructions: seg.instructions,
                   arrays: seg.arrays, stringsIndex: seg.stringsIndex,
                   labels: seg.labels, xrefsTo: seg.xrefsTo, xrefsFrom: seg.xrefsFrom)
    }

    private static func restore(_ seg: Segment, _ s: ANSnapshot) {
        seg.byteTypes = s.byteTypes
        seg.byteFlags = s.byteFlags
        seg.procedures = s.procedures
        seg.instructions = s.instructions
        seg.arrays = s.arrays
        seg.stringsIndex = s.stringsIndex
        seg.labels = s.labels
        seg.xrefsTo = s.xrefsTo
        seg.xrefsFrom = s.xrefsFrom
    }

    private static func withUndo(doc: Document, at address: Address, label: String,
                                 _ body: (Segment) -> Void) {
        guard let seg = doc.segment(containing: address) else { return }
        let before = snapshot(seg)
        body(seg)
        let after = snapshot(seg)
        doc.pushUndo(label,
                     undo: { [weak seg] in if let seg { restore(seg, before) } },
                     redo: { [weak seg] in if let seg { restore(seg, after) } })
    }

    public static func createProcedure(doc: Document, at address: Address) {
        withUndo(doc: doc, at: address, label: "创建过程") { _ in
            let engine = ANEngine(doc: doc, options: AnalysisOptions())
            // 复用已有指令的 owner 推断：以 address 为根沿图走一遍
            seedEngineFromExisting(engine: engine, doc: doc)
            engine.seeds.insert(engine.normalized(address))
            engine.decode(worklist: [(address, engine.normalized(address))])
            engine.applyFoldedRefs()
            for _ in 0..<3 {
                let w = engine.recoverSwitches()
                if w.isEmpty { break }
                engine.decode(worklist: w)
            }
            engine.buildProcedures()
            engine.analyzeStackFrames()
        }
    }

    public static func markAsCode(doc: Document, at address: Address) {
        withUndo(doc: doc, at: address, label: "标记为代码") { _ in
            let engine = ANEngine(doc: doc, options: AnalysisOptions())
            seedEngineFromExisting(engine: engine, doc: doc)
            let ownerAddr = doc.procedure(containing: address)?.entry ?? engine.normalized(address)
            engine.decode(worklist: [(address, ownerAddr)])
            engine.applyFoldedRefs()
            if doc.procedure(containing: address) != nil {
                engine.buildProcedures()
            }
        }
    }

    /// 把现有过程/指令的 owner 关系灌入引擎，避免手动操作重建时丢块
    private static func seedEngineFromExisting(engine: ANEngine, doc: Document) {
        for seg in doc.segments {
            for (entry, proc) in seg.procedures {
                engine.seeds.insert(entry)
                engine.oldProcedures[entry] = proc
                for block in proc.blocks {
                    var a = block.start
                    var guardCount = 0
                    while a < block.end, guardCount < 1_000_000 {
                        guardCount += 1
                        guard let ins = seg.instructions[a] else { break }
                        engine.owner[a] = entry
                        a = ins.nextAddress
                    }
                }
            }
        }
    }

    public static func markAsData(doc: Document, at address: Address, type: ByteType) {
        let length = type.objectLength ?? 1
        withUndo(doc: doc, at: address, label: "标记为数据") { seg in
            guard let off = seg.offset(of: address) else { return }
            for i in 0..<length where off + i < seg.byteTypes.count {
                seg.byteTypes[off + i] = i == 0 ? type : .next
            }
            removeInstructions(seg: seg, from: address, length: length)
            seg.procedures[address] = nil
            seg.stringsIndex.removeAll { $0 >= address && $0 < address &+ Address(length) }
        }
    }

    public static func markAsString(doc: Document, at address: Address, unicode: Bool) {
        withUndo(doc: doc, at: address, label: "标记为字符串") { seg in
            guard let off = seg.offset(of: address) else { return }
            var length = 0
            if unicode {
                var i = off
                while i + 1 < seg.bytes.count, !(seg.bytes[i] == 0 && seg.bytes[i + 1] == 0) {
                    i += 2
                }
                length = min(seg.bytes.count - off, (i - off) + 2)
            } else {
                var i = off
                while i < seg.bytes.count, seg.bytes[i] != 0 { i += 1 }
                length = min(seg.bytes.count - off, (i - off) + 1)
            }
            guard length > 0 else { return }
            for i in 0..<length where off + i < seg.byteTypes.count {
                seg.byteTypes[off + i] = i == 0 ? (unicode ? .unicode : .ascii) : .next
            }
            removeInstructions(seg: seg, from: address, length: length)
            if !seg.stringsIndex.contains(address) {
                seg.stringsIndex.append(address)
                seg.stringsIndex.sort()
            }
            if seg.labels[address] == nil {
                seg.labels[address] = "str_" + String(address, radix: 16)
                seg.byteFlags[off] |= ByteFlags.hasLabel
            }
        }
    }

    public static func markUndefined(doc: Document, at address: Address, length: Int) {
        guard length > 0 else { return }
        withUndo(doc: doc, at: address, label: "标记为未定义") { seg in
            guard let off = seg.offset(of: address) else { return }
            for i in 0..<length where off + i < seg.byteTypes.count {
                seg.byteTypes[off + i] = .undefined
                seg.byteFlags[off + i] &= ~ByteFlags.arrayElem
            }
            removeInstructions(seg: seg, from: address, length: length)
            seg.procedures[address] = nil
            seg.arrays[address] = nil
            seg.stringsIndex.removeAll { $0 >= address && $0 < address &+ Address(length) }
        }
    }

    public static func makeArray(doc: Document, at address: Address, elementType: ByteType, count: Int) {
        guard count > 0 else { return }
        let elemSize = elementType.objectLength ?? 1
        withUndo(doc: doc, at: address, label: "创建数组") { seg in
            guard let off = seg.offset(of: address) else { return }
            seg.arrays[address] = ArrayMeta(elementType: elementType, elementSize: elemSize, count: count)
            for e in 0..<count {
                for i in 0..<elemSize {
                    let idx = off + e * elemSize + i
                    guard idx < seg.byteTypes.count else { break }
                    seg.byteTypes[idx] = i == 0 ? elementType : .next
                    seg.byteFlags[idx] |= ByteFlags.arrayElem
                }
            }
            removeInstructions(seg: seg, from: address, length: elemSize * count)
        }
    }

    public static func applySwitchHint(doc: Document, at address: Address,
                                       tableAddress: Address, count: Int, entrySize: Int) {
        withUndo(doc: doc, at: address, label: "应用 Switch Hint") { _ in
            let engine = ANEngine(doc: doc, options: AnalysisOptions())
            seedEngineFromExisting(engine: engine, doc: doc)
            let ownerAddr = doc.procedure(containing: address)?.entry ?? address
            let size = (entrySize == 4 || entrySize == 8) ? entrySize : (doc.is64Bit ? 8 : 4)
            let cases = engine.readSwitchEntries(table: tableAddress, count: count,
                                                 entrySize: size, relative: size == 4,
                                                 strictCount: true)
            engine.switchCases[address] = cases
            engine.decode(worklist: cases.map { ($0, ownerAddr) })
            engine.applyFoldedRefs()
            engine.buildProcedures()
            for c in cases {
                doc.addXRef(XRef(from: address, to: c, kind: "jump", manual: true))
            }
            doc.problems.removeAll { $0.hasPrefix(hexAddr(address)) }
        }
    }

    private static func removeInstructions(seg: Segment, from address: Address, length: Int) {
        let end = address &+ Address(max(0, length))
        let doomed = seg.instructions.keys.filter { $0 >= address && $0 < end }
        for a in doomed { seg.instructions[a] = nil }
    }

    // MARK: ObjC 头文件生成

    public static func generateObjCHeader(doc: Document, classFilter: String?) -> String {
        var out = "// 由 hoper 生成的 Objective-C 头文件\n// 来源: \(doc.name)\n\n"
        let classes = doc.objcClasses.filter { cls in
            guard let f = classFilter, !f.isEmpty else { return true }
            return cls.name.localizedCaseInsensitiveContains(f)
        }
        // 前向声明
        var forwards = Set<String>()
        for cls in classes where !cls.superclassName.isEmpty {
            if !doc.objcClasses.contains(where: { $0.name == cls.superclassName }) {
                forwards.insert(cls.superclassName)
            }
        }
        if !forwards.isEmpty {
            out += "@class " + forwards.sorted().joined(separator: ", ") + ";\n\n"
        }
        let protocolNames = Set(doc.objcClasses.flatMap { $0.protocols })
        for cls in classes {
            let isProtocol = cls.name.hasSuffix("Protocol") || protocolNames.contains(cls.name)
                && cls.superclassName.isEmpty && cls.ivars.isEmpty
            if isProtocol {
                out += "@protocol \(cls.name)"
                if !cls.protocols.isEmpty {
                    out += " <" + cls.protocols.joined(separator: ", ") + ">"
                }
                out += "\n"
            } else {
                out += "@interface \(cls.name)"
                if !cls.superclassName.isEmpty { out += " : \(cls.superclassName)" }
                if !cls.protocols.isEmpty {
                    out += " <" + cls.protocols.joined(separator: ", ") + ">"
                }
                out += "\n"
                if !cls.ivars.isEmpty {
                    out += "{\n"
                    for ivar in cls.ivars {
                        out += "    \(objcTypeName(ivar.type)) \(ivar.name); // offset \(ivar.offset)\n"
                    }
                    out += "}\n"
                }
            }
            for prop in cls.properties {
                out += objcPropertyLine(name: prop.name, attributes: prop.attributes) + "\n"
            }
            let classMethods = cls.methods.filter { $0.isClassMethod }
            let instMethods = cls.methods.filter { !$0.isClassMethod }
            for m in classMethods + instMethods {
                out += objcMethodLine(m) + "\n"
            }
            out += "@end\n\n"
        }
        if classes.isEmpty {
            out += "// 未发现 Objective-C 类（请先运行分析并启用 Objective-C 元数据解析）\n"
        }
        return out
    }

    private static func objcTypeName(_ encoding: String) -> String {
        // 已是可读类型名则原样；单字符编码做映射
        if encoding.count > 1 { return encoding }
        switch encoding {
        case "@": return "id"
        case "#": return "Class"
        case ":": return "SEL"
        case "v": return "void"
        case "B": return "BOOL"
        case "c": return "char"
        case "C": return "unsigned char"
        case "s": return "short"
        case "S": return "unsigned short"
        case "i": return "int"
        case "I": return "unsigned int"
        case "l": return "long"
        case "L": return "unsigned long"
        case "q": return "long long"
        case "Q": return "unsigned long long"
        case "f": return "float"
        case "d": return "double"
        case "*": return "char *"
        case "^": return "void *"
        default: return encoding.isEmpty ? "id" : encoding
        }
    }

    private static func objcPropertyLine(name: String, attributes: String) -> String {
        // attributes 形如 T@"NSString",&,N,V_name
        var type = "id"
        var attrs: [String] = []
        for part in attributes.split(separator: ",") {
            let p = String(part)
            if p.hasPrefix("T") {
                let enc = String(p.dropFirst())
                if enc.hasPrefix("@\""), enc.hasSuffix("\""), enc.count > 3 {
                    type = String(enc.dropFirst(2).dropLast()) + " *"
                } else {
                    type = objcTypeName(enc)
                }
            } else if p == "R" { attrs.append("readonly") }
            else if p == "N" { attrs.append("nonatomic") }
            else if p == "C" { attrs.append("copy") }
            else if p == "&" { attrs.append("strong") }
            else if p == "W" { attrs.append("weak") }
            else if p.hasPrefix("G") { attrs.append("getter=" + String(p.dropFirst())) }
            else if p.hasPrefix("S") { attrs.append("setter=" + String(p.dropFirst())) }
        }
        let attrText = attrs.isEmpty ? "" : "(" + attrs.joined(separator: ", ") + ") "
        return "@property \(attrText)\(type) \(name);"
    }

    private static func objcMethodLine(_ m: ObjCMethodInfo) -> String {
        let sign = m.isClassMethod ? "+" : "-"
        let parts = m.selector.split(separator: ":", omittingEmptySubsequences: false)
        let argCount = m.selector.filter { $0 == ":" }.count
        // 解析 typeEncoding：如 v24@0:8@16 / @16@0:8
        var returnType = "id"
        var argTypes: [String] = []
        if !m.typeEncoding.isEmpty {
            let types = parseTypeEncoding(m.typeEncoding)
            if let first = types.first { returnType = objcTypeName(first) }
            // types[1]=self, types[2]=_cmd，其后为参数
            if types.count > 3 { argTypes = Array(types.dropFirst(3)).map { objcTypeName($0) } }
        }
        if argCount == 0 {
            return "\(sign) (\(returnType))\(m.selector);"
        }
        var line = "\(sign) (\(returnType))"
        for i in 0..<argCount {
            let piece = i < parts.count ? String(parts[i]) : ""
            let at = i < argTypes.count ? argTypes[i] : "id"
            line += "\(piece):(\(at))arg\(i + 1)"
            if i + 1 < argCount { line += " " }
        }
        return line + ";"
    }

    /// 把方法类型编码拆成类型串列表（跳过偏移数字）
    private static func parseTypeEncoding(_ enc: String) -> [String] {
        var out: [String] = []
        let chars = Array(enc)
        var i = 0
        while i < chars.count {
            let c = chars[i]
            if c.isNumber { i += 1; continue }
            if c == "@", i + 1 < chars.count, chars[i + 1] == "\"" {
                var j = i + 2
                var name = ""
                while j < chars.count, chars[j] != "\"" { name.append(chars[j]); j += 1 }
                out.append(name.isEmpty ? "id" : name + " *")
                i = j + 1
                continue
            }
            if c == "{" || c == "(" {
                // 结构体/联合体：取到配对括号，名字在 = 前
                let close: Character = c == "{" ? "}" : ")"
                var depth = 0
                var j = i
                var name = ""
                var seenEq = false
                while j < chars.count {
                    if chars[j] == c { depth += 1 }
                    else if chars[j] == close { depth -= 1; if depth == 0 { break } }
                    else if chars[j] == "=", depth == 1 { seenEq = true }
                    else if depth == 1, !seenEq, j > i { name.append(chars[j]) }
                    j += 1
                }
                out.append(name.isEmpty || name == "?" ? "struct" : name)
                i = j + 1
                continue
            }
            if c == "^" {
                // 指针：合并后续类型
                var j = i + 1
                var inner = "void"
                if j < chars.count, !chars[j].isNumber {
                    inner = objcTypeName(String(chars[j]))
                    j += 1
                }
                out.append(inner + " *")
                i = j
                continue
            }
            if "rnoORV".contains(c) { i += 1; continue } // 限定符
            out.append(String(c))
            i += 1
        }
        return out
    }

    // MARK: 调用图

    public static func callGraph(doc: Document, root: Address, depth: Int)
        -> (callers: [(Address, String, Int)], callees: [(Address, String, Int)]) {
        let maxDepth = max(1, depth)
        func procEntry(of addr: Address) -> Address {
            doc.procedure(containing: addr)?.entry ?? addr
        }
        func name(of addr: Address) -> String {
            doc.displayLabel(at: addr)
                ?? doc.procedure(containing: addr)?.name
                ?? "sub_" + String(addr, radix: 16)
        }
        // callees：沿过程内 call/objc xref 向外 BFS
        var callees: [(Address, String, Int)] = []
        var visitedCallee: Set<Address> = [procEntry(of: root)]
        var frontier: [(Address, Int)] = [(procEntry(of: root), 0)]
        while !frontier.isEmpty {
            let (entry, d) = frontier.removeFirst()
            if d >= maxDepth { continue }
            guard let proc = doc.procedure(containing: entry) else { continue }
            let rangeEnd = proc.end != 0 ? proc.end : entry &+ 0x10000
            var targets = Set<Address>()
            if let seg = doc.segment(containing: entry) {
                for (from, refs) in seg.xrefsFrom where from >= entry && from < rangeEnd {
                    for r in refs where r.kind == "call" || r.kind == "objc" {
                        targets.insert(procEntry(of: r.to))
                    }
                }
            }
            for t in targets.sorted() where !visitedCallee.contains(t) {
                visitedCallee.insert(t)
                callees.append((t, name(of: t), d + 1))
                frontier.append((t, d + 1))
            }
        }
        // callers：谁调用了 root（或其所在过程）
        var callers: [(Address, String, Int)] = []
        var visitedCaller: Set<Address> = [procEntry(of: root)]
        frontier = [(procEntry(of: root), 0)]
        while !frontier.isEmpty {
            let (entry, d) = frontier.removeFirst()
            if d >= maxDepth { continue }
            var sources = Set<Address>()
            for ref in doc.xrefs(to: entry) where ref.kind == "call" || ref.kind == "objc" {
                sources.insert(procEntry(of: ref.from))
            }
            // 也查过程入口以外的直接调用（尾调用到入口已覆盖；这里补 root 本身）
            if entry != root {
                for ref in doc.xrefs(to: root) where ref.kind == "call" || ref.kind == "objc" {
                    sources.insert(procEntry(of: ref.from))
                }
            }
            for s in sources.sorted() where !visitedCaller.contains(s) {
                visitedCaller.insert(s)
                callers.append((s, name(of: s), d + 1))
                frontier.append((s, d + 1))
            }
        }
        callees.sort { $0.2 != $1.2 ? $0.2 < $1.2 : $0.0 < $1.0 }
        callers.sort { $0.2 != $1.2 ? $0.2 < $1.2 : $0.0 < $1.0 }
        return (callers, callees)
    }
}

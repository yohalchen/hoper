import Foundation

// 反编译器（规格第 7 节的表达式级实现）：寄存器表达式传播 + 常量折叠 + 拷贝传播，
// 基本块结构化（if/else、while、do-while、switch、goto 兜底），objc_msgSend 语义提升。
// 简化：不做完整 SSA/支配树，跨块表达式状态按发射顺序近似传递（见汇报简化项）。

private func dcSplitOperands(_ s: String) -> [String] {
    var out: [String] = []
    var cur = ""
    var depth = 0
    for c in s {
        if c == "[" || c == "(" || c == "{" { depth += 1 }
        if c == "]" || c == ")" || c == "}" { depth = max(0, depth - 1) }
        if c == ",", depth == 0 {
            out.append(cur.trimmingCharacters(in: .whitespaces)); cur = ""
        } else { cur.append(c) }
    }
    let last = cur.trimmingCharacters(in: .whitespaces)
    if !last.isEmpty { out.append(last) }
    return out
}

private func dcParseImm(_ token: String) -> Int64? {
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

private func dcFormatImm(_ v: Int64) -> String {
    if v >= -9 && v <= 99 { return "\(v)" }
    if v < 0 { return "-" + dcFormatImm(-v) }
    return "0x" + String(v, radix: 16)
}

private final class DCEngine {
    let doc: Document
    let proc: Procedure
    let options: DecompilerOptions
    var blocks: [BasicBlock] = []
    var blockInstrs: [Address: [DecodedInstruction]] = [:]
    var blockIndex: [Address: Int] = [:]
    var regExpr: [String: String] = [:]
    var constVal: [String: Int64] = [:]
    var cmpLHS: String? = nil
    var cmpRHS: String? = nil
    var argRegsWritten: Set<String> = []
    var lines: [PseudoLine] = []
    var nextId = 0
    var paramNames: [String: String] = [:] // arg reg -> 参数名
    var assignedRegs: Set<String> = []     // 已发射赋值语句的寄存器，引用时用寄存器名避免重复求值
    var returnWritten = false
    var cachedLabelTargets: Set<Address>? = nil

    var isARM: Bool { doc.arch == .aarch64 || doc.arch == .arm || doc.arch == .armThumb }
    var argRegList: [String] {
        isARM ? ["x0","x1","x2","x3","x4","x5","x6","x7"]
              : (doc.arch == .i386 ? ["eax","ecx","edx"] : ["rdi","rsi","rdx","rcx","r8","r9"])
    }
    var returnReg: String { isARM ? "x0" : (doc.arch == .i386 ? "eax" : "rax") }
    var tempRegs: Set<String> {
        isARM ? ["x8","x9","x10","x11","x12","x13","x14","x15","x16","x17","w8","w9","w10","w11","w12","w13","w14","w15"]
              : ["rax","rcx","rdx","r8","r9","r10","r11","eax","ecx","edx","r8d","r9d","r10d","r11d"]
    }

    init(doc: Document, procedure: Procedure, options: DecompilerOptions) {
        self.doc = doc
        self.proc = procedure
        self.options = options
        blocks = procedure.blocks.sorted { $0.start < $1.start }
        if blocks.isEmpty {
            // 无块信息：线性收集指令成单块
            var instrs: [DecodedInstruction] = []
            var a = procedure.entry
            let end = procedure.end != 0 ? procedure.end : procedure.entry &+ 0x4000
            var guardCount = 0
            while a < end, guardCount < 100_000 {
                guardCount += 1
                guard let ins = doc.instruction(at: a) else { break }
                instrs.append(ins)
                a = ins.nextAddress
                if ins.branchKind == .ret { break }
            }
            if !instrs.isEmpty {
                blocks = [BasicBlock(start: procedure.entry, end: instrs.last!.nextAddress)]
                blockInstrs[procedure.entry] = instrs
            }
        }
        for (i, b) in blocks.enumerated() {
            blockIndex[b.start] = i
            if blockInstrs[b.start] == nil {
                var instrs: [DecodedInstruction] = []
                var a = b.start
                var guardCount = 0
                while a < b.end, guardCount < 1_000_000 {
                    guardCount += 1
                    guard let ins = doc.instruction(at: a) else { break }
                    instrs.append(ins)
                    a = ins.nextAddress
                }
                blockInstrs[b.start] = instrs
            }
        }
    }

    func emit(_ text: String, addr: Address?, indent: Int) {
        let prefix = options.showAddresses ? addr.map { "/* \(hexAddr($0)) */ " } ?? "" : ""
        lines.append(PseudoLine(id: nextId, address: addr, text: prefix + text, indent: indent))
        nextId += 1
    }

    // MARK: 名字与表达式

    func regDisplay(_ reg: String) -> String {
        let r = reg.lowercased()
        if let o = proc.registerOverrides[r] ?? proc.registerOverrides[reg] { return o }
        if let p = paramNames[r] { return p }
        return r
    }

    func exprOfReg(_ reg: String) -> String {
        let r = reg.lowercased()
        if assignedRegs.contains(r) { return regDisplay(r) }
        if let c = constVal[r] { return dcFormatImm(c) }
        if let e = regExpr[r] { return e }
        return regDisplay(r)
    }

    func localName(displacement: Int) -> String {
        if let l = proc.locals.first(where: { $0.displacement == displacement }) { return l.name }
        return displacement < 0 ? "var_" + String(-displacement, radix: 16)
                                : "arg_" + String(displacement, radix: 16)
    }

    /// 内存操作数 → (表达式, 是否栈变量)
    func memExpr(_ operand: String, ins: DecodedInstruction) -> (String, Bool) {
        let inner = operand.replacingOccurrences(of: "[", with: " ")
            .replacingOccurrences(of: "]", with: " ")
            .replacingOccurrences(of: "#", with: " ")
        let lower = inner.lowercased()
        // 栈变量
        if lower.contains("rbp") || lower.contains("ebp") || lower.contains("x29") {
            if let disp = stackDisp(inner) { return (localName(displacement: disp), true) }
        }
        if lower.contains("rsp") || lower.contains("esp") || lower.contains(" sp") || lower.hasPrefix("sp") {
            if let disp = stackDisp(inner) {
                let frameDisp = proc.stackSize > 0 ? disp - proc.stackSize : -disp
                return (localName(displacement: frameDisp), true)
            }
        }
        // 已知地址引用：字符串 / 标签 / selref
        for ref in ins.memRefs {
            if let s = stringLiteral(at: ref) { return ("*" + s, false) }
            if let lbl = doc.label(at: ref) { return ("*" + lbl, false) }
        }
        // 通用 [base + disp] / [base + idx*scale + disp]
        let parts = dcSplitOperands(inner)
        var terms: [String] = []
        for part in parts {
            let p = part.trimmingCharacters(in: .whitespaces)
            if let imm = dcParseImm(p) {
                if imm != 0 { terms.append(dcFormatImm(imm)) }
            } else if p.contains("*") {
                let sub = p.split(separator: "*").map { String($0).trimmingCharacters(in: .whitespaces) }
                if sub.count == 2 {
                    terms.append("\(exprOfReg(sub[0])) * \(sub[1])")
                } else { terms.append(p) }
            } else if p.contains("+") || p.contains("-") {
                // x86 形式 rax+0x10 / rip-0x20
                terms.append(x86MemInner(p, ins: ins))
            } else {
                terms.append(exprOfReg(p))
            }
        }
        let addrExpr = terms.isEmpty ? "0" : terms.joined(separator: " + ")
        let cast = options.showCasts ? "(int64_t *)" : ""
        return ("*\(cast)(\(addrExpr))", false)
    }

    private func x86MemInner(_ p: String, ins: DecodedInstruction) -> String {
        var out = ""
        var token = ""
        func flush() {
            if token.isEmpty { return }
            let t = token.lowercased()
            if t == "rip" || t == "eip" {
                if let ref = ins.memRefs.first, let lbl = doc.label(at: ref) {
                    out += lbl
                } else if let ref = ins.memRefs.first {
                    out += hexAddr(ref)
                } else { out += t }
            } else if let imm = dcParseImm(token) {
                out += dcFormatImm(imm)
            } else {
                out += exprOfReg(token)
            }
            token = ""
        }
        for c in p {
            if c == "+" || c == "-" || c == "*" {
                flush()
                out += " \(c) "
            } else if c != " " {
                token.append(c)
            }
        }
        flush()
        return out
    }

    private func stackDisp(_ inner: String) -> Int? {
        let parts = dcSplitOperands(inner)
        for part in parts.reversed() {
            if let v = dcParseImm(part) { return Int(v) }
        }
        let lower = inner.lowercased()
        for reg in ["rbp", "ebp", "rsp", "esp"] {
            if let r = lower.range(of: reg) {
                let rest = String(lower[r.upperBound...]).trimmingCharacters(in: .whitespaces)
                if rest.hasPrefix("-") || rest.hasPrefix("+") {
                    let sign: Int64 = rest.hasPrefix("-") ? -1 : 1
                    let num = String(rest.dropFirst().prefix(while: { $0.isHexDigit || $0 == "x" }))
                    if let v = dcParseImm(num) { return Int(sign * v) }
                }
                return 0
            }
        }
        return nil
    }

    func stringLiteral(at addr: Address) -> String? {
        guard let seg = doc.segment(containing: addr) else { return nil }
        let isString = seg.stringsIndex.contains(addr)
            || (seg.section(containing: addr).map {
                $0.name.contains("cstring") || $0.name.contains("rodata") || $0.name.contains("rdata")
            } ?? false)
        guard isString, let s = doc.readCString(at: addr), !s.isEmpty, s.count <= 200,
              s.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7F }) else { return nil }
        let escaped = s.replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        return "@\"\(escaped)\""
    }

    /// 操作数 → 表达式
    func operandExpr(_ operand: String, ins: DecodedInstruction) -> String {
        let op = operand.trimmingCharacters(in: .whitespaces)
        if op.contains("[") { return memExpr(op, ins: ins).0 }
        if let imm = dcParseImm(op) {
            // 大立即数若指向字符串/标签则符号化
            if imm > 0x1000 {
                let a = UInt64(imm)
                if let s = stringLiteral(at: a) { return s }
                if let lbl = doc.label(at: a) { return lbl }
            }
            return dcFormatImm(imm)
        }
        let lower = op.lowercased()
        // 寄存器（粗判：字母+数字且长度 ≤4，或已知寄存器名）
        if isRegister(lower) { return exprOfReg(lower) }
        if let ref = ins.memRefs.first {
            if let s = stringLiteral(at: ref) { return s }
            if let lbl = doc.label(at: ref) { return lbl }
        }
        return op
    }

    func isRegister(_ s: String) -> Bool {
        let regs: Set<String> = ["sp","fp","lr","pc","xzr","wzr","rbp","rsp","rip","rax","rbx","rcx","rdx","rsi","rdi",
                                 "eax","ebx","ecx","edx","esi","edi","ebp","esp","eip","al","ah","bl","bh","cl","ch","dl","dh"]
        if regs.contains(s) { return true }
        if s.count <= 4, let f = s.first, "xwdqsb".contains(f),
           s.dropFirst().allSatisfy({ $0.isNumber }) { return true }
        if s.hasPrefix("r"), s.count <= 4, s.dropFirst().allSatisfy({ $0.isNumber || $0 == "d" || $0 == "w" || $0 == "b" }) {
            return true
        }
        return false
    }

    func setReg(_ reg: String, expr: String, const: Int64? = nil) {
        let r = reg.lowercased()
        regExpr[r] = expr
        constVal[r] = const
        assignedRegs.remove(r)
        if r == returnReg { returnWritten = true }
        if argRegList.contains(r) { argRegsWritten.insert(r) }
        // w 寄存器写零扩展到 x
        if r.hasPrefix("w"), let n = Int(r.dropFirst()) {
            regExpr["x\(n)"] = expr
            constVal["x\(n)"] = const
        }
    }

    func clearCallerSaved() {
        for r in argRegList + Array(tempRegs) {
            regExpr[r] = nil
            constVal[r] = nil
        }
        argRegsWritten.removeAll()
    }
}

// MARK: - 语句生成

extension DCEngine {
    func isTerminator(_ ins: DecodedInstruction) -> Bool {
        switch ins.branchKind {
        case .conditional, .unconditional, .indirect, .ret, .trap: return true
        case .call, .none: return false
        }
    }

    func emitBlockBody(_ idx: Int, indent: Int) {
        let instrs = blockInstrs[blocks[idx].start] ?? []
        for (i, ins) in instrs.enumerated() {
            if i == instrs.count - 1, isTerminator(ins) { break }
            emitStatement(ins, instrs: instrs, index: i, indent: indent)
        }
    }

    private func shouldEmitAssignment(_ reg: String) -> Bool {
        let r = reg.lowercased()
        if argRegList.contains(r) || tempRegs.contains(r) { return false }
        if ["sp","rsp","esp","x29","fp","rbp","ebp","x30","lr"].contains(r) { return false }
        return true
    }

    private func assign(_ reg: String, expr: String, const: Int64? = nil,
                        ins: DecodedInstruction, indent: Int, forceEmit: Bool = false) {
        setReg(reg, expr: expr, const: const)
        if forceEmit || shouldEmitAssignment(reg) {
            emit("\(regDisplay(reg)) = \(expr);", addr: ins.address, indent: indent)
            assignedRegs.insert(reg.lowercased())
        }
    }

    func emitStatement(_ ins: DecodedInstruction, instrs: [DecodedInstruction], index: Int, indent: Int) {
        let mnem = ins.mnemonic.lowercased()
        let base = String(mnem.split(separator: ".").first ?? "")
        let ops = dcSplitOperands(ins.operandsText)

        // 死代码：nop / hint 类
        if ["nop","hint","dmb","dsb","isb","clrex","sev","wfe","wfi","yield","pause","endbr64","endbr32"].contains(base) {
            return
        }
        // 序言/尾声抑制
        if isPrologueEpilogue(ins, mnem: base, ops: ops) { return }

        switch base {
        case "mov", "movz", "movn", "movk", "movabs":
            guard ops.count >= 2 else { break }
            if ops[0].contains("[") {
                emitStore(memOperand: ops[0], srcExpr: operandExpr(ops[1], ins: ins), ins: ins, indent: indent)
            } else if ops[1].contains("[") {
                emitLoad(reg: ops[0], memOperand: ops[1], ins: ins, indent: indent)
            } else {
                // 死 mov：同寄存器 / 立即被覆盖且未读
                if options.removeDeadCode {
                    if ops[0].lowercased() == ops[1].lowercased() { return }
                    if isOverwrittenBeforeRead(reg: ops[0], instrs: instrs, index: index) {
                        setReg(ops[0], expr: operandExpr(ops[1], ins: ins), const: dcParseImm(ops[1]))
                        return
                    }
                }
                var expr = operandExpr(ops[1], ins: ins)
                var const = dcParseImm(ops[1])
                if base == "movn", let c = const { const = ~c; expr = dcFormatImm(~c) }
                if base == "movk", let c = const, let old = constVal[ops[0].lowercased()] {
                    const = (old & ~0xFFFF) | (c & 0xFFFF)
                    expr = dcFormatImm(const!)
                }
                assign(ops[0], expr: expr, const: const, ins: ins, indent: indent)
            }

        case "lea", "adr", "adrp":
            guard ops.count >= 2 else { break }
            if let ref = ins.memRefs.first {
                if let s = stringLiteral(at: ref) {
                    assign(ops[0], expr: s, const: Int64(bitPattern: ref), ins: ins, indent: indent)
                    return
                }
                if let lbl = doc.label(at: ref) {
                    assign(ops[0], expr: lbl, const: Int64(bitPattern: ref), ins: ins, indent: indent)
                    return
                }
                assign(ops[0], expr: hexAddr(ref), const: Int64(bitPattern: ref), ins: ins, indent: indent)
                return
            }
            if base == "adrp", let imm = dcParseImm(ops[1]) {
                let page = ins.address & ~UInt64(0xFFF)
                let val = imm >= 0x10_0000 ? UInt64(imm) & ~UInt64(0xFFF)
                    : UInt64(bitPattern: Int64(bitPattern: page) &+ (imm > -0x1000 && imm < 0x1000 ? imm << 12 : imm))
                setReg(ops[0], expr: hexAddr(val), const: Int64(bitPattern: val))
                return
            }
            if ops[1].contains("[") {
                let (e, _) = memExpr(ops[1], ins: ins)
                assign(ops[0], expr: e.hasPrefix("*") ? String(e.dropFirst()) : e, ins: ins, indent: indent)
            } else {
                assign(ops[0], expr: operandExpr(ops[1], ins: ins), const: dcParseImm(ops[1]), ins: ins, indent: indent)
            }

        case "add", "sub", "mul", "imul", "and", "or", "orr", "eor", "xor",
             "lsl", "shl", "lsr", "shr", "asr", "sar", "udiv", "sdiv", "idiv", "div",
             "madd", "msub", "bic", "orn", "eon":
            emitArithmetic(base: base, ops: ops, ins: ins, indent: indent)

        case "inc", "dec", "neg", "not", "mvn":
            guard let dst = ops.first else { break }
            if dst.contains("[") {
                let (e, _) = memExpr(dst, ins: ins)
                let op = base == "inc" ? "+ 1" : base == "dec" ? "- 1" : ""
                emit(base == "neg" || base == "not" || base == "mvn"
                     ? "\(e) = \(base == "neg" ? "-" : "~")\(e);"
                     : "\(e) = \(e) \(op);", addr: ins.address, indent: indent)
            } else {
                let cur = exprOfReg(dst)
                let expr = base == "inc" ? "\(cur) + 1" : base == "dec" ? "\(cur) - 1"
                    : base == "neg" ? "-\(cur)" : "~\(cur)"
                let const = constVal[dst.lowercased()].map {
                    base == "inc" ? $0 + 1 : base == "dec" ? $0 - 1 : base == "neg" ? -$0 : ~$0
                }
                assign(dst, expr: const.map(dcFormatImm) ?? expr, const: const, ins: ins, indent: indent)
            }

        case "cmp", "cmn", "subs", "adds":
            if base == "cmp" || base == "cmn" {
                if ops.count >= 2 {
                    cmpLHS = operandExpr(ops[0], ins: ins)
                    cmpRHS = operandExpr(ops[1], ins: ins)
                }
            } else if ops.count >= 3 {
                if ops[0].lowercased() == "xzr" || ops[0].lowercased() == "wzr" {
                    cmpLHS = operandExpr(ops[1], ins: ins)
                    cmpRHS = operandExpr(ops[2], ins: ins)
                } else {
                    emitArithmetic(base: base == "subs" ? "sub" : "add", ops: ops, ins: ins, indent: indent)
                    cmpLHS = exprOfReg(ops[0])
                    cmpRHS = "0"
                }
            }

        case "test", "tst":
            if ops.count >= 2 {
                cmpLHS = operandExpr(ops[0], ins: ins)
                cmpRHS = ops[0].lowercased() == ops[1].lowercased() ? "0" : operandExpr(ops[1], ins: ins)
                if base == "tst", ops[0].lowercased() != ops[1].lowercased() {
                    cmpLHS = "\(operandExpr(ops[0], ins: ins)) & \(operandExpr(ops[1], ins: ins))"
                    cmpRHS = "0"
                }
            }

        case "csel", "csinc", "csinv", "csneg":
            guard ops.count >= 3 else { break }
            let cond = conditionExpr(mnem: mnem, ins: ins)
            let a = operandExpr(ops[1], ins: ins)
            var b = operandExpr(ops[2], ins: ins)
            if base == "csinc" { b = "\(b) + 1" }
            if base == "csinv" { b = "~\(b)" }
            if base == "csneg" { b = "-\(b)" }
            assign(ops[0], expr: "\(cond) ? \(a) : \(b)", ins: ins, indent: indent)

        case "cset", "csetm":
            guard let dst = ops.first else { break }
            let cond = conditionExpr(mnem: mnem, ins: ins)
            assign(dst, expr: base == "cset" ? "\(cond) ? 1 : 0" : "\(cond) ? -1 : 0",
                   ins: ins, indent: indent)

        case "push":
            guard let op = ops.first else { break }
            emit("push(\(operandExpr(op, ins: ins)));", addr: ins.address, indent: indent)
        case "pop":
            guard let op = ops.first else { break }
            assign(op, expr: "pop()", ins: ins, indent: indent)
        case "leave", "enter":
            return

        case "svc", "syscall", "int", "int3", "udf", "brk", "hlt":
            emit("\(base)(\(ops.map { operandExpr($0, ins: ins) }.joined(separator: ", ")));",
                 addr: ins.address, indent: indent)

        default:
            if base.hasPrefix("ldr") || base.hasPrefix("ldur") || base.hasPrefix("ldp")
                || base.hasPrefix("movzx") || base.hasPrefix("movsx") || base.hasPrefix("movsxd") {
                emitLoadMulti(base: base, ops: ops, ins: ins, indent: indent)
            } else if base.hasPrefix("str") || base.hasPrefix("stur") || base.hasPrefix("stp") {
                emitStoreMulti(base: base, ops: ops, ins: ins, indent: indent)
            } else if base.hasPrefix("cmov") {
                guard ops.count >= 2 else { break }
                let cond = conditionExpr(mnem: mnem, ins: ins)
                assign(ops[0], expr: "\(cond) ? \(operandExpr(ops[1], ins: ins)) : \(exprOfReg(ops[0]))",
                       ins: ins, indent: indent)
            } else if base.hasPrefix("set") {
                guard let dst = ops.first else { break }
                let cond = conditionExpr(mnem: mnem, ins: ins)
                assign(dst, expr: "\(cond) ? 1 : 0", ins: ins, indent: indent)
            } else if ins.branchKind == .call {
                emitCall(ins: ins, instrs: instrs, index: index, indent: indent)
            } else if base.hasPrefix("sxt") || base.hasPrefix("uxt") || base == "cdqe" || base == "cltq" {
                guard let dst = ops.first else { break }
                let src = ops.count >= 2 ? operandExpr(ops[1], ins: ins) : exprOfReg(dst)
                assign(dst, expr: options.showCasts ? "(\(base.hasPrefix("s") ? "int64_t" : "uint64_t"))\(src)" : src,
                       ins: ins, indent: indent)
            } else if !ops.isEmpty, isRegister(ops[0].lowercased()), !ins.writesRegs.isEmpty {
                // 未知写寄存器指令：保留为表达式赋值，不丢信息
                let args = ops.dropFirst().map { operandExpr($0, ins: ins) }.joined(separator: ", ")
                assign(ops[0], expr: "\(base)(\(args))", ins: ins, indent: indent)
            } else {
                emit("// \(ins.text)", addr: ins.address, indent: indent)
            }
        }
    }

    private func isOverwrittenBeforeRead(reg: String, instrs: [DecodedInstruction], index: Int) -> Bool {
        let r = reg.lowercased()
        for j in (index + 1)..<instrs.count {
            let ins = instrs[j]
            if ins.readsRegs.map({ $0.lowercased() }).contains(r) { return false }
            if ins.writesRegs.map({ $0.lowercased() }).contains(r) { return true }
            if ins.branchKind != .none { return false }
        }
        return false
    }

    private func isPrologueEpilogue(_ ins: DecodedInstruction, mnem: String, ops: [String]) -> Bool {
        let text = ins.operandsText.lowercased()
        switch mnem {
        case "push", "pop":
            return text.contains("rbp") || text.contains("ebp")
        case "sub", "add":
            // sub sp/rsp, #N 与 add sp/rsp, #N
            if let first = ops.first?.lowercased(),
               ["sp","rsp","esp"].contains(first) { return true }
            return false
        case "mov":
            // mov x29, sp / mov rbp, rsp
            let pair = ops.map { $0.lowercased() }
            return pair == ["x29", "sp"] || pair == ["fp", "sp"] || pair == ["rbp", "rsp"] || pair == ["ebp", "esp"]
        case "stp", "ldp":
            return text.contains("x29") && text.contains("x30") || text.contains("fp") && text.contains("lr")
        case "str", "ldr":
            // 保存/恢复 lr/fp 到栈
            if let first = ops.first?.lowercased(),
               ["x30","lr","x29","fp"].contains(first), text.contains("[sp") || text.contains("[x29") {
                return true
            }
            return false
        default:
            return false
        }
    }

    private func emitArithmetic(base: String, ops: [String], ins: DecodedInstruction, indent: Int) {
        guard ops.count >= 2 else { return }
        let opMap = ["add": "+", "sub": "-", "mul": "*", "imul": "*", "and": "&", "or": "|", "orr": "|",
                     "eor": "^", "xor": "^", "lsl": "<<", "shl": "<<", "lsr": ">>", "shr": ">>",
                     "asr": ">>", "sar": ">>", "udiv": "/", "sdiv": "/", "idiv": "/", "div": "/",
                     "bic": "& ~", "orn": "| ~", "eon": "^ ~"]
        let dst: String
        let lhsOp: String
        let rhsOp: String
        if ops.count >= 3 {
            dst = ops[0]; lhsOp = ops[1]; rhsOp = ops[2]
        } else {
            dst = ops[0]; lhsOp = ops[0]; rhsOp = ops[1]
        }
        if dst.contains("[") {
            let (e, _) = memExpr(dst, ins: ins)
            emit("\(e) = \(e) \(opMap[base] ?? base) \(operandExpr(rhsOp, ins: ins));",
                 addr: ins.address, indent: indent)
            return
        }
        // xor reg, reg = 0
        if (base == "xor" || base == "eor"), lhsOp.lowercased() == rhsOp.lowercased() {
            assign(dst, expr: "0", const: 0, ins: ins, indent: indent)
            return
        }
        if base == "madd" || base == "msub", ops.count >= 4 {
            let expr = "\(operandExpr(ops[1], ins: ins)) * \(operandExpr(ops[2], ins: ins)) \(base == "madd" ? "+" : "-") \(operandExpr(ops[3], ins: ins))"
            assign(dst, expr: expr, ins: ins, indent: indent)
            return
        }
        let lhsConst = isRegister(lhsOp.lowercased()) ? constVal[lhsOp.lowercased()] : dcParseImm(lhsOp)
        let rhsConst = dcParseImm(rhsOp) ?? (isRegister(rhsOp.lowercased()) ? constVal[rhsOp.lowercased()] : nil)
        var folded: Int64? = nil
        if let a = lhsConst, let b = rhsConst {
            switch base {
            case "add": folded = a &+ b
            case "sub": folded = a &- b
            case "mul", "imul": folded = a &* b
            case "and": folded = a & b
            case "or", "orr": folded = a | b
            case "eor", "xor": folded = a ^ b
            case "lsl", "shl": folded = (b >= 0 && b < 64) ? a << b : nil
            case "lsr", "shr": folded = (b >= 0 && b < 64) ? Int64(bitPattern: UInt64(bitPattern: a) >> UInt64(b)) : nil
            case "asr", "sar": folded = (b >= 0 && b < 64) ? a >> b : nil
            default: break
            }
        }
        if let f = folded {
            // 结果指向字符串/标签则符号化（ADRP+ADD 典型路径）
            if f > 0x1000 {
                let a = UInt64(bitPattern: f)
                if let s = stringLiteral(at: a) {
                    assign(dst, expr: s, const: f, ins: ins, indent: indent); return
                }
                if let lbl = doc.label(at: a) {
                    assign(dst, expr: lbl, const: f, ins: ins, indent: indent); return
                }
            }
            assign(dst, expr: dcFormatImm(f), const: f, ins: ins, indent: indent)
            return
        }
        var rhs = operandExpr(rhsOp, ins: ins)
        if ops.count >= 4 {
            // 移位后缀 lsl #2 等
            let shiftText = ops[3].lowercased()
            if shiftText.contains("lsl"), let v = dcParseImm(String(shiftText.split(separator: " ").last ?? "")) {
                rhs = "(\(rhs) << \(v))"
            }
        }
        let lhs = operandExpr(lhsOp, ins: ins)
        let expr: String
        if base == "add", rhsConst == 0 { expr = lhs }
        else if base == "sub", rhsConst == 0 { expr = lhs }
        else { expr = "\(lhs) \(opMap[base] ?? base) \(rhs)" }
        assign(dst, expr: expr, ins: ins, indent: indent)
    }

    private func emitLoad(reg: String, memOperand: String, ins: DecodedInstruction, indent: Int) {
        // selref / classref：memRef 指向指针，指针指向字符串/类
        for ref in ins.memRefs {
            if let ptr = doc.readPointer(at: ref), ptr != 0 {
                if let s = doc.readCString(at: ptr), !s.isEmpty, s.count <= 200,
                   s.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7F }),
                   isSelectorLike(s) {
                    assign(reg, expr: "@\"\(s)\"", ins: ins, indent: indent)
                    return
                }
            }
            if let lbl = doc.label(at: ref) {
                if lbl.hasPrefix("_OBJC_CLASS_$_") {
                    assign(reg, expr: String(lbl.dropFirst("_OBJC_CLASS_$_".count)), ins: ins, indent: indent)
                    return
                }
                if lbl.hasPrefix("sel_") {
                    assign(reg, expr: "@\"\(String(lbl.dropFirst(4)))\"", ins: ins, indent: indent)
                    return
                }
            }
        }
        let (e, isStack) = memExpr(memOperand, ins: ins)
        assign(reg, expr: e, ins: ins, indent: indent, forceEmit: isStack && shouldEmitAssignment(reg))
    }

    private func isSelectorLike(_ s: String) -> Bool {
        s.allSatisfy { $0.isLetter || $0.isNumber || $0 == "_" || $0 == ":" }
    }

    private func emitLoadMulti(base: String, ops: [String], ins: DecodedInstruction, indent: Int) {
        if base == "ldp", ops.count >= 3 {
            emitLoad(reg: ops[0], memOperand: ops[2], ins: ins, indent: indent)
            // 第二个寄存器偏移 +8（栈变量近似）
            let (e, _) = memExpr(ops[2], ins: ins)
            assign(ops[1], expr: e.hasPrefix("var_") || e.hasPrefix("arg_") ? e + "_8" : "*(\(e) + 8)",
                   ins: ins, indent: indent)
            return
        }
        guard ops.count >= 2 else { return }
        if ops[1].contains("[") {
            emitLoad(reg: ops[0], memOperand: ops[1], ins: ins, indent: indent)
        } else if let imm = dcParseImm(ops[1]) {
            // ldr x0, =addr / literal
            let a = UInt64(bitPattern: imm)
            if let s = stringLiteral(at: a) {
                assign(ops[0], expr: s, const: imm, ins: ins, indent: indent)
            } else if let lbl = doc.label(at: a) {
                assign(ops[0], expr: lbl, const: imm, ins: ins, indent: indent)
            } else {
                assign(ops[0], expr: dcFormatImm(imm), const: imm, ins: ins, indent: indent)
            }
        } else {
            assign(ops[0], expr: operandExpr(ops[1], ins: ins), ins: ins, indent: indent)
        }
    }

    private func emitStore(memOperand: String, srcExpr: String, ins: DecodedInstruction, indent: Int) {
        let (e, _) = memExpr(memOperand, ins: ins)
        emit("\(e) = \(srcExpr);", addr: ins.address, indent: indent)
    }

    private func emitStoreMulti(base: String, ops: [String], ins: DecodedInstruction, indent: Int) {
        if base == "stp", ops.count >= 3 {
            emitStore(memOperand: ops[2], srcExpr: exprOfReg(ops[0]), ins: ins, indent: indent)
            let (e, _) = memExpr(ops[2], ins: ins)
            emit("\(e.hasPrefix("var_") || e.hasPrefix("arg_") ? e + "_8" : "*(\(e) + 8)") = \(exprOfReg(ops[1]));",
                 addr: ins.address, indent: indent)
            return
        }
        guard ops.count >= 2 else { return }
        // ARM str src, [mem]；x86 mov [mem], src 已在 mov 分支处理
        if ops[1].contains("[") {
            emitStore(memOperand: ops[1], srcExpr: operandExpr(ops[0], ins: ins), ins: ins, indent: indent)
        } else if ops[0].contains("[") {
            emitStore(memOperand: ops[0], srcExpr: operandExpr(ops[1], ins: ins), ins: ins, indent: indent)
        }
    }

    // MARK: 调用与 ObjC 提升

    private func callArgs(from startIndex: Int) -> [String] {
        var maxIdx = -1
        for (i, r) in argRegList.enumerated() where argRegsWritten.contains(r) {
            maxIdx = max(maxIdx, i)
        }
        guard maxIdx >= startIndex else { return [] }
        return (startIndex...maxIdx).map { exprOfReg(argRegList[$0]) }
    }

    private func selectorString() -> String? {
        let selReg = isARM ? "x1" : "rsi"
        let e = exprOfReg(selReg)
        if e.hasPrefix("@\""), e.hasSuffix("\""), e.count > 3 {
            return String(e.dropFirst(2).dropLast())
        }
        if e.hasPrefix("sel_") { return String(e.dropFirst(4)) }
        if isSelectorLike(e), e != selReg, !isRegister(e) { return e }
        return nil
    }

    private func objcMessageExpr(selector: String, receiver: String, argStart: Int) -> String {
        let argCount = selector.filter { $0 == ":" }.count
        if argCount == 0 { return "[\(receiver) \(selector)]" }
        let parts = selector.split(separator: ":", omittingEmptySubsequences: false)
        var args: [String] = []
        for i in 0..<argCount {
            let idx = argStart + i
            args.append(idx < argRegList.count ? exprOfReg(argRegList[idx]) : "arg\(i + 1)")
        }
        var out = "[\(receiver)"
        for i in 0..<argCount {
            let piece = i < parts.count ? String(parts[i]) : ""
            out += i == 0 ? " \(piece):\(args[i])" : " \(piece):\(args[i])"
        }
        return out + "]"
    }

    func emitCall(ins: DecodedInstruction, instrs: [DecodedInstruction], index: Int, indent: Int) {
        let targetName = ins.branchTarget.flatMap { doc.label(at: $0) }
            ?? ins.branchTarget.map { "sub_" + String($0, radix: 16) }
        var callExpr: String
        var isARC = false
        if let name = targetName, name.contains("objc_msgSend") {
            let receiver = exprOfReg(isARM ? "x0" : "rdi")
            if let sel = selectorString() {
                callExpr = objcMessageExpr(selector: sel, receiver: receiver, argStart: 2)
            } else {
                let sel = exprOfReg(isARM ? "x1" : "rsi")
                callExpr = "objc_msgSend(\(receiver), \(sel)\(callArgs(from: 2).map { ", " + $0 }.joined()))"
            }
        } else if let name = targetName,
                  name.hasPrefix("-[") || name.hasPrefix("+[") {
            // 直接调用 ObjC 方法 IMP：(self, _cmd, args…)
            let inner = String(name.dropFirst(2).dropLast(name.hasSuffix("]") ? 1 : 0))
            if let space = inner.firstIndex(of: " ") {
                let cls = String(inner[..<space])
                let sel = String(inner[inner.index(after: space)...])
                let receiver = argRegsWritten.contains(argRegList[0]) ? exprOfReg(argRegList[0]) : cls
                callExpr = objcMessageExpr(selector: sel, receiver: receiver, argStart: 2)
            } else {
                callExpr = "\(name)(\(callArgs(from: 0).joined(separator: ", ")))"
            }
        } else if let name = targetName {
            let arcNames = ["objc_retain", "objc_release", "objc_autorelease", "objc_autoreleaseReturnValue",
                            "objc_retainAutoreleasedReturnValue", "objc_storeStrong", "objc_retainBlock",
                            "swift_retain", "swift_release"]
            isARC = arcNames.contains { name.contains($0) }
            let display = name.hasPrefix("_") && !name.hasPrefix("__") ? String(name.dropFirst()) : name
            callExpr = "\(display)(\(callArgs(from: 0).joined(separator: ", ")))"
        } else {
            // 间接调用 blr xN / call [mem] / call reg
            let ops = dcSplitOperands(ins.operandsText)
            let callee = ops.first.map { operandExpr($0, ins: ins) } ?? "func"
            callExpr = "(*\(callee))(\(callArgs(from: 0).joined(separator: ", ")))"
        }

        if isARC, options.hideARCCalls {
            // retain 类返回入参，release 类无返回值
            let arg0 = exprOfReg(argRegList[0])
            clearCallerSaved()
            setReg(returnReg, expr: arg0)
            return
        }
        // 下一条是 ret 且返回寄存器即返回值 → 折叠进 return
        let nextIsRet = index + 1 < instrs.count && instrs[index + 1].branchKind == .ret
        clearCallerSaved()
        setReg(returnReg, expr: callExpr)
        if nextIsRet {
            return
        }
        if options.removeDeadCode, isOverwrittenBeforeRead(reg: returnReg, instrs: instrs, index: index) {
            emit("\(callExpr);", addr: ins.address, indent: indent)
        } else {
            emit("\(returnReg) = \(callExpr);", addr: ins.address, indent: indent)
            assignedRegs.insert(returnReg)
        }
    }

    // MARK: 条件表达式

    func conditionExpr(mnem: String, ins: DecodedInstruction) -> String {
        let m = mnem.lowercased()
        let ops = dcSplitOperands(ins.operandsText)
        if m.hasPrefix("cbz"), let r = ops.first { return "\(exprOfReg(r)) == 0" }
        if m.hasPrefix("cbnz"), let r = ops.first { return "\(exprOfReg(r)) != 0" }
        if m.hasPrefix("tbz"), ops.count >= 2 {
            return "(\(exprOfReg(ops[0])) & (1 << \(ops[1]))) == 0"
        }
        if m.hasPrefix("tbnz"), ops.count >= 2 {
            return "(\(exprOfReg(ops[0])) & (1 << \(ops[1]))) != 0"
        }
        // csel/cset 的条件码在最后一个操作数：csel x0, x1, x2, eq
        let condCodes: Set<String> = ["eq","ne","lt","le","gt","ge","hi","hs","lo","ls","mi","pl","cs","cc","vs","vc","al"]
        let code: String
        if let last = ops.last?.lowercased(), condCodes.contains(last),
           m.hasPrefix("csel") || m.hasPrefix("cset") || m.hasPrefix("csinc") || m.hasPrefix("csinv") || m.hasPrefix("csneg") {
            code = last
        } else {
            code = conditionCode(mnem: m)
        }
        guard let lhs = cmpLHS else { return "cond_\(code)" }
        let rhs = cmpRHS ?? "0"
        let op: String
        switch code {
        case "eq", "e", "z": op = "=="
        case "ne", "nz": op = "!="
        case "lt", "l", "nge": op = "<"
        case "le", "ng": op = "<="
        case "gt", "g", "nle": op = ">"
        case "ge", "nl": op = ">="
        case "hi", "a": op = ">"     // 无符号
        case "hs", "cs", "ae", "nb", "nc": op = ">="
        case "lo", "cc", "b", "nae", "c": op = "<"
        case "ls", "be", "na": op = "<="
        case "mi", "s": op = "<"
        case "pl", "ns": op = ">="
        case "o": return "overflow"
        case "no": return "!overflow"
        default: op = "!="
        }
        if code == "mi" || code == "s" { return "\(lhs) < 0" }
        if code == "pl" || code == "ns" { return "\(lhs) >= 0" }
        return "\(lhs) \(op) \(rhs)"
    }

    private func conditionCode(mnem m: String) -> String {
        if m.contains(".") {
            return String(m.split(separator: ".").last ?? "")
        }
        for prefix in ["cmov", "set", "csel", "cset"] where m.hasPrefix(prefix) {
            let rest = String(m.dropFirst(prefix.count))
            if !rest.isEmpty { return rest }
        }
        if m.hasPrefix("b"), m.count > 1, isARM {
            return String(m.dropFirst()) // beq / bne …
        }
        if m.hasPrefix("j"), m.count > 1 {
            return String(m.dropFirst()) // je / jne / jl …
        }
        // csel x0, x1, x2, eq 形式：条件码在操作数里
        return "ne"
    }

    func negated(_ cond: String) -> String {
        let swaps = [(" == ", " != "), (" != ", " == "), (" <= ", " > "), (" >= ", " < "),
                     (" < ", " >= "), (" > ", " <= ")]
        for (a, b) in swaps where cond.contains(a) {
            return cond.replacingOccurrences(of: a, with: b)
        }
        if cond.hasPrefix("!") { return String(cond.dropFirst()) }
        return "!(" + cond + ")"
    }
}

// MARK: - 控制流结构化

private struct DCContext {
    var loopHeader: Address? = nil
    var loopExit: Address? = nil
}

extension DCEngine {
    var labelTargets: Set<Address> {
        if let cached = cachedLabelTargets { return cached }
        var out = Set<Address>()
        for b in blocks {
            for ins in blockInstrs[b.start] ?? [] {
                if let t = ins.branchTarget, blockIndex[t] != nil, t != proc.entry {
                    out.insert(t)
                }
            }
            for s in b.successors where blockIndex[s] != nil { out.insert(s) }
        }
        cachedLabelTargets = out
        return out
    }

    func labelName(_ addr: Address) -> String {
        proc.localLabels[addr] ?? doc.label(at: addr) ?? "loc_" + String(addr, radix: 16)
    }

    func terminator(of idx: Int) -> DecodedInstruction? {
        guard let last = (blockInstrs[blocks[idx].start] ?? []).last, isTerminator(last) else { return nil }
        return last
    }

    func emitRange(_ lo: Int, _ hi: Int, indent: Int, ctx: DCContext, suppressFirstLabel: Bool = false) {
        guard lo <= hi, lo < blocks.count else { return }
        let hi = min(hi, blocks.count - 1)
        var i = lo
        var first = true
        while i <= hi {
            // 循环识别：存在回边 j → i（已在该循环体内时跳过，防 while(1) 递归重入）
            if ctx.loopHeader != blocks[i].start,
               let j = backEdgeSource(header: i, hi: hi), j >= i {
                i = emitLoop(header: i, back: j, indent: indent, ctx: ctx,
                             suppressLabel: first && suppressFirstLabel)
                first = false
                continue
            }
            // if / if-else 识别
            if let consumed = emitIf(at: i, hi: hi, indent: indent, ctx: ctx,
                                     suppressLabel: first && suppressFirstLabel) {
                i = consumed
                first = false
                continue
            }
            emitBlock(i, indent: indent, ctx: ctx, suppressLabel: first && suppressFirstLabel)
            first = false
            i += 1
        }
    }

    private func backEdgeSource(header: Int, hi: Int) -> Int? {
        let headerAddr = blocks[header].start
        var best: Int? = nil
        for j in header...hi where blocks[j].successors.contains(headerAddr) {
            // 回边：j 的终结指令跳回 header（j == header 为自环）
            if let term = terminator(of: j),
               term.branchTarget == headerAddr || (term.branchKind == .unconditional && j == header) {
                best = j // 取最外层（最大 j）
            }
        }
        return best
    }

    /// 发射循环，返回循环之后第一个块下标
    private func emitLoop(header i: Int, back j: Int, indent: Int, ctx: DCContext, suppressLabel: Bool) -> Int {
        let headerAddr = blocks[i].start
        // 出口：header/back 的后继中落在 [i, j] 之外的
        var exitAddr: Address? = nil
        for idx in [i, j] {
            for s in blocks[idx].successors {
                if let si = blockIndex[s], si < i || si > j { exitAddr = s }
                else if blockIndex[s] == nil { exitAddr = s }
            }
        }
        let loopCtx = DCContext(loopHeader: headerAddr, loopExit: exitAddr)
        let headerTerm = terminator(of: i)
        let backTerm = terminator(of: j)

        // while(cond)：header 条件跳出循环
        if let term = headerTerm, term.branchKind == .conditional,
           let t = term.branchTarget, t == exitAddr, i + 1 <= j {
            let cond = negated(conditionExpr(mnem: term.mnemonic, ins: term))
            emitBlockBody(i, indent: indent)
            emit("while (\(cond)) {", addr: term.address, indent: indent)
            emitRange(i + 1, j, indent: indent + 1, ctx: loopCtx)
            emit("}", addr: nil, indent: indent)
            return j + 1
        }
        // do-while：back 条件跳回 header
        if let term = backTerm, term.branchKind == .conditional,
           term.branchTarget == headerAddr {
            let cond = conditionExpr(mnem: term.mnemonic, ins: term)
            emit("do {", addr: blocks[i].start, indent: indent)
            if i <= j - 1 {
                emitRange(i, j - 1, indent: indent + 1, ctx: loopCtx, suppressFirstLabel: true)
            }
            emitBlockBody(j, indent: indent + 1)
            emit("} while (\(cond));", addr: term.address, indent: indent)
            return j + 1
        }
        // while(1)：内部 break/continue
        emit("while (1) {", addr: blocks[i].start, indent: indent)
        emitRange(i, j, indent: indent + 1, ctx: loopCtx, suppressFirstLabel: true)
        emit("}", addr: nil, indent: indent)
        return j + 1
    }

    /// 尝试 if / if-else 结构化，成功返回消费后的下一块下标
    private func emitIf(at i: Int, hi: Int, indent: Int, ctx: DCContext, suppressLabel: Bool) -> Int? {
        guard let term = terminator(of: i), term.branchKind == .conditional,
              let target = term.branchTarget, let tIdx = blockIndex[target],
              tIdx > i + 1, tIdx <= hi + 1 else { return nil }
        // 区域 [i+1, tIdx) 必须单入口：内部块的前驱不来自区域外（除 i）
        for k in (i + 1)..<tIdx {
            for pred in blocks[k].predecessors {
                guard let pIdx = blockIndex[pred] else { return nil }
                if pIdx < i || pIdx >= tIdx { return nil }
            }
            // 内部块不能跳出区域（ret 除外，终结指令无后继）
            for s in blocks[k].successors {
                guard let sIdx = blockIndex[s] else { continue }
                if sIdx < i + 1 || sIdx > tIdx { return nil }
            }
        }
        let cond = conditionExpr(mnem: term.mnemonic, ins: term)
        // if-else：then 区最后一块无条件跳到 join，else 块在 tIdx 且落到 join
        let thenLast = tIdx - 1
        if let thenTerm = terminator(of: thenLast), thenTerm.branchKind == .unconditional,
           let join = thenTerm.branchTarget, let jIdx = blockIndex[join],
           jIdx == tIdx + 1, jIdx <= hi + 1 {
            let elseSucc = blocks[tIdx].successors
            if elseSucc.isEmpty || elseSucc.contains(join) {
                emitBlockBody(i, indent: indent)
                emit("if (\(negated(cond))) {", addr: term.address, indent: indent)
                emitRange(i + 1, thenLast, indent: indent + 1, ctx: ctx, suppressFirstLabel: true)
                emit("} else {", addr: nil, indent: indent)
                emitRange(tIdx, tIdx, indent: indent + 1, ctx: ctx, suppressFirstLabel: true)
                emit("}", addr: nil, indent: indent)
                return jIdx
            }
        }
        emitBlockBody(i, indent: indent)
        emit("if (\(negated(cond))) {", addr: term.address, indent: indent)
        emitRange(i + 1, tIdx - 1, indent: indent + 1, ctx: ctx, suppressFirstLabel: true)
        emit("}", addr: nil, indent: indent)
        return tIdx
    }

    private func emitBlock(_ idx: Int, indent: Int, ctx: DCContext, suppressLabel: Bool) {
        let block = blocks[idx]
        if !suppressLabel, labelTargets.contains(block.start) {
            emit("\(labelName(block.start)):", addr: block.start, indent: max(0, indent - 1))
        }
        emitBlockBody(idx, indent: indent)
        guard let term = terminator(of: idx) else {
            // 落入下一块则无语句；否则注释
            if idx + 1 < blocks.count, blocks[idx + 1].start != block.end {
                emit("// fallthrough \(hexAddr(block.end))", addr: block.end, indent: indent)
            }
            return
        }
        let nextStart: Address? = idx + 1 < blocks.count ? blocks[idx + 1].start : nil
        switch term.branchKind {
        case .ret:
            if returnWritten {
                emit("return \(exprOfReg(returnReg));", addr: term.address, indent: indent)
            } else {
                emit("return;", addr: term.address, indent: indent)
            }
        case .trap:
            emit("__builtin_trap();", addr: term.address, indent: indent)
        case .unconditional:
            guard let t = term.branchTarget else { break }
            if t == ctx.loopHeader {
                emit("continue;", addr: term.address, indent: indent)
            } else if t == ctx.loopExit {
                emit("break;", addr: term.address, indent: indent)
            } else if t != nextStart {
                emit("goto \(labelName(t));", addr: term.address, indent: indent)
            }
        case .conditional:
            guard let t = term.branchTarget else { break }
            let cond = conditionExpr(mnem: term.mnemonic, ins: term)
            if t == ctx.loopHeader {
                emit("if (\(cond)) continue;", addr: term.address, indent: indent)
            } else if t == ctx.loopExit {
                emit("if (\(cond)) break;", addr: term.address, indent: indent)
            } else if t == nextStart {
                // 条件跳到紧邻块等于直落；但落空路径去别处时需反向 goto
                if term.nextAddress != nextStart, blockIndex[term.nextAddress] != nil {
                    emit("if (\(negated(cond))) goto \(labelName(term.nextAddress));",
                         addr: term.address, indent: indent)
                }
            } else {
                emit("if (\(cond)) goto \(labelName(t));", addr: term.address, indent: indent)
            }
        case .indirect:
            let succ = block.successors.filter { blockIndex[$0] != nil }
            if succ.count > 1 {
                let ops = dcSplitOperands(term.operandsText)
                let switchExpr = ops.first.map { exprOfReg($0) } ?? "value"
                emit("switch (\(switchExpr)) {", addr: term.address, indent: indent)
                for (n, s) in succ.enumerated() {
                    emit("case \(n): goto \(labelName(s));", addr: s, indent: indent + 1)
                }
                emit("default: break;", addr: nil, indent: indent + 1)
                emit("}", addr: nil, indent: indent)
            } else if let s = succ.first {
                if s != nextStart {
                    emit("goto \(labelName(s));", addr: term.address, indent: indent)
                }
            } else {
                let ops = dcSplitOperands(term.operandsText)
                let target = ops.first.map { operandExpr($0, ins: term) } ?? "target"
                emit("goto *\(target); // 未解析间接跳转", addr: term.address, indent: indent)
            }
        case .call, .none:
            break
        }
    }

    // MARK: 签名与入口

    func inferParams() -> [String] {
        // ObjC 方法：按 selector 冒号数
        let name = proc.name
        if name.hasPrefix("-[") || name.hasPrefix("+[") {
            let argCount = name.filter { $0 == ":" }.count
            paramNames[argRegList[0]] = "self"
            if argRegList.count > 1 { paramNames[argRegList[1]] = "_cmd" }
            var params = ["id self", "SEL _cmd"]
            for i in 0..<argCount {
                let regIdx = 2 + i
                if regIdx < argRegList.count { paramNames[argRegList[regIdx]] = "arg\(i + 1)" }
                params.append("id arg\(i + 1)")
            }
            return params
        }
        // 通用：入口块中先读后写的参数寄存器
        var written = Set<String>()
        var used: [Int] = []
        let scanBlocks = Array(blocks.prefix(3))
        for b in scanBlocks {
            for ins in blockInstrs[b.start] ?? [] {
                for r in ins.readsRegs.map({ $0.lowercased() }) {
                    if let idx = argRegList.firstIndex(of: r), !written.contains(r), !used.contains(idx) {
                        used.append(idx)
                    }
                }
                for w in ins.writesRegs.map({ $0.lowercased() }) { written.insert(w) }
                if ins.branchKind == .call { break }
            }
        }
        let count = (used.max() ?? -1) + 1
        var params: [String] = []
        for i in 0..<count {
            paramNames[argRegList[i]] = "arg\(i + 1)"
            params.append("int64_t arg\(i + 1)")
        }
        return params
    }

    func signatureLine(params: [String]) -> String {
        if let sig = proc.signature, !sig.isEmpty {
            return sig.hasSuffix("{") ? String(sig.dropLast()).trimmingCharacters(in: .whitespaces) : sig
        }
        let name = proc.name
        if name.hasPrefix("-[") || name.hasPrefix("+[") {
            let sign = String(name.prefix(1))
            let inner = String(name.dropFirst(2).dropLast(name.hasSuffix("]") ? 1 : 0))
            if let space = inner.firstIndex(of: " ") {
                let cls = String(inner[..<space])
                let sel = String(inner[inner.index(after: space)...])
                let argCount = sel.filter { $0 == ":" }.count
                if argCount == 0 { return "\(sign) (id)\(sel) // \(cls)" }
                let parts = sel.split(separator: ":", omittingEmptySubsequences: false)
                var line = "\(sign) (id)"
                for i in 0..<argCount {
                    let piece = i < parts.count ? String(parts[i]) : ""
                    line += "\(piece):(id)arg\(i + 1)"
                    if i + 1 < argCount { line += " " }
                }
                return line + " // \(cls)"
            }
        }
        let display = doc.displayLabel(at: proc.entry) ?? name
        let callable = display.allSatisfy { $0.isLetter || $0.isNumber || $0 == "_" }
            ? display : (doc.label(at: proc.entry) ?? name)
        let clean = callable.hasPrefix("_") && !callable.hasPrefix("__")
            ? String(callable.dropFirst()) : callable
        return "int64_t \(clean)(\(params.joined(separator: ", ")))"
    }

    func run() -> [PseudoLine] {
        let params = inferParams()
        emit(signatureLine(params: params), addr: proc.entry, indent: 0)
        emit("{", addr: proc.entry, indent: 0)
        // 局部变量声明（负位移）
        var declared = Set<String>()
        for local in proc.locals where local.displacement < 0 {
            if declared.insert(local.name).inserted {
                emit("\(local.typeName) \(local.name);", addr: nil, indent: 1)
            }
        }
        if blocks.isEmpty {
            emit("// 无已解码指令（请先运行分析）", addr: proc.entry, indent: 1)
        } else {
            emitRange(0, blocks.count - 1, indent: 1, ctx: DCContext(), suppressFirstLabel: true)
        }
        emit("}", addr: nil, indent: 0)
        return lines
    }
}

public enum Decompiler {
    public static func decompile(doc: Document, procedure: Procedure, options: DecompilerOptions) -> [PseudoLine] {
        DCEngine(doc: doc, procedure: procedure, options: options).run()
    }
}

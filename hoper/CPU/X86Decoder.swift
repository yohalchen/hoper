import Foundation

// x86_64 / i386 变长解码器：前缀、REX、0F/0F38/0F3A、ModRM/SIB、RIP 相对、
// Intel 与 AT&T 语法、常见 SSE/AVX(VEX/EVEX 基础)。未知编码返回 ".byte"（length 1）。

struct X86Operand {
    var intel: String
    var att: String
    var reg: String? = nil          // 本操作数是寄存器时的寄存器名
    var readRegs: [String] = []     // 寻址用到的寄存器
    var memRef: Address? = nil      // 绝对地址引用
    var ripDisp: Int64? = nil       // RIP 相对位移（目标待全长确定后计算）
    var isMem: Bool = false
    var isImm: Bool = false
}

final class X86Parser {
    let bytes: [UInt8]
    let addr: Address
    let is64: Bool
    let att: Bool
    var pos = 0
    var rex: UInt8 = 0
    var hasREX = false
    var opSizeOverride = false
    var addrSizeOverride = false
    var segOverride: String? = nil
    var repPrefix: UInt8 = 0 // 0xF2 / 0xF3
    var lockPrefix = false

    init(_ bytes: [UInt8], _ addr: Address, is64: Bool, att: Bool) {
        self.bytes = bytes; self.addr = addr; self.is64 = is64; self.att = att
    }
    var rexW: Bool { (rex & 8) != 0 }
    var rexR: Bool { (rex & 4) != 0 }
    var rexX: Bool { (rex & 2) != 0 }
    var rexB: Bool { (rex & 1) != 0 }
    var opSize: Int { rexW ? 8 : (opSizeOverride ? 2 : 4) }
    var addrSize: Int { is64 ? (addrSizeOverride ? 4 : 8) : (addrSizeOverride ? 2 : 4) }
    var stackSize: Int { is64 ? (opSizeOverride ? 2 : 8) : (opSizeOverride ? 2 : 4) }

    func peek(_ o: Int = 0) -> UInt8? {
        let i = pos + o
        return (i >= 0 && i < bytes.count) ? bytes[i] : nil
    }
    func next() -> UInt8? {
        guard pos < bytes.count else { return nil }
        defer { pos += 1 }
        return bytes[pos]
    }
    func readImm(_ size: Int, signed: Bool = true) -> Int64? {
        guard pos + size <= bytes.count, size > 0, size <= 8 else { return nil }
        var v: UInt64 = 0
        for i in 0..<size { v |= UInt64(bytes[pos + i]) << UInt64(i * 8) }
        pos += size
        return signed ? hcSignExtend(v, bits: size * 8) : Int64(bitPattern: v)
    }

    // 寄存器名
    func regName(_ idx: Int, _ size: Int) -> String {
        let i = idx & 15
        if i >= 8 {
            switch size {
            case 1: return "r\(i)b"
            case 2: return "r\(i)w"
            case 4: return "r\(i)d"
            default: return "r\(i)"
            }
        }
        switch size {
        case 1:
            if hasREX { return ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"][i] }
            return ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"][i]
        case 2: return ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"][i]
        case 4: return ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"][i]
        default: return ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"][i]
        }
    }
    func segName(_ idx: Int) -> String { ["es", "cs", "ss", "ds", "fs", "gs", "seg6", "seg7"][idx & 7] }

    func immOperand(_ v: Int64) -> X86Operand {
        let text = v >= 0 ? hcHex(UInt64(v)) : "-" + hcHex(UInt64(-(v &+ 1)) &+ 1)
        return X86Operand(intel: text, att: "$" + text, isImm: true)
    }
    func regOperand(_ name: String) -> X86Operand {
        X86Operand(intel: name, att: "%" + name, reg: name)
    }
    func memOperand(intelBody: String, attBody: String, size: Int, readRegs: [String],
                    memRef: Address? = nil, ripDisp: Int64? = nil) -> X86Operand {
        let ptr: String
        switch size {
        case 1: ptr = "byte ptr "
        case 2: ptr = "word ptr "
        case 4: ptr = "dword ptr "
        case 8: ptr = "qword ptr "
        case 16: ptr = "xmmword ptr "
        case 32: ptr = "ymmword ptr "
        case 64: ptr = "zmmword ptr "
        case 10: ptr = "tbyte ptr "
        default: ptr = ""
        }
        let segI = segOverride.map { $0 + ":" } ?? ""
        let segA = segOverride.map { "%" + $0 + ":" } ?? ""
        return X86Operand(intel: ptr + segI + "[" + intelBody + "]",
                          att: segA + attBody, readRegs: readRegs,
                          memRef: memRef, ripDisp: ripDisp, isMem: true)
    }

    enum RMKind { case gp(Int), xmm, ymm, zmm, mm, seg, cr, dr, st, memOnly(Int) }
    func kindRegName(_ kind: RMKind, _ idx: Int) -> String {
        switch kind {
        case .gp(let s): return regName(idx, s)
        case .xmm: return "xmm\(idx & 31)"
        case .ymm: return "ymm\(idx & 31)"
        case .zmm: return "zmm\(idx & 31)"
        case .mm: return "mm\(idx & 7)"
        case .seg: return segName(idx)
        case .cr: return "cr\(idx & 15)"
        case .dr: return "dr\(idx & 15)"
        case .st: return "st(\(idx & 7))"
        case .memOnly: return regName(idx, opSize)
        }
    }
    func kindMemSize(_ kind: RMKind) -> Int {
        switch kind {
        case .gp(let s): return s
        case .xmm: return 16
        case .ymm: return 32
        case .zmm: return 64
        case .mm: return 8
        case .memOnly(let s): return s
        default: return opSize
        }
    }

    /// 解析 ModRM（及 SIB/位移）。返回 (reg 字段含 REX.R 扩展, r/m 操作数, mod)。
    func modRM(rmKind: RMKind, memSizeOverride: Int? = nil) -> (reg: Int, rm: X86Operand, mod: Int)? {
        guard let m = next() else { return nil }
        let mod = Int(m >> 6), regField = Int((m >> 3) & 7) + (rexR ? 8 : 0)
        let rmField = Int(m & 7)
        if mod == 3 {
            let idx = rmField + (rexB ? 8 : 0)
            if case .memOnly = rmKind {
                // 调用方按 mod 判断非法，此处仍返回寄存器形式
            }
            return (regField, regOperand(kindRegName(rmKind, idx)), mod)
        }
        let memSize = memSizeOverride ?? kindMemSize(rmKind)
        if addrSize == 2 {
            // 16 位寻址
            let combos: [[String]] = [["bx", "si"], ["bx", "di"], ["bp", "si"], ["bp", "di"],
                                      ["si"], ["di"], ["bp"], ["bx"]]
            var regs = combos[rmField]
            var disp: Int64 = 0
            var absolute: Address? = nil
            if mod == 0 && rmField == 6 {
                guard let d = readImm(2, signed: false) else { return nil }
                disp = d; regs = []; absolute = Address(UInt64(bitPattern: d))
            } else if mod == 1 {
                guard let d = readImm(1) else { return nil }; disp = d
            } else if mod == 2 {
                guard let d = readImm(2) else { return nil }; disp = d
            }
            var intel = regs.joined(separator: "+")
            if disp != 0 || regs.isEmpty {
                if !intel.isEmpty && disp > 0 { intel += "+" }
                intel += disp >= 0 ? hcHex(UInt64(disp)) : "-" + hcHex(UInt64(-disp))
            }
            let attBody = (disp != 0 || regs.isEmpty ? (disp >= 0 ? hcHex(UInt64(disp)) : "-" + hcHex(UInt64(-disp))) : "")
                + "(" + regs.map { "%" + $0 }.joined(separator: ",") + ")"
            return (regField, memOperand(intelBody: intel, attBody: attBody, size: memSize,
                                         readRegs: regs, memRef: absolute), mod)
        }
        // 32/64 位寻址
        var base: String? = nil
        var index: String? = nil
        var scale = 1
        var disp: Int64 = 0
        var hasDisp = false
        var absolute: Address? = nil
        var ripDisp: Int64? = nil
        if rmField == 4 {
            // SIB
            guard let sib = next() else { return nil }
            scale = 1 << Int(sib >> 6)
            let indexField = Int((sib >> 3) & 7) + (rexX ? 8 : 0)
            let baseField = Int(sib & 7) + (rexB ? 8 : 0)
            if !((sib >> 3) & 7 == 4 && !rexX) {
                index = regName(indexField, addrSize)
            }
            if (sib & 7) == 5 && mod == 0 {
                guard let d = readImm(4, signed: is64) else { return nil }
                disp = d; hasDisp = true
                if !is64 { absolute = Address(UInt64(bitPattern: d) & 0xFFFF_FFFF) }
            } else {
                base = regName(baseField, addrSize)
            }
        } else if rmField == 5 && mod == 0 {
            guard let d = readImm(4, signed: is64) else { return nil }
            disp = d; hasDisp = true
            if is64 && addrSize == 8 {
                ripDisp = d
                base = "rip"
            } else {
                absolute = Address(UInt64(bitPattern: d) & 0xFFFF_FFFF)
            }
        } else {
            base = regName(rmField + (rexB ? 8 : 0), addrSize)
        }
        if mod == 1 {
            guard let d = readImm(1) else { return nil }; disp = d; hasDisp = true
        } else if mod == 2 {
            guard let d = readImm(4) else { return nil }; disp = d; hasDisp = true
        }
        // Intel 文本
        var parts: [String] = []
        if let base { parts.append(base) }
        if let index { parts.append(scale == 1 ? index : "\(index)*\(scale)") }
        var intel = parts.joined(separator: "+")
        if hasDisp && (disp != 0 || parts.isEmpty) {
            if !intel.isEmpty && disp > 0 { intel += "+" }
            intel += disp >= 0 ? hcHex(UInt64(disp)) : "-" + hcHex(UInt64(-(disp &+ 1)) &+ 1)
        }
        if intel.isEmpty { intel = "0x0" }
        // AT&T 文本：disp(base,index,scale)
        var attDisp = ""
        if hasDisp && (disp != 0 || (base == nil && index == nil)) {
            attDisp = disp >= 0 ? hcHex(UInt64(disp)) : "-" + hcHex(UInt64(-(disp &+ 1)) &+ 1)
        }
        var attParts: [String] = []
        if base != nil || index != nil {
            attParts.append(base.map { "%" + $0 } ?? "")
            if let index {
                attParts.append("%" + index)
                if scale != 1 { attParts.append(String(scale)) }
            }
        }
        let attBody = attDisp + (attParts.isEmpty ? "" : "(" + attParts.joined(separator: ",") + ")")
        var readRegs: [String] = []
        if let base, base != "rip" { readRegs.append(base) }
        if let index { readRegs.append(index) }
        return (regField, memOperand(intelBody: intel, attBody: attBody, size: memSize,
                                     readRegs: readRegs, memRef: absolute, ripDisp: ripDisp), mod)
    }

    /// 组装最终指令：处理 AT&T 操作数顺序/后缀、RIP 相对目标、读写寄存器启发式。
    func finish(_ mnemonic: String, _ operands: [X86Operand] = [], kind: BranchKind = .none,
                relTarget: Address? = nil, suffixSize: Int = 0, attMnemonic: String? = nil,
                reads explicitReads: [String]? = nil, writes explicitWrites: [String]? = nil,
                noReverse: Bool = false) -> DecodedInstruction? {
        guard pos > 0, pos <= bytes.count, pos <= 15 else { return nil }
        var memRefs: [Address] = []
        for op in operands {
            if let m = op.memRef { memRefs.append(m) }
            if let d = op.ripDisp { memRefs.append(hcAdd(hcAdd(addr, Int64(pos)), d)) }
        }
        var name = mnemonic
        if lockPrefix && !att { name = "lock " + name }
        if repPrefix == 0xF3 && ["movsb", "movsw", "movsd", "movsq", "stosb", "stosw", "stosd", "stosq",
                                  "lodsb", "lodsw", "lodsd", "lodsq"].contains(mnemonic) {
            name = "rep " + name
        }
        if (repPrefix == 0xF2 || repPrefix == 0xF3) &&
            ["cmpsb", "cmpsw", "cmpsd", "cmpsq", "scasb", "scasw", "scasd", "scasq"].contains(mnemonic) {
            name = (repPrefix == 0xF2 ? "repne " : "repe ") + name
        }
        let opsText: String
        if att {
            var mn = attMnemonic ?? mnemonic
            if suffixSize > 0 && attMnemonic == nil {
                mn += [1: "b", 2: "w", 4: "l", 8: "q"][suffixSize] ?? ""
            }
            if lockPrefix { mn = "lock " + mn }
            if name.hasPrefix("rep") { mn = String(name.split(separator: " ").first ?? "") + " " + mn }
            name = mn
            var ops = operands
            if ops.count >= 2 && !noReverse { ops.reverse() }
            opsText = ops.map { $0.att }.joined(separator: ", ")
        } else {
            opsText = operands.map { $0.intel }.joined(separator: ", ")
        }
        // 读写启发式
        let noWrite: Set<String> = ["cmp", "test", "bt", "push", "call", "jmp", "ret", "nop",
                                    "cmpsb", "cmpsw", "cmpsd", "cmpsq", "scasb", "scasw", "scasd", "scasq",
                                    "stosb", "stosw", "stosd", "stosq", "movsb", "movsw", "movsd", "movsq"]
        let readDst: Set<String> = ["add", "adc", "sub", "sbb", "and", "or", "xor", "inc", "dec",
                                    "neg", "not", "shl", "shr", "sar", "rol", "ror", "rcl", "rcr",
                                    "xchg", "xadd", "cmpxchg", "btc", "bts", "btr", "imul"]
        var reads: [String] = []
        var writes: [String] = []
        if let explicitReads { reads = explicitReads } else {
            for (i, op) in operands.enumerated() {
                reads += op.readRegs
                if let r = op.reg {
                    if i == 0 {
                        if readDst.contains(mnemonic) || noWrite.contains(mnemonic) { reads.append(r) }
                    } else { reads.append(r) }
                }
            }
        }
        if let explicitWrites { writes = explicitWrites } else {
            if let first = operands.first, let r = first.reg, !noWrite.contains(mnemonic),
               kind != .conditional, !mnemonic.hasPrefix("j") {
                writes = [r]
                if mnemonic == "xchg" || mnemonic == "xadd", operands.count > 1, let r2 = operands[1].reg {
                    writes.append(r2)
                }
            }
            if mnemonic == "pop", let first = operands.first, let r = first.reg { writes = [r] }
        }
        return hcInsn(addr, pos, name, opsText, kind, target: relTarget, mem: memRefs,
                      reads: hcDedup(reads), writes: hcDedup(writes), bytes: bytes)
    }

    func relOperand(_ disp: Int64, _ totalLen: Int) -> (X86Operand, Address) {
        let target = hcAdd(hcAdd(addr, Int64(totalLen)), disp)
        return (X86Operand(intel: hcHex(target), att: hcHex(target)), target)
    }
}

let hcX86Cond = ["o", "no", "b", "ae", "e", "ne", "be", "a",
                 "s", "ns", "p", "np", "l", "ge", "le", "g"]
let hcX86Alu = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"]
let hcX86Shift = ["rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar"]

enum X86Backend {
    static func decode(_ bytes: [UInt8], _ addr: Address, is64: Bool, att: Bool) -> DecodedInstruction? {
        guard !bytes.isEmpty else { return nil }
        let p = X86Parser(bytes, addr, is64: is64, att: att)
        func byteInsn() -> DecodedInstruction {
            hcInsn(addr, 1, ".byte", hcHex(UInt64(bytes[0])), bytes: bytes)
        }
        // 前缀
        while let b = p.peek() {
            switch b {
            case 0xF0: p.lockPrefix = true; p.pos += 1
            case 0xF2, 0xF3: p.repPrefix = b; p.pos += 1
            case 0x2E: p.segOverride = "cs"; p.pos += 1
            case 0x36: p.segOverride = "ss"; p.pos += 1
            case 0x3E: p.segOverride = "ds"; p.pos += 1
            case 0x26: p.segOverride = "es"; p.pos += 1
            case 0x64: p.segOverride = "fs"; p.pos += 1
            case 0x65: p.segOverride = "gs"; p.pos += 1
            case 0x66: p.opSizeOverride = true; p.pos += 1
            case 0x67: p.addrSizeOverride = true; p.pos += 1
            default:
                if is64 && b >= 0x40 && b <= 0x4F {
                    p.rex = b; p.hasREX = true; p.pos += 1
                    // REX 后若再出现旧式前缀，REX 失效（简化：继续解析并清 REX 由后续前缀触发）
                    if let nb = p.peek(), [0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65, 0x66, 0x67].contains(nb) {
                        p.rex = 0; p.hasREX = false
                    }
                    continue
                }
                return decodeOpcode(p, byteInsn)
            }
            if p.pos > 14 { return byteInsn() }
        }
        return nil // 只有前缀，截断
    }

    static func invertBranch(_ bytes: [UInt8]) -> [UInt8]? {
        var i = 0
        while i < bytes.count && [0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65, 0x66, 0x67].contains(bytes[i]) {
            i += 1
        }
        guard i < bytes.count else { return nil }
        var out = bytes
        if bytes[i] >= 0x70 && bytes[i] <= 0x7F {
            out[i] = bytes[i] ^ 1
            return out
        }
        if bytes[i] == 0x0F, i + 1 < bytes.count, bytes[i + 1] >= 0x80, bytes[i + 1] <= 0x8F {
            out[i + 1] = bytes[i + 1] ^ 1
            return out
        }
        return nil
    }
}

// MARK: - 一字节操作码
extension X86Backend {
    static func decodeOpcode(_ p: X86Parser, _ byteInsn: () -> DecodedInstruction) -> DecodedInstruction? {
        guard let op = p.next() else { return nil }
        let is64 = p.is64
        // 64 位下无效的一字节操作码
        if is64 && [0x06, 0x07, 0x0E, 0x16, 0x17, 0x1E, 0x27, 0x2F, 0x37, 0x3F,
                    0x60, 0x61, 0x82, 0xC4, 0xC5, 0xD6, 0xEA].contains(op) && op != 0xC4 && op != 0xC5 {
            return byteInsn()
        }
        // ALU 00-3D
        if op < 0x40 && (op & 7) <= 5 {
            let name = hcX86Alu[Int(op >> 3)]
            let form = op & 7
            if form <= 3 {
                let size = (form & 1) == 0 ? 1 : p.opSize
                guard let (reg, rm, _) = p.modRM(rmKind: .gp(size)) else { return nil }
                let regOp = p.regOperand(p.regName(reg, size))
                let ops = (form & 2) == 0 ? [rm, regOp] : [regOp, rm]
                return p.finish(name, ops, suffixSize: size)
            }
            let size = form == 4 ? 1 : p.opSize
            guard let imm = p.readImm(form == 4 ? 1 : (p.opSize == 2 ? 2 : 4)) else { return nil }
            return p.finish(name, [p.regOperand(p.regName(0, size)), p.immOperand(imm)], suffixSize: size)
        }
        if !is64 && op >= 0x40 && op <= 0x4F { // inc/dec r32（32 位）
            let name = op < 0x48 ? "inc" : "dec"
            return p.finish(name, [p.regOperand(p.regName(Int(op & 7), p.opSize))], suffixSize: p.opSize)
        }
        if op >= 0x50 && op <= 0x57 {
            let reg = p.regName(Int(op & 7) + (p.rexB ? 8 : 0), p.stackSize)
            return p.finish("push", [p.regOperand(reg)], suffixSize: p.stackSize,
                            reads: [reg, is64 ? "rsp" : "esp"], writes: [is64 ? "rsp" : "esp"])
        }
        if op >= 0x58 && op <= 0x5F {
            let reg = p.regName(Int(op & 7) + (p.rexB ? 8 : 0), p.stackSize)
            return p.finish("pop", [p.regOperand(reg)], suffixSize: p.stackSize,
                            reads: [is64 ? "rsp" : "esp"], writes: [reg, is64 ? "rsp" : "esp"])
        }
        if op >= 0x70 && op <= 0x7F { // jcc rel8
            guard let disp = p.readImm(1) else { return nil }
            let (operand, target) = p.relOperand(disp, p.pos)
            return p.finish("j" + hcX86Cond[Int(op & 15)], [operand], kind: .conditional, relTarget: target)
        }
        if op >= 0xB0 && op <= 0xB7 {
            guard let imm = p.readImm(1, signed: false) else { return nil }
            let reg = p.regName(Int(op & 7) + (p.rexB ? 8 : 0), 1)
            return p.finish("mov", [p.regOperand(reg), p.immOperand(imm)], suffixSize: 1)
        }
        if op >= 0xB8 && op <= 0xBF {
            let size = p.opSize
            guard let imm = p.readImm(size, signed: false) else { return nil }
            let reg = p.regName(Int(op & 7) + (p.rexB ? 8 : 0), size)
            return p.finish("mov", [p.regOperand(reg), p.immOperand(imm)],
                            suffixSize: size, attMnemonic: size == 8 ? "movabsq" : nil)
        }
        if op >= 0x91 && op <= 0x97 {
            let reg = p.regName(Int(op & 7) + (p.rexB ? 8 : 0), p.opSize)
            let acc = p.regName(0, p.opSize)
            return p.finish("xchg", [p.regOperand(acc), p.regOperand(reg)], suffixSize: p.opSize)
        }
        if op >= 0xD8 && op <= 0xDF { return decodeX87(p, op) }
        switch op {
        case 0x0F: return decode0F(p, byteInsn)
        case 0x06, 0x0E, 0x16, 0x1E:
            let seg = ["es", "cs", "ss", "ds"][Int(op >> 3)]
            return p.finish("push", [p.regOperand(seg)], reads: [seg, "esp"], writes: ["esp"])
        case 0x07, 0x17, 0x1F:
            let seg = ["es", "ss", "ds"][Int(op >> 3) - (op == 0x07 ? 0 : 1)]
            return p.finish("pop", [p.regOperand(seg)], reads: ["esp"], writes: [seg, "esp"])
        case 0x27: return p.finish("daa")
        case 0x2F: return p.finish("das")
        case 0x37: return p.finish("aaa")
        case 0x3F: return p.finish("aas")
        case 0x60: return p.finish(p.opSize == 2 ? "pushaw" : "pushad", reads: ["esp"], writes: ["esp"])
        case 0x61: return p.finish(p.opSize == 2 ? "popaw" : "popad", reads: ["esp"], writes: ["esp"])
        case 0x62:
            if is64 { return decodeEVEX(p, byteInsn) }
            guard let (reg, rm, mod) = p.modRM(rmKind: .memOnly(p.opSize * 2)) else { return nil }
            if mod == 3 { return byteInsn() }
            return p.finish("bound", [p.regOperand(p.regName(reg, p.opSize)), rm])
        case 0x63:
            if is64 {
                guard let (reg, rm, _) = p.modRM(rmKind: .gp(4), memSizeOverride: 4) else { return nil }
                return p.finish("movsxd", [p.regOperand(p.regName(reg, p.opSize)), rm],
                                attMnemonic: p.opSize == 8 ? "movslq" : "movsxd")
            }
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(2)) else { return nil }
            return p.finish("arpl", [rm, p.regOperand(p.regName(reg, 2))])
        case 0x68, 0x6A:
            guard let imm = p.readImm(op == 0x68 ? (p.opSize == 2 ? 2 : 4) : 1) else { return nil }
            return p.finish("push", [p.immOperand(imm)], suffixSize: p.stackSize,
                            reads: [is64 ? "rsp" : "esp"], writes: [is64 ? "rsp" : "esp"])
        case 0x69, 0x6B:
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(p.opSize)) else { return nil }
            guard let imm = p.readImm(op == 0x69 ? (p.opSize == 2 ? 2 : 4) : 1) else { return nil }
            return p.finish("imul", [p.regOperand(p.regName(reg, p.opSize)), rm, p.immOperand(imm)],
                            suffixSize: p.opSize)
        case 0x6C, 0x6D, 0x6E, 0x6F:
            let names = ["insb", "insd", "outsb", "outsd"]
            var name = names[Int(op - 0x6C)]
            if p.opSize == 2 && (op == 0x6D || op == 0x6F) { name = op == 0x6D ? "insw" : "outsw" }
            return p.finish(name, reads: ["dx"], writes: [])
        case 0x80, 0x81, 0x82, 0x83: // group1
            let size = op == 0x81 || op == 0x83 ? p.opSize : 1
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(size)) else { return nil }
            let immSize = op == 0x81 ? (p.opSize == 2 ? 2 : 4) : 1
            guard let imm = p.readImm(immSize) else { return nil }
            return p.finish(hcX86Alu[reg & 7], [rm, p.immOperand(imm)], suffixSize: size)
        case 0x84, 0x85:
            let size = op == 0x84 ? 1 : p.opSize
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(size)) else { return nil }
            return p.finish("test", [rm, p.regOperand(p.regName(reg, size))], suffixSize: size)
        case 0x86, 0x87:
            let size = op == 0x86 ? 1 : p.opSize
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(size)) else { return nil }
            return p.finish("xchg", [rm, p.regOperand(p.regName(reg, size))], suffixSize: size)
        case 0x88, 0x89, 0x8A, 0x8B:
            let size = (op & 1) == 0 ? 1 : p.opSize
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(size)) else { return nil }
            let regOp = p.regOperand(p.regName(reg, size))
            return p.finish("mov", op < 0x8A ? [rm, regOp] : [regOp, rm], suffixSize: size)
        case 0x8C:
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(p.opSize == 8 ? 8 : 2), memSizeOverride: 2) else { return nil }
            return p.finish("mov", [rm, p.regOperand(p.segName(reg))])
        case 0x8D:
            guard let (reg, rm, mod) = p.modRM(rmKind: .memOnly(0)) else { return nil }
            if mod == 3 { return byteInsn() }
            return p.finish("lea", [p.regOperand(p.regName(reg, p.opSize)), rm], suffixSize: p.opSize)
        case 0x8E:
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(2)) else { return nil }
            return p.finish("mov", [p.regOperand(p.segName(reg)), rm])
        case 0x8F:
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(p.stackSize)) else { return nil }
            if (reg & 7) != 0 { return byteInsn() }
            return p.finish("pop", [rm], suffixSize: p.stackSize,
                            reads: [is64 ? "rsp" : "esp"], writes: [is64 ? "rsp" : "esp"])
        case 0x90:
            if p.repPrefix == 0xF3 { return p.finish("pause") }
            if p.rexB {
                let acc = p.regName(0, p.opSize)
                return p.finish("xchg", [p.regOperand(acc), p.regOperand(p.regName(8, p.opSize))],
                                suffixSize: p.opSize)
            }
            return p.finish("nop")
        case 0x98:
            let name = p.opSize == 2 ? "cbw" : (p.opSize == 4 ? "cwde" : "cdqe")
            return p.finish(name, reads: [p.regName(0, p.opSize == 2 ? 1 : 2)],
                            writes: [p.regName(0, p.opSize)])
        case 0x99:
            let name = p.opSize == 2 ? "cwd" : (p.opSize == 4 ? "cdq" : "cqo")
            return p.finish(name, reads: [p.regName(0, p.opSize)],
                            writes: [p.regName(2, p.opSize), p.regName(0, p.opSize)])
        case 0x9A:
            if is64 { return byteInsn() }
            let ptrSize = p.opSize == 2 ? 4 : 6
            guard let off = p.readImm(ptrSize - 2, signed: false),
                  let sel = p.readImm(2, signed: false) else { return nil }
            let text = String(format: "0x%llx:0x%llx", sel, off)
            return p.finish("lcall", [X86Operand(intel: text, att: "$" + text)], kind: .call,
                            reads: ["esp"], writes: ["esp"])
        case 0x9B: return p.finish("wait")
        case 0x9C: return p.finish(is64 ? "pushfq" : (p.opSize == 2 ? "pushfw" : "pushfd"),
                                   reads: [is64 ? "rsp" : "esp", "eflags"], writes: [is64 ? "rsp" : "esp"])
        case 0x9D: return p.finish(is64 ? "popfq" : (p.opSize == 2 ? "popfw" : "popfd"),
                                   reads: [is64 ? "rsp" : "esp"], writes: [is64 ? "rsp" : "esp", "eflags"])
        case 0x9E: return p.finish("sahf", reads: ["ah"], writes: ["eflags"])
        case 0x9F: return p.finish("lahf", reads: ["eflags"], writes: ["ah"])
        case 0xA0, 0xA1, 0xA2, 0xA3:
            let size = (op & 1) == 0 ? 1 : p.opSize
            guard let moffs = p.readImm(p.addrSize, signed: false) else { return nil }
            let target = Address(UInt64(bitPattern: moffs))
            let mem = p.memOperand(intelBody: hcHex(target), attBody: hcHex(target), size: size,
                                   readRegs: [], memRef: target)
            let acc = p.regOperand(p.regName(0, size))
            return p.finish("mov", op < 0xA2 ? [acc, mem] : [mem, acc], suffixSize: size)
        case 0xA4, 0xA5, 0xA6, 0xA7, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF:
            let suffix = (op & 1) == 0 ? "b" : (p.opSize == 2 ? "w" : (p.opSize == 8 ? "q" : "d"))
            let base: String
            switch op {
            case 0xA4, 0xA5: base = "movs"
            case 0xA6, 0xA7: base = "cmps"
            case 0xAA, 0xAB: base = "stos"
            case 0xAC, 0xAD: base = "lods"
            default: base = "scas"
            }
            let si = p.regName(6, p.addrSize), di = p.regName(7, p.addrSize)
            return p.finish(base + suffix, reads: [si, di, "rcx"], writes: [si, di])
        case 0xA8, 0xA9:
            let size = op == 0xA8 ? 1 : p.opSize
            guard let imm = p.readImm(op == 0xA8 ? 1 : (p.opSize == 2 ? 2 : 4)) else { return nil }
            return p.finish("test", [p.regOperand(p.regName(0, size)), p.immOperand(imm)], suffixSize: size)
        case 0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3:
            let size = (op & 1) == 0 ? 1 : p.opSize
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(size)) else { return nil }
            let name = hcX86Shift[reg & 7]
            if op == 0xC0 || op == 0xC1 {
                guard let imm = p.readImm(1, signed: false) else { return nil }
                if imm == 1 { return p.finish(name, [rm], suffixSize: size) }
                return p.finish(name, [rm, p.immOperand(imm)], suffixSize: size)
            }
            if op == 0xD0 || op == 0xD1 {
                return p.finish(name, [rm, p.immOperand(1)], suffixSize: size)
            }
            return p.finish(name, [rm, p.regOperand("cl")], suffixSize: size)
        case 0xC2:
            guard let imm = p.readImm(2, signed: false) else { return nil }
            return p.finish("ret", [p.immOperand(imm)], kind: .ret,
                            reads: [is64 ? "rsp" : "esp"], writes: [is64 ? "rsp" : "esp"])
        case 0xC3:
            return p.finish("ret", kind: .ret, reads: [is64 ? "rsp" : "esp"], writes: [is64 ? "rsp" : "esp"])
        case 0xC4, 0xC5:
            // VEX：64 位总是；32 位需下一字节 mod=11 才区别于 LES/LDS
            if is64 || ((p.peek() ?? 0) & 0xC0) == 0xC0 {
                return decodeVEX(p, op, byteInsn)
            }
            guard let (reg, rm, mod) = p.modRM(rmKind: .memOnly(p.opSize + 2)) else { return nil }
            if mod == 3 { return byteInsn() }
            return p.finish(op == 0xC4 ? "les" : "lds",
                            [p.regOperand(p.regName(reg, p.opSize)), rm])
        case 0xC6, 0xC7:
            let size = op == 0xC6 ? 1 : p.opSize
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(size)) else { return nil }
            if (reg & 7) != 0 { return byteInsn() }
            guard let imm = p.readImm(op == 0xC6 ? 1 : (p.opSize == 2 ? 2 : 4)) else { return nil }
            return p.finish("mov", [rm, p.immOperand(imm)], suffixSize: size)
        case 0xC8:
            guard let frame = p.readImm(2, signed: false), let level = p.readImm(1, signed: false) else { return nil }
            return p.finish("enter", [p.immOperand(frame), p.immOperand(level)],
                            reads: [is64 ? "rbp" : "ebp", is64 ? "rsp" : "esp"],
                            writes: [is64 ? "rbp" : "ebp", is64 ? "rsp" : "esp"], noReverse: true)
        case 0xC9:
            return p.finish("leave", reads: [is64 ? "rbp" : "ebp"],
                            writes: [is64 ? "rbp" : "ebp", is64 ? "rsp" : "esp"])
        case 0xCA:
            guard let imm = p.readImm(2, signed: false) else { return nil }
            return p.finish("lret", [p.immOperand(imm)], kind: .ret)
        case 0xCB: return p.finish("lret", kind: .ret)
        case 0xCC: return p.finish("int3", kind: .trap)
        case 0xCD:
            guard let imm = p.readImm(1, signed: false) else { return nil }
            return p.finish("int", [p.immOperand(imm)], kind: .trap)
        case 0xCE: return is64 ? byteInsn() : p.finish("into", kind: .trap)
        case 0xCF: return p.finish(p.opSize == 8 ? "iretq" : (p.opSize == 2 ? "iretw" : "iretd"), kind: .ret)
        case 0xD4, 0xD5:
            if is64 { return byteInsn() }
            guard let imm = p.readImm(1, signed: false) else { return nil }
            return p.finish(op == 0xD4 ? "aam" : "aad", [p.immOperand(imm)])
        case 0xD6: return is64 ? byteInsn() : p.finish("salc")
        case 0xD7: return p.finish("xlat", reads: [p.regName(3, p.addrSize), "al"], writes: ["al"])
        case 0xE0, 0xE1, 0xE2, 0xE3:
            guard let disp = p.readImm(1) else { return nil }
            let (operand, target) = p.relOperand(disp, p.pos)
            let names = ["loopne", "loope", "loop", p.addrSize == 8 ? "jrcxz" : (p.addrSize == 4 ? "jecxz" : "jcxz")]
            return p.finish(names[Int(op - 0xE0)], [operand], kind: .conditional, relTarget: target,
                            reads: [p.regName(1, p.addrSize)], writes: op == 0xE3 ? [] : [p.regName(1, p.addrSize)])
        case 0xE4, 0xE5, 0xE6, 0xE7:
            guard let imm = p.readImm(1, signed: false) else { return nil }
            let size = (op & 1) == 0 ? 1 : p.opSize
            let acc = p.regOperand(p.regName(0, size))
            if op < 0xE6 { return p.finish("in", [acc, p.immOperand(imm)], suffixSize: size) }
            return p.finish("out", [p.immOperand(imm), acc], suffixSize: size)
        case 0xE8, 0xE9:
            let immSize = p.opSize == 2 ? 2 : 4
            guard let disp = p.readImm(immSize) else { return nil }
            let (operand, target) = p.relOperand(disp, p.pos)
            if op == 0xE8 {
                return p.finish("call", [operand], kind: .call, relTarget: target,
                                reads: [is64 ? "rsp" : "esp"], writes: [is64 ? "rsp" : "esp"])
            }
            return p.finish("jmp", [operand], kind: .unconditional, relTarget: target)
        case 0xEA:
            if is64 { return byteInsn() }
            let ptrSize = p.opSize == 2 ? 4 : 6
            guard let off = p.readImm(ptrSize - 2, signed: false),
                  let sel = p.readImm(2, signed: false) else { return nil }
            let text = String(format: "0x%llx:0x%llx", sel, off)
            return p.finish("ljmp", [X86Operand(intel: text, att: "$" + text)], kind: .unconditional)
        case 0xEB:
            guard let disp = p.readImm(1) else { return nil }
            let (operand, target) = p.relOperand(disp, p.pos)
            return p.finish("jmp", [operand], kind: .unconditional, relTarget: target)
        case 0xEC, 0xED, 0xEE, 0xEF:
            let size = (op & 1) == 0 ? 1 : p.opSize
            let acc = p.regOperand(p.regName(0, size))
            if op < 0xEE { return p.finish("in", [acc, p.regOperand("dx")], suffixSize: size) }
            return p.finish("out", [p.regOperand("dx"), acc], suffixSize: size)
        case 0xF1: return p.finish("int1", kind: .trap)
        case 0xF4: return p.finish("hlt")
        case 0xF5: return p.finish("cmc", writes: ["eflags"])
        case 0xF6, 0xF7: // group3
            let size = op == 0xF6 ? 1 : p.opSize
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(size)) else { return nil }
            let names = ["test", "test", "not", "neg", "mul", "imul", "div", "idiv"]
            let name = names[reg & 7]
            if (reg & 7) <= 1 {
                guard let imm = p.readImm(op == 0xF6 ? 1 : (p.opSize == 2 ? 2 : 4)) else { return nil }
                return p.finish("test", [rm, p.immOperand(imm)], suffixSize: size)
            }
            let acc = p.regName(0, size), dx = p.regName(2, size)
            var writes: [String] = []
            if ["mul", "imul", "div", "idiv"].contains(name) { writes = [acc, dx] }
            if name == "not" || name == "neg", let r = rm.reg { writes = [r] }
            return p.finish(name, [rm], suffixSize: size,
                            reads: (rm.reg.map { [$0] } ?? []) + rm.readRegs + [acc, dx], writes: writes)
        case 0xF8: return p.finish("clc", writes: ["eflags"])
        case 0xF9: return p.finish("stc", writes: ["eflags"])
        case 0xFA: return p.finish("cli", writes: ["eflags"])
        case 0xFB: return p.finish("sti", writes: ["eflags"])
        case 0xFC: return p.finish("cld", writes: ["eflags"])
        case 0xFD: return p.finish("std", writes: ["eflags"])
        case 0xFE:
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(1)) else { return nil }
            if (reg & 7) > 1 { return byteInsn() }
            return p.finish((reg & 7) == 0 ? "inc" : "dec", [rm], suffixSize: 1)
        case 0xFF: // group5
            guard let (reg, rm, mod) = p.modRM(rmKind: .gp(p.opSize == 2 ? 2 : (is64 ? 8 : 4))) else { return nil }
            let sp = is64 ? "rsp" : "esp"
            switch reg & 7 {
            case 0: return p.finish("inc", [rm], suffixSize: p.opSize)
            case 1: return p.finish("dec", [rm], suffixSize: p.opSize)
            case 2:
                var operand = rm
                if p.att { operand.att = "*" + operand.att }
                return p.finish("call", [operand], kind: .call, reads: [sp] + (rm.reg.map { [$0] } ?? []) + rm.readRegs,
                                writes: [sp])
            case 3:
                if mod == 3 { return byteInsn() }
                var operand = rm
                if p.att { operand.att = "*" + operand.att }
                return p.finish("lcall", [operand], kind: .call, reads: [sp], writes: [sp])
            case 4:
                var operand = rm
                if p.att { operand.att = "*" + operand.att }
                return p.finish("jmp", [operand], kind: .indirect,
                                reads: (rm.reg.map { [$0] } ?? []) + rm.readRegs, writes: [])
            case 5:
                if mod == 3 { return byteInsn() }
                var operand = rm
                if p.att { operand.att = "*" + operand.att }
                return p.finish("ljmp", [operand], kind: .indirect, reads: rm.readRegs, writes: [])
            case 6:
                return p.finish("push", [rm], suffixSize: p.stackSize,
                                reads: [sp] + (rm.reg.map { [$0] } ?? []) + rm.readRegs, writes: [sp])
            default: return byteInsn()
            }
        default:
            return byteInsn()
        }
    }

    static func decodeX87(_ p: X86Parser, _ op: UInt8) -> DecodedInstruction? {
        guard let peek = p.peek() else { return nil }
        let mod = peek >> 6
        if mod == 3 {
            // 寄存器形式：整字节查表（常用）
            let full = (UInt16(op) << 8) | UInt16(peek)
            let st = Int(peek & 7)
            let table: [UInt16: String] = [
                0xD8C0: "fadd", 0xD8C8: "fmul", 0xD8D0: "fcom", 0xD8D8: "fcomp",
                0xD8E0: "fsub", 0xD8E8: "fsubr", 0xD8F0: "fdiv", 0xD8F8: "fdivr",
                0xD9C0: "fld", 0xD9C8: "fxch", 0xD9D0: "fnop",
                0xD9E0: "fchs", 0xD9E1: "fabs", 0xD9E4: "ftst", 0xD9E5: "fxam",
                0xD9E8: "fld1", 0xD9E9: "fldl2t", 0xD9EA: "fldl2e", 0xD9EB: "fldpi",
                0xD9EC: "fldlg2", 0xD9ED: "fldln2", 0xD9EE: "fldz",
                0xD9F0: "f2xm1", 0xD9F1: "fyl2x", 0xD9F2: "fptan", 0xD9F3: "fpatan",
                0xD9F4: "fxtract", 0xD9F5: "fprem1", 0xD9F6: "fdecstp", 0xD9F7: "fincstp",
                0xD9F8: "fprem", 0xD9F9: "fyl2xp1", 0xD9FA: "fsqrt", 0xD9FB: "fsincos",
                0xD9FC: "frndint", 0xD9FD: "fscale", 0xD9FE: "fsin", 0xD9FF: "fcos",
                0xDAC0: "fcmovb", 0xDAC8: "fcmove", 0xDAD0: "fcmovbe", 0xDAD8: "fcmovu",
                0xDAE9: "fucompp",
                0xDBC0: "fcmovnb", 0xDBC8: "fcmovne", 0xDBD0: "fcmovnbe", 0xDBD8: "fcmovnu",
                0xDBE2: "fnclex", 0xDBE3: "fninit", 0xDBE8: "fucomi", 0xDBF0: "fcomi",
                0xDCC0: "fadd", 0xDCC8: "fmul", 0xDCE0: "fsubr", 0xDCE8: "fsub",
                0xDCF0: "fdivr", 0xDCF8: "fdiv",
                0xDDC0: "ffree", 0xDDD0: "fst", 0xDDD8: "fstp", 0xDDE0: "fucom", 0xDDE8: "fucomp",
                0xDEC0: "faddp", 0xDEC8: "fmulp", 0xDED9: "fcompp", 0xDEE0: "fsubrp",
                0xDEE8: "fsubp", 0xDEF0: "fdivrp", 0xDEF8: "fdivp",
                0xDFE0: "fnstsw", 0xDFE8: "fucomip", 0xDFF0: "fcomip",
            ]
            let base = full & 0xFFF8
            p.pos += 1
            if let name = table[full] {
                let needsSt = ["fchs", "fabs", "ftst", "fxam", "fld1", "fldl2t", "fldl2e", "fldpi",
                               "fldlg2", "fldln2", "fldz", "f2xm1", "fyl2x", "fptan", "fpatan",
                               "fxtract", "fprem1", "fdecstp", "fincstp", "fprem", "fyl2xp1",
                               "fsqrt", "fsincos", "frndint", "fscale", "fsin", "fcos", "fnop",
                               "fucompp", "fnclex", "fninit", "fcompp"].contains(name)
                if name == "fnstsw" {
                    return p.finish(name, [p.regOperand("ax")], writes: ["ax"])
                }
                if needsSt { return p.finish(name, reads: ["st(0)"], writes: ["st(0)"]) }
                return p.finish(name, [p.regOperand("st(\(st))")], reads: ["st(0)", "st(\(st))"], writes: ["st(0)"])
            }
            if let name = table[base] {
                return p.finish(name, [p.regOperand("st(\(st))")], reads: ["st(0)", "st(\(st))"], writes: ["st(0)"])
            }
            return hcInsn(p.addr, 1, ".byte", hcHex(UInt64(p.bytes[0])), bytes: p.bytes)
        }
        // 内存形式
        let sizes: [UInt8: Int] = [0xD8: 4, 0xD9: 4, 0xDA: 4, 0xDB: 4, 0xDC: 8, 0xDD: 8, 0xDE: 2, 0xDF: 2]
        guard let (reg, rm, _) = p.modRM(rmKind: .memOnly(sizes[op] ?? 4)) else { return nil }
        let tables: [UInt8: [String]] = [
            0xD8: ["fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr", "fdiv", "fdivr"],
            0xD9: ["fld", "fxch", "fst", "fstp", "fldenv", "fldcw", "fnstenv", "fnstcw"],
            0xDA: ["fiadd", "fimul", "ficom", "ficomp", "fisub", "fisubr", "fidiv", "fidivr"],
            0xDB: ["fild", "fisttp", "fist", "fistp", "fucomi", "fld", "fucomp", "fstp"],
            0xDC: ["fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr", "fdiv", "fdivr"],
            0xDD: ["fld", "fisttp", "fst", "fstp", "frstor", "fucom", "fnsave", "fnstsw"],
            0xDE: ["fiadd", "fimul", "ficom", "ficomp", "fisub", "fisubr", "fidiv", "fidivr"],
            0xDF: ["fild", "fisttp", "fist", "fistp", "fbld", "fild", "fbstp", "fistp"],
        ]
        let name = tables[op]?[reg & 7] ?? "fpu"
        let isStore = name.hasPrefix("fst") || name.hasPrefix("fist") || name.hasPrefix("fnsave") || name.hasPrefix("fnst")
        return p.finish(name, [rm], reads: isStore ? ["st(0)"] + rm.readRegs : rm.readRegs,
                        writes: isStore ? [] : ["st(0)"])
    }
}

// MARK: - 0F 操作码 / SSE / VEX / EVEX
extension X86Backend {
    static func prefixKey(_ p: X86Parser) -> Int {
        if p.opSizeOverride { return 1 }
        if p.repPrefix == 0xF2 { return 2 }
        if p.repPrefix == 0xF3 { return 3 }
        return 0
    }

    static func decode0F(_ p: X86Parser, _ byteInsn: () -> DecodedInstruction) -> DecodedInstruction? {
        guard let op = p.next() else { return nil }
        let is64 = p.is64
        if op >= 0x40 && op <= 0x4F { // cmovcc
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(p.opSize)) else { return nil }
            return p.finish("cmov" + hcX86Cond[Int(op & 15)],
                            [p.regOperand(p.regName(reg, p.opSize)), rm], suffixSize: p.opSize)
        }
        if op >= 0x80 && op <= 0x8F { // jcc rel
            let immSize = p.opSize == 2 ? 2 : 4
            guard let disp = p.readImm(immSize) else { return nil }
            let (operand, target) = p.relOperand(disp, p.pos)
            return p.finish("j" + hcX86Cond[Int(op & 15)], [operand], kind: .conditional, relTarget: target)
        }
        if op >= 0x90 && op <= 0x9F { // setcc
            guard let (_, rm, _) = p.modRM(rmKind: .gp(1)) else { return nil }
            return p.finish("set" + hcX86Cond[Int(op & 15)], [rm],
                            reads: rm.readRegs, writes: rm.reg.map { [$0] } ?? [])
        }
        if op >= 0xC8 && op <= 0xCF { // bswap
            let size = p.opSize == 2 ? 4 : p.opSize
            let reg = p.regName(Int(op & 7) + (p.rexB ? 8 : 0), size)
            return p.finish("bswap", [p.regOperand(reg)], reads: [reg], writes: [reg])
        }
        switch op {
        case 0x00:
            guard let (reg, rm, mod) = p.modRM(rmKind: .gp(2)) else { return nil }
            let names = ["sldt", "str", "lldt", "ltr", "verr", "verw", "jmpe", "jmpe"]
            if (reg & 7) >= 6 { return byteInsn() }
            _ = mod
            return p.finish(names[reg & 7], [rm])
        case 0x01:
            if let peek = p.peek(), peek >> 6 == 3 {
                let sub = peek
                let exact: [UInt8: String] = [
                    0xC8: "monitor", 0xC9: "mwait", 0xCA: "clac", 0xCB: "stac",
                    0xCF: "encls", 0xD0: "xgetbv", 0xD1: "xsetbv", 0xD4: "vmfunc",
                    0xD5: "xend", 0xD6: "xtest", 0xF8: "swapgs", 0xF9: "rdtscp",
                    0xE8: "vmrun", 0xEA: "vmmcall", 0xEB: "vmload", 0xEC: "vmsave",
                    0xED: "stgi", 0xEE: "clgi", 0xEF: "skinit", 0xF0: "invlpga",
                ]
                if let name = exact[sub] {
                    p.pos += 1
                    return p.finish(name, reads: name == "rdtscp" ? [] : [],
                                    writes: name == "rdtscp" ? ["rax", "rdx", "rcx"] : [])
                }
            }
            guard let (reg, rm, mod) = p.modRM(rmKind: .memOnly(p.opSize)) else { return nil }
            let names = ["sgdt", "sidt", "lgdt", "lidt", "smsw", "jmpe", "lmsw", "invlpg"]
            if (reg & 7) == 5 { return byteInsn() }
            if mod == 3 && (reg & 7) != 4 && (reg & 7) != 6 { return byteInsn() }
            return p.finish(names[reg & 7], [rm])
        case 0x02, 0x03:
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(p.opSize)) else { return nil }
            return p.finish(op == 0x02 ? "lar" : "lsl",
                            [p.regOperand(p.regName(reg, p.opSize)), rm], suffixSize: p.opSize)
        case 0x05: return p.finish("syscall", kind: .trap, writes: ["rax", "rcx", "r11"])
        case 0x06: return p.finish("clts")
        case 0x07: return p.finish("sysret", kind: .ret)
        case 0x08: return p.finish("invd")
        case 0x09: return p.finish("wbinvd")
        case 0x0B: return p.finish("ud2", kind: .trap)
        case 0x0D:
            guard let (reg, rm, mod) = p.modRM(rmKind: .memOnly(1)) else { return nil }
            if mod == 3 { return byteInsn() }
            let names = ["prefetch", "prefetchw", "prefetchwt1"]
            return p.finish(names[min(reg & 7, 2)], [rm], reads: rm.readRegs, writes: [])
        case 0x0F:
            guard let (_, rm, _) = p.modRM(rmKind: .mm) else { return nil }
            guard let imm = p.readImm(1, signed: false) else { return nil }
            return p.finish("3dnow", [rm, p.immOperand(imm)])
        case 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F:
            if op == 0x1E && p.repPrefix == 0xF3 {
                if p.peek() == 0xFA { p.pos += 1; return p.finish("endbr64") }
                if p.peek() == 0xFB { p.pos += 1; return p.finish("endbr32") }
            }
            guard let (reg, rm, mod) = p.modRM(rmKind: .memOnly(0)) else { return nil }
            if op == 0x18 && mod != 3 {
                let names = ["prefetchnta", "prefetcht0", "prefetcht1", "prefetcht2"]
                if (reg & 7) <= 3 {
                    return p.finish(names[reg & 7], [rm], reads: rm.readRegs, writes: [])
                }
            }
            if op == 0x1E && p.repPrefix == 0xF3 && mod == 3 {
                return p.finish("rdsspq", [rm], reads: [], writes: rm.reg.map { [$0] } ?? [])
            }
            return p.finish("nop", [rm], reads: rm.readRegs, writes: [])
        case 0x20, 0x21, 0x22, 0x23:
            guard let (reg, rm, mod) = p.modRM(rmKind: .gp(is64 ? 8 : 4)) else { return nil }
            if mod != 3 { return byteInsn() }
            let sysReg = (op == 0x20 || op == 0x22) ? "cr\(reg)" : "dr\(reg)"
            if op == 0x20 || op == 0x21 {
                return p.finish("mov", [rm, p.regOperand(sysReg)])
            }
            return p.finish("mov", [p.regOperand(sysReg), rm])
        case 0x30: return p.finish("wrmsr", reads: ["ecx", "eax", "edx"])
        case 0x31: return p.finish("rdtsc", writes: ["eax", "edx"])
        case 0x32: return p.finish("rdmsr", reads: ["ecx"], writes: ["eax", "edx"])
        case 0x33: return p.finish("rdpmc", reads: ["ecx"], writes: ["eax", "edx"])
        case 0x34: return p.finish("sysenter", kind: .trap)
        case 0x35: return p.finish("sysexit", kind: .ret)
        case 0x37: return p.finish("getsec")
        case 0x38: return decode0F38(p, byteInsn)
        case 0x3A: return decode0F3A(p, byteInsn)
        case 0xA0, 0xA8:
            let seg = op == 0xA0 ? "fs" : "gs"
            return p.finish("push", [p.regOperand(seg)], suffixSize: p.stackSize,
                            reads: [seg, is64 ? "rsp" : "esp"], writes: [is64 ? "rsp" : "esp"])
        case 0xA1, 0xA9:
            let seg = op == 0xA1 ? "fs" : "gs"
            return p.finish("pop", [p.regOperand(seg)], suffixSize: p.stackSize,
                            reads: [is64 ? "rsp" : "esp"], writes: [seg, is64 ? "rsp" : "esp"])
        case 0xA2: return p.finish("cpuid", reads: ["eax", "ecx"], writes: ["eax", "ebx", "ecx", "edx"])
        case 0xA3, 0xAB, 0xB3, 0xBB:
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(p.opSize)) else { return nil }
            let names: [UInt8: String] = [0xA3: "bt", 0xAB: "bts", 0xB3: "btr", 0xBB: "btc"]
            return p.finish(names[op]!, [rm, p.regOperand(p.regName(reg, p.opSize))], suffixSize: p.opSize)
        case 0xA4, 0xAC:
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(p.opSize)) else { return nil }
            guard let imm = p.readImm(1, signed: false) else { return nil }
            return p.finish(op == 0xA4 ? "shld" : "shrd",
                            [rm, p.regOperand(p.regName(reg, p.opSize)), p.immOperand(imm)],
                            suffixSize: p.opSize)
        case 0xA5, 0xAD:
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(p.opSize)) else { return nil }
            return p.finish(op == 0xA5 ? "shld" : "shrd",
                            [rm, p.regOperand(p.regName(reg, p.opSize)), p.regOperand("cl")],
                            suffixSize: p.opSize)
        case 0xAA: return p.finish("rsm", kind: .ret)
        case 0xAE: return decode0FAE(p, byteInsn)
        case 0xAF:
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(p.opSize)) else { return nil }
            return p.finish("imul", [p.regOperand(p.regName(reg, p.opSize)), rm], suffixSize: p.opSize)
        case 0xB0, 0xB1:
            let size = op == 0xB0 ? 1 : p.opSize
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(size)) else { return nil }
            return p.finish("cmpxchg", [rm, p.regOperand(p.regName(reg, size))], suffixSize: size)
        case 0xB2, 0xB4, 0xB5:
            guard let (reg, rm, mod) = p.modRM(rmKind: .memOnly(p.opSize + 2)) else { return nil }
            if mod == 3 { return byteInsn() }
            let names: [UInt8: String] = [0xB2: "lss", 0xB4: "lfs", 0xB5: "lgs"]
            return p.finish(names[op]!, [p.regOperand(p.regName(reg, p.opSize)), rm])
        case 0xB6, 0xB7, 0xBE, 0xBF:
            let srcSize = (op == 0xB6 || op == 0xBE) ? 1 : 2
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(srcSize)) else { return nil }
            let name = (op == 0xB6 || op == 0xB7) ? "movzx" : "movsx"
            let attName = name + [1: "b", 2: "w"][srcSize]! + [2: "w", 4: "l", 8: "q"][p.opSize]!
            return p.finish(name, [p.regOperand(p.regName(reg, p.opSize)), rm], attMnemonic: attName)
        case 0xB8:
            if p.repPrefix == 0xF3 {
                guard let (reg, rm, _) = p.modRM(rmKind: .gp(p.opSize)) else { return nil }
                return p.finish("popcnt", [p.regOperand(p.regName(reg, p.opSize)), rm], suffixSize: p.opSize)
            }
            return byteInsn()
        case 0xBA:
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(p.opSize)) else { return nil }
            guard let imm = p.readImm(1, signed: false) else { return nil }
            let names = [4: "bt", 5: "bts", 6: "btr", 7: "btc"]
            guard let name = names[reg & 7] else { return byteInsn() }
            return p.finish(name, [rm, p.immOperand(imm)], suffixSize: p.opSize)
        case 0xBC, 0xBD:
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(p.opSize)) else { return nil }
            var name = op == 0xBC ? "bsf" : "bsr"
            if p.repPrefix == 0xF3 { name = op == 0xBC ? "tzcnt" : "lzcnt" }
            return p.finish(name, [p.regOperand(p.regName(reg, p.opSize)), rm], suffixSize: p.opSize)
        case 0xC0, 0xC1:
            let size = op == 0xC0 ? 1 : p.opSize
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(size)) else { return nil }
            return p.finish("xadd", [rm, p.regOperand(p.regName(reg, size))], suffixSize: size)
        case 0xC3:
            guard let (reg, rm, mod) = p.modRM(rmKind: .memOnly(p.opSize)) else { return nil }
            if mod == 3 { return byteInsn() }
            return p.finish("movnti", [rm, p.regOperand(p.regName(reg, p.opSize))], suffixSize: p.opSize)
        case 0xC7:
            guard let (reg, rm, mod) = p.modRM(rmKind: .gp(p.opSize)) else { return nil }
            if mod == 3 {
                if (reg & 7) == 6 {
                    return p.finish(p.repPrefix == 0xF3 ? "rdseed" : "rdrand", [rm],
                                    reads: [], writes: rm.reg.map { [$0] } ?? [])
                }
                if (reg & 7) == 7 { return p.finish("rdpid", [rm], reads: [], writes: rm.reg.map { [$0] } ?? []) }
                if (reg & 7) == 1 { return p.finish("vmptrld", [rm]) }
                return byteInsn()
            }
            switch reg & 7 {
            case 1: return p.finish(p.rexW ? "cmpxchg16b" : "cmpxchg8b", [rm],
                                    reads: ["rax", "rdx", "rbx", "rcx"] + rm.readRegs,
                                    writes: ["rax", "rdx"])
            case 6: return p.finish("vmptrst", [rm], reads: rm.readRegs, writes: [])
            case 7: return p.finish("vmptrld", [rm], reads: rm.readRegs, writes: [])
            default: return byteInsn()
            }
        default:
            if let sse = decodeSSE(p, op) { return sse }
            return byteInsn()
        }
    }

    static func decode0FAE(_ p: X86Parser, _ byteInsn: () -> DecodedInstruction) -> DecodedInstruction? {
        guard let (reg, rm, mod) = p.modRM(rmKind: .memOnly(0)) else { return nil }
        if mod == 3 {
            switch reg & 7 {
            case 5:
                if p.repPrefix == 0xF3 { return p.finish("rdfsbase", [rm], writes: rm.reg.map { [$0] } ?? []) }
                return p.finish("lfence")
            case 6:
                if p.repPrefix == 0xF3 { return p.finish("rdgsbase", [rm], writes: rm.reg.map { [$0] } ?? []) }
                return p.finish("mfence")
            case 7:
                if p.repPrefix == 0xF3 { return p.finish("wrgsbase", [rm]) }
                return p.finish("sfence")
            case 4:
                if p.repPrefix == 0xF3 { return p.finish("wrfsbase", [rm]) }
                return byteInsn()
            default: return byteInsn()
            }
        }
        let names = ["fxsave", "fxrstor", "ldmxcsr", "stmxcsr", "xsave", "xrstor", "xsaveopt", "clflush"]
        var name = names[reg & 7]
        if (reg & 7) == 7 && p.opSizeOverride { name = "clflushopt" }
        if (reg & 7) == 6 && p.repPrefix == 0xF3 { name = "clwb" }
        if (reg & 7) == 7 && p.repPrefix == 0xF3 { name = "clzero" }
        if p.rexW && (reg & 7) == 0 { name = "fxsave64" }
        if p.rexW && (reg & 7) == 1 { name = "fxrstor64" }
        return p.finish(name, [rm], reads: rm.readRegs, writes: [])
    }

    /// SSE/MMX 两操作数指令（0F 10-7F、0F C2/C4/C5/C6、0F D0-FF）。
    static func decodeSSE(_ p: X86Parser, _ op: UInt8) -> DecodedInstruction? {
        let pk = prefixKey(p)
        // [opcode: [none, 66, F2, F3]]，空串表示该前缀组合无效/未收录
        let table: [UInt8: [String]] = [
            0x10: ["movups", "movupd", "movsd", "movss"],
            0x11: ["movups", "movupd", "movsd", "movss"],
            0x12: ["movlps", "movlpd", "movddup", "movsldup"],
            0x13: ["movlps", "movlpd", "", ""],
            0x14: ["unpcklps", "unpcklpd", "", ""],
            0x15: ["unpckhps", "unpckhpd", "", ""],
            0x16: ["movhps", "movhpd", "", "movshdup"],
            0x17: ["movhps", "movhpd", "", ""],
            0x28: ["movaps", "movapd", "", ""],
            0x29: ["movaps", "movapd", "", ""],
            0x2A: ["cvtpi2ps", "cvtpi2pd", "cvtsi2sd", "cvtsi2ss"],
            0x2B: ["movntps", "movntpd", "", "movntss"],
            0x2C: ["cvttps2pi", "cvttpd2pi", "cvttsd2si", "cvttss2si"],
            0x2D: ["cvtps2pi", "cvtpd2pi", "cvtsd2si", "cvtss2si"],
            0x2E: ["ucomiss", "ucomisd", "", ""],
            0x2F: ["comiss", "comisd", "", ""],
            0x50: ["movmskps", "movmskpd", "", ""],
            0x51: ["sqrtps", "sqrtpd", "sqrtsd", "sqrtss"],
            0x52: ["rsqrtps", "", "", "rsqrtss"],
            0x53: ["rcpps", "", "", "rcpss"],
            0x54: ["andps", "andpd", "", ""],
            0x55: ["andnps", "andnpd", "", ""],
            0x56: ["orps", "orpd", "", ""],
            0x57: ["xorps", "xorpd", "", ""],
            0x58: ["addps", "addpd", "addsd", "addss"],
            0x59: ["mulps", "mulpd", "mulsd", "mulss"],
            0x5A: ["cvtps2pd", "cvtpd2ps", "cvtsd2ss", "cvtss2sd"],
            0x5B: ["cvtdq2ps", "cvtps2dq", "", "cvttps2dq"],
            0x5C: ["subps", "subpd", "subsd", "subss"],
            0x5D: ["minps", "minpd", "minsd", "minss"],
            0x5E: ["divps", "divpd", "divsd", "divss"],
            0x5F: ["maxps", "maxpd", "maxsd", "maxss"],
            0x60: ["punpcklbw", "punpcklbw", "", ""],
            0x61: ["punpcklwd", "punpcklwd", "", ""],
            0x62: ["punpckldq", "punpckldq", "", ""],
            0x63: ["packsswb", "packsswb", "", ""],
            0x64: ["pcmpgtb", "pcmpgtb", "", ""],
            0x65: ["pcmpgtw", "pcmpgtw", "", ""],
            0x66: ["pcmpgtd", "pcmpgtd", "", ""],
            0x67: ["packuswb", "packuswb", "", ""],
            0x68: ["punpckhbw", "punpckhbw", "", ""],
            0x69: ["punpckhwd", "punpckhwd", "", ""],
            0x6A: ["punpckhdq", "punpckhdq", "", ""],
            0x6B: ["packssdw", "packssdw", "", ""],
            0x6C: ["", "punpcklqdq", "", ""],
            0x6D: ["", "punpckhqdq", "", ""],
            0x6E: ["movd", "movd", "", ""],
            0x6F: ["movq", "movdqa", "", "movdqu"],
            0x70: ["pshufw", "pshufd", "pshuflw", "pshufhw"],
            0x74: ["pcmpeqb", "pcmpeqb", "", ""],
            0x75: ["pcmpeqw", "pcmpeqw", "", ""],
            0x76: ["pcmpeqd", "pcmpeqd", "", ""],
            0x7C: ["", "haddpd", "", "haddps"],
            0x7D: ["", "hsubpd", "", "hsubps"],
            0x7E: ["movd", "movq", "", ""],
            0x7F: ["movq", "movdqa", "", "movdqu"],
            0xC2: ["cmpps", "cmppd", "cmpsd", "cmpss"],
            0xC4: ["pinsrw", "pinsrw", "", ""],
            0xC5: ["pextrw", "pextrw", "", ""],
            0xC6: ["shufps", "shufpd", "", ""],
            0xD0: ["", "addsubpd", "", "addsubps"],
            0xD1: ["psrlw", "psrlw", "", ""],
            0xD2: ["psrld", "psrld", "", ""],
            0xD3: ["psrlq", "psrlq", "", ""],
            0xD4: ["paddq", "paddq", "", ""],
            0xD5: ["pmullw", "pmullw", "", ""],
            0xD6: ["", "movq", "movdq2q", "movq2dq"],
            0xD7: ["pmovmskb", "pmovmskb", "", ""],
            0xD8: ["psubusb", "psubusb", "", ""],
            0xD9: ["psubusw", "psubusw", "", ""],
            0xDA: ["pminub", "pminub", "", ""],
            0xDB: ["pand", "pand", "", ""],
            0xDC: ["paddusb", "paddusb", "", ""],
            0xDD: ["paddusw", "paddusw", "", ""],
            0xDE: ["pmaxub", "pmaxub", "", ""],
            0xDF: ["pandn", "pandn", "", ""],
            0xE0: ["pavgb", "pavgb", "", ""],
            0xE1: ["psraw", "psraw", "", ""],
            0xE2: ["psrad", "psrad", "", ""],
            0xE3: ["pavgw", "pavgw", "", ""],
            0xE4: ["pmulhuw", "pmulhuw", "", ""],
            0xE5: ["pmulhw", "pmulhw", "", ""],
            0xE6: ["", "cvttpd2dq", "cvtpd2dq", "cvtdq2pd"],
            0xE7: ["movntq", "movntdq", "", ""],
            0xE8: ["psubsb", "psubsb", "", ""],
            0xE9: ["psubsw", "psubsw", "", ""],
            0xEA: ["pminsw", "pminsw", "", ""],
            0xEB: ["por", "por", "", ""],
            0xEC: ["paddsb", "paddsb", "", ""],
            0xED: ["paddsw", "paddsw", "", ""],
            0xEE: ["pmaxsw", "pmaxsw", "", ""],
            0xEF: ["pxor", "pxor", "", ""],
            0xF0: ["", "", "lddqu", ""],
            0xF1: ["psllw", "psllw", "", ""],
            0xF2: ["pslld", "pslld", "", ""],
            0xF3: ["psllq", "psllq", "", ""],
            0xF4: ["pmuludq", "pmuludq", "", ""],
            0xF5: ["pmaddwd", "pmaddwd", "", ""],
            0xF6: ["psadbw", "psadbw", "", ""],
            0xF7: ["maskmovq", "maskmovdqu", "", ""],
            0xF8: ["psubb", "psubb", "", ""],
            0xF9: ["psubw", "psubw", "", ""],
            0xFA: ["psubd", "psubd", "", ""],
            0xFB: ["psubq", "psubq", "", ""],
            0xFC: ["paddb", "paddb", "", ""],
            0xFD: ["paddw", "paddw", "", ""],
            0xFE: ["paddd", "paddd", "", ""],
        ]
        if op == 0x77 {
            return p.finish("emms")
        }
        if op == 0x71 || op == 0x72 || op == 0x73 { // 移位立即数组
            let kind: X86Parser.RMKind = pk == 1 ? .xmm : .mm
            guard let (reg, rm, mod) = p.modRM(rmKind: kind) else { return nil }
            guard let imm = p.readImm(1, signed: false) else { return nil }
            if mod != 3 { return nil }
            let names: [UInt8: [Int: String]] = [
                0x71: [2: "psrlw", 4: "psraw", 6: "psllw"],
                0x72: [2: "psrld", 4: "psrad", 6: "pslld"],
                0x73: [2: "psrlq", 3: "psrldq", 6: "psllq", 7: "pslldq"],
            ]
            guard let name = names[op]?[reg & 7] else { return nil }
            return p.finish(name, [rm, p.immOperand(imm)], reads: rm.reg.map { [$0] } ?? [],
                            writes: rm.reg.map { [$0] } ?? [])
        }
        guard let variants = table[op] else { return nil }
        let name = variants[pk]
        if name.isEmpty { return nil }
        let isMMX = pk == 0 && op >= 0x60 && op != 0x6E && op != 0x7E && !(op >= 0xC4 && op <= 0xC6)
        let scalarSize = name.hasSuffix("ss") ? 4 : (name.hasSuffix("sd") ? 8 : 16)
        // 目标/源寄存器类别
        let dstIsGP = [0x2C, 0x2D, 0x50, 0xC5, 0xD7].contains(op)
        let srcIsGP = [0x2A, 0x6E, 0xC4].contains(op)
        if op == 0x7E && pk == 0 { // movd rm32, mm
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(p.rexW ? 8 : 4)) else { return nil }
            return p.finish("movd", [rm, p.regOperand("mm\(reg & 7)")])
        }
        if op == 0x6E && pk == 0 { // movd mm, rm32
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(p.rexW ? 8 : 4)) else { return nil }
            return p.finish("movd", [p.regOperand("mm\(reg & 7)"), rm])
        }
        if op == 0x7E && pk == 1 { // movq rm64/xmm, xmm
            guard let (reg, rm, mod) = p.modRM(rmKind: .xmm, memSizeOverride: 8) else { return nil }
            if mod == 3 {
                return p.finish("movq", [rm, p.regOperand("xmm\(reg)")])
            }
            return p.finish("movq", [rm, p.regOperand("xmm\(reg)")])
        }
        if op == 0x6E && pk == 1 { // movd/movq xmm, rm
            let gpSize = p.rexW ? 8 : 4
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(gpSize)) else { return nil }
            return p.finish(p.rexW ? "movq" : "movd", [p.regOperand("xmm\(reg)"), rm])
        }
        if op == 0xD6 && pk == 1 { // movq rm64, xmm
            guard let (reg, rm, _) = p.modRM(rmKind: .xmm, memSizeOverride: 8) else { return nil }
            return p.finish("movq", [rm, p.regOperand("xmm\(reg)")])
        }
        let rmKind: X86Parser.RMKind = isMMX ? .mm : .xmm
        let memSize = isMMX ? 8 : scalarSize
        if srcIsGP {
            let gpSize = op == 0x2A ? (p.rexW ? 8 : 4) : (op == 0xC4 ? 2 : 4)
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(gpSize)) else { return nil }
            var ops = [p.regOperand("xmm\(reg)"), rm]
            if op == 0xC4 {
                guard let imm = p.readImm(1, signed: false) else { return nil }
                ops.append(p.immOperand(imm))
                return p.finish(name, ops, reads: ["xmm\(reg)"] + (rm.reg.map { [$0] } ?? []) + rm.readRegs,
                                writes: ["xmm\(reg)"])
            }
            return p.finish(name, ops)
        }
        guard let (reg, rm, _) = p.modRM(rmKind: rmKind, memSizeOverride: memSize) else { return nil }
        let regOp: X86Operand
        if dstIsGP {
            let gpSize = (op == 0x2C || op == 0x2D) ? (p.rexW ? 8 : 4) : 4
            regOp = p.regOperand(p.regName(reg, gpSize))
        } else if isMMX {
            regOp = p.regOperand("mm\(reg & 7)")
        } else {
            regOp = p.regOperand("xmm\(reg)")
        }
        let storeOps: Set<UInt8> = [0x11, 0x13, 0x17, 0x29, 0x2B, 0x7F, 0xE7]
        var ops = storeOps.contains(op) ? [rm, regOp] : [regOp, rm]
        if [0x70, 0xC2, 0xC5, 0xC6].contains(op) {
            guard let imm = p.readImm(1, signed: false) else { return nil }
            ops.append(p.immOperand(imm))
        }
        if storeOps.contains(op) {
            return p.finish(name, ops, reads: [regOp.reg ?? ""] + rm.readRegs, writes: [])
        }
        return p.finish(name, ops)
    }

    static func decode0F38(_ p: X86Parser, _ byteInsn: () -> DecodedInstruction) -> DecodedInstruction? {
        guard let op = p.next() else { return nil }
        let pk = prefixKey(p)
        if op == 0xF0 || op == 0xF1 {
            if p.repPrefix == 0xF2 { // crc32
                let srcSize = op == 0xF0 ? 1 : p.opSize
                guard let (reg, rm, _) = p.modRM(rmKind: .gp(srcSize)) else { return nil }
                return p.finish("crc32", [p.regOperand(p.regName(reg, p.opSize)), rm], suffixSize: p.opSize)
            }
            if pk == 0 { // movbe
                let size = op == 0xF0 ? p.opSize : p.opSize
                guard let (reg, rm, mod) = p.modRM(rmKind: .gp(size)) else { return nil }
                if mod == 3 { return byteInsn() }
                if op == 0xF0 {
                    return p.finish("movbe", [p.regOperand(p.regName(reg, size)), rm], suffixSize: size)
                }
                return p.finish("movbe", [rm, p.regOperand(p.regName(reg, size))], suffixSize: size)
            }
            return byteInsn()
        }
        let names: [UInt8: String] = [
            0x00: "pshufb", 0x01: "phaddw", 0x02: "phaddd", 0x03: "phaddsw",
            0x04: "pmaddubsw", 0x05: "phsubw", 0x06: "phsubd", 0x07: "phsubsw",
            0x08: "psignb", 0x09: "psignw", 0x0A: "psignd", 0x0B: "pmulhrsw",
            0x0C: "permilps", 0x0D: "permilpd", 0x0E: "testps", 0x0F: "testpd",
            0x13: "cvtph2ps", 0x14: "ptest", 0x15: "blendvb", 0x17: "ptest",
            0x1C: "pabsb", 0x1D: "pabsw", 0x1E: "pabsd",
            0x20: "pmovsxbw", 0x21: "pmovsxbd", 0x22: "pmovsxbq", 0x23: "pmovsxwd",
            0x24: "pmovsxwq", 0x25: "pmovsxdq", 0x28: "pmuldq", 0x29: "pcmpeqq",
            0x2A: "movntdqa", 0x2B: "packusdw", 0x30: "pmovzxbw", 0x31: "pmovzxbd",
            0x32: "pmovzxbq", 0x33: "pmovzxwd", 0x34: "pmovzxwq", 0x35: "pmovzxdq",
            0x37: "pcmpgtq", 0x38: "pminsb", 0x39: "pminsd", 0x3A: "pminuw",
            0x3B: "pminud", 0x3C: "pmaxsb", 0x3D: "pmaxsd", 0x3E: "pmaxuw",
            0x3F: "pmaxud", 0x40: "pmulld", 0x41: "phminposuw",
            0xDB: "aesimc", 0xDC: "aesenc", 0xDD: "aesenclast", 0xDE: "aesdec",
            0xDF: "aesdeclast", 0xF2: "andn", 0xF3: "bextr", 0xF5: "pdep",
            0xF6: "mulx", 0xF7: "bextr",
        ]
        guard let name = names[op] else { return byteInsn() }
        if ["andn", "bextr", "pdep", "mulx"].contains(name) {
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(p.opSize)) else { return nil }
            return p.finish(name, [p.regOperand(p.regName(reg, p.opSize)), rm], suffixSize: p.opSize)
        }
        guard let (reg, rm, _) = p.modRM(rmKind: .xmm) else { return nil }
        return p.finish(name, [p.regOperand("xmm\(reg)"), rm])
    }

    static func decode0F3A(_ p: X86Parser, _ byteInsn: () -> DecodedInstruction) -> DecodedInstruction? {
        guard let op = p.next() else { return nil }
        let names: [UInt8: String] = [
            0x08: "roundps", 0x09: "roundpd", 0x0A: "roundss", 0x0B: "roundsd",
            0x0C: "blendps", 0x0D: "blendpd", 0x0E: "pblendw", 0x0F: "palignr",
            0x14: "pextrb", 0x15: "pextrw", 0x16: "pextrd", 0x17: "extractps",
            0x18: "insertps", 0x20: "pinsrb", 0x21: "insertps", 0x22: "pinsrd",
            0x40: "dpps", 0x41: "dppd", 0x42: "mpsadbw", 0x44: "pclmulqdq",
            0x60: "pcmpestrm", 0x61: "pcmpestri", 0x62: "pcmpistrm", 0x63: "pcmpistri",
            0xDF: "aeskeygenassist",
        ]
        guard let name = names[op] else { return byteInsn() }
        if [0x14, 0x15, 0x16, 0x17].contains(op) { // pextr/extractps：rm, xmm, imm8
            let gpSize = op == 0x14 ? 1 : 4
            guard let (reg, rm, _) = p.modRM(rmKind: .gp(gpSize)) else { return nil }
            guard let imm = p.readImm(1, signed: false) else { return nil }
            return p.finish(name, [rm, p.regOperand("xmm\(reg)"), p.immOperand(imm)],
                            reads: ["xmm\(reg)"] + rm.readRegs, writes: rm.reg.map { [$0] } ?? [])
        }
        guard let (reg, rm, _) = p.modRM(rmKind: .xmm) else { return nil }
        guard let imm = p.readImm(1, signed: false) else { return nil }
        return p.finish(name, [p.regOperand("xmm\(reg)"), rm, p.immOperand(imm)])
    }

    /// VEX（C4 三字节 / C5 两字节）：常用 AVX 指令，长度按 ModRM 计算。
    static func decodeVEX(_ p: X86Parser, _ first: UInt8, _ byteInsn: () -> DecodedInstruction) -> DecodedInstruction? {
        var vvvv = 0, vecLen = 16, pp = 0, mmmmm = 1
        var rexR = false, rexX = false, rexB = false, rexW = false
        if first == 0xC5 {
            guard let b = p.next() else { return nil }
            rexR = (b & 0x80) == 0
            vvvv = Int((~b >> 3) & 15)
            vecLen = (b & 4) != 0 ? 32 : 16
            pp = Int(b & 3)
        } else {
            guard let b1 = p.next(), let b2 = p.next() else { return nil }
            rexR = (b1 & 0x80) == 0; rexX = (b1 & 0x40) == 0; rexB = (b1 & 0x20) == 0
            mmmmm = Int(b1 & 31)
            rexW = (b2 & 0x80) != 0
            vvvv = Int((~b2 >> 3) & 15)
            vecLen = (b2 & 4) != 0 ? 32 : 16
            pp = Int(b2 & 3)
        }
        guard let op = p.next() else { return nil }
        // 把 VEX 的 R/X/B/W 注入解析器以复用 ModRM
        p.hasREX = true
        p.rex = 0x40 | (rexW ? 8 : 0) | (rexR ? 4 : 0) | (rexX ? 2 : 0) | (rexB ? 1 : 0)
        p.opSizeOverride = pp == 1
        p.repPrefix = pp == 2 ? 0xF2 : (pp == 3 ? 0xF3 : 0)
        let vecKind: X86Parser.RMKind = vecLen == 32 ? .ymm : .xmm
        let vecPrefix = vecLen == 32 ? "ymm" : "xmm"
        if mmmmm == 2 || mmmmm == 3 {
            guard let (reg, rm, _) = p.modRM(rmKind: vecKind) else { return nil }
            var ops = [p.regOperand("\(vecPrefix)\(reg)"),
                       p.regOperand("\(vecPrefix)\(vvvv)"), rm]
            if mmmmm == 3 {
                guard let imm = p.readImm(1, signed: false) else { return nil }
                ops.append(p.immOperand(imm))
            }
            let vexNames: [Int: [UInt8: String]] = [
                2: [0x00: "vpshufb", 0x01: "vphaddw", 0x02: "vphaddd", 0x04: "vpmaddubsw",
                    0x0B: "vpmulhrsw", 0x13: "vcvtph2ps", 0x17: "vptest", 0x1C: "vpabsb",
                    0x1D: "vpabsw", 0x1E: "vpabsd", 0x28: "vpmuldq", 0x29: "vpcmpeqq",
                    0x2A: "vmovntdqa", 0x37: "vpcmpgtq", 0x40: "vpmulld",
                    0xDB: "vaesimc", 0xDC: "vaesenc", 0xDD: "vaesenclast",
                    0xDE: "vaesdec", 0xDF: "vaesdeclast"],
                3: [0x08: "vroundps", 0x09: "vroundpd", 0x0A: "vroundss", 0x0B: "vroundsd",
                    0x0C: "vblendps", 0x0D: "vblendpd", 0x0E: "vpblendw", 0x0F: "vpalignr",
                    0x18: "vbroadcastss", 0x19: "vbroadcastsd", 0x1A: "vbroadcastf128",
                    0x40: "vdpps", 0x41: "vdppd", 0x42: "vmpsadbw", 0x44: "vpclmulqdq",
                    0xDF: "vaeskeygenassist"],
            ]
            guard let vexName = vexNames[mmmmm]?[op] else { return byteInsn() }
            return p.finish(vexName, ops)
        }
        // 0F 图常用 AVX 名称（v 前缀）
        let baseNames: [UInt8: [String]] = [
            0x10: ["vmovups", "vmovupd", "vmovsd", "vmovss"],
            0x11: ["vmovups", "vmovupd", "vmovsd", "vmovss"],
            0x28: ["vmovaps", "vmovapd", "", ""],
            0x29: ["vmovaps", "vmovapd", "", ""],
            0x51: ["vsqrtps", "vsqrtpd", "vsqrtsd", "vsqrtss"],
            0x54: ["vandps", "vandpd", "", ""],
            0x55: ["vandnps", "vandnpd", "", ""],
            0x56: ["vorps", "vorpd", "", ""],
            0x57: ["vxorps", "vxorpd", "", ""],
            0x58: ["vaddps", "vaddpd", "vaddsd", "vaddss"],
            0x59: ["vmulps", "vmulpd", "vmulsd", "vmulss"],
            0x5C: ["vsubps", "vsubpd", "vsubsd", "vsubss"],
            0x5D: ["vminps", "vminpd", "vminsd", "vminss"],
            0x5E: ["vdivps", "vdivpd", "vdivsd", "vdivss"],
            0x5F: ["vmaxps", "vmaxpd", "vmaxsd", "vmaxss"],
            0x6F: ["", "vmovdqa", "", "vmovdqu"],
            0x7F: ["", "vmovdqa", "", "vmovdqu"],
            0xC2: ["vcmpps", "vcmppd", "vcmpsd", "vcmpss"],
            0xC6: ["vshufps", "vshufpd", "", ""],
            0xDB: ["", "vpand", "", ""],
            0xDF: ["", "vpandn", "", ""],
            0xEB: ["", "vpor", "", ""],
            0xEF: ["", "vpxor", "", ""],
            0xFC: ["", "vpaddb", "", ""],
            0xFD: ["", "vpaddw", "", ""],
            0xFE: ["", "vpaddd", "", ""],
            0xF8: ["", "vpsubb", "", ""],
            0xF9: ["", "vpsubw", "", ""],
            0xFA: ["", "vpsubd", "", ""],
        ]
        let name = baseNames[op]?[pp] ?? ""
        let isLoad = [0x10, 0x28, 0x6F].contains(op)
        let isStore = [0x11, 0x29, 0x7F].contains(op)
        let scalar = name.hasSuffix("ss") || name.hasSuffix("sd")
        guard let (reg, rm, _) = p.modRM(rmKind: vecKind, memSizeOverride: scalar ? (name.hasSuffix("ss") ? 4 : 8) : vecLen) else { return nil }
        let dst = p.regOperand("\(vecPrefix)\(reg)")
        let src1 = p.regOperand("\(vecPrefix)\(vvvv)")
        var ops: [X86Operand]
        if isStore {
            ops = [rm, dst]
        } else if isLoad || op == 0x51 {
            ops = [dst, rm]
        } else {
            ops = [dst, src1, rm]
        }
        if op == 0xC2 || op == 0xC6 {
            guard let imm = p.readImm(1, signed: false) else { return nil }
            ops.append(p.immOperand(imm))
        }
        if name.isEmpty { return byteInsn() }
        if isStore {
            return p.finish(name, ops, reads: [dst.reg ?? ""] + rm.readRegs, writes: [])
        }
        return p.finish(name, ops)
    }

    /// EVEX（62）：基础长度解析 + 常用 vmov/vadd/vxor 识别，其余未知编码返回 .byte。
    static func decodeEVEX(_ p: X86Parser, _ byteInsn: () -> DecodedInstruction) -> DecodedInstruction? {
        guard let b1 = p.next(), let b2 = p.next(), let b3 = p.next() else { return nil }
        let mm = Int(b1 & 3)
        let pp = Int(b2 & 3)
        let vvvv = Int((~b2 >> 3) & 15)
        let vecLen = [16, 32, 64, 64][Int((b3 >> 5) & 3)]
        guard let op = p.next() else { return nil }
        p.hasREX = true
        p.rex = 0x40 | ((b2 & 0x80) != 0 ? 8 : 0) | ((b1 & 0x80) == 0 ? 4 : 0)
            | ((b1 & 0x40) == 0 ? 2 : 0) | ((b1 & 0x20) == 0 ? 1 : 0)
        let vecKind: X86Parser.RMKind = vecLen == 64 ? .zmm : (vecLen == 32 ? .ymm : .xmm)
        let vecPrefix = vecLen == 64 ? "zmm" : (vecLen == 32 ? "ymm" : "xmm")
        guard let (reg, rm, _) = p.modRM(rmKind: vecKind, memSizeOverride: vecLen) else { return nil }
        var ops = [p.regOperand("\(vecPrefix)\(reg)"),
                   p.regOperand("\(vecPrefix)\(vvvv)"), rm]
        if mm == 3 || op == 0xC2 || op == 0xC6 || op == 0x70 {
            guard let imm = p.readImm(1, signed: false) else { return nil }
            ops.append(p.immOperand(imm))
        }
        let names: [UInt8: [String]] = [
            0x10: ["vmovups", "vmovupd", "vmovsd", "vmovss"],
            0x28: ["vmovaps", "vmovapd", "", ""],
            0x57: ["vxorps", "vxorpd", "", ""],
            0x58: ["vaddps", "vaddpd", "vaddsd", "vaddss"],
            0x6F: ["", "vmovdqa32", "", "vmovdqu32"],
        ]
        let name = (mm == 1 ? names[op]?[pp] : nil) ?? ""
        if name.isEmpty { return byteInsn() }
        if op == 0x10 || op == 0x28 || op == 0x6F {
            return p.finish(name, [ops[0], rm])
        }
        return p.finish(name, ops)
    }
}

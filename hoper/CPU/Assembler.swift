import Foundation

// 内置汇编器：常用助记符 -> 字节。支持符号名（symbols 字典）与 0x 地址。
// 不支持的指令/操作数形式返回 nil。

struct AsmInput {
    var mnemonic: String
    var operands: [String]
}

func asmParse(_ text: String) -> AsmInput? {
    var s = text
    if let idx = s.range(of: ";") { s = String(s[..<idx.lowerBound]) }
    if let idx = s.range(of: "//") { s = String(s[..<idx.lowerBound]) }
    s = s.trimmingCharacters(in: .whitespacesAndNewlines)
    if s.isEmpty { return nil }
    // 去掉行首标签 "label: instr"
    if let colon = s.firstIndex(of: ":") {
        let head = String(s[..<colon])
        if !head.contains(" ") && !head.contains("\t") && !head.contains("[") {
            s = String(s[s.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            if s.isEmpty { return nil }
        }
    }
    // 助记符与操作数分界：第一个空白
    var mnemonic = s
    var rest = ""
    if let idx = s.firstIndex(where: { $0 == " " || $0 == "\t" }) {
        mnemonic = String(s[..<idx])
        rest = String(s[idx...]).trimmingCharacters(in: .whitespaces)
    }
    mnemonic = mnemonic.lowercased()
    // rep/repe/repne/lock 前缀与下一词合并
    if ["rep", "repe", "repne", "lock"].contains(mnemonic) && !rest.isEmpty {
        let parts = rest.split(separator: " ", maxSplits: 1).map(String.init)
        mnemonic = mnemonic + " " + parts[0].lowercased()
        rest = parts.count > 1 ? parts[1] : ""
    }
    var operands: [String] = []
    if !rest.isEmpty {
        var depth = 0
        var current = ""
        for ch in rest {
            if ch == "[" || ch == "{" || ch == "(" { depth += 1 }
            if ch == "]" || ch == "}" || ch == ")" { depth -= 1 }
            if ch == "," && depth == 0 {
                operands.append(current.trimmingCharacters(in: .whitespaces))
                current = ""
            } else {
                current.append(ch)
            }
        }
        operands.append(current.trimmingCharacters(in: .whitespaces))
    }
    return AsmInput(mnemonic: mnemonic, operands: operands.filter { !$0.isEmpty })
}

/// 解析整数/符号。支持 #imm、$imm、0x、0b、负数、符号名。
func asmNumber(_ raw: String, _ symbols: [String: Address]) -> Int64? {
    var s = raw.trimmingCharacters(in: .whitespaces)
    if s.hasPrefix("#") || s.hasPrefix("$") { s = String(s.dropFirst()) }
    s = s.trimmingCharacters(in: .whitespaces)
    if let v = symbols[s] { return Int64(bitPattern: v) }
    if let v = symbols[s.lowercased()] { return Int64(bitPattern: v) }
    var sign: Int64 = 1
    if s.hasPrefix("-") { sign = -1; s = String(s.dropFirst()) }
    else if s.hasPrefix("+") { s = String(s.dropFirst()) }
    let lower = s.lowercased()
    if lower.hasPrefix("0x") {
        guard let v = UInt64(lower.dropFirst(2), radix: 16) else { return nil }
        return sign == 1 ? Int64(bitPattern: v) : Int64(bitPattern: 0 &- v)
    }
    if lower.hasPrefix("0b") {
        guard let v = UInt64(lower.dropFirst(2), radix: 2) else { return nil }
        return sign * Int64(v)
    }
    if let v = Int64(s) { return sign * v }
    if let v = UInt64(s) { return sign == 1 ? Int64(bitPattern: v) : Int64(bitPattern: 0 &- v) }
    return nil
}
func asmAddress(_ raw: String, _ symbols: [String: Address]) -> Address? {
    var s = raw.trimmingCharacters(in: .whitespaces)
    if s.hasPrefix("#") { s = String(s.dropFirst()) }
    if let v = symbols[s] { return v }
    if let v = symbols[s.lowercased()] { return v }
    guard let n = asmNumber(s, symbols) else { return nil }
    return Address(bitPattern: n)
}
func asmLE32(_ w: UInt32) -> [UInt8] {
    [UInt8(w & 0xFF), UInt8((w >> 8) & 0xFF), UInt8((w >> 16) & 0xFF), UInt8((w >> 24) & 0xFF)]
}
func asmBE32(_ w: UInt32) -> [UInt8] {
    [UInt8((w >> 24) & 0xFF), UInt8((w >> 16) & 0xFF), UInt8((w >> 8) & 0xFF), UInt8(w & 0xFF)]
}
func asmLE16(_ w: UInt16) -> [UInt8] { [UInt8(w & 0xFF), UInt8(w >> 8)] }
func asmCondValue(_ name: String) -> Int? {
    let map = ["eq": 0, "ne": 1, "cs": 2, "hs": 2, "cc": 3, "lo": 3, "mi": 4, "pl": 5,
               "vs": 6, "vc": 7, "hi": 8, "ls": 9, "ge": 10, "lt": 11, "gt": 12, "le": 13,
               "al": 14, "nv": 15]
    return map[name]
}

struct AsmMem {
    var base: String? = nil
    var index: String? = nil
    var shiftKind: String? = nil   // lsl/lsr/asr/ror/uxtw/sxtw...
    var shiftAmount: Int = 0
    var offset: Int64 = 0
    var hasOffset: Bool = false
    var writeback: Bool = false
    var postIndex: Bool = false
}

/// 解析 [base, #off] / [base, index, shift #n] / [base], #off / [base, #off]!
func asmParseMem(_ operands: [String], at index: Int, _ symbols: [String: Address]) -> (AsmMem, Int)? {
    guard index < operands.count else { return nil }
    var s = operands[index].trimmingCharacters(in: .whitespaces)
    var mem = AsmMem()
    var consumed = 1
    // 后索引：[base] 后跟独立操作数 #off（由调用方把剩余操作数传入时处理）
    guard s.hasPrefix("[") else { return nil }
    if s.hasSuffix("!") {
        mem.writeback = true
        s = String(s.dropLast())
    }
    guard s.hasSuffix("]") else { return nil }
    let inner = String(s.dropFirst().dropLast())
    let parts = inner.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
    guard !parts.isEmpty else { return nil }
    mem.base = parts[0].lowercased()
    for part in parts.dropFirst() {
        let low = part.lowercased()
        if low.hasPrefix("lsl") || low.hasPrefix("lsr") || low.hasPrefix("asr") || low.hasPrefix("ror") ||
           low.hasPrefix("uxt") || low.hasPrefix("sxt") {
            let toks = low.split(separator: " ").map(String.init)
            mem.shiftKind = toks[0]
            if toks.count > 1 { mem.shiftAmount = Int(asmNumber(toks[1], symbols) ?? 0) }
        } else if let n = asmNumber(part, symbols), part.hasPrefix("#") || part.first?.isNumber == true || part.hasPrefix("-") {
            mem.offset = n
            mem.hasOffset = true
        } else {
            mem.index = low
        }
    }
    // 后索引偏移在下一操作数
    if index + 1 < operands.count {
        let nextOp = operands[index + 1].trimmingCharacters(in: .whitespaces)
        if nextOp.hasPrefix("#"), let n = asmNumber(nextOp, symbols) {
            mem.offset = n
            mem.hasOffset = true
            mem.postIndex = true
            consumed = 2
        }
    }
    return (mem, consumed)
}

enum AssemblerBackend {
    static func assemble(_ text: String, at address: Address, arch: Architecture,
                         thumb: Bool, symbols: [String: Address]) -> [UInt8]? {
        guard let input = asmParse(text) else { return nil }
        switch arch {
        case .aarch64: return assembleARM64(input, address, symbols)
        case .x86_64: return assembleX86(input, address, true, symbols)
        case .i386: return assembleX86(input, address, false, symbols)
        case .arm: return thumb ? assembleThumb(input, address, symbols)
                                 : assembleARM(input, address, symbols)
        case .armThumb: return assembleThumb(input, address, symbols)
        case .powerPC: return assemblePPC(input, address, symbols)
        case .unknown: return nil
        }
    }
}

// MARK: - AArch64 汇编
extension AssemblerBackend {
    /// 返回 (编号, 是否64位, 是否sp)
    static func arm64Reg(_ raw: String) -> (Int, Bool, Bool)? {
        let s = raw.trimmingCharacters(in: .whitespaces).lowercased()
        if s == "sp" { return (31, true, true) }
        if s == "wsp" { return (31, false, true) }
        if s == "xzr" { return (31, true, false) }
        if s == "wzr" { return (31, false, false) }
        if s == "lr" { return (30, true, false) }
        if s == "fp" { return (29, true, false) }
        guard s.count >= 2, let n = Int(s.dropFirst()), n >= 0, n <= 30 else { return nil }
        if s.hasPrefix("x") { return (n, true, false) }
        if s.hasPrefix("w") { return (n, false, false) }
        return nil
    }
    static func arm64FPReg(_ raw: String) -> (Int, String)? {
        let s = raw.trimmingCharacters(in: .whitespaces).lowercased()
        guard s.count >= 2, let kind = s.first, "sdqbh".contains(kind),
              let n = Int(s.dropFirst()), n >= 0, n <= 31 else { return nil }
        return (n, String(kind))
    }
    static func arm64BitMaskImm(_ value: UInt64, sf: Bool) -> (Int, Int, Int)? {
        for n in 0...1 {
            for immr in 0..<64 {
                for imms in 0..<64 {
                    if let v = AArch64Backend.bitMask(sf: sf, n: n, immr: immr, imms: imms), v == value {
                        return (n, immr, imms)
                    }
                }
            }
        }
        return nil
    }

    static func assembleARM64(_ input: AsmInput, _ addr: Address, _ symbols: [String: Address]) -> [UInt8]? {
        let mn = input.mnemonic
        let ops = input.operands
        func word(_ w: UInt32) -> [UInt8] { asmLE32(w) }
        // b.cond / bc.cond
        if mn.hasPrefix("b.") || mn.hasPrefix("bc.") {
            let isBC = mn.hasPrefix("bc.")
            let condName = String(mn.dropFirst(isBC ? 3 : 2))
            guard let cond = asmCondValue(condName), ops.count == 1,
                  let target = asmAddress(ops[0], symbols) else { return nil }
            let off = Int64(bitPattern: target &- addr)
            guard off % 4 == 0, off >= -(1 << 20), off < (1 << 20) else { return nil }
            let imm19 = UInt32(bitPattern: Int32(off / 4)) & 0x7FFFF
            return word(0x5400_0000 | (imm19 << 5) | (isBC ? 0x10 : 0) | UInt32(cond))
        }
        switch mn {
        case "nop": return word(0xD503_201F)
        case "yield": return word(0xD503_203F)
        case "wfe": return word(0xD503_205F)
        case "wfi": return word(0xD503_207F)
        case "sev": return word(0xD503_209F)
        case "sevl": return word(0xD503_20BF)
        case "paciasp": return word(0xD503_233F)
        case "pacibsp": return word(0xD503_237F)
        case "autiasp": return word(0xD503_23BF)
        case "autibsp": return word(0xD503_23FF)
        case "xpaclri": return word(0xD503_20FF)
        case "clrex": return word(0xD503_305F)
        case "eret": return word(0xD69F_03E0)
        case "retaa": return word(0xD65F_0AFF)
        case "retab": return word(0xD65F_0BFF)
        case "hint":
            guard ops.count == 1, let n = asmNumber(ops[0], symbols), n >= 0, n < 128 else { return nil }
            return word(0xD503_201F | (UInt32(n) << 5))
        case "dsb", "dmb", "isb":
            let opts = ["oshld": 4, "oshst": 5, "osh": 6, "nshld": 8, "nshst": 9, "nsh": 10,
                        "ishld": 12, "ishst": 13, "ish": 14, "ld": 13, "st": 14, "sy": 15]
            var opt = 15
            if ops.count == 1 {
                if let v = opts[ops[0].lowercased()] { opt = v }
                else if let n = asmNumber(ops[0], symbols) { opt = Int(n) }
                else { return nil }
            }
            let base: UInt32 = mn == "dmb" ? 0xD503_309F : (mn == "dsb" ? 0xD503_30BF : 0xD503_30DF)
            return word(base | (UInt32(opt & 15) << 8))
        case "svc", "hvc", "smc", "brk", "hlt":
            guard ops.count == 1, let n = asmNumber(ops[0], symbols), n >= 0, n <= 0xFFFF else { return nil }
            let table: [String: UInt32] = ["svc": 0xD400_0001, "hvc": 0xD400_0002, "smc": 0xD400_0003,
                                           "brk": 0xD420_0000, "hlt": 0xD440_0000]
            return word(table[mn]! | (UInt32(n) << 5))
        case "ret", "br", "blr", "braaz", "blraaz":
            var rn = 30
            if ops.count == 1 {
                guard let r = arm64Reg(ops[0]) else { return nil }
                rn = r.0
            } else if mn != "ret" { return nil }
            let bases: [String: UInt32] = ["ret": 0xD65F_0000, "br": 0xD61F_0000, "blr": 0xD63F_0000,
                                           "braaz": 0xD61F_081F, "blraaz": 0xD63F_081F]
            return word(bases[mn]! | (UInt32(rn) << 5))
        case "b", "bl":
            guard ops.count == 1, let target = asmAddress(ops[0], symbols) else { return nil }
            let off = Int64(bitPattern: target &- addr)
            guard off % 4 == 0, off >= -(1 << 27), off < (1 << 27) else { return nil }
            let imm26 = UInt32(bitPattern: Int32(off / 4)) & 0x03FF_FFFF
            return word((mn == "bl" ? 0x9400_0000 : 0x1400_0000) | imm26)
        case "cbz", "cbnz":
            guard ops.count == 2, let r = arm64Reg(ops[0]),
                  let target = asmAddress(ops[1], symbols) else { return nil }
            let off = Int64(bitPattern: target &- addr)
            guard off % 4 == 0, off >= -(1 << 20), off < (1 << 20) else { return nil }
            let imm19 = UInt32(bitPattern: Int32(off / 4)) & 0x7FFFF
            let base: UInt32 = (r.1 ? 0xB400_0000 : 0x3400_0000) | (mn == "cbnz" ? 0x0100_0000 : 0)
            return word(base | (imm19 << 5) | UInt32(r.0))
        case "tbz", "tbnz":
            guard ops.count == 3, let r = arm64Reg(ops[0]),
                  let bit = asmNumber(ops[1], symbols), bit >= 0, bit < 64,
                  let target = asmAddress(ops[2], symbols) else { return nil }
            let off = Int64(bitPattern: target &- addr)
            guard off % 4 == 0, off >= -(1 << 15), off < (1 << 15) else { return nil }
            let imm14 = UInt32(bitPattern: Int32(off / 4)) & 0x3FFF
            let base: UInt32 = (bit >= 32 ? 0xB600_0000 : 0x3600_0000) | (mn == "tbnz" ? 0x0100_0000 : 0)
            return word(base | (UInt32(bit & 31) << 19) | (imm14 << 5) | UInt32(r.0))
        case "adr", "adrp":
            guard ops.count == 2, let r = arm64Reg(ops[0]) else { return nil }
            let imm: Int64
            if ops[1].trimmingCharacters(in: .whitespaces).hasPrefix("#") {
                guard let n = asmNumber(ops[1], symbols) else { return nil }
                imm = mn == "adrp" ? n / 4096 : n
                if mn == "adrp" && n % 4096 != 0 && (n >= 4096 || n <= -4096) { return nil }
            } else {
                guard let target = asmAddress(ops[1], symbols) else { return nil }
                if mn == "adrp" {
                    imm = (Int64(bitPattern: (target & ~UInt64(0xFFF)) &- (addr & ~UInt64(0xFFF)))) / 4096
                } else {
                    imm = Int64(bitPattern: target &- addr)
                }
            }
            guard imm >= -(1 << 20), imm < (1 << 20) else { return nil }
            let imm21 = UInt32(bitPattern: Int32(imm)) & 0x1F_FFFF
            let base: UInt32 = mn == "adrp" ? 0x9000_0000 : 0x1000_0000
            return word(base | ((imm21 & 3) << 29) | ((imm21 >> 2) << 5) | UInt32(r.0))
        default:
            break
        }
        // PAC 数据处理
        if ["pacia", "pacib", "autia", "autib"].contains(mn) {
            guard ops.count == 2, let rd = arm64Reg(ops[0]), let rn = arm64Reg(ops[1]) else { return nil }
            let bases: [String: UInt32] = ["pacia": 0xDAC1_0000, "pacib": 0xDAC1_0400,
                                           "autia": 0xDAC1_0800, "autib": 0xDAC1_0C00]
            return word(bases[mn]! | (UInt32(rn.0) << 5) | UInt32(rd.0))
        }
        if mn == "xpaci" || mn == "xpacd" {
            guard ops.count == 1, let rd = arm64Reg(ops[0]) else { return nil }
            return word((mn == "xpaci" ? 0xDAC1_43E0 : 0xDAC1_47E0) | UInt32(rd.0))
        }
        // MSR/MRS
        if mn == "mrs" || mn == "msr" {
            guard ops.count == 2 else { return nil }
            let fields: [String: UInt32] = [
                "nzcv": 0x5A10, "daif": 0x5A11, "currentel": 0x4212, "sp_el0": 0x4208,
                "ctr_el0": 0x5800, "dczid_el0": 0x5807, "fpcr": 0x5A20, "fpsr": 0x5A21,
                "tpidr_el0": 0x5E82, "tpidrro_el0": 0x5E83, "cntvct_el0": 0x5F02,
                "cntfrq_el0": 0x5F00, "midr_el1": 0x4000, "mpidr_el1": 0x4005, "sctlr_el1": 0x4080,
            ]
            if mn == "mrs" {
                guard let rd = arm64Reg(ops[0]), let field = fields[ops[1].lowercased()] else { return nil }
                return word(0xD530_0000 | (field << 5) | UInt32(rd.0))
            }
            let sysName = ops[0].lowercased()
            if sysName == "daifset" || sysName == "daifclr" {
                guard let n = asmNumber(ops[1], symbols), n >= 0, n < 16 else { return nil }
                let field: UInt32 = sysName == "daifset" ? 0x5A01 : 0x5A00
                return word(0xD500_0000 | (field << 5) | (UInt32(n) << 8) | 0x1F)
            }
            guard let field = fields[sysName], let rs = arm64Reg(ops[1]) else { return nil }
            return word(0xD510_0000 | (field << 5) | UInt32(rs.0))
        }
        // MOV 立即数（可展开为 movz/movk 序列）
        if mn == "mov" && ops.count == 2, let rd = arm64Reg(ops[0]),
           (ops[1].trimmingCharacters(in: .whitespaces).hasPrefix("#") ||
            (asmNumber(ops[1], symbols) != nil && arm64Reg(ops[1]) == nil)) {
            guard let n = asmNumber(ops[1], symbols) else { return nil }
            let value = UInt64(bitPattern: n)
            let chunks = rd.1 ? 4 : 2
            let mask: UInt64 = rd.1 ? UInt64.max : 0xFFFF_FFFF
            let v = value & mask
            // 单条 movz / movn
            if v <= 0xFFFF {
                return word((rd.1 ? 0xD280_0000 : 0x5280_0000) | (UInt32(v) << 5) | UInt32(rd.0))
            }
            if (~v & mask) <= 0xFFFF {
                return word((rd.1 ? 0x9280_0000 : 0x1280_0000) | (UInt32(~v & 0xFFFF) << 5) | UInt32(rd.0))
            }
            if let (nBit, immr, imms) = arm64BitMaskImm(v, sf: rd.1) {
                // orr rd, xzr, #mask
                let base: UInt32 = rd.1 ? 0xB200_0000 : 0x3200_0000
                return word(base | (UInt32(nBit) << 22) | (UInt32(immr) << 16) |
                            (UInt32(imms) << 10) | (31 << 5) | UInt32(rd.0))
            }
            var out: [UInt8] = []
            var first = true
            for i in 0..<chunks {
                let chunk = UInt32((v >> UInt64(i * 16)) & 0xFFFF)
                if chunk == 0 && !first { continue }
                if first {
                    out += word((rd.1 ? 0xD280_0000 : 0x5280_0000) |
                                (UInt32(i) << 21) | (chunk << 5) | UInt32(rd.0))
                    first = false
                } else {
                    out += word((rd.1 ? 0xF280_0000 : 0x7280_0000) |
                                (UInt32(i) << 21) | (chunk << 5) | UInt32(rd.0))
                }
            }
            return out
        }
        if ["movz", "movn", "movk"].contains(mn) {
            guard ops.count >= 2, let rd = arm64Reg(ops[0]),
                  let n = asmNumber(ops[1], symbols), n >= 0, n <= 0xFFFF else { return nil }
            var shift = 0
            if ops.count == 3 {
                let parts = ops[2].lowercased().split(separator: " ").map(String.init)
                guard parts.count == 2, parts[0] == "lsl", let s = asmNumber(parts[1], symbols),
                      s % 16 == 0, s >= 0, s < (rd.1 ? 64 : 32) else { return nil }
                shift = Int(s) / 16
            } else if ops.count != 2 { return nil }
            let bases: [String: UInt32] = ["movn": rd.1 ? 0x9280_0000 : 0x1280_0000,
                                           "movz": rd.1 ? 0xD280_0000 : 0x5280_0000,
                                           "movk": rd.1 ? 0xF280_0000 : 0x7280_0000]
            return word(bases[mn]! | (UInt32(shift) << 21) | (UInt32(n) << 5) | UInt32(rd.0))
        }
        // 加载/存储
        if let encoded = assembleARM64LoadStore(mn, ops, addr, symbols) { return encoded }
        if ["ldr", "str", "ldrb", "strb", "ldrh", "strh", "ldrsw", "ldrsb", "ldrsh",
            "ldur", "stur", "ldurb", "sturb", "ldurh", "sturh", "ldp", "stp", "ldnp", "stnp"].contains(mn) {
            return nil
        }
        // FP 标量
        if let encoded = assembleARM64FP(mn, ops, symbols) { return encoded }
        // 数据处理
        return assembleARM64DataProc(mn, ops, symbols)
    }

    static func assembleARM64LoadStore(_ mn: String, _ ops: [String], _ addr: Address,
                                       _ symbols: [String: Address]) -> [UInt8]? {
        func word(_ w: UInt32) -> [UInt8] { asmLE32(w) }
        let pairNames = ["ldp", "stp", "ldnp", "stnp"]
        if pairNames.contains(mn) {
            guard ops.count >= 3 else { return nil }
            let isLoad = mn.hasPrefix("ld")
            // 寄存器可以是 GP 或 FP
            var regKind = ""
            var rt = 0, rt2 = 0
            var scale = 3
            var opc: UInt32 = 2
            var isFP = false
            if let a = arm64Reg(ops[0]), let b = arm64Reg(ops[1]) {
                rt = a.0; rt2 = b.0
                if a.1 { scale = 3; opc = 2 } else { scale = 2; opc = 0 }
            } else if let a = arm64FPReg(ops[0]), let b = arm64FPReg(ops[1]), a.1 == b.1 {
                rt = a.0; rt2 = b.0; isFP = true; regKind = a.1
                switch regKind {
                case "s": scale = 2; opc = 0
                case "d": scale = 3; opc = 1
                case "q": scale = 4; opc = 2
                default: return nil
                }
            } else { return nil }
            guard let (mem, _) = asmParseMem(ops, at: 2, symbols),
                  let base = mem.base, let rn = arm64Reg(base), mem.index == nil else { return nil }
            let imm = mem.offset
            guard imm % Int64(1 << scale) == 0 else { return nil }
            let imm7 = imm >> Int64(scale)
            guard imm7 >= -64, imm7 < 64 else { return nil }
            let mode: UInt32
            if mn == "ldnp" || mn == "stnp" { mode = 0 }
            else if mem.postIndex { mode = 1 }
            else if mem.writeback { mode = 3 }
            else { mode = 2 }
            let w = (opc << 30) | 0x2800_0000 | (isFP ? 0x0400_0000 : 0) | (mode << 23) |
                (isLoad ? 0x0040_0000 : 0) | ((UInt32(bitPattern: Int32(imm7)) & 0x7F) << 15) |
                (UInt32(rt2) << 10) | (UInt32(rn.0) << 5) | UInt32(rt)
            return word(w)
        }
        let singleNames = ["ldr", "str", "ldrb", "strb", "ldrh", "strh", "ldrsw", "ldrsb", "ldrsh",
                           "ldur", "stur", "ldurb", "sturb", "ldurh", "sturh", "ldursw", "ldursb", "ldursh",
                           "prfm"]
        guard singleNames.contains(mn), ops.count >= 2 else { return nil }
        let isLoad = mn.hasPrefix("ld") || mn == "prfm"
        let unscaled = mn.contains("ur")
        // 目标寄存器与 size/opc
        var rt = 0
        var size: UInt32 = 3
        var opc: UInt32 = isLoad ? 1 : 0
        var isFP = false
        if mn == "prfm" {
            guard let n = asmNumber(ops[0], symbols), n >= 0, n < 32 else { return nil }
            rt = Int(n); size = 3; opc = 2
        } else if let fp = arm64FPReg(ops[0]), mn == "ldr" || mn == "str" {
            rt = fp.0; isFP = true
            switch fp.1 {
            case "s": size = 0; opc = isLoad ? 1 : 0
            case "d": size = 1; opc = isLoad ? 1 : 0
            case "q": size = 0; opc = isLoad ? 3 : 2
            case "h": size = 3; opc = isLoad ? 1 : 0
            default: return nil
            }
        } else if let r = arm64Reg(ops[0]) {
            rt = r.0
            switch mn {
            case "ldrb", "strb", "ldurb", "sturb": size = 0; opc = isLoad ? 1 : 0
            case "ldrh", "strh", "ldurh", "sturh": size = 1; opc = isLoad ? 1 : 0
            case "ldr", "str", "ldur", "stur":
                size = r.1 ? 3 : 2; opc = isLoad ? 1 : 0
            case "ldrsw", "ldursw": size = 2; opc = 2
            case "ldrsb", "ldursb": size = 0; opc = r.1 ? 2 : 3
            case "ldrsh", "ldursh": size = 1; opc = r.1 ? 2 : 3
            default: return nil
            }
        } else { return nil }
        let scale = isFP && opc >= 2 ? 4 : Int(size)
        // Literal 形式：ldr rt, target（无方括号）
        if !ops[1].trimmingCharacters(in: .whitespaces).hasPrefix("[") {
            guard isLoad || mn == "prfm", !isFP || true,
                  let target = asmAddress(ops[1], symbols) else { return nil }
            let off = Int64(bitPattern: target &- addr)
            guard off % 4 == 0, off >= -(1 << 20), off < (1 << 20) else { return nil }
            let imm19 = UInt32(bitPattern: Int32(off / 4)) & 0x7FFFF
            let litOpc: UInt32
            if isFP {
                // s=0,d=1,q=2（由 size/opc 推导近似）
                litOpc = opc >= 2 ? 2 : size
                return word(0x1C00_0000 | (litOpc << 30) | (imm19 << 5) | UInt32(rt))
            }
            switch mn {
            case "ldr": litOpc = size == 3 ? 1 : 0
            case "ldrsw": litOpc = 2
            case "prfm": litOpc = 3
            default: return nil
            }
            return word(0x1800_0000 | (litOpc << 30) | (imm19 << 5) | UInt32(rt))
        }
        guard let (mem, _) = asmParseMem(ops, at: 1, symbols),
              let base = mem.base, let rn = arm64Reg(base) else { return nil }
        let head = (size << 30) | 0x3800_0000 | (isFP ? 0x0400_0000 : 0) | (opc << 22)
        if let indexName = mem.index {
            guard let rm = arm64Reg(indexName), !mem.postIndex, !mem.writeback else { return nil }
            var option: UInt32 = rm.1 ? 3 : 2
            var shiftAmt = 0
            if let kind = mem.shiftKind {
                let options = ["uxtb": 0, "uxth": 1, "uxtw": 2, "uxtx": 3, "lsl": 3,
                               "sxtb": 4, "sxth": 5, "sxtw": 6, "sxtx": 7]
                guard let o = options[kind] else { return nil }
                option = UInt32(o)
                shiftAmt = mem.shiftAmount
                guard shiftAmt == 0 || shiftAmt == scale else { return nil }
            }
            let sBit: UInt32 = shiftAmt == 0 ? 0 : 0x1000
            return word(head | 0x0020_0000 | (UInt32(rm.0) << 16) | (option << 13) | sBit |
                        0x0800 | (UInt32(rn.0) << 5) | UInt32(rt))
        }
        let imm = mem.offset
        if !unscaled && !mem.postIndex && !mem.writeback && imm >= 0 &&
           imm % Int64(1 << scale) == 0 && (imm >> Int64(scale)) <= 0xFFF {
            return word(head | 0x0100_0000 | (UInt32(imm >> Int64(scale)) << 10) |
                        (UInt32(rn.0) << 5) | UInt32(rt))
        }
        // 非缩放 / 前后索引 imm9
        guard imm >= -256, imm < 256 else { return nil }
        let mode: UInt32 = mem.postIndex ? 1 : (mem.writeback ? 3 : 0)
        return word(head | ((UInt32(bitPattern: Int32(imm)) & 0x1FF) << 12) | (mode << 10) |
                    (UInt32(rn.0) << 5) | UInt32(rt))
    }

    static func assembleARM64FP(_ mn: String, _ ops: [String], _ symbols: [String: Address]) -> [UInt8]? {
        func word(_ w: UInt32) -> [UInt8] { asmLE32(w) }
        let twoSrc = ["fadd": 2, "fsub": 3, "fmul": 0, "fdiv": 1, "fmax": 4, "fmin": 5, "fnmul": 8]
        if let opcode = twoSrc[mn] {
            guard ops.count == 3, let rd = arm64FPReg(ops[0]), let rn = arm64FPReg(ops[1]),
                  let rm = arm64FPReg(ops[2]), rd.1 == rn.1, rn.1 == rm.1 else { return nil }
            let type: UInt32 = rd.1 == "s" ? 0 : (rd.1 == "d" ? 1 : 3)
            return word(0x1E20_0800 | (type << 22) | (UInt32(rm.0) << 16) |
                        (UInt32(opcode) << 12) | (UInt32(rn.0) << 5) | UInt32(rd.0))
        }
        if mn == "fmov" {
            guard ops.count == 2 else { return nil }
            if let rd = arm64FPReg(ops[0]), let rn = arm64FPReg(ops[1]), rd.1 == rn.1 {
                let type: UInt32 = rd.1 == "s" ? 0 : (rd.1 == "d" ? 1 : 3)
                return word(0x1E20_4000 | (type << 22) | (UInt32(rn.0) << 5) | UInt32(rd.0))
            }
            // GPR <-> FP
            if let rd = arm64Reg(ops[0]), let rn = arm64FPReg(ops[1]) {
                if rn.1 == "s" && !rd.1 { return word(0x1E66_0000 | (UInt32(rn.0) << 5) | UInt32(rd.0)) }
                if rn.1 == "d" && rd.1 { return word(0x9E66_0000 | (UInt32(rn.0) << 5) | UInt32(rd.0)) }
                return nil
            }
            if let rd = arm64FPReg(ops[0]), let rn = arm64Reg(ops[1]) {
                if rd.1 == "s" && !rn.1 { return word(0x1E67_0000 | (UInt32(rn.0) << 5) | UInt32(rd.0)) }
                if rd.1 == "d" && rn.1 { return word(0x9E67_0000 | (UInt32(rn.0) << 5) | UInt32(rd.0)) }
                return nil
            }
            return nil
        }
        if mn == "fcmp" || mn == "fcmpe" {
            guard ops.count == 2, let rn = arm64FPReg(ops[0]) else { return nil }
            let type: UInt32 = rn.1 == "s" ? 0 : (rn.1 == "d" ? 1 : 3)
            var rm = 0
            var op2: UInt32 = 0
            if ops[1].contains("0.0") || ops[1].trimmingCharacters(in: .whitespaces) == "#0" {
                op2 = 0x08
            } else {
                guard let r = arm64FPReg(ops[1]) else { return nil }
                rm = r.0
            }
            return word(0x1E20_2000 | (type << 22) | (UInt32(rm) << 16) |
                        (UInt32(rn.0) << 5) | op2 | (mn == "fcmpe" ? 0x10 : 0))
        }
        if ["fabs", "fneg", "fsqrt"].contains(mn) {
            guard ops.count == 2, let rd = arm64FPReg(ops[0]), let rn = arm64FPReg(ops[1]) else { return nil }
            let type: UInt32 = rd.1 == "s" ? 0 : (rd.1 == "d" ? 1 : 3)
            let bases: [String: UInt32] = ["fabs": 0x1E21_4000, "fneg": 0x1E21_C000, "fsqrt": 0x1E21_E000]
            return word(bases[mn]! | (type << 22) | (UInt32(rn.0) << 5) | UInt32(rd.0))
        }
        if mn == "scvtf" || mn == "ucvtf" {
            guard ops.count == 2, let rd = arm64FPReg(ops[0]), let rn = arm64Reg(ops[1]) else { return nil }
            let type: UInt32 = rd.1 == "s" ? 0 : 1
            let base: UInt32 = mn == "scvtf" ? 0x1E21_0000 : 0x1E23_0000
            return word(base | (rn.1 ? 0x8000_0000 : 0) | (type << 22) |
                        (UInt32(rn.0) << 5) | UInt32(rd.0))
        }
        if mn == "fcvtzs" || mn == "fcvtzu" {
            guard ops.count == 2, let rd = arm64Reg(ops[0]), let rn = arm64FPReg(ops[1]) else { return nil }
            let type: UInt32 = rn.1 == "s" ? 0 : 1
            let base: UInt32 = mn == "fcvtzs" ? 0x1E38_0000 : 0x1E39_0000
            // d 型需置 type 位并调整 opcode 高位（与解码表对应）
            var w = base | (rd.1 ? 0x8000_0000 : 0) | (type << 22)
            if type == 1 { w |= 0x0040_0000 }
            return word(w | (UInt32(rn.0) << 5) | UInt32(rd.0))
        }
        return nil
    }

    static func assembleARM64DataProc(_ mn: String, _ ops: [String], _ symbols: [String: Address]) -> [UInt8]? {
        func word(_ w: UInt32) -> [UInt8] { asmLE32(w) }
        // 单源
        let oneSrc: [String: UInt32] = [
            "rbit": 0xDAC0_0000, "rev16": 0xDAC0_0400, "rev32": 0xDAC0_0800,
            "clz": 0xDAC0_1000, "cls": 0xDAC0_1400,
        ]
        if let base = oneSrc[mn] ?? (mn == "rev" ? UInt32(0xDAC0_0C00) : nil) {
            guard ops.count == 2, let rd = arm64Reg(ops[0]), let rn = arm64Reg(ops[1]) else { return nil }
            var w = base
            if !rd.1 { w &= 0x7FFF_FFFF }
            if mn == "rev" && !rd.1 { w = 0x5AC0_0800 }
            return word(w | (UInt32(rn.0) << 5) | UInt32(rd.0))
        }
        // 扩展别名
        let extendAliases: [String: (Int, Int)] = [ // (imms, 目标是否64)
            "sxtb": (7, 0), "sxth": (15, 0), "sxtw": (31, 1),
        ]
        if let (imms, _) = extendAliases[mn] {
            guard ops.count == 2, let rd = arm64Reg(ops[0]), let rn = arm64Reg(ops[1]) else { return nil }
            let base: UInt32 = rd.1 ? 0x9340_0000 : 0x1300_0000
            // SBFM: sf 00 100110 N=sf immr=0 imms
            let w = (rd.1 ? 0x9300_0000 : 0x1300_0000) | (rd.1 ? 0x0040_0000 : 0) |
                (UInt32(imms) << 10) | (UInt32(rn.0) << 5) | UInt32(rd.0)
            _ = base
            return word(w)
        }
        if mn == "uxtb" || mn == "uxth" {
            guard ops.count == 2, let rd = arm64Reg(ops[0]), let rn = arm64Reg(ops[1]) else { return nil }
            let imms = mn == "uxtb" ? 7 : 15
            let w = (rd.1 ? 0xD340_0000 : 0x5300_0000) |
                (UInt32(imms) << 10) | (UInt32(rn.0) << 5) | UInt32(rd.0)
            return word(w)
        }
        // 移位立即数别名
        if ["lsl", "lsr", "asr", "ror"].contains(mn) && ops.count == 3 &&
           ops[2].trimmingCharacters(in: .whitespaces).hasPrefix("#") {
            guard let rd = arm64Reg(ops[0]), let rn = arm64Reg(ops[1]),
                  let amount = asmNumber(ops[2], symbols), amount >= 0,
                  amount < (rd.1 ? 64 : 32) else { return nil }
            let maxBit = rd.1 ? 63 : 31
            switch mn {
            case "lsr":
                let w = (rd.1 ? 0xD340_0000 : 0x5300_0000) | (UInt32(amount) << 16) |
                    (UInt32(maxBit) << 10) | (UInt32(rn.0) << 5) | UInt32(rd.0)
                return word(w)
            case "asr":
                let w = (rd.1 ? 0x9340_0000 : 0x1300_0000) | (UInt32(amount) << 16) |
                    (UInt32(maxBit) << 10) | (UInt32(rn.0) << 5) | UInt32(rd.0)
                return word(w)
            case "lsl":
                let immr = (maxBit + 1 - Int(amount)) & maxBit
                let imms = maxBit - Int(amount)
                let w = (rd.1 ? 0xD340_0000 : 0x5300_0000) | (UInt32(immr) << 16) |
                    (UInt32(imms) << 10) | (UInt32(rn.0) << 5) | UInt32(rd.0)
                return word(w)
            default: // ror -> EXTR rd, rn, rn, #amount
                let w = (rd.1 ? 0x93C0_0000 : 0x1380_0000) | (UInt32(rn.0) << 16) |
                    (UInt32(amount) << 10) | (UInt32(rn.0) << 5) | UInt32(rd.0)
                return word(w)
            }
        }
        // 条件选择
        if ["csel", "csinc", "csinv", "csneg"].contains(mn) {
            guard ops.count == 4, let rd = arm64Reg(ops[0]), let rn = arm64Reg(ops[1]),
                  let rm = arm64Reg(ops[2]), let cond = asmCondValue(ops[3].lowercased()) else { return nil }
            let bases: [String: UInt32] = ["csel": 0x1A80_0000, "csinc": 0x1A80_0400,
                                           "csinv": 0x5A80_0000, "csneg": 0x5A80_0400]
            return word(bases[mn]! | (rd.1 ? 0x8000_0000 : 0) | (UInt32(rm.0) << 16) |
                        (UInt32(cond) << 12) | (UInt32(rn.0) << 5) | UInt32(rd.0))
        }
        if mn == "cset" {
            guard ops.count == 2, let rd = arm64Reg(ops[0]),
                  let cond = asmCondValue(ops[1].lowercased()) else { return nil }
            return word(0x1A80_0400 | (rd.1 ? 0x8000_0000 : 0) | (31 << 16) |
                        (UInt32(cond ^ 1) << 12) | (31 << 5) | UInt32(rd.0))
        }
        // 三寄存器乘除等
        let threeReg: [String: UInt32] = [
            "mul": 0x1B00_7C00, "mneg": 0x1B00_FC00, "sdiv": 0x1AC0_0C00, "udiv": 0x1AC0_0800,
            "lsl": 0x1AC0_2000, "lsr": 0x1AC0_2400, "asr": 0x1AC0_2800, "ror": 0x1AC0_2C00,
        ]
        if let base = threeReg[mn], ops.count == 3 {
            guard let rd = arm64Reg(ops[0]), let rn = arm64Reg(ops[1]), let rm = arm64Reg(ops[2]) else { return nil }
            return word(base | (rd.1 ? 0x8000_0000 : 0) | (UInt32(rm.0) << 16) |
                        (UInt32(rn.0) << 5) | UInt32(rd.0))
        }
        if ["madd", "msub", "smaddl", "smsubl", "umaddl", "umsubl"].contains(mn) {
            guard ops.count == 4, let rd = arm64Reg(ops[0]), let rn = arm64Reg(ops[1]),
                  let rm = arm64Reg(ops[2]), let ra = arm64Reg(ops[3]) else { return nil }
            let bases: [String: UInt32] = ["madd": 0x1B00_0000, "msub": 0x1B00_8000,
                                           "smaddl": 0x9B20_0000, "smsubl": 0x9B20_8000,
                                           "umaddl": 0x9BA0_0000, "umsubl": 0x9BA0_8000]
            var w = bases[mn]!
            if mn == "madd" || mn == "msub" { if rd.1 { w |= 0x8000_0000 } }
            return word(w | (UInt32(rm.0) << 16) | (UInt32(ra.0) << 10) |
                        (UInt32(rn.0) << 5) | UInt32(rd.0))
        }
        if mn == "smull" || mn == "umull" {
            guard ops.count == 3, let rd = arm64Reg(ops[0]), let rn = arm64Reg(ops[1]),
                  let rm = arm64Reg(ops[2]) else { return nil }
            let base: UInt32 = mn == "smull" ? 0x9B20_7C00 : 0x9BA0_7C00
            return word(base | (UInt32(rm.0) << 16) | (UInt32(rn.0) << 5) | UInt32(rd.0))
        }
        if mn == "extr" {
            guard ops.count == 4, let rd = arm64Reg(ops[0]), let rn = arm64Reg(ops[1]),
                  let rm = arm64Reg(ops[2]), let amount = asmNumber(ops[3], symbols) else { return nil }
            let w = (rd.1 ? 0x93C0_0000 : 0x1380_0000) | (UInt32(rm.0) << 16) |
                (UInt32(amount & 63) << 10) | (UInt32(rn.0) << 5) | UInt32(rd.0)
            return word(w)
        }
        // ADC/SBC
        if ["adc", "adcs", "sbc", "sbcs", "ngc"].contains(mn) {
            if mn == "ngc" {
                guard ops.count == 2, let rd = arm64Reg(ops[0]), let rm = arm64Reg(ops[1]) else { return nil }
                return word(0x5A00_0000 | (rd.1 ? 0x8000_0000 : 0) | (UInt32(rm.0) << 16) |
                            (31 << 5) | UInt32(rd.0))
            }
            guard ops.count == 3, let rd = arm64Reg(ops[0]), let rn = arm64Reg(ops[1]),
                  let rm = arm64Reg(ops[2]) else { return nil }
            let bases: [String: UInt32] = ["adc": 0x1A00_0000, "adcs": 0x3A00_0000,
                                           "sbc": 0x5A00_0000, "sbcs": 0x7A00_0000]
            return word(bases[mn]! | (rd.1 ? 0x8000_0000 : 0) | (UInt32(rm.0) << 16) |
                        (UInt32(rn.0) << 5) | UInt32(rd.0))
        }
        // 通用数据处理：add/sub/逻辑/cmp/tst/mov/neg/mvn
        var name = mn
        var ops2 = ops
        if name == "cmp" || name == "cmn" {
            guard ops2.count == 2 else { return nil }
            ops2 = ["xzr", ops2[0], ops2[1]]
            name = name == "cmp" ? "subs" : "adds"
            // 目标寄存器宽度跟随第一操作数
            if let r = arm64Reg(ops[0]), !r.1 { ops2[0] = "wzr" }
        } else if name == "tst" {
            guard ops2.count == 2 else { return nil }
            ops2 = ["xzr", ops2[0], ops2[1]]
            name = "ands"
            if let r = arm64Reg(ops[0]), !r.1 { ops2[0] = "wzr" }
        } else if name == "neg" || name == "negs" {
            guard ops2.count == 2, let rd = arm64Reg(ops2[0]) else { return nil }
            ops2 = [ops2[0], rd.1 ? "xzr" : "wzr", ops2[1]]
            name = name == "neg" ? "sub" : "subs"
        } else if name == "mvn" {
            guard ops2.count == 2, let rd = arm64Reg(ops2[0]) else { return nil }
            ops2 = [ops2[0], rd.1 ? "xzr" : "wzr", ops2[1]]
            name = "orn"
        } else if name == "mov" {
            guard ops2.count == 2, let rd = arm64Reg(ops2[0]), let rm = arm64Reg(ops2[1]) else { return nil }
            if rd.2 || rm.2 {
                // sp 相关用 add rd, rn, #0
                let base: UInt32 = rd.1 ? 0x9100_0000 : 0x1100_0000
                return word(base | (UInt32(rm.0) << 5) | UInt32(rd.0))
            }
            let base: UInt32 = rd.1 ? 0xAA00_0000 : 0x2A00_0000
            return word(base | (UInt32(rm.0) << 16) | (31 << 5) | UInt32(rd.0))
        }
        let aluNames = ["add", "adds", "sub", "subs", "and", "ands", "orr", "eor",
                        "bic", "bics", "orn", "eon"]
        guard aluNames.contains(name), ops2.count >= 3,
              let rd = arm64Reg(ops2[0]), let rn = arm64Reg(ops2[1]) else { return nil }
        let sfBit: UInt32 = rd.1 ? 0x8000_0000 : 0
        let isAddSub = ["add", "adds", "sub", "subs"].contains(name)
        // 立即数形式
        if ops2[2].trimmingCharacters(in: .whitespaces).hasPrefix("#") {
            guard let imm = asmNumber(ops2[2], symbols) else { return nil }
            if isAddSub {
                var value = imm
                var effectiveName = name
                if value < 0 {
                    // add 负立即数转 sub 等
                    effectiveName = ["add": "sub", "sub": "add", "adds": "subs", "subs": "adds"][name]!
                    value = -value
                }
                guard value >= 0, value <= 0xFFF || (value & 0xFFF) == 0 && value <= 0xFFF000 else { return nil }
                let shifted = value > 0xFFF
                let imm12 = shifted ? value >> 12 : value
                let bases: [String: UInt32] = ["add": 0x1100_0000, "adds": 0x3100_0000,
                                               "sub": 0x5100_0000, "subs": 0x7100_0000]
                return word(bases[effectiveName]! | sfBit | (shifted ? 0x0040_0000 : 0) |
                            (UInt32(imm12) << 10) | (UInt32(rn.0) << 5) | UInt32(rd.0))
            }
            // 逻辑立即数
            let value = UInt64(bitPattern: imm) & (rd.1 ? UInt64.max : 0xFFFF_FFFF)
            guard let (nBit, immr, imms) = arm64BitMaskImm(value, sf: rd.1) else { return nil }
            let bases: [String: UInt32] = ["and": 0x1200_0000, "orr": 0x3200_0000,
                                           "eor": 0x5200_0000, "ands": 0x7200_0000]
            guard let base = bases[name] else { return nil }
            return word(base | sfBit | (UInt32(nBit) << 22) | (UInt32(immr) << 16) |
                        (UInt32(imms) << 10) | (UInt32(rn.0) << 5) | UInt32(rd.0))
        }
        // 寄存器形式（可带移位/扩展）
        guard let rm = arm64Reg(ops2[2]) else { return nil }
        var shiftKind = "lsl"
        var shiftAmount = 0
        if ops2.count == 4 {
            let parts = ops2[3].lowercased().split(separator: " ").map(String.init)
            guard parts.count == 2, let amount = asmNumber(parts[1], symbols) else { return nil }
            shiftKind = parts[0]
            shiftAmount = Int(amount)
        } else if ops2.count != 3 { return nil }
        if isAddSub && ["uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"].contains(shiftKind) {
            let options = ["uxtb": 0, "uxth": 1, "uxtw": 2, "uxtx": 3,
                           "sxtb": 4, "sxth": 5, "sxtw": 6, "sxtx": 7]
            let bases: [String: UInt32] = ["add": 0x0B20_0000, "adds": 0x2B20_0000,
                                           "sub": 0x4B20_0000, "subs": 0x6B20_0000]
            guard shiftAmount >= 0, shiftAmount <= 4 else { return nil }
            return word(bases[name]! | sfBit | (UInt32(rm.0) << 16) |
                        (UInt32(options[shiftKind]!) << 13) | (UInt32(shiftAmount) << 10) |
                        (UInt32(rn.0) << 5) | UInt32(rd.0))
        }
        let shiftTypes = ["lsl": 0, "lsr": 1, "asr": 2, "ror": 3]
        guard let shiftType = shiftTypes[shiftKind], shiftAmount >= 0,
              shiftAmount < (rd.1 ? 64 : 32) else { return nil }
        if isAddSub {
            if shiftType == 3 { return nil }
            let bases: [String: UInt32] = ["add": 0x0B00_0000, "adds": 0x2B00_0000,
                                           "sub": 0x4B00_0000, "subs": 0x6B00_0000]
            return word(bases[name]! | sfBit | (UInt32(shiftType) << 22) |
                        (UInt32(rm.0) << 16) | (UInt32(shiftAmount) << 10) |
                        (UInt32(rn.0) << 5) | UInt32(rd.0))
        }
        let logicBases: [String: (UInt32, Bool)] = [
            "and": (0x0A00_0000, false), "bic": (0x0A00_0000, true),
            "orr": (0x2A00_0000, false), "orn": (0x2A00_0000, true),
            "eor": (0x4A00_0000, false), "eon": (0x4A00_0000, true),
            "ands": (0x6A00_0000, false), "bics": (0x6A00_0000, true),
        ]
        guard let (base, nBit) = logicBases[name] else { return nil }
        return word(base | sfBit | (UInt32(shiftType) << 22) | (nBit ? 0x0020_0000 : 0) |
                    (UInt32(rm.0) << 16) | (UInt32(shiftAmount) << 10) |
                    (UInt32(rn.0) << 5) | UInt32(rd.0))
    }
}

// MARK: - x86 汇编
struct X86AsmMem {
    var base: Int? = nil
    var index: Int? = nil
    var scale: Int = 1
    var disp: Int64 = 0
    var hasDisp: Bool = false
    var rip: Bool = false
    var absolute: Bool = false
}
struct X86AsmOperand {
    var kind: String // reg / imm / mem / target
    var reg: Int = 0
    var size: Int = 0
    var regName: String = ""
    var imm: Int64 = 0
    var mem: X86AsmMem = X86AsmMem()
    var segPrefix: UInt8? = nil
    var ptrSize: Int = 0
}

extension AssemblerBackend {
    static func x86RegMap() -> [String: (Int, Int)] {
        var map: [String: (Int, Int)] = [:]
        let names64 = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"]
        let names32 = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"]
        let names16 = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"]
        let names8 = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"]
        for i in 0..<8 {
            map[names64[i]] = (i, 8); map[names32[i]] = (i, 4)
            map[names16[i]] = (i, 2); map[names8[i]] = (i, 1)
        }
        map["ah"] = (4, 1); map["ch"] = (5, 1); map["dh"] = (6, 1); map["bh"] = (7, 1)
        for i in 8..<16 {
            map["r\(i)"] = (i, 8); map["r\(i)d"] = (i, 4)
            map["r\(i)w"] = (i, 2); map["r\(i)b"] = (i, 1)
        }
        for i in 0..<16 {
            map["xmm\(i)"] = (i, 16); map["ymm\(i)"] = (i, 32); map["mm\(i)"] = (i, 8)
        }
        return map
    }

    static func x86ParseOperand(_ raw: String, _ symbols: [String: Address],
                                _ regMap: [String: (Int, Int)]) -> X86AsmOperand? {
        var s = raw.trimmingCharacters(in: .whitespaces)
        var ptrSize = 0
        let ptrNames = ["byte ptr": 1, "word ptr": 2, "dword ptr": 4, "qword ptr": 8,
                        "xmmword ptr": 16, "oword ptr": 16, "tbyte ptr": 10]
        for (name, size) in ptrNames where s.lowercased().hasPrefix(name) {
            ptrSize = size
            s = String(s.dropFirst(name.count)).trimmingCharacters(in: .whitespaces)
            break
        }
        var segPrefix: UInt8? = nil
        let segBytes: [String: UInt8] = ["es": 0x26, "cs": 0x2E, "ss": 0x36, "ds": 0x3E, "fs": 0x64, "gs": 0x65]
        for (name, byte) in segBytes where s.lowercased().hasPrefix(name + ":") {
            segPrefix = byte
            s = String(s.dropFirst(3)).trimmingCharacters(in: .whitespaces)
            break
        }
        // AT&T 内存 disp(base,index,scale)
        if s.contains("(") && s.hasSuffix(")") {
            guard let open = s.firstIndex(of: "(") else { return nil }
            let dispText = String(s[..<open]).trimmingCharacters(in: .whitespaces)
            let inner = String(s[s.index(after: open)..<s.index(before: s.endIndex)])
            var mem = X86AsmMem()
            if !dispText.isEmpty {
                guard let d = asmNumber(dispText, symbols) else { return nil }
                mem.disp = d; mem.hasDisp = true
            }
            let parts = inner.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
            for (i, part) in parts.enumerated() {
                if part.isEmpty { continue }
                if i == 2 {
                    guard let scale = Int(part), [1, 2, 4, 8].contains(scale) else { return nil }
                    mem.scale = scale
                    continue
                }
                let regName = part.hasPrefix("%") ? String(part.dropFirst()).lowercased() : part.lowercased()
                if regName == "rip" { mem.rip = true; continue }
                guard let reg = regMap[regName] else { return nil }
                if i == 0 { mem.base = reg.0 } else { mem.index = reg.0 }
            }
            if mem.base == nil && mem.index == nil && !mem.rip { mem.absolute = true }
            return X86AsmOperand(kind: "mem", mem: mem, segPrefix: segPrefix, ptrSize: ptrSize)
        }
        if s.hasPrefix("[") && s.hasSuffix("]") {
            let inner = String(s.dropFirst().dropLast())
            var mem = X86AsmMem()
            // 按 + / - 切分（保留符号）
            var terms: [(Int64, String)] = []
            var current = ""
            var sign: Int64 = 1
            for ch in inner {
                if ch == "+" || ch == "-" {
                    if !current.trimmingCharacters(in: .whitespaces).isEmpty {
                        terms.append((sign, current.trimmingCharacters(in: .whitespaces)))
                    }
                    sign = ch == "+" ? 1 : -1
                    current = ""
                } else { current.append(ch) }
            }
            if !current.trimmingCharacters(in: .whitespaces).isEmpty {
                terms.append((sign, current.trimmingCharacters(in: .whitespaces)))
            }
            for (termSign, term) in terms {
                let low = term.lowercased()
                if low == "rip" || low == "eip" {
                    mem.rip = true
                    continue
                }
                if low.contains("*") {
                    let parts = low.split(separator: "*").map { $0.trimmingCharacters(in: .whitespaces) }
                    guard parts.count == 2 else { return nil }
                    var regName: String? = nil
                    var scale = 1
                    for part in parts {
                        if let reg = regMap[part] { regName = part; _ = reg }
                        else if let n = Int(part) { scale = n }
                        else { return nil }
                    }
                    guard let rn = regName, let reg = regMap[rn], [1, 2, 4, 8].contains(scale) else { return nil }
                    mem.index = reg.0
                    mem.scale = scale
                    continue
                }
                if let reg = regMap[low] {
                    if mem.base == nil && termSign == 1 {
                        mem.base = reg.0
                    } else if mem.index == nil && termSign == 1 {
                        mem.index = reg.0
                        mem.scale = 1
                    } else { return nil }
                    continue
                }
                guard let n = asmNumber(term, symbols) else { return nil }
                mem.disp += termSign * n
                mem.hasDisp = true
            }
            if mem.base == nil && mem.index == nil && !mem.rip { mem.absolute = true }
            return X86AsmOperand(kind: "mem", mem: mem, segPrefix: segPrefix, ptrSize: ptrSize)
        }
        // 寄存器
        let regText = s.hasPrefix("%") ? String(s.dropFirst()) : s
        if let reg = regMap[regText.lowercased()] {
            return X86AsmOperand(kind: "reg", reg: reg.0, size: reg.1,
                                 regName: regText.lowercased(), segPrefix: segPrefix, ptrSize: ptrSize)
        }
        if ["es", "cs", "ss", "ds", "fs", "gs"].contains(regText.lowercased()) {
            let idx = ["es", "cs", "ss", "ds", "fs", "gs"].firstIndex(of: regText.lowercased())!
            return X86AsmOperand(kind: "seg", reg: idx, size: 2, regName: regText.lowercased())
        }
        // 立即数 / 目标
        if let n = asmNumber(s, symbols) {
            return X86AsmOperand(kind: "imm", imm: n, segPrefix: segPrefix, ptrSize: ptrSize)
        }
        return nil
    }

    /// 编码 ModRM/SIB/位移。返回字节与所需 REX 位、RIP 位移在字节中的位置。
    static func x86ModRM(regField: Int, rm: X86AsmOperand, is64: Bool)
        -> (bytes: [UInt8], rexR: Bool, rexX: Bool, rexB: Bool, ripDispOffset: Int?)? {
        let rexR = regField >= 8
        if rm.kind == "reg" || rm.kind == "seg" {
            let modrm = UInt8(0xC0 | ((regField & 7) << 3) | (rm.reg & 7))
            return ([modrm], rexR, false, rm.reg >= 8, nil)
        }
        guard rm.kind == "mem" else { return nil }
        let mem = rm.mem
        var bytes: [UInt8] = []
        var rexX = false, rexB = false
        var ripOffset: Int? = nil
        func dispBytes(_ size: Int) -> [UInt8] {
            var out: [UInt8] = []
            var v = UInt64(bitPattern: mem.disp)
            for _ in 0..<size { out.append(UInt8(v & 0xFF)); v >>= 8 }
            return out
        }
        if mem.rip {
            guard is64 else { return nil }
            bytes.append(UInt8(((regField & 7) << 3) | 5))
            ripOffset = bytes.count
            bytes += dispBytes(4)
            return (bytes, rexR, false, false, ripOffset)
        }
        if mem.absolute || (mem.base == nil && mem.index == nil) {
            if is64 {
                // SIB: scale0 index=none(4) base=none(5) + disp32
                bytes.append(UInt8(((regField & 7) << 3) | 4))
                bytes.append(0x25)
                bytes += dispBytes(4)
            } else {
                bytes.append(UInt8(((regField & 7) << 3) | 5))
                bytes += dispBytes(4)
            }
            return (bytes, rexR, false, false, nil)
        }
        let needSIB = mem.index != nil || (mem.base.map { ($0 & 7) == 4 } ?? false) || mem.base == nil
        // 位移大小
        var dispSize = 0
        if mem.base == nil {
            dispSize = 4
        } else if mem.disp == 0 && !mem.hasDisp {
            dispSize = (mem.base! & 7) == 5 ? 1 : 0
        } else if mem.disp >= -128 && mem.disp <= 127 {
            dispSize = 1
        } else {
            dispSize = 4
        }
        let mod: UInt8 = mem.base == nil ? 0 : (dispSize == 0 ? 0 : (dispSize == 1 ? 1 : 2))
        if needSIB {
            bytes.append(UInt8((mod << 6) | UInt8((regField & 7) << 3) | 4))
            let scaleBits: UInt8 = [1: 0, 2: 1, 4: 2, 8: 3][mem.scale] ?? 0
            let indexField = mem.index.map { $0 & 7 } ?? 4
            if let idx = mem.index, idx >= 8 { rexX = true }
            let baseField = mem.base.map { $0 & 7 } ?? 5
            if let b = mem.base, b >= 8 { rexB = true }
            bytes.append(UInt8((scaleBits << 6) | UInt8(indexField << 3) | UInt8(baseField)))
        } else {
            let base = mem.base!
            if base >= 8 { rexB = true }
            bytes.append(UInt8((mod << 6) | UInt8((regField & 7) << 3) | UInt8(base & 7)))
        }
        bytes += dispBytes(dispSize)
        return (bytes, rexR, rexX, rexB, ripOffset)
    }

    static func x86ImmBytes(_ value: Int64, _ size: Int) -> [UInt8] {
        var out: [UInt8] = []
        var v = UInt64(bitPattern: value)
        for _ in 0..<size { out.append(UInt8(v & 0xFF)); v >>= 8 }
        return out
    }
}

extension AssemblerBackend {
    static func assembleX86(_ input: AsmInput, _ addr: Address, _ is64: Bool,
                            _ symbols: [String: Address]) -> [UInt8]? {
        var mn = input.mnemonic
        var rawOps = input.operands
        let regMap = x86RegMap()
        // AT&T 判定与操作数反转
        let isATT = rawOps.contains { $0.contains("%") || $0.contains("$") }
        var forcedSize = 0
        // 助记符别名/后缀
        let aliases = ["movabs": "mov", "cltq": "cdqe", "cqto": "cqo", "movslq": "movsxd",
                       "callq": "call", "jmpq": "jmp", "retq": "ret", "leaveq": "leave",
                       "pushf": is64 ? "pushfq" : "pushfd", "popf": is64 ? "popfq" : "popfd"]
        if mn == "movabs" { forcedSize = 8 }
        if let alias = aliases[mn] { mn = alias }
        // movzbq / movzwl / movsbq 等
        if mn.hasPrefix("movz") || mn.hasPrefix("movs"), mn.count == 6 {
            let src = mn[mn.index(mn.startIndex, offsetBy: 4)]
            let dst = mn[mn.index(mn.startIndex, offsetBy: 5)]
            if "bwlq".contains(src) && "bwlq".contains(dst) {
                forcedSize = ["b": 1, "w": 2, "l": 4, "q": 8][String(dst)] ?? 0
                mn = String(mn.prefix(4))
            }
        }
        let suffixBases: Set<String> = ["mov", "add", "sub", "and", "or", "xor", "cmp", "test",
                                        "push", "pop", "inc", "dec", "neg", "not", "lea",
                                        "shl", "shr", "sar", "rol", "ror", "imul", "xchg",
                                        "cmov", "movzx", "movsx", "set"]
        if forcedSize == 0, let last = mn.last, "bwlq".contains(last) {
            let base = String(mn.dropLast())
            if suffixBases.contains(base) || hcX86Alu.contains(base) {
                forcedSize = ["b": 1, "w": 2, "l": 4, "q": 8][String(last)] ?? 0
                mn = base
            }
        }
        // 条件码别名
        let condAliases = ["jz": "je", "jnz": "jne", "jc": "jb", "jnc": "jae", "jnae": "jb",
                           "jnb": "jae", "jna": "jbe", "jnbe": "ja", "jnge": "jl", "jnl": "jge",
                           "jng": "jle", "jnle": "jg", "setz": "sete", "setnz": "setne",
                           "cmovz": "cmove", "cmovnz": "cmovne"]
        if let alias = condAliases[mn] { mn = alias }
        if isATT && rawOps.count >= 2 && mn != "enter" {
            rawOps.reverse()
        }
        // 解析操作数（jmp/call 的 short/near 前缀单独处理）
        var branchShort: Bool? = nil
        if ["jmp", "call"].contains(mn) || (mn.hasPrefix("j") && mn.count <= 4), rawOps.count == 1 {
            let low = rawOps[0].lowercased()
            if low.hasPrefix("short ") {
                branchShort = true
                rawOps[0] = String(rawOps[0].dropFirst(6)).trimmingCharacters(in: .whitespaces)
            } else if low.hasPrefix("near ") {
                branchShort = false
                rawOps[0] = String(rawOps[0].dropFirst(5)).trimmingCharacters(in: .whitespaces)
            }
            if rawOps[0].hasPrefix("*") { // AT&T 间接
                rawOps[0] = String(rawOps[0].dropFirst())
            }
        }
        var ops: [X86AsmOperand] = []
        for raw in rawOps {
            guard let op = x86ParseOperand(raw, symbols, regMap) else { return nil }
            ops.append(op)
        }
        // 编码器：prefix + REX + opcode + ModRM + imm，修正 RIP 位移
        func emit(prefix: [UInt8] = [], rexW: Bool = false, opcode: [UInt8],
                  regField: Int? = nil, rm: X86AsmOperand? = nil,
                  opcodeReg: Int? = nil, imm: [UInt8] = [],
                  needREX: Bool = false) -> [UInt8]? {
            var out: [UInt8] = []
            var segByte: UInt8? = nil
            if let rm, let seg = rm.segPrefix { segByte = seg }
            if let segByte { out.append(segByte) }
            out += prefix
            var rex: UInt8 = 0x40
            var useREX = needREX
            if rexW { rex |= 8; useREX = true }
            var modrmBytes: [UInt8] = []
            var ripOffsetInModRM: Int? = nil
            var ripTarget: Address? = nil
            if let rm {
                let field = regField ?? 0
                guard let encoded = x86ModRM(regField: field, rm: rm, is64: is64) else { return nil }
                modrmBytes = encoded.bytes
                if encoded.rexR { rex |= 4; useREX = true }
                if encoded.rexX { rex |= 2; useREX = true }
                if encoded.rexB { rex |= 1; useREX = true }
                ripOffsetInModRM = encoded.ripDispOffset
                if rm.mem.rip { ripTarget = hcAdd(addr, rm.mem.disp) }
                // ah/bh/ch/dh 与 REX 冲突
                if useREX && ["ah", "bh", "ch", "dh"].contains(rm.regName) { return nil }
            }
            var opcodeBytes = opcode
            if let opcodeReg {
                if opcodeReg >= 8 { rex |= 1; useREX = true }
                opcodeBytes[opcodeBytes.count - 1] |= UInt8(opcodeReg & 7)
            }
            if is64 && useREX { out.append(rex) }
            let opcodeStart = out.count
            out += opcodeBytes
            let modrmStart = out.count
            out += modrmBytes
            out += imm
            _ = opcodeStart
            if let ripOffsetInModRM, let ripTarget {
                let disp = Int64(bitPattern: ripTarget &- hcAdd(addr, Int64(out.count)))
                guard disp >= Int64(Int32.min), disp <= Int64(Int32.max) else { return nil }
                let pos = modrmStart + ripOffsetInModRM
                let bytes = x86ImmBytes(disp, 4)
                for i in 0..<4 { out[pos + i] = bytes[i] }
            }
            return out
        }
        func sizeOf(_ op: X86AsmOperand, defaultSize: Int = 4) -> Int {
            if forcedSize != 0 { return forcedSize }
            if op.kind == "reg" { return op.size }
            if op.ptrSize != 0 { return op.ptrSize }
            return defaultSize
        }
        func opSizePrefix(_ size: Int) -> [UInt8] { size == 2 ? [0x66] : [] }
        func needREXForByteReg(_ op: X86AsmOperand) -> Bool {
            ["spl", "bpl", "sil", "dil"].contains(op.regName)
        }
        let spSize = is64 ? 8 : 4

        // 无操作数指令
        let noOperand: [String: [UInt8]] = [
            "nop": [0x90], "ret": [0xC3], "int3": [0xCC], "leave": [0xC9], "hlt": [0xF4],
            "cld": [0xFC], "std": [0xFD], "cli": [0xFA], "sti": [0xFB], "clc": [0xF8],
            "stc": [0xF9], "cmc": [0xF5], "pause": [0xF3, 0x90], "syscall": [0x0F, 0x05],
            "sysenter": [0x0F, 0x34], "sysexit": [0x0F, 0x35], "sysret": [0x0F, 0x07],
            "cpuid": [0x0F, 0xA2], "rdtsc": [0x0F, 0x31], "ud2": [0x0F, 0x0B],
            "endbr64": [0xF3, 0x0F, 0x1E, 0xFA], "endbr32": [0xF3, 0x0F, 0x1E, 0xFB],
            "lahf": [0x9F], "sahf": [0x9E], "pushfq": [0x9C], "popfq": [0x9D],
            "pushfd": [0x9C], "popfd": [0x9D], "pushfw": [0x66, 0x9C], "popfw": [0x66, 0x9D],
            "cbw": [0x66, 0x98], "cwde": [0x98], "cdqe": [0x48, 0x98],
            "cwd": [0x66, 0x99], "cdq": [0x99], "cqo": [0x48, 0x99],
            "xlat": [0xD7], "wait": [0x9B], "emms": [0x0F, 0x77],
            "lfence": [0x0F, 0xAE, 0xE8], "mfence": [0x0F, 0xAE, 0xF0], "sfence": [0x0F, 0xAE, 0xF8],
            "swapgs": [0x0F, 0x01, 0xF8], "rdtscp": [0x0F, 0x01, 0xF9],
            "movsb": [0xA4], "movsw": [0x66, 0xA5], "movsd": [0xA5], "movsq": [0x48, 0xA5],
            "cmpsb": [0xA6], "cmpsw": [0x66, 0xA7], "cmpsd": [0xA7], "cmpsq": [0x48, 0xA7],
            "stosb": [0xAA], "stosw": [0x66, 0xAB], "stosd": [0xAB], "stosq": [0x48, 0xAB],
            "lodsb": [0xAC], "lodsw": [0x66, 0xAD], "lodsd": [0xAD], "lodsq": [0x48, 0xAD],
            "scasb": [0xAE], "scasw": [0x66, 0xAF], "scasd": [0xAF], "scasq": [0x48, 0xAF],
        ]
        if mn.hasPrefix("rep ") || mn.hasPrefix("repe ") || mn.hasPrefix("repne ") || mn.hasPrefix("lock ") {
            let parts = mn.split(separator: " ").map(String.init)
            guard parts.count == 2 else { return nil }
            let prefixByte: UInt8 = parts[0] == "repne" ? 0xF2 : (parts[0] == "lock" ? 0xF0 : 0xF3)
            if parts[0] != "lock", ops.isEmpty, let base = noOperand[parts[1]] {
                return [prefixByte] + base
            }
            // lock 前缀的其它指令：递归汇编后加前缀
            if parts[0] == "lock" {
                let sub = AsmInput(mnemonic: parts[1], operands: input.operands)
                guard let encoded = assembleX86(sub, addr, is64, symbols) else { return nil }
                return [0xF0] + encoded
            }
            return nil
        }
        if ops.isEmpty, let bytes = noOperand[mn] {
            if !is64 && ["syscall", "sysret", "swapgs", "endbr64", "cdqe", "cqo", "movsq"].contains(mn) {
                return nil
            }
            return bytes
        }
        if mn == "ret" && ops.count == 1 && ops[0].kind == "imm" {
            guard ops[0].imm >= 0, ops[0].imm <= 0xFFFF else { return nil }
            return [0xC2] + x86ImmBytes(ops[0].imm, 2)
        }
        if mn == "int" && ops.count == 1 && ops[0].kind == "imm" {
            if ops[0].imm == 3 { return [0xCC] }
            guard ops[0].imm >= 0, ops[0].imm <= 0xFF else { return nil }
            return [0xCD, UInt8(ops[0].imm)]
        }
        if mn == "enter" && ops.count == 2 {
            return [0xC8] + x86ImmBytes(ops[0].imm, 2) + x86ImmBytes(ops[1].imm, 1)
        }
        // push/pop
        if mn == "push" && ops.count == 1 {
            let op = ops[0]
            if op.kind == "reg" {
                let size = forcedSize != 0 ? forcedSize : spSize
                return emit(prefix: opSizePrefix(size), opcode: [0x50], opcodeReg: op.reg)
            }
            if op.kind == "seg" {
                let bytes: [UInt8] = op.reg <= 3 ? [UInt8(0x06 + op.reg * 8)] : [0x0F, UInt8(0xA0 + (op.reg - 4) * 8)]
                return is64 && op.reg <= 3 ? nil : bytes
            }
            if op.kind == "imm" {
                if op.imm >= -128 && op.imm <= 127 {
                    return [0x6A, UInt8(bitPattern: Int8(op.imm))]
                }
                return [0x68] + x86ImmBytes(op.imm, 4)
            }
            if op.kind == "mem" {
                return emit(opcode: [0xFF], regField: 6, rm: op)
            }
            return nil
        }
        if mn == "pop" && ops.count == 1 {
            let op = ops[0]
            if op.kind == "reg" {
                let size = forcedSize != 0 ? forcedSize : spSize
                return emit(prefix: opSizePrefix(size), opcode: [0x58], opcodeReg: op.reg)
            }
            if op.kind == "seg" {
                if op.reg == 1 { return nil } // pop cs 无效
                let bytes: [UInt8] = op.reg <= 3 ? [UInt8(0x07 + op.reg * 8)] : [0x0F, UInt8(0xA1 + (op.reg - 4) * 8)]
                return is64 && op.reg <= 3 ? nil : bytes
            }
            if op.kind == "mem" {
                return emit(opcode: [0x8F], regField: 0, rm: op)
            }
            return nil
        }
        // 分支
        let condMap: [String: Int] = Dictionary(uniqueKeysWithValues: hcX86Cond.enumerated().map { ($0.element, $0.offset) })
        if mn == "jmp" || mn == "call" || (mn.hasPrefix("j") && condMap[String(mn.dropFirst())] != nil) {
            guard ops.count == 1 else { return nil }
            let op = ops[0]
            if op.kind == "reg" || op.kind == "mem" {
                guard mn == "jmp" || mn == "call" else { return nil }
                return emit(opcode: [0xFF], regField: mn == "call" ? 2 : 4, rm: op)
            }
            guard op.kind == "imm" else { return nil }
            let target = Address(bitPattern: op.imm)
            if mn == "call" {
                let disp = Int64(bitPattern: target &- hcAdd(addr, 5))
                guard disp >= Int64(Int32.min), disp <= Int64(Int32.max) else { return nil }
                return [0xE8] + x86ImmBytes(disp, 4)
            }
            if mn == "jmp" {
                if branchShort == true {
                    let disp = Int64(bitPattern: target &- hcAdd(addr, 2))
                    guard disp >= -128, disp <= 127 else { return nil }
                    return [0xEB, UInt8(bitPattern: Int8(disp))]
                }
                let disp = Int64(bitPattern: target &- hcAdd(addr, 5))
                guard disp >= Int64(Int32.min), disp <= Int64(Int32.max) else { return nil }
                return [0xE9] + x86ImmBytes(disp, 4)
            }
            let cond = condMap[String(mn.dropFirst())]!
            if branchShort == true {
                let disp = Int64(bitPattern: target &- hcAdd(addr, 2))
                guard disp >= -128, disp <= 127 else { return nil }
                return [UInt8(0x70 + cond), UInt8(bitPattern: Int8(disp))]
            }
            let disp = Int64(bitPattern: target &- hcAdd(addr, 6))
            guard disp >= Int64(Int32.min), disp <= Int64(Int32.max) else { return nil }
            return [0x0F, UInt8(0x80 + cond)] + x86ImmBytes(disp, 4)
        }
        if ["loop", "loope", "loopne", "jcxz", "jecxz", "jrcxz"].contains(mn) {
            guard ops.count == 1, ops[0].kind == "imm" else { return nil }
            let target = Address(bitPattern: ops[0].imm)
            let prefix: [UInt8] = mn == "jcxz" ? [0x67] : (mn == "jrcxz" && !is64 ? [] : [])
            let disp = Int64(bitPattern: target &- hcAdd(addr, Int64(2 + prefix.count)))
            guard disp >= -128, disp <= 127 else { return nil }
            let opcode: UInt8 = ["loopne": 0xE0, "loope": 0xE1, "loop": 0xE2][mn] ?? 0xE3
            return prefix + [opcode, UInt8(bitPattern: Int8(disp))]
        }
        // setcc / cmovcc
        if mn.hasPrefix("set"), let cond = condMap[String(mn.dropFirst(3))], ops.count == 1 {
            return emit(opcode: [0x0F, UInt8(0x90 + cond)], regField: 0, rm: ops[0],
                        needREX: needREXForByteReg(ops[0]))
        }
        if mn.hasPrefix("cmov"), let cond = condMap[String(mn.dropFirst(4))], ops.count == 2 {
            let size = sizeOf(ops[0])
            guard ops[0].kind == "reg" else { return nil }
            return emit(prefix: opSizePrefix(size), rexW: size == 8,
                        opcode: [0x0F, UInt8(0x40 + cond)], regField: ops[0].reg, rm: ops[1])
        }
        // movq 通用寄存器形式按 mov 处理
        if mn == "movq" && !ops.contains(where: { $0.regName.hasPrefix("xmm") }) {
            mn = "mov"
            forcedSize = 8
        }
        // SSE 常用
        if let encoded = assembleX86SSE(mn, ops, is64, emit) { return encoded }
        // mov 家族
        if mn == "mov" && ops.count == 2 {
            let dst = ops[0], src = ops[1]
            if dst.kind == "seg" {
                return emit(opcode: [0x8E], regField: dst.reg, rm: src)
            }
            if src.kind == "seg" {
                return emit(opcode: [0x8C], regField: src.reg, rm: dst)
            }
            if src.kind == "imm" {
                if dst.kind == "reg" {
                    let size = sizeOf(dst)
                    if size == 1 {
                        return emit(opcode: [0xB0], opcodeReg: dst.reg,
                                    imm: x86ImmBytes(src.imm, 1), needREX: needREXForByteReg(dst))
                    }
                    return emit(prefix: opSizePrefix(size), rexW: size == 8,
                                opcode: [0xB8], opcodeReg: dst.reg,
                                imm: x86ImmBytes(src.imm, size))
                }
                if dst.kind == "mem" {
                    let size = sizeOf(dst)
                    let immSize = size == 1 ? 1 : (size == 2 ? 2 : 4)
                    return emit(prefix: opSizePrefix(size), rexW: size == 8,
                                opcode: [size == 1 ? 0xC6 : 0xC7], regField: 0, rm: dst,
                                imm: x86ImmBytes(src.imm, immSize))
                }
                return nil
            }
            if dst.kind == "reg" && (src.kind == "reg" || src.kind == "mem") {
                let size = sizeOf(dst)
                return emit(prefix: opSizePrefix(size), rexW: size == 8,
                            opcode: [size == 1 ? 0x8A : 0x8B], regField: dst.reg, rm: src,
                            needREX: needREXForByteReg(dst) || needREXForByteReg(src))
            }
            if dst.kind == "mem" && src.kind == "reg" {
                let size = sizeOf(src)
                return emit(prefix: opSizePrefix(size), rexW: size == 8,
                            opcode: [size == 1 ? 0x88 : 0x89], regField: src.reg, rm: dst,
                            needREX: needREXForByteReg(src))
            }
            return nil
        }
        if mn == "lea" && ops.count == 2, ops[0].kind == "reg", ops[1].kind == "mem" {
            let size = sizeOf(ops[0])
            var memOp = ops[1]
            memOp.ptrSize = 0
            return emit(prefix: opSizePrefix(size), rexW: size == 8,
                        opcode: [0x8D], regField: ops[0].reg, rm: memOp)
        }
        if mn == "xchg" && ops.count == 2 {
            let size = sizeOf(ops[0].kind == "reg" ? ops[0] : ops[1])
            if ops[0].kind == "reg" && ops[1].kind == "reg" && ops[0].reg == 0 && size != 1 {
                return emit(prefix: opSizePrefix(size), rexW: size == 8,
                            opcode: [0x90], opcodeReg: ops[1].reg)
            }
            if ops[1].kind == "reg" {
                return emit(prefix: opSizePrefix(size), rexW: size == 8,
                            opcode: [size == 1 ? 0x86 : 0x87], regField: ops[1].reg, rm: ops[0],
                            needREX: needREXForByteReg(ops[1]))
            }
            if ops[0].kind == "reg" {
                return emit(prefix: opSizePrefix(size), rexW: size == 8,
                            opcode: [size == 1 ? 0x86 : 0x87], regField: ops[0].reg, rm: ops[1],
                            needREX: needREXForByteReg(ops[0]))
            }
            return nil
        }
        if (mn == "movzx" || mn == "movsx") && ops.count == 2, ops[0].kind == "reg" {
            let dstSize = sizeOf(ops[0])
            let srcSize = ops[1].kind == "reg" ? ops[1].size
                : (ops[1].ptrSize != 0 ? ops[1].ptrSize : 1)
            guard srcSize == 1 || srcSize == 2 else { return nil }
            let opcode: UInt8 = mn == "movzx" ? (srcSize == 1 ? 0xB6 : 0xB7)
                                              : (srcSize == 1 ? 0xBE : 0xBF)
            return emit(prefix: opSizePrefix(dstSize), rexW: dstSize == 8,
                        opcode: [0x0F, opcode], regField: ops[0].reg, rm: ops[1],
                        needREX: needREXForByteReg(ops[1]))
        }
        if mn == "movsxd" && ops.count == 2, ops[0].kind == "reg" {
            let dstSize = sizeOf(ops[0], defaultSize: is64 ? 8 : 4)
            return emit(rexW: dstSize == 8, opcode: [0x63], regField: ops[0].reg, rm: ops[1])
        }
        // ALU
        let aluIndex = hcX86Alu.firstIndex(of: mn)
        if aluIndex != nil || mn == "test" {
            guard ops.count == 2 else { return nil }
            let dst = ops[0], src = ops[1]
            if src.kind == "imm" {
                let size = sizeOf(dst)
                if mn == "test" {
                    return emit(prefix: opSizePrefix(size), rexW: size == 8,
                                opcode: [size == 1 ? 0xF6 : 0xF7], regField: 0, rm: dst,
                                imm: x86ImmBytes(src.imm, size == 1 ? 1 : (size == 2 ? 2 : 4)),
                                needREX: needREXForByteReg(dst))
                }
                let idx = aluIndex!
                if size != 1 && src.imm >= -128 && src.imm <= 127 {
                    return emit(prefix: opSizePrefix(size), rexW: size == 8,
                                opcode: [0x83], regField: idx, rm: dst,
                                imm: x86ImmBytes(src.imm, 1), needREX: needREXForByteReg(dst))
                }
                return emit(prefix: opSizePrefix(size), rexW: size == 8,
                            opcode: [size == 1 ? 0x80 : 0x81], regField: idx, rm: dst,
                            imm: x86ImmBytes(src.imm, size == 1 ? 1 : (size == 2 ? 2 : 4)),
                            needREX: needREXForByteReg(dst))
            }
            let size = sizeOf(dst.kind == "reg" ? dst : src)
            if mn == "test" {
                guard src.kind == "reg" else { return nil }
                return emit(prefix: opSizePrefix(size), rexW: size == 8,
                            opcode: [size == 1 ? 0x84 : 0x85], regField: src.reg, rm: dst,
                            needREX: needREXForByteReg(src))
            }
            let idx = aluIndex!
            if dst.kind == "reg" && (src.kind == "reg" || src.kind == "mem") {
                return emit(prefix: opSizePrefix(size), rexW: size == 8,
                            opcode: [UInt8(idx * 8 + (size == 1 ? 2 : 3))],
                            regField: dst.reg, rm: src,
                            needREX: needREXForByteReg(dst) || needREXForByteReg(src))
            }
            if dst.kind == "mem" && src.kind == "reg" {
                return emit(prefix: opSizePrefix(size), rexW: size == 8,
                            opcode: [UInt8(idx * 8 + (size == 1 ? 0 : 1))],
                            regField: src.reg, rm: dst, needREX: needREXForByteReg(src))
            }
            return nil
        }
        // 一元运算
        if ["inc", "dec", "neg", "not", "mul", "imul", "div", "idiv"].contains(mn) && ops.count == 1 {
            let op = ops[0]
            let size = sizeOf(op)
            if mn == "inc" || mn == "dec" {
                if !is64 && op.kind == "reg" && size != 1 {
                    return emit(prefix: opSizePrefix(size),
                                opcode: [mn == "inc" ? 0x40 : 0x48], opcodeReg: op.reg)
                }
                return emit(prefix: opSizePrefix(size), rexW: size == 8,
                            opcode: [size == 1 ? 0xFE : 0xFF],
                            regField: mn == "inc" ? 0 : 1, rm: op,
                            needREX: needREXForByteReg(op))
            }
            let fields = ["not": 2, "neg": 3, "mul": 4, "imul": 5, "div": 6, "idiv": 7]
            return emit(prefix: opSizePrefix(size), rexW: size == 8,
                        opcode: [size == 1 ? 0xF6 : 0xF7], regField: fields[mn]!, rm: op,
                        needREX: needREXForByteReg(op))
        }
        if mn == "imul" && (ops.count == 2 || ops.count == 3), ops[0].kind == "reg" {
            let size = sizeOf(ops[0])
            if ops.count == 2 {
                return emit(prefix: opSizePrefix(size), rexW: size == 8,
                            opcode: [0x0F, 0xAF], regField: ops[0].reg, rm: ops[1])
            }
            guard ops[2].kind == "imm" else { return nil }
            if ops[2].imm >= -128 && ops[2].imm <= 127 {
                return emit(prefix: opSizePrefix(size), rexW: size == 8,
                            opcode: [0x6B], regField: ops[0].reg, rm: ops[1],
                            imm: x86ImmBytes(ops[2].imm, 1))
            }
            return emit(prefix: opSizePrefix(size), rexW: size == 8,
                        opcode: [0x69], regField: ops[0].reg, rm: ops[1],
                        imm: x86ImmBytes(ops[2].imm, size == 2 ? 2 : 4))
        }
        // 移位
        if hcX86Shift.contains(mn) && ops.count == 2 {
            let idx = hcX86Shift.firstIndex(of: mn)!
            let size = sizeOf(ops[0])
            if ops[1].kind == "reg" && ops[1].regName == "cl" {
                return emit(prefix: opSizePrefix(size), rexW: size == 8,
                            opcode: [size == 1 ? 0xD2 : 0xD3], regField: idx, rm: ops[0],
                            needREX: needREXForByteReg(ops[0]))
            }
            guard ops[1].kind == "imm", ops[1].imm >= 0, ops[1].imm <= 255 else { return nil }
            if ops[1].imm == 1 {
                return emit(prefix: opSizePrefix(size), rexW: size == 8,
                            opcode: [size == 1 ? 0xD0 : 0xD1], regField: idx, rm: ops[0],
                            needREX: needREXForByteReg(ops[0]))
            }
            return emit(prefix: opSizePrefix(size), rexW: size == 8,
                        opcode: [size == 1 ? 0xC0 : 0xC1], regField: idx, rm: ops[0],
                        imm: x86ImmBytes(ops[1].imm, 1), needREX: needREXForByteReg(ops[0]))
        }
        // bt 家族 / bsf / bsr / popcnt / tzcnt / lzcnt
        if ["bt", "bts", "btr", "btc"].contains(mn) && ops.count == 2 {
            let size = sizeOf(ops[0].kind == "reg" ? ops[0] : ops[1])
            if ops[1].kind == "imm" {
                let fields = ["bt": 4, "bts": 5, "btr": 6, "btc": 7]
                return emit(prefix: opSizePrefix(size), rexW: size == 8,
                            opcode: [0x0F, 0xBA], regField: fields[mn]!, rm: ops[0],
                            imm: x86ImmBytes(ops[1].imm, 1))
            }
            guard ops[1].kind == "reg" else { return nil }
            let opcodes: [String: UInt8] = ["bt": 0xA3, "bts": 0xAB, "btr": 0xB3, "btc": 0xBB]
            return emit(prefix: opSizePrefix(size), rexW: size == 8,
                        opcode: [0x0F, opcodes[mn]!], regField: ops[1].reg, rm: ops[0])
        }
        if ["bsf", "bsr", "tzcnt", "lzcnt", "popcnt"].contains(mn) && ops.count == 2, ops[0].kind == "reg" {
            let size = sizeOf(ops[0])
            switch mn {
            case "bsf":
                return emit(prefix: opSizePrefix(size), rexW: size == 8,
                            opcode: [0x0F, 0xBC], regField: ops[0].reg, rm: ops[1])
            case "bsr":
                return emit(prefix: opSizePrefix(size), rexW: size == 8,
                            opcode: [0x0F, 0xBD], regField: ops[0].reg, rm: ops[1])
            case "tzcnt":
                return emit(prefix: [0xF3] + opSizePrefix(size), rexW: size == 8,
                            opcode: [0x0F, 0xBC], regField: ops[0].reg, rm: ops[1])
            case "lzcnt":
                return emit(prefix: [0xF3] + opSizePrefix(size), rexW: size == 8,
                            opcode: [0x0F, 0xBD], regField: ops[0].reg, rm: ops[1])
            default:
                return emit(prefix: [0xF3] + opSizePrefix(size), rexW: size == 8,
                            opcode: [0x0F, 0xB8], regField: ops[0].reg, rm: ops[1])
            }
        }
        if (mn == "xadd" || mn == "cmpxchg") && ops.count == 2, ops[1].kind == "reg" {
            let size = sizeOf(ops[1])
            let opcode: UInt8 = mn == "xadd" ? (size == 1 ? 0xC0 : 0xC1) : (size == 1 ? 0xB0 : 0xB1)
            return emit(prefix: opSizePrefix(size), rexW: size == 8,
                        opcode: [0x0F, opcode], regField: ops[1].reg, rm: ops[0],
                        needREX: needREXForByteReg(ops[1]))
        }
        if mn == "bswap" && ops.count == 1, ops[0].kind == "reg" {
            let size = sizeOf(ops[0])
            return emit(rexW: size == 8, opcode: [0x0F, 0xC8], opcodeReg: ops[0].reg)
        }
        if (mn == "in" || mn == "out") && ops.count == 2 {
            let acc = mn == "in" ? ops[0] : ops[1]
            let port = mn == "in" ? ops[1] : ops[0]
            let size = sizeOf(acc)
            if port.kind == "reg" && port.regName == "dx" {
                return emit(prefix: opSizePrefix(size),
                            opcode: [mn == "in" ? (size == 1 ? 0xEC : 0xED) : (size == 1 ? 0xEE : 0xEF)])
            }
            guard port.kind == "imm", port.imm >= 0, port.imm <= 255 else { return nil }
            return emit(prefix: opSizePrefix(size),
                        opcode: [mn == "in" ? (size == 1 ? 0xE4 : 0xE5) : (size == 1 ? 0xE6 : 0xE7)],
                        imm: x86ImmBytes(port.imm, 1))
        }
        if mn == "crc32" && ops.count == 2, ops[0].kind == "reg" {
            let dstSize = sizeOf(ops[0])
            let srcSize = ops[1].kind == "reg" ? ops[1].size : (ops[1].ptrSize != 0 ? ops[1].ptrSize : dstSize)
            return emit(prefix: [0xF2] + opSizePrefix(dstSize), rexW: dstSize == 8,
                        opcode: [0x0F, 0x38, srcSize == 1 ? 0xF0 : 0xF1],
                        regField: ops[0].reg, rm: ops[1])
        }
        return nil
    }

    static func assembleX86SSE(_ mn: String, _ ops: [X86AsmOperand], _ is64: Bool,
                               _ emit: ([UInt8], Bool, [UInt8], Int?, X86AsmOperand?, Int?, [UInt8], Bool) -> [UInt8]?) -> [UInt8]? {
        // 名称 -> (前缀, 操作码, 是否存储形式)
        let table: [String: ([UInt8], UInt8, Bool)] = [
            "movaps": ([], 0x28, false), "movapd": ([0x66], 0x28, false),
            "movups": ([], 0x10, false), "movupd": ([0x66], 0x10, false),
            "movss": ([0xF3], 0x10, false), "movsd": ([0xF2], 0x10, false),
            "movdqa": ([0x66], 0x6F, false), "movdqu": ([0xF3], 0x6F, false),
            "xorps": ([], 0x57, false), "xorpd": ([0x66], 0x57, false),
            "andps": ([], 0x54, false), "andpd": ([0x66], 0x54, false),
            "orps": ([], 0x56, false), "orpd": ([0x66], 0x56, false),
            "addps": ([], 0x58, false), "addpd": ([0x66], 0x58, false),
            "addss": ([0xF3], 0x58, false), "addsd": ([0xF2], 0x58, false),
            "subps": ([], 0x5C, false), "subpd": ([0x66], 0x5C, false),
            "subss": ([0xF3], 0x5C, false), "subsd": ([0xF2], 0x5C, false),
            "mulps": ([], 0x59, false), "mulpd": ([0x66], 0x59, false),
            "mulss": ([0xF3], 0x59, false), "mulsd": ([0xF2], 0x59, false),
            "divps": ([], 0x5E, false), "divpd": ([0x66], 0x5E, false),
            "divss": ([0xF3], 0x5E, false), "divsd": ([0xF2], 0x5E, false),
            "minps": ([], 0x5D, false), "minpd": ([0x66], 0x5D, false),
            "maxps": ([], 0x5F, false), "maxpd": ([0x66], 0x5F, false),
            "pxor": ([0x66], 0xEF, false), "pand": ([0x66], 0xDB, false),
            "por": ([0x66], 0xEB, false), "paddb": ([0x66], 0xFC, false),
            "paddw": ([0x66], 0xFD, false), "paddd": ([0x66], 0xFE, false),
            "paddq": ([0x66], 0xD4, false), "psubb": ([0x66], 0xF8, false),
            "psubw": ([0x66], 0xF9, false), "psubd": ([0x66], 0xFA, false),
            "pmullw": ([0x66], 0xD5, false), "pmulld": ([0x66], 0x38, false),
            "ucomiss": ([], 0x2E, false), "ucomisd": ([0x66], 0x2E, false),
            "comiss": ([], 0x2F, false), "comisd": ([0x66], 0x2F, false),
            "sqrtps": ([], 0x51, false), "sqrtpd": ([0x66], 0x51, false),
            "sqrtss": ([0xF3], 0x51, false), "sqrtsd": ([0xF2], 0x51, false),
        ]
        guard ops.count == 2 else { return nil }
        if mn == "movd" || mn == "movq" {
            // xmm <-> gp/mem
            if ops[0].regName.hasPrefix("xmm") {
                return emit([0x66], mn == "movq", [0x0F, 0x6E], ops[0].reg, ops[1], nil, [], false)
            }
            if ops[1].regName.hasPrefix("xmm") {
                if mn == "movq" && ops[0].kind == "mem" {
                    return emit([0x66], false, [0x0F, 0xD6], ops[1].reg, ops[0], nil, [], false)
                }
                return emit([0x66], mn == "movq", [0x0F, 0x7E], ops[1].reg, ops[0], nil, [], false)
            }
            return nil
        }
        if ["cvtsi2ss", "cvtsi2sd", "cvttss2si", "cvttsd2si", "cvtss2si", "cvtsd2si",
            "cvtss2sd", "cvtsd2ss"].contains(mn) {
            let prefix: [UInt8] = mn.contains("sd") && !mn.hasPrefix("cvtss") ? [0xF2] : [0xF3]
            let opcode: UInt8
            if mn.hasPrefix("cvtsi") { opcode = 0x2A }
            else if mn.hasPrefix("cvtt") { opcode = 0x2C }
            else if mn == "cvtss2sd" || mn == "cvtsd2ss" { opcode = 0x5A }
            else { opcode = 0x2D }
            let rexW = ops[0].size == 8 || ops[1].size == 8
            return emit(prefix, rexW, [0x0F, opcode], ops[0].reg, ops[1], nil, [], false)
        }
        guard let (prefix, opcode, _) = table[mn] else { return nil }
        let isStoreName = false
        _ = isStoreName
        if mn == "pmulld" {
            guard ops[0].regName.hasPrefix("xmm") else { return nil }
            return emit(prefix, false, [0x0F, 0x38, 0x40], ops[0].reg, ops[1], nil, [], false)
        }
        // 存储形式：mem, xmm（mov* 且第一操作数是内存）
        if mn.hasPrefix("mov") && ops[0].kind == "mem" && ops[1].regName.hasPrefix("xmm") {
            let storeOpcode: UInt8
            switch opcode {
            case 0x28: storeOpcode = 0x29
            case 0x10: storeOpcode = 0x11
            case 0x6F: storeOpcode = 0x7F
            default: return nil
            }
            return emit(prefix, false, [0x0F, storeOpcode], ops[1].reg, ops[0], nil, [], false)
        }
        guard ops[0].regName.hasPrefix("xmm") else { return nil }
        return emit(prefix, false, [0x0F, opcode], ops[0].reg, ops[1], nil, [], false)
    }
}

// MARK: - ARM / Thumb / PowerPC 汇编
extension AssemblerBackend {
    static func armReg(_ raw: String) -> Int? {
        let s = raw.trimmingCharacters(in: .whitespaces).lowercased()
        switch s {
        case "sp": return 13
        case "lr": return 14
        case "pc": return 15
        case "sl": return 10
        case "fp": return 11
        case "ip": return 12
        default:
            guard s.hasPrefix("r"), let n = Int(s.dropFirst()), n >= 0, n <= 15 else { return nil }
            return n
        }
    }
    static func armRegListMask(_ raw: String) -> Int? {
        var s = raw.trimmingCharacters(in: .whitespaces)
        guard s.hasPrefix("{"), s.hasSuffix("}") else { return nil }
        s = String(s.dropFirst().dropLast())
        var mask = 0
        for part in s.split(separator: ",") {
            let item = part.trimmingCharacters(in: .whitespaces)
            if item.contains("-") {
                let ends = item.split(separator: "-").map(String.init)
                guard ends.count == 2, let a = armReg(ends[0]), let b = armReg(ends[1]), a <= b else { return nil }
                for i in a...b { mask |= 1 << i }
            } else {
                guard let r = armReg(item) else { return nil }
                mask |= 1 << r
            }
        }
        return mask
    }
    /// ARM 修正立即数编码（imm8 循环右移偶数位）。
    static func armImm12Encode(_ value: UInt32) -> UInt32? {
        for rot in 0..<16 {
            let shift = rot * 2
            let rotated = shift == 0 ? value : ((value << UInt32(shift)) | (value >> UInt32(32 - shift)))
            if rotated <= 0xFF {
                return (UInt32(rot) << 8) | rotated
            }
        }
        return nil
    }

    static func assembleARM(_ input: AsmInput, _ addr: Address, _ symbols: [String: Address]) -> [UInt8]? {
        var mn = input.mnemonic
        let ops = input.operands
        func word(_ w: UInt32) -> [UInt8] { asmLE32(w) }
        // 条件后缀解析
        var cond: UInt32 = 14
        let bases = ["ldm", "stm", "ldr", "str", "push", "pop", "mov", "mvn", "add", "sub", "rsb",
                     "and", "orr", "eor", "bic", "adc", "sbc", "rsc", "cmp", "cmn", "tst", "teq",
                     "mul", "mla", "mls", "bx", "blx", "bl", "b", "clz", "svc", "bkpt", "nop",
                     "movw", "movt", "mrs", "msr", "udf"]
        var matchedBase: String? = nil
        for base in bases.sorted(by: { $0.count > $1.count }) {
            if mn == base { matchedBase = base; break }
            if mn.hasPrefix(base) {
                let rest = String(mn.dropFirst(base.count))
                // rest 形如 cond / cond+s / cond+b / cond+mode(ia/db..) / s / b / mode
                var r = rest
                if r.count >= 2, let c = asmCondValue(String(r.prefix(2))) {
                    cond = UInt32(c)
                    r = String(r.dropFirst(2))
                }
                if ["", "s", "b", "h", "sb", "sh", "t", "bt", "ia", "ib", "da", "db", "fd", "ed", "fa", "ea"].contains(r) {
                    matchedBase = base + r
                    break
                }
            }
        }
        if let matchedBase { mn = matchedBase }
        let condBits = cond << 28
        switch mn {
        case "nop": return word(condBits | 0x0320_F000)
        case "yield": return word(condBits | 0x0320_F001)
        case "wfe": return word(condBits | 0x0320_F002)
        case "wfi": return word(condBits | 0x0320_F003)
        case "sev": return word(condBits | 0x0320_F004)
        case "svc":
            guard ops.count == 1, let n = asmNumber(ops[0], symbols), n >= 0, n <= 0xFF_FFFF else { return nil }
            return word(condBits | 0x0F00_0000 | UInt32(n))
        case "bkpt":
            guard ops.count == 1, let n = asmNumber(ops[0], symbols), n >= 0, n <= 0xFFFF else { return nil }
            return word(condBits | 0x0120_0070 | ((UInt32(n) >> 4) << 8) | (UInt32(n) & 15))
        case "udf":
            guard ops.count == 1, let n = asmNumber(ops[0], symbols) else { return nil }
            return word(condBits | 0x07F0_00F0 | UInt32(n & 0xF))
        case "bx", "blx":
            if ops.count == 1, let rm = armReg(ops[0]) {
                return word(condBits | (mn == "bx" ? 0x012F_FF10 : 0x012F_FF30) | UInt32(rm))
            }
            if mn == "blx", ops.count == 1, let target = asmAddress(ops[0], symbols) {
                let off = Int64(bitPattern: target &- hcAdd(addr, 8))
                let h = (off >> 1) & 1
                let imm24 = (off >> 2)
                guard imm24 >= -(1 << 23), imm24 < (1 << 23) else { return nil }
                return word(0xFA00_0000 | (UInt32(h) << 24) | (UInt32(bitPattern: Int32(imm24)) & 0xFF_FFFF))
            }
            return nil
        case "b", "bl":
            guard ops.count == 1, let target = asmAddress(ops[0], symbols) else { return nil }
            let off = Int64(bitPattern: target &- hcAdd(addr, 8))
            guard off % 4 == 0 else { return nil }
            let imm24 = off / 4
            guard imm24 >= -(1 << 23), imm24 < (1 << 23) else { return nil }
            return word(condBits | (mn == "bl" ? 0x0B00_0000 : 0x0A00_0000) |
                        (UInt32(bitPattern: Int32(imm24)) & 0xFF_FFFF))
        case "push", "pop":
            guard ops.count == 1, let mask = armRegListMask(ops[0]) else { return nil }
            if mn == "push" { return word(condBits | 0x092D_0000 | UInt32(mask)) }
            return word(condBits | 0x08BD_0000 | UInt32(mask))
        case "clz":
            guard ops.count == 2, let rd = armReg(ops[0]), let rm = armReg(ops[1]) else { return nil }
            return word(condBits | 0x016F_0F10 | (UInt32(rd) << 12) | UInt32(rm))
        case "movw", "movt":
            guard ops.count == 2, let rd = armReg(ops[0]),
                  let n = asmNumber(ops[1], symbols), n >= 0, n <= 0xFFFF else { return nil }
            let base: UInt32 = mn == "movw" ? 0x0300_0000 : 0x0340_0000
            return word(condBits | base | ((UInt32(n) >> 12) << 16) |
                        (UInt32(rd) << 12) | (UInt32(n) & 0xFFF))
        case "mrs":
            guard ops.count == 2, let rd = armReg(ops[0]) else { return nil }
            let psr = ops[1].lowercased()
            guard psr == "cpsr" || psr == "spsr" || psr == "apsr" else { return nil }
            return word(condBits | 0x010F_0000 | (psr == "spsr" ? 0x0040_0000 : 0) | (UInt32(rd) << 12))
        case "msr":
            guard ops.count == 2, let rm = armReg(ops[1]) else { return nil }
            let psr = ops[0].lowercased()
            let isSPSR = psr.hasPrefix("spsr")
            guard psr.hasPrefix("cpsr") || isSPSR || psr.hasPrefix("apsr") else { return nil }
            var fields: UInt32 = 0xF
            if let underscore = psr.firstIndex(of: "_") {
                fields = 0
                let fieldText = psr[psr.index(after: underscore)...]
                if fieldText.contains("c") { fields |= 1 }
                if fieldText.contains("x") { fields |= 2 }
                if fieldText.contains("s") { fields |= 4 }
                if fieldText.contains("f") { fields |= 8 }
            }
            return word(condBits | 0x0120_0000 | (isSPSR ? 0x0040_0000 : 0) |
                        (fields << 16) | 0xF000 | UInt32(rm))
        default:
            break
        }
        // LDM/STM
        if mn.hasPrefix("ldm") || mn.hasPrefix("stm") {
            let load = mn.hasPrefix("ldm")
            let modeText = String(mn.dropFirst(3))
            let modes: [String: (Bool, Bool)] = ["ia": (false, true), "ib": (true, true),
                                                 "da": (false, false), "db": (true, false),
                                                 "fd": load ? (false, true) : (true, false),
                                                 "ed": load ? (true, true) : (false, false),
                                                 "fa": load ? (false, false) : (true, true),
                                                 "ea": load ? (true, false) : (false, true),
                                                 "": (false, true)]
            guard let (pre, up) = modes[modeText], ops.count == 2 else { return nil }
            var baseText = ops[0].trimmingCharacters(in: .whitespaces)
            var writeback = false
            if baseText.hasSuffix("!") { writeback = true; baseText = String(baseText.dropLast()) }
            guard let rn = armReg(baseText), let mask = armRegListMask(ops[1]) else { return nil }
            var w = condBits | 0x0800_0000 | (UInt32(rn) << 16) | UInt32(mask)
            if pre { w |= 0x0100_0000 }
            if up { w |= 0x0080_0000 }
            if writeback { w |= 0x0020_0000 }
            if load { w |= 0x0010_0000 }
            return word(w)
        }
        // LDR/STR 家族
        if mn.hasPrefix("ldr") || mn.hasPrefix("str") {
            return assembleARMLoadStore(mn, ops, addr, condBits, symbols)
        }
        // 乘法
        if mn == "mul" || mn == "muls" || mn == "mla" || mn == "mlas" || mn == "mls" {
            let setFlags = mn.hasSuffix("s") && mn != "mls"
            if mn.hasPrefix("mul") {
                guard ops.count == 3, let rd = armReg(ops[0]), let rm = armReg(ops[1]),
                      let rs = armReg(ops[2]) else { return nil }
                return word(condBits | 0x0000_0090 | (setFlags ? 0x0010_0000 : 0) |
                            (UInt32(rd) << 16) | (UInt32(rs) << 8) | UInt32(rm))
            }
            guard ops.count == 4, let rd = armReg(ops[0]), let rm = armReg(ops[1]),
                  let rs = armReg(ops[2]), let ra = armReg(ops[3]) else { return nil }
            let opcode: UInt32 = mn == "mls" ? 0x0060_0000 : 0x0020_0000
            return word(condBits | opcode | 0x90 | (setFlags ? 0x0010_0000 : 0) |
                        (UInt32(rd) << 16) | (UInt32(ra) << 12) | (UInt32(rs) << 8) | UInt32(rm))
        }
        // 数据处理
        let dpNames = ["and": 0, "eor": 1, "sub": 2, "rsb": 3, "add": 4, "adc": 5, "sbc": 6,
                       "rsc": 7, "tst": 8, "teq": 9, "cmp": 10, "cmn": 11, "orr": 12,
                       "mov": 13, "bic": 14, "mvn": 15]
        var baseName = mn
        var setFlags = false
        if baseName.hasSuffix("s"), dpNames[String(baseName.dropLast())] != nil {
            setFlags = true
            baseName = String(baseName.dropLast())
        }
        guard let opcode = dpNames[baseName] else { return nil }
        let isTest = opcode >= 8 && opcode <= 11
        let isMove = opcode == 13 || opcode == 15
        var rd = 0, rn = 0
        var operand2Index = 0
        if isTest {
            guard ops.count == 2, let r = armReg(ops[0]) else { return nil }
            rn = r; setFlags = true; operand2Index = 1
        } else if isMove {
            guard ops.count == 2, let r = armReg(ops[0]) else { return nil }
            rd = r; operand2Index = 1
        } else {
            if ops.count == 2 {
                guard let r = armReg(ops[0]) else { return nil }
                rd = r; rn = r; operand2Index = 1
            } else {
                guard ops.count >= 3, let d = armReg(ops[0]), let n = armReg(ops[1]) else { return nil }
                rd = d; rn = n; operand2Index = 2
            }
        }
        // 操作数2：立即数 / 寄存器[移位]
        let op2 = ops[operand2Index].trimmingCharacters(in: .whitespaces)
        var w = condBits | (UInt32(opcode) << 21) | (setFlags ? 0x0010_0000 : 0) |
            (UInt32(rn) << 16) | (UInt32(rd) << 12)
        if op2.hasPrefix("#") || (armReg(op2) == nil && asmNumber(op2, symbols) != nil) {
            guard let n = asmNumber(op2, symbols) else { return nil }
            var value = UInt32(bitPattern: Int32(truncatingIfNeeded: n))
            // mov 负数转 mvn 等的简单处理
            if baseName == "mov" && n < 0 {
                if let enc = armImm12Encode(~value) {
                    w = condBits | (15 << 21) | (setFlags ? 0x0010_0000 : 0) |
                        (UInt32(rd) << 12) | 0x0200_0000 | enc
                    return word(w)
                }
            }
            if (baseName == "add" || baseName == "sub") && n < 0 {
                let flipped = baseName == "add" ? 2 : 4
                value = UInt32(bitPattern: Int32(truncatingIfNeeded: -n))
                guard let enc = armImm12Encode(value) else { return nil }
                w = condBits | (UInt32(flipped) << 21) | (setFlags ? 0x0010_0000 : 0) |
                    (UInt32(rn) << 16) | (UInt32(rd) << 12) | 0x0200_0000 | enc
                return word(w)
            }
            guard let enc = armImm12Encode(value) else { return nil }
            return word(w | 0x0200_0000 | enc)
        }
        guard let rm = armReg(op2) else { return nil }
        w |= UInt32(rm)
        if ops.count > operand2Index + 1 {
            let shiftText = ops[operand2Index + 1].lowercased()
            let parts = shiftText.split(separator: " ").map(String.init)
            guard parts.count == 2 else { return nil }
            let shiftTypes = ["lsl": 0, "lsr": 1, "asr": 2, "ror": 3]
            guard let shiftType = shiftTypes[parts[0]] else { return nil }
            if let rs = armReg(parts[1]) {
                w |= (UInt32(rs) << 8) | (UInt32(shiftType) << 5) | 0x10
            } else if let amount = asmNumber(parts[1], symbols), amount >= 0, amount <= 32 {
                let amt = amount == 32 ? 0 : Int(amount)
                w |= (UInt32(amt) << 7) | (UInt32(shiftType) << 5)
            } else { return nil }
        }
        return word(w)
    }

    static func assembleARMLoadStore(_ mn: String, _ ops: [String], _ addr: Address,
                                     _ condBits: UInt32, _ symbols: [String: Address]) -> [UInt8]? {
        func word(_ w: UInt32) -> [UInt8] { asmLE32(w) }
        let load = mn.hasPrefix("ldr")
        let suffix = String(mn.dropFirst(3))
        guard ops.count >= 2, let rd = armReg(ops[0]) else { return nil }
        // literal 形式 ldr rd, target / =value
        if !ops[1].trimmingCharacters(in: .whitespaces).hasPrefix("[") {
            guard load, suffix == "" || suffix == "b" else { return nil }
            var targetText = ops[1].trimmingCharacters(in: .whitespaces)
            if targetText.hasPrefix("=") { targetText = String(targetText.dropFirst()) }
            guard let target = asmAddress(targetText, symbols) else { return nil }
            let off = Int64(bitPattern: target &- hcAdd(addr, 8))
            guard off >= -4095, off <= 4095 else { return nil }
            var w = condBits | 0x051F_0000 | (UInt32(rd) << 12) | UInt32(abs(off))
            if suffix == "b" { w |= 0x0040_0000 }
            if off < 0 { w &= ~UInt32(0x0080_0000) }
            return word(w)
        }
        guard let (mem, _) = asmParseMem(ops, at: 1, symbols),
              let base = mem.base, let rn = armReg(base) else { return nil }
        // 半字/有符号形式
        if ["h", "sb", "sh"].contains(suffix) {
            let halfOp: UInt32 = suffix == "h" ? 1 : (suffix == "sb" ? 2 : 3)
            if !load && suffix != "h" { return nil }
            var w = condBits | 0x0000_0090 | (halfOp << 5) |
                (UInt32(rn) << 16) | (UInt32(rd) << 12)
            if !mem.postIndex { w |= 0x0100_0000 }
            if mem.offset >= 0 && mem.index == nil { w |= 0x0080_0000 }
            if mem.writeback { w |= 0x0020_0000 }
            if load { w |= 0x0010_0000 }
            if let indexName = mem.index {
                guard let rm = armReg(indexName) else { return nil }
                w |= UInt32(rm)
                if mem.offset < 0 { /* 负寄存器偏移不支持 */ return nil }
                w |= 0x0080_0000
            } else {
                let imm = abs(mem.offset)
                guard imm <= 0xFF else { return nil }
                w |= 0x0040_0000 | ((UInt32(imm) >> 4) << 8) | (UInt32(imm) & 15)
            }
            return word(w)
        }
        guard suffix == "" || suffix == "b" || suffix == "t" || suffix == "bt" else { return nil }
        var w = condBits | 0x0400_0000 | (UInt32(rn) << 16) | (UInt32(rd) << 12)
        if !mem.postIndex { w |= 0x0100_0000 }
        if suffix.contains("b") { w |= 0x0040_0000 }
        if mem.writeback || suffix.contains("t") { w |= 0x0020_0000 }
        if load { w |= 0x0010_0000 }
        if let indexName = mem.index {
            guard let rm = armReg(indexName) else { return nil }
            w |= 0x0200_0000 | UInt32(rm)
            if mem.offset < 0 { return nil }
            w |= 0x0080_0000
            if let kind = mem.shiftKind {
                let shiftTypes = ["lsl": 0, "lsr": 1, "asr": 2, "ror": 3]
                guard let shiftType = shiftTypes[kind], mem.shiftAmount >= 0, mem.shiftAmount <= 32 else { return nil }
                let amt = mem.shiftAmount == 32 ? 0 : mem.shiftAmount
                w |= (UInt32(amt) << 7) | (UInt32(shiftType) << 5)
            }
        } else {
            let imm = abs(mem.offset)
            guard imm <= 0xFFF else { return nil }
            if mem.offset >= 0 { w |= 0x0080_0000 }
            w |= UInt32(imm)
        }
        return word(w)
    }
}

extension AssemblerBackend {
    static func thumbExpandImmEncode(_ value: UInt32) -> (Int, Int, Int)? {
        // 返回 (i, imm3, imm8)
        for imm12 in 0..<4096 {
            let w1 = 0xF000 | ((imm12 >> 11) << 10)
            let w2 = ((imm12 >> 8) & 7) << 12 | (imm12 & 0xFF)
            if ThumbBackend.thumbExpandImm(w1, w2) == value {
                return ((imm12 >> 11) & 1, (imm12 >> 8) & 7, imm12 & 0xFF)
            }
        }
        return nil
    }

    static func assembleThumb(_ input: AsmInput, _ addr: Address, _ symbols: [String: Address]) -> [UInt8]? {
        var mn = input.mnemonic
        let ops = input.operands
        func hw(_ w: UInt16) -> [UInt8] { asmLE16(w) }
        func word32(_ w1: UInt16, _ w2: UInt16) -> [UInt8] { asmLE16(w1) + asmLE16(w2) }
        let wide = mn.hasSuffix(".w")
        if wide { mn = String(mn.dropLast(2)) }
        switch mn {
        case "nop": return wide ? word32(0xF3AF, 0x8000) : hw(0xBF00)
        case "yield": return hw(0xBF10)
        case "wfe": return hw(0xBF20)
        case "wfi": return hw(0xBF30)
        case "sev": return hw(0xBF40)
        case "svc":
            guard ops.count == 1, let n = asmNumber(ops[0], symbols), n >= 0, n <= 0xFF else { return nil }
            return hw(0xDF00 | UInt16(n))
        case "bkpt":
            guard ops.count == 1, let n = asmNumber(ops[0], symbols), n >= 0, n <= 0xFF else { return nil }
            return hw(0xBE00 | UInt16(n))
        case "bx", "blx":
            if ops.count == 1, let rm = armReg(ops[0]) {
                return hw((mn == "bx" ? 0x4700 : 0x4780) | (UInt16(rm) << 3))
            }
            if mn == "blx", ops.count == 1, let target = asmAddress(ops[0], symbols) {
                return thumbBL(target, addr, linkExchange: true)
            }
            return nil
        case "bl":
            guard ops.count == 1, let target = asmAddress(ops[0], symbols) else { return nil }
            return thumbBL(target, addr, linkExchange: false)
        case "b":
            guard ops.count == 1, let target = asmAddress(ops[0], symbols) else { return nil }
            let off = Int64(bitPattern: (target & ~UInt64(1)) &- hcAdd(addr, 4))
            if !wide && off % 2 == 0 && off >= -2048 && off < 2048 {
                return hw(0xE000 | (UInt16(bitPattern: Int16(off / 2)) & 0x7FF))
            }
            return thumbBW(target, addr, cond: nil)
        case "cbz", "cbnz":
            guard ops.count == 2, let rn = armReg(ops[0]), rn < 8,
                  let target = asmAddress(ops[1], symbols) else { return nil }
            let off = Int64(bitPattern: (target & ~UInt64(1)) &- hcAdd(addr, 4))
            guard off >= 0, off < 128, off % 2 == 0 else { return nil }
            let imm = Int(off / 2)
            var w: UInt16 = mn == "cbz" ? 0xB100 : 0xB900
            w |= UInt16(((imm >> 5) & 1) << 9) | UInt16((imm & 31) << 3) | UInt16(rn)
            return hw(w)
        case "push", "pop":
            guard ops.count == 1, let mask = armRegListMask(ops[0]) else { return nil }
            if !wide && mask & ~0x40FF == 0 && mn == "push" {
                return hw(0xB400 | (mask & 0x4000 != 0 ? 0x0100 : 0) | UInt16(mask & 0xFF))
            }
            if !wide && mask & ~0x80FF == 0 && mn == "pop" {
                return hw(0xBC00 | (mask & 0x8000 != 0 ? 0x0100 : 0) | UInt16(mask & 0xFF))
            }
            let w1: UInt16 = mn == "push" ? 0xE92D : 0xE8BD
            return word32(w1, UInt16(mask & 0xFFFF))
        case "movw", "movt":
            guard ops.count == 2, let rd = armReg(ops[0]),
                  let n = asmNumber(ops[1], symbols), n >= 0, n <= 0xFFFF else { return nil }
            let imm16 = Int(n)
            let w1 = UInt16((mn == "movw" ? 0xF240 : 0xF2C0) |
                            (((imm16 >> 11) & 1) << 10) | ((imm16 >> 12) & 15))
            let w2 = UInt16((((imm16 >> 8) & 7) << 12) | (rd << 8) | (imm16 & 0xFF))
            return word32(w1, w2)
        default:
            break
        }
        // 条件分支 b<cond>
        if mn.hasPrefix("b"), mn.count == 3, let cond = asmCondValue(String(mn.dropFirst())),
           cond < 14, ops.count == 1, let target = asmAddress(ops[0], symbols) {
            let off = Int64(bitPattern: (target & ~UInt64(1)) &- hcAdd(addr, 4))
            if !wide && off % 2 == 0 && off >= -256 && off < 256 {
                return hw(0xD000 | (UInt16(cond) << 8) | (UInt16(bitPattern: Int16(off / 2)) & 0xFF))
            }
            return thumbBW(target, addr, cond: cond)
        }
        // STMIA/LDMIA
        if mn == "stmia" || mn == "ldmia" || mn == "stm" || mn == "ldm" {
            guard ops.count == 2, let mask = armRegListMask(ops[1]) else { return nil }
            var baseText = ops[0].trimmingCharacters(in: .whitespaces)
            if baseText.hasSuffix("!") { baseText = String(baseText.dropLast()) }
            guard let rn = armReg(baseText) else { return nil }
            if !wide && rn < 8 && mask <= 0xFF {
                return hw((mn.hasPrefix("ldm") ? 0xC800 : 0xC000) | (UInt16(rn) << 8) | UInt16(mask))
            }
            let w1 = UInt16((mn.hasPrefix("ldm") ? 0xE890 : 0xE880) | rn)
            return word32(w1, UInt16(mask))
        }
        // 加载/存储
        if ["ldr", "str", "ldrb", "strb", "ldrh", "strh", "ldrsb", "ldrsh"].contains(mn) {
            return assembleThumbLoadStore(mn, ops, addr, wide, symbols)
        }
        if mn == "adr" {
            guard ops.count == 2, let rd = armReg(ops[0]), rd < 8,
                  let target = asmAddress(ops[1], symbols) else { return nil }
            let base = hcAdd(addr, 4) & ~UInt64(3)
            let off = Int64(bitPattern: target &- base)
            guard off >= 0, off <= 1020, off % 4 == 0 else { return nil }
            return hw(0xA000 | (UInt16(rd) << 8) | UInt16(off / 4))
        }
        // 数据处理
        return assembleThumbDataProc(mn, ops, wide, symbols)
    }

    static func thumbBL(_ target: Address, _ addr: Address, linkExchange: Bool) -> [UInt8]? {
        let pc = hcAdd(addr, 4)
        let off: Int64
        if linkExchange {
            off = Int64(bitPattern: (target & ~UInt64(1)) &- (pc & ~UInt64(3)))
        } else {
            off = Int64(bitPattern: (target & ~UInt64(1)) &- pc)
        }
        guard off % 2 == 0, off >= -(1 << 24), off < (1 << 24) else { return nil }
        let imm = UInt32(bitPattern: Int32(off)) & 0x1FF_FFFF
        let s = (imm >> 24) & 1
        let i1 = (imm >> 23) & 1, i2 = (imm >> 22) & 1
        let j1 = i1 ^ s ^ 1, j2 = i2 ^ s ^ 1
        let w1 = UInt16(0xF000 | (s << 10) | ((imm >> 12) & 0x3FF))
        let w2 = UInt16((linkExchange ? 0xC000 : 0xD000) | (j1 << 13) | (j2 << 11) | ((imm >> 1) & 0x7FF))
        return asmLE16(w1) + asmLE16(w2)
    }
    static func thumbBW(_ target: Address, _ addr: Address, cond: Int?) -> [UInt8]? {
        let off = Int64(bitPattern: (target & ~UInt64(1)) &- hcAdd(addr, 4))
        guard off % 2 == 0 else { return nil }
        if let cond {
            guard off >= -(1 << 20), off < (1 << 20) else { return nil }
            let imm = UInt32(bitPattern: Int32(off)) & 0x1F_FFFF
            let s = (imm >> 20) & 1
            let j1 = (imm >> 18) & 1, j2 = (imm >> 19) & 1
            let w1 = UInt16(0xF000 | (s << 10) | (UInt32(cond) << 6) | ((imm >> 12) & 0x3F))
            let w2 = UInt16(0x8000 | (j1 << 13) | (j2 << 11) | ((imm >> 1) & 0x7FF))
            return asmLE16(w1) + asmLE16(w2)
        }
        guard off >= -(1 << 24), off < (1 << 24) else { return nil }
        let imm = UInt32(bitPattern: Int32(off)) & 0x1FF_FFFF
        let s = (imm >> 24) & 1
        let i1 = (imm >> 23) & 1, i2 = (imm >> 22) & 1
        let j1 = i1 ^ s ^ 1, j2 = i2 ^ s ^ 1
        let w1 = UInt16(0xF000 | (s << 10) | ((imm >> 12) & 0x3FF))
        let w2 = UInt16(0x9000 | (j1 << 13) | (j2 << 11) | ((imm >> 1) & 0x7FF))
        return asmLE16(w1) + asmLE16(w2)
    }

    static func assembleThumbLoadStore(_ mn: String, _ ops: [String], _ addr: Address,
                                       _ wide: Bool, _ symbols: [String: Address]) -> [UInt8]? {
        func hw(_ w: UInt16) -> [UInt8] { asmLE16(w) }
        func word32(_ w1: UInt16, _ w2: UInt16) -> [UInt8] { asmLE16(w1) + asmLE16(w2) }
        guard ops.count >= 2, let rt = armReg(ops[0]) else { return nil }
        // literal
        if !ops[1].trimmingCharacters(in: .whitespaces).hasPrefix("[") {
            guard mn == "ldr", let target = asmAddress(ops[1], symbols) else { return nil }
            let base = hcAdd(addr, 4) & ~UInt64(3)
            let off = Int64(bitPattern: target &- base)
            if !wide && rt < 8 && off >= 0 && off <= 1020 && off % 4 == 0 {
                return hw(0x4800 | (UInt16(rt) << 8) | UInt16(off / 4))
            }
            guard off >= -4095, off <= 4095 else { return nil }
            let w1 = UInt16(0xF8DF - (off < 0 ? 0x0080 : 0))
            return word32(w1, UInt16((rt << 12) | Int(abs(off))))
        }
        guard let (mem, _) = asmParseMem(ops, at: 1, symbols),
              let base = mem.base, let rn = armReg(base) else { return nil }
        // 寄存器偏移 16 位
        if let indexName = mem.index, !wide, rt < 8, rn < 8, let rm = armReg(indexName), rm < 8,
           mem.shiftKind == nil {
            let opcodes = ["str": 0x5000, "strh": 0x5200, "strb": 0x5400, "ldrsb": 0x5600,
                           "ldr": 0x5800, "ldrh": 0x5A00, "ldrb": 0x5C00, "ldrsh": 0x5E00]
            guard let baseOpcode = opcodes[mn] else { return nil }
            return hw(UInt16(baseOpcode | (rm << 6) | (rn << 3) | rt))
        }
        let imm = mem.offset
        // SP 相对 16 位
        if !wide && rn == 13 && rt < 8 && (mn == "ldr" || mn == "str") &&
           imm >= 0 && imm <= 1020 && imm % 4 == 0 && !mem.postIndex && !mem.writeback {
            return hw((mn == "ldr" ? 0x9800 : 0x9000) | (UInt16(rt) << 8) | UInt16(imm / 4))
        }
        // 立即数 16 位
        if !wide && rt < 8 && rn < 8 && imm >= 0 && !mem.postIndex && !mem.writeback {
            switch mn {
            case "str", "ldr":
                if imm <= 124 && imm % 4 == 0 {
                    return hw((mn == "ldr" ? 0x6800 : 0x6000) | (UInt16(imm / 4) << 6) |
                              (UInt16(rn) << 3) | UInt16(rt))
                }
            case "strb", "ldrb":
                if imm <= 31 {
                    return hw((mn == "ldrb" ? 0x7800 : 0x7000) | (UInt16(imm) << 6) |
                              (UInt16(rn) << 3) | UInt16(rt))
                }
            case "strh", "ldrh":
                if imm <= 62 && imm % 2 == 0 {
                    return hw((mn == "ldrh" ? 0x8800 : 0x8000) | (UInt16(imm / 2) << 6) |
                              (UInt16(rn) << 3) | UInt16(rt))
                }
            default: break
            }
        }
        // 32 位形式
        let families: [String: (UInt16, UInt16)] = [ // (imm12族, imm8/寄存器族)
            "strb": (0xF880, 0xF800), "ldrb": (0xF890, 0xF810),
            "strh": (0xF8A0, 0xF820), "ldrh": (0xF8B0, 0xF830),
            "str": (0xF8C0, 0xF840), "ldr": (0xF8D0, 0xF850),
            "ldrsb": (0xF990, 0xF910), "ldrsh": (0xF9B0, 0xF930),
        ]
        guard let (imm12Base, imm8Base) = families[mn] else { return nil }
        if let indexName = mem.index {
            guard let rm = armReg(indexName) else { return nil }
            var shift = 0
            if let kind = mem.shiftKind {
                guard kind == "lsl", mem.shiftAmount >= 0, mem.shiftAmount <= 3 else { return nil }
                shift = mem.shiftAmount
            }
            return word32(imm8Base | UInt16(rn),
                          UInt16((rt << 12) | (shift << 4) | rm))
        }
        if !mem.postIndex && !mem.writeback && imm >= 0 && imm <= 4095 {
            return word32(imm12Base | UInt16(rn), UInt16((rt << 12) | Int(imm)))
        }
        guard imm >= -255, imm <= 255 else { return nil }
        let up = imm >= 0
        let pre = !mem.postIndex
        let writeback = mem.writeback || mem.postIndex
        var mode: UInt16 = 0x0800
        if pre { mode |= 0x0400 }
        if up { mode |= 0x0200 }
        if writeback { mode |= 0x0100 }
        return word32(imm8Base | UInt16(rn),
                      UInt16((rt << 12) | Int(mode) | Int(abs(imm))))
    }

    static func assembleThumbDataProc(_ mn: String, _ ops: [String], _ wide: Bool,
                                      _ symbols: [String: Address]) -> [UInt8]? {
        func hw(_ w: UInt16) -> [UInt8] { asmLE16(w) }
        func word32(_ w1: UInt16, _ w2: UInt16) -> [UInt8] { asmLE16(w1) + asmLE16(w2) }
        // 扩展/反转
        let extendOps = ["sxth": 0xB200, "sxtb": 0xB240, "uxth": 0xB280, "uxtb": 0xB2C0,
                         "rev": 0xBA00, "rev16": 0xBA40, "revsh": 0xBAC0]
        if let base = extendOps[mn], ops.count == 2,
           let rd = armReg(ops[0]), let rm = armReg(ops[1]), rd < 8, rm < 8 {
            return hw(UInt16(base | (rm << 3) | rd))
        }
        if mn == "add" || mn == "sub", ops.count == 2,
           ops[0].lowercased() == "sp", let n = asmNumber(ops[1], symbols) {
            guard n >= 0, n <= 508, n % 4 == 0 else { return nil }
            return hw((mn == "add" ? 0xB000 : 0xB080) | UInt16(n / 4))
        }
        if mn == "add", ops.count == 3, ops[1].lowercased() == "sp",
           let rd = armReg(ops[0]), rd < 8, let n = asmNumber(ops[2], symbols) {
            guard n >= 0, n <= 1020, n % 4 == 0 else { return nil }
            return hw(0xA800 | (UInt16(rd) << 8) | UInt16(n / 4))
        }
        // mov
        if mn == "mov" || mn == "movs" {
            guard ops.count == 2, let rd = armReg(ops[0]) else { return nil }
            if let rm = armReg(ops[1]) {
                if !wide && rd < 8 && rm < 8 {
                    return hw(mn == "movs" ? UInt16(0x0000 | (rm << 3) | rd)
                                           : UInt16(0x4600 | (rm << 3) | rd))
                }
                if !wide {
                    let dBit: UInt16 = rd >= 8 ? 0x0080 : 0
                    return hw(0x4600 | dBit | (UInt16(rm) << 3) | UInt16(rd & 7))
                }
                // mov.w rd, rm = orr.w rd, zr, rm
                return word32(0xEA4F, UInt16((rd << 8) | rm))
            }
            guard let n = asmNumber(ops[1], symbols) else { return nil }
            if !wide && mn == "movs" && rd < 8 && n >= 0 && n <= 255 {
                return hw(0x2000 | (UInt16(rd) << 8) | UInt16(n))
            }
            if n >= 0 && n <= 0xFFFF {
                // movw
                let imm16 = Int(n)
                let w1 = UInt16(0xF240 | (((imm16 >> 11) & 1) << 10) | ((imm16 >> 12) & 15))
                let w2 = UInt16((((imm16 >> 8) & 7) << 12) | (rd << 8) | (imm16 & 0xFF))
                return word32(w1, w2)
            }
            // mov.w 修正立即数
            guard let (i, imm3, imm8) = thumbExpandImmEncode(UInt32(bitPattern: Int32(truncatingIfNeeded: n))) else { return nil }
            let w1 = UInt16(0xF04F | (i << 10))
            let w2 = UInt16((imm3 << 12) | (rd << 8) | imm8)
            return word32(w1, w2)
        }
        // cmp
        if mn == "cmp" && ops.count == 2, let rn = armReg(ops[0]) {
            if let rm = armReg(ops[1]) {
                if !wide && rn < 8 && rm < 8 {
                    return hw(UInt16(0x4280 | (rm << 3) | rn))
                }
                if !wide {
                    let dBit: UInt16 = rn >= 8 ? 0x0080 : 0
                    return hw(0x4500 | dBit | (UInt16(rm) << 3) | UInt16(rn & 7))
                }
                return word32(UInt16(0xEBB0 | rn), UInt16((15 << 8) | rm))
            }
            guard let n = asmNumber(ops[1], symbols) else { return nil }
            if !wide && rn < 8 && n >= 0 && n <= 255 {
                return hw(0x2800 | (UInt16(rn) << 8) | UInt16(n))
            }
            guard let (i, imm3, imm8) = thumbExpandImmEncode(UInt32(bitPattern: Int32(truncatingIfNeeded: n))) else { return nil }
            return word32(UInt16(0xF1B0 | (i << 10) | rn),
                          UInt16((imm3 << 12) | (15 << 8) | imm8))
        }
        // adds/subs
        if mn == "adds" || mn == "subs" || mn == "add" || mn == "sub" {
            let isSub = mn.hasPrefix("sub")
            let setFlags = mn.hasSuffix("s")
            if ops.count == 2, let rdn = armReg(ops[0]), rdn < 8,
               let n = asmNumber(ops[1], symbols), n >= 0, n <= 255, !wide {
                return hw((isSub ? 0x3800 : 0x3000) | (UInt16(rdn) << 8) | UInt16(n))
            }
            guard ops.count == 3, let rd = armReg(ops[0]), let rn = armReg(ops[1]) else { return nil }
            if let rm = armReg(ops[2]) {
                if !wide && rd < 8 && rn < 8 && rm < 8 && setFlags {
                    return hw(UInt16((isSub ? 0x1A00 : 0x1800) | (rm << 6) | (rn << 3) | rd))
                }
                if !wide && !setFlags && rd == rn {
                    let dBit: UInt16 = rd >= 8 ? 0x0080 : 0
                    return hw(0x4400 | dBit | (UInt16(rm) << 3) | UInt16(rd & 7))
                }
                let w1 = UInt16((isSub ? 0xEBA0 : 0xEB00) | (setFlags ? 0x0010 : 0) | rn)
                return word32(w1, UInt16((rd << 8) | rm))
            }
            guard let n = asmNumber(ops[2], symbols) else { return nil }
            if !wide && rd < 8 && rn < 8 && n >= 0 && n <= 7 {
                return hw(UInt16((isSub ? 0x1E00 : 0x1C00) | (Int(n) << 6) | (rn << 3) | rd))
            }
            // add.w/sub.w 修正立即数或 12 位立即数（addw/subw）
            if n >= 0 && n <= 4095 && !setFlags {
                let w1 = UInt16((isSub ? 0xF2A0 : 0xF200) | (((Int(n) >> 11) & 1) << 10) | rn)
                let w2 = UInt16((((Int(n) >> 8) & 7) << 12) | (rd << 8) | (Int(n) & 0xFF))
                return word32(w1, w2)
            }
            guard let (i, imm3, imm8) = thumbExpandImmEncode(UInt32(bitPattern: Int32(truncatingIfNeeded: n))) else { return nil }
            let opcodeBase = isSub ? 0xF1A0 : 0xF100
            let w1 = UInt16(opcodeBase | (i << 10) | (setFlags ? 0x0010 : 0) | rn)
            let w2 = UInt16((imm3 << 12) | (rd << 8) | imm8)
            return word32(w1, w2)
        }
        // 移位立即数
        if ["lsls", "lsrs", "asrs", "lsl", "lsr", "asr"].contains(mn) && ops.count == 3,
           let rd = armReg(ops[0]), let rm = armReg(ops[1]),
           let n = asmNumber(ops[2], symbols) {
            if !wide && rd < 8 && rm < 8 && n >= 0 && n <= 31 {
                let bases = ["lsl": 0x0000, "lsr": 0x0800, "asr": 0x1000]
                let base = bases[String(mn.prefix(3))]!
                return hw(UInt16(base | (Int(n) << 6) | (rm << 3) | rd))
            }
            // 宽形式：mov.w rd, rm, shift #n（orr.w）
            let shiftTypes = ["lsl": 0, "lsr": 1, "asr": 2]
            guard let shiftType = shiftTypes[String(mn.prefix(3))], n >= 0, n <= 31 else { return nil }
            let imm3 = (Int(n) >> 2) & 7, imm2 = Int(n) & 3
            let w2 = UInt16((imm3 << 12) | (rd << 8) | (imm2 << 6) | (shiftType << 4) | rm)
            return word32(0xEA4F, w2)
        }
        // 两寄存器数据处理
        let twoReg = ["ands": 0, "eors": 1, "lsls": 2, "lsrs": 3, "asrs": 4, "adcs": 5,
                      "sbcs": 6, "rors": 7, "tst": 8, "rsbs": 9, "cmp": 10, "cmn": 11,
                      "orrs": 12, "muls": 13, "bics": 14, "mvns": 15]
        if let opcode = twoReg[mn], ops.count == 2,
           let rd = armReg(ops[0]), let rm = armReg(ops[1]), rd < 8, rm < 8, !wide {
            return hw(UInt16(0x4000 | (opcode << 6) | (rm << 3) | rd))
        }
        if mn == "neg" || mn == "negs", ops.count == 2,
           let rd = armReg(ops[0]), let rm = armReg(ops[1]), rd < 8, rm < 8 {
            return hw(UInt16(0x4240 | (rm << 3) | rd))
        }
        if mn == "mul" && ops.count == 3, let rd = armReg(ops[0]),
           let rn = armReg(ops[1]), let rm = armReg(ops[2]) {
            if !wide && rd < 8 && rn == rd && rm < 8 {
                return hw(UInt16(0x4340 | (rm << 3) | rd))
            }
            return word32(UInt16(0xFB00 | rn), UInt16((15 << 12) | (rd << 8) | rm))
        }
        // 通用宽数据处理寄存器/立即数
        let wideOps = ["and": 0, "bic": 1, "orr": 2, "orn": 3, "eor": 4, "add": 8,
                       "adc": 10, "sbc": 11, "sub": 13, "rsb": 14]
        var baseName = mn
        var setFlags = false
        if baseName.hasSuffix("s"), wideOps[String(baseName.dropLast())] != nil {
            setFlags = true
            baseName = String(baseName.dropLast())
        }
        if let opcode = wideOps[baseName], ops.count == 3,
           let rd = armReg(ops[0]), let rn = armReg(ops[1]) {
            if let rm = armReg(ops[2]) {
                let w1 = UInt16(0xEA00 | (opcode << 5) | (setFlags ? 0x0010 : 0) | rn)
                return word32(w1, UInt16((rd << 8) | rm))
            }
            guard let n = asmNumber(ops[2], symbols),
                  let (i, imm3, imm8) = thumbExpandImmEncode(UInt32(bitPattern: Int32(truncatingIfNeeded: n))) else { return nil }
            let w1 = UInt16(0xF000 | (i << 10) | (opcode << 5) | (setFlags ? 0x0010 : 0) | rn)
            let w2 = UInt16((imm3 << 12) | (rd << 8) | imm8)
            return word32(w1, w2)
        }
        if mn == "tst" && ops.count == 2, let rn = armReg(ops[0]) {
            if let rm = armReg(ops[1]) {
                return word32(UInt16(0xEA10 | rn), UInt16((15 << 8) | rm))
            }
            guard let n = asmNumber(ops[1], symbols),
                  let (i, imm3, imm8) = thumbExpandImmEncode(UInt32(bitPattern: Int32(truncatingIfNeeded: n))) else { return nil }
            return word32(UInt16(0xF010 | (i << 10) | rn), UInt16((imm3 << 12) | (15 << 8) | imm8))
        }
        return nil
    }

    static func assemblePPC(_ input: AsmInput, _ addr: Address, _ symbols: [String: Address]) -> [UInt8]? {
        let mn = input.mnemonic
        let ops = input.operands
        func word(_ w: UInt32) -> [UInt8] { asmBE32(w) }
        func reg(_ raw: String) -> Int? {
            let s = raw.trimmingCharacters(in: .whitespaces).lowercased()
            guard s.hasPrefix("r"), let n = Int(s.dropFirst()), n >= 0, n <= 31 else { return nil }
            return n
        }
        switch mn {
        case "nop": return word(0x6000_0000)
        case "blr": return word(0x4E80_0020)
        case "bctr": return word(0x4E80_0420)
        case "sc": return word(0x4400_0002)
        case "sync": return word(0x7C00_04AC)
        case "isync": return word(0x4C00_012C)
        case "eieio": return word(0x7C00_06AC)
        case "mflr":
            guard ops.count == 1, let rt = reg(ops[0]) else { return nil }
            return word(0x7C08_02A6 | (UInt32(rt) << 21))
        case "mtlr":
            guard ops.count == 1, let rs = reg(ops[0]) else { return nil }
            return word(0x7C08_03A6 | (UInt32(rs) << 21))
        case "mfctr":
            guard ops.count == 1, let rt = reg(ops[0]) else { return nil }
            return word(0x7C09_02A6 | (UInt32(rt) << 21))
        case "mtctr":
            guard ops.count == 1, let rs = reg(ops[0]) else { return nil }
            return word(0x7C09_03A6 | (UInt32(rs) << 21))
        case "b", "bl", "ba", "bla":
            guard ops.count == 1, let target = asmAddress(ops[0], symbols) else { return nil }
            let absolute = mn.hasSuffix("a")
            let off = absolute ? Int64(bitPattern: target) : Int64(bitPattern: target &- addr)
            guard off % 4 == 0, off >= -(1 << 25), off < (1 << 25) else { return nil }
            var w: UInt32 = 0x4800_0000 | (UInt32(bitPattern: Int32(off)) & 0x03FF_FFFC)
            if absolute { w |= 2 }
            if mn.hasPrefix("bl") { w |= 1 }
            return word(w)
        case "beq", "bne", "blt", "bgt", "ble", "bge", "beql", "bnel", "bltl", "bgtl":
            guard ops.count == 1 || ops.count == 2,
                  let target = asmAddress(ops[ops.count - 1], symbols) else { return nil }
            let table: [String: (Int, Int)] = ["beq": (12, 2), "bne": (4, 2), "blt": (12, 0),
                                               "bgt": (12, 1), "ble": (4, 1), "bge": (4, 0)]
            let base = String(mn.prefix(3))
            guard let (bo, bi) = table[base] else { return nil }
            let off = Int64(bitPattern: target &- addr)
            guard off % 4 == 0, off >= -32768, off < 32768 else { return nil }
            var w: UInt32 = 0x4000_0000 | (UInt32(bo) << 21) | (UInt32(bi) << 16) |
                (UInt32(bitPattern: Int32(off)) & 0xFFFC)
            if mn.hasSuffix("l") { w |= 1 }
            return word(w)
        case "li", "lis":
            guard ops.count == 2, let rt = reg(ops[0]),
                  let n = asmNumber(ops[1], symbols), n >= -32768, n <= 0xFFFF else { return nil }
            let opcode: UInt32 = mn == "li" ? 0x3800_0000 : 0x3C00_0000
            return word(opcode | (UInt32(rt) << 21) | (UInt32(bitPattern: Int32(n)) & 0xFFFF))
        case "addi", "addis", "addic", "subfic", "mulli":
            guard ops.count == 3, let rt = reg(ops[0]), let ra = reg(ops[1]),
                  let n = asmNumber(ops[2], symbols), n >= -32768, n <= 32767 else { return nil }
            let opcodes: [String: UInt32] = ["addi": 14, "addis": 15, "addic": 12, "subfic": 8, "mulli": 7]
            return word((opcodes[mn]! << 26) | (UInt32(rt) << 21) | (UInt32(ra) << 16) |
                        (UInt32(bitPattern: Int32(n)) & 0xFFFF))
        case "ori", "oris", "xori", "xoris", "andi.", "andis.":
            guard ops.count == 3, let ra = reg(ops[0]), let rs = reg(ops[1]),
                  let n = asmNumber(ops[2], symbols), n >= 0, n <= 0xFFFF else { return nil }
            let opcodes: [String: UInt32] = ["ori": 24, "oris": 25, "xori": 26, "xoris": 27,
                                             "andi.": 28, "andis.": 29]
            return word((opcodes[mn]! << 26) | (UInt32(rs) << 21) | (UInt32(ra) << 16) | UInt32(n))
        case "cmpwi", "cmplwi":
            var index = 0
            var cr = 0
            if ops.count == 3 {
                let crText = ops[0].lowercased()
                guard crText.hasPrefix("cr"), let c = Int(crText.dropFirst()), c >= 0, c <= 7 else { return nil }
                cr = c; index = 1
            }
            guard ops.count == index + 2, let ra = reg(ops[index]),
                  let n = asmNumber(ops[index + 1], symbols) else { return nil }
            let opcode: UInt32 = mn == "cmpwi" ? 11 : 10
            return word((opcode << 26) | (UInt32(cr) << 23) | (UInt32(ra) << 16) |
                        (UInt32(bitPattern: Int32(n)) & 0xFFFF))
        case "mr":
            guard ops.count == 2, let ra = reg(ops[0]), let rs = reg(ops[1]) else { return nil }
            return word(0x7C00_0378 | (UInt32(rs) << 21) | (UInt32(ra) << 16) | (UInt32(rs) << 11))
        case "lwz", "stw", "lbz", "stb", "lhz", "sth", "lha", "lwzu", "stwu":
            guard ops.count == 2, let rt = reg(ops[0]) else { return nil }
            // 形式 off(ra)
            let memText = ops[1].trimmingCharacters(in: .whitespaces)
            guard let open = memText.firstIndex(of: "("), memText.hasSuffix(")") else { return nil }
            let offText = String(memText[..<open])
            let baseText = String(memText[memText.index(after: open)..<memText.index(before: memText.endIndex)])
            let off = offText.isEmpty ? 0 : asmNumber(offText, symbols)
            guard let offset = off, offset >= -32768, offset <= 32767,
                  let ra = reg(baseText) else { return nil }
            let opcodes: [String: UInt32] = ["lwz": 32, "lwzu": 33, "lbz": 34, "stw": 36,
                                             "stwu": 37, "stb": 38, "lhz": 40, "lha": 42, "sth": 44]
            return word((opcodes[mn]! << 26) | (UInt32(rt) << 21) | (UInt32(ra) << 16) |
                        (UInt32(bitPattern: Int32(offset)) & 0xFFFF))
        default:
            break
        }
        // 三寄存器 opcode31
        let xoTable: [String: Int] = ["add": 266, "subf": 40, "mullw": 235, "divw": 491,
                                      "divwu": 459, "and": 28, "or": 444, "xor": 316,
                                      "nand": 476, "nor": 124, "eqv": 284, "andc": 60,
                                      "orc": 412, "slw": 24, "srw": 536, "sraw": 792]
        if let xo = xoTable[mn], ops.count == 3 {
            let logical: Set<String> = ["and", "or", "xor", "nand", "nor", "eqv", "andc", "orc", "slw", "srw", "sraw"]
            if logical.contains(mn) {
                guard let ra = reg(ops[0]), let rs = reg(ops[1]), let rb = reg(ops[2]) else { return nil }
                return word(0x7C00_0000 | (UInt32(rs) << 21) | (UInt32(ra) << 16) |
                            (UInt32(rb) << 11) | (UInt32(xo) << 1))
            }
            guard let rt = reg(ops[0]), let ra = reg(ops[1]), let rb = reg(ops[2]) else { return nil }
            return word(0x7C00_0000 | (UInt32(rt) << 21) | (UInt32(ra) << 16) |
                        (UInt32(rb) << 11) | (UInt32(xo) << 1))
        }
        if mn == "neg" && ops.count == 2, let rt = reg(ops[0]), let ra = reg(ops[1]) {
            return word(0x7C00_00D0 | (UInt32(rt) << 21) | (UInt32(ra) << 16))
        }
        if mn == "srawi" && ops.count == 3, let ra = reg(ops[0]), let rs = reg(ops[1]),
           let n = asmNumber(ops[2], symbols), n >= 0, n <= 31 {
            return word(0x7C00_0670 | (UInt32(rs) << 21) | (UInt32(ra) << 16) | (UInt32(n) << 11))
        }
        if (mn == "slwi" || mn == "srwi") && ops.count == 3, let ra = reg(ops[0]),
           let rs = reg(ops[1]), let n = asmNumber(ops[2], symbols), n >= 0, n <= 31 {
            if mn == "slwi" {
                return word(0x5400_0000 | (UInt32(rs) << 21) | (UInt32(ra) << 16) |
                            (UInt32(n) << 11) | (UInt32(31 - n) << 1))
            }
            return word(0x5400_0000 | (UInt32(rs) << 21) | (UInt32(ra) << 16) |
                        (UInt32(32 - n) << 11) | (UInt32(32 - n) << 6) | (31 << 1))
        }
        return nil
    }
}

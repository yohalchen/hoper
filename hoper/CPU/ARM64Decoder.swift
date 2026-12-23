import Foundation

// AArch64（ARM64/ARM64e）解码器：常用整数 / 加载存储 / 分支 / FP-SIMD 标量 / PAC。
// 未知编码返回 ".word 0x........"（length 4），保证线性扫描不中断。

enum AArch64Backend {
    // 寄存器名：31 在 sp 语境为 sp/wsp，否则 xzr/wzr。
    static func x(_ n: Int, sp: Bool = false) -> String {
        n == 31 ? (sp ? "sp" : "xzr") : "x\(n)"
    }
    static func w(_ n: Int, sp: Bool = false) -> String {
        n == 31 ? (sp ? "wsp" : "wzr") : "w\(n)"
    }
    static func r(_ n: Int, sf: Bool, sp: Bool = false) -> String { sf ? x(n, sp: sp) : w(n, sp: sp) }
    static func v(_ n: Int, _ kind: String) -> String { "\(kind)\(n)" } // s/d/q/b/h

    /// 逻辑立即数位掩码解码（DecodeBitMasks），失败返回 nil。
    static func bitMask(sf: Bool, n: Int, immr: Int, imms: Int) -> UInt64? {
        let len: Int
        if n == 1 { len = 6 }
        else if (imms & 0x20) == 0 { len = 5 }
        else if (imms & 0x10) == 0 { len = 4 }
        else if (imms & 0x08) == 0 { len = 3 }
        else if (imms & 0x04) == 0 { len = 2 }
        else if (imms & 0x02) == 0 { len = 1 }
        else { return nil }
        if !sf && len == 6 { return nil }
        let levels = (1 << len) - 1
        let s = imms & levels
        let r = immr & levels
        if s == levels { return nil }
        let esize = 1 << len
        var welem: UInt64 = (s == 63) ? UInt64.max : ((UInt64(1) << UInt64(s + 1)) - 1)
        // 循环右移 r 位（在 esize 内）
        if r != 0 {
            welem = (welem >> UInt64(r)) | (welem << UInt64(esize - r))
            if esize < 64 { welem &= (UInt64(1) << UInt64(esize)) - 1 }
        }
        var result: UInt64 = 0
        var i = 0
        while i < 64 {
            result |= welem << UInt64(i)
            i += esize
        }
        return sf ? result : (result & 0xFFFF_FFFF)
    }

    static func shiftText(_ shift: Int, _ amount: Int) -> String {
        if amount == 0 && shift == 0 { return "" }
        let names = ["lsl", "lsr", "asr", "ror"]
        return ", \(names[shift & 3]) #\(amount)"
    }
    static func extendText(_ option: Int, _ amount: Int) -> String {
        let names = ["uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"]
        let base = ", \(names[option & 7])"
        return amount == 0 ? base : base + " #\(amount)"
    }

    static func sysRegName(_ w: UInt32) -> String {
        let field = (w >> 5) & 0x7FFF
        // 键为 (已知 MRS 编码 >> 5) & 0x7FFF
        let table: [UInt32: String] = [
            0x5A10: "nzcv", 0x5A11: "daif", 0x4212: "currentel", 0x4208: "sp_el0",
            0x5800: "ctr_el0", 0x5807: "dczid_el0", 0x5A20: "fpcr", 0x5A21: "fpsr",
            0x5E82: "tpidr_el0", 0x5E83: "tpidrro_el0", 0x5F02: "cntvct_el0",
            0x5F00: "cntfrq_el0", 0x4000: "midr_el1", 0x4005: "mpidr_el1",
            0x4080: "sctlr_el1", 0x4020: "tcr_el1", 0x4100: "ttbr0_el1",
            0x4101: "ttbr1_el1", 0x4400: "esr_el1", 0x4401: "far_el1",
            0x5A00: "id_aa64pfr0_el1", 0x5A08: "id_aa64isar0_el1",
        ]
        if let name = table[field] { return name }
        // 通用 S<op0>_<op1>_C<CRn>_C<CRm>_<op2> 形式
        let op0 = 2 + Int((field >> 14) & 1), op1 = Int((field >> 11) & 7)
        let crn = Int((field >> 7) & 15), crm = Int((field >> 3) & 15), op2 = Int(field & 7)
        return "s\(op0)_\(op1)_c\(crn)_c\(crm)_\(op2)"
    }

    static func decode(_ bytes: [UInt8], _ addr: Address) -> DecodedInstruction? {
        guard let w = hcLE32(bytes) else { return nil }
        let rd = Int(w & 31), rn = Int((w >> 5) & 31), rm = Int((w >> 16) & 31)
        let sf = (w & 0x8000_0000) != 0
        func ins(_ m: String, _ o: String = "", _ k: BranchKind = .none, t: Address? = nil,
                 mem: [Address] = [], rd rdRegs: [String] = [], wr: [String] = []) -> DecodedInstruction {
            hcInsn(addr, 4, m, o, k, target: t, mem: mem, reads: hcDedup(rdRegs), writes: hcDedup(wr), bytes: bytes)
        }
        func word() -> DecodedInstruction { ins(".word", hcHex32(w)) }

        // ---- 精确 / PAC / 提示 / 屏障 ----
        switch w {
        case 0xD503_201F: return ins("nop")
        case 0xD503_233F: return ins("paciasp", "", .none, rd: ["lr", "sp"], wr: ["lr"])
        case 0xD503_237F: return ins("pacibsp", "", .none, rd: ["lr", "sp"], wr: ["lr"])
        case 0xD503_23BF: return ins("autiasp", "", .none, rd: ["lr", "sp"], wr: ["lr"])
        case 0xD503_23FF: return ins("autibsp", "", .none, rd: ["lr", "sp"], wr: ["lr"])
        case 0xD503_20FF: return ins("xpaclri", "", .none, rd: ["lr"], wr: ["lr"])
        case 0xD503_211F: return ins("pacia1716", "", .none, rd: ["x16", "x17"], wr: ["x17"])
        case 0xD503_215F: return ins("pacib1716", "", .none, rd: ["x16", "x17"], wr: ["x17"])
        case 0xD503_219F: return ins("autia1716", "", .none, rd: ["x16", "x17"], wr: ["x17"])
        case 0xD503_21DF: return ins("autib1716", "", .none, rd: ["x16", "x17"], wr: ["x17"])
        case 0xD503_305F: return ins("clrex")
        case 0xD69F_03E0: return ins("eret", "", .ret, rd: ["elr_el1"])
        case 0xD6BF_03E0: return ins("drps", "", .ret)
        case 0xD65F_0AFF: return ins("retaa", "", .ret, rd: ["lr", "sp"])
        case 0xD65F_0BFF: return ins("retab", "", .ret, rd: ["lr", "sp"])
        default: break
        }
        // DMB/DSB/ISB：0xD5033x9F / xBF / xDF，x 为 option
        if (w & 0xFFFF_F09F) == 0xD503_309F || (w & 0xFFFF_F09F) == 0xD503_30BF || (w & 0xFFFF_F09F) == 0xD503_30DF {
            let kind = (w & 0xFFFF_F09F) == 0xD503_309F ? "dmb" : ((w & 0xFFFF_F09F) == 0xD503_30BF ? "dsb" : "isb")
            let opt = Int((w >> 8) & 15)
            let opts = ["oshld", "oshst", "osh", "nshld", "nshst", "nsh", "ishld", "ishst",
                        "ish", "ld", "st", "sy"]
            let optText = opt >= 4 && opt - 4 < opts.count ? opts[opt - 4] : "#\(opt)"
            return ins(kind, optText)
        }
        // HINT 空间
        if (w & 0xFFFF_F01F) == 0xD503_201F {
            let imm = Int((w >> 5) & 0x7F)
            let names = [1: "yield", 2: "wfe", 3: "wfi", 4: "sev", 5: "sevl", 6: "dgh",
                         7: "xpaclri", 32: "bti", 34: "bti c", 36: "bti j", 38: "bti jc"]
            if let n = names[imm] { return ins(n) }
            return ins("hint", "#\(imm)")
        }
        // 异常生成：SVC/HVC/SMC/BRK/HLT/DCPSn
        if (w >> 24) == 0xD4 {
            let opc = Int((w >> 21) & 7), imm16 = Int((w >> 5) & 0xFFFF), ll = Int(w & 3)
            switch (opc, ll) {
            case (0, 1): return ins("svc", "#\(imm16)", .trap)
            case (0, 2): return ins("hvc", "#\(imm16)", .trap)
            case (0, 3): return ins("smc", "#\(imm16)", .trap)
            case (1, 0): return ins("brk", "#\(imm16)", .trap)
            case (2, 0): return ins("hlt", "#\(imm16)", .trap)
            case (5, 1): return ins("dcps1", "#\(imm16)", .trap)
            case (5, 2): return ins("dcps2", "#\(imm16)", .trap)
            case (5, 3): return ins("dcps3", "#\(imm16)", .trap)
            default: return word()
            }
        }
        // 系统寄存器 MSR/MRS 与 SYS/SYSL、MSR 立即数（DAIFSet 等）
        if (w & 0xFFE0_0000) == 0xD520_0000 { // MRS
            return ins("mrs", "\(x(rd)), \(sysRegName(w))", wr: [x(rd)])
        }
        if (w & 0xFFF0_0000) == 0xD510_0000 { // MSR (register)，排除 SYS 空间高位
            return ins("msr", "\(sysRegName(w)), \(x(rd))", rd: [x(rd)])
        }
        if (w & 0xFFF8_0000) == 0xD508_0000 { // SYS
            let op1 = Int((w >> 16) & 7), crn = Int((w >> 12) & 15)
            let crm = Int((w >> 8) & 15), op2 = Int((w >> 5) & 7)
            // 常见缓存维护别名
            if op1 == 3 && crn == 7 {
                let cacheOps = [1: "dc ivac", 9: "dc isw", 10: "dc csw", 11: "dc cisw",
                                13: "dc cvac", 14: "dc cvau", 15: "dc civac"]
                if crm == 6 || crm == 14, let n = cacheOps[crm == 6 ? op2 : op2 + 8] {
                    _ = n
                }
            }
            if op1 == 3 && crn == 7 && crm == 11 && op2 == 1 {
                return ins("dc cvau", x(rd), rd: [x(rd)])
            }
            if op1 == 3 && crn == 7 && crm == 5 && op2 == 1 {
                return ins("ic ivau", x(rd), rd: [x(rd)])
            }
            if op1 == 3 && crn == 7 && crm == 10 && op2 == 1 {
                return ins("dc cvac", x(rd), rd: [x(rd)])
            }
            if op1 == 3 && crn == 7 && crm == 14 && op2 == 1 {
                return ins("dc civac", x(rd), rd: [x(rd)])
            }
            return ins("sys", "#\(op1), c\(crn), c\(crm), #\(op2), \(x(rd))", rd: [x(rd)])
        }
        if (w & 0xFFF0_0000) == 0xD500_0000 { // MSR 立即数 / 其它系统
            let pstate = Int((w >> 5) & 0x7FFF)
            let names = [0x5A01: "daifset", 0x5A00: "daifclr", 0x5806: "spsel", 0x5A40: "uao"]
            if let n = names[pstate] {
                return ins("msr", "\(n), #\(Int((w >> 8) & 15))")
            }
            return ins("msr", "\(sysRegName(w)), #\(Int((w >> 8) & 15))")
        }

        // ---- 分支 ----
        let top6 = Int(w >> 26)
        if top6 == 0b000101 || top6 == 0b100101 { // B / BL
            let off = hcSignExtend(UInt64(w & 0x03FF_FFFF), bits: 26) * 4
            let target = hcAdd(addr, off)
            let isCall = top6 == 0b100101
            return ins(isCall ? "bl" : "b", hcHex(target), isCall ? .call : .unconditional,
                       t: target, wr: isCall ? ["lr"] : [])
        }
        if (w & 0xFF00_0010) == 0x5400_0000 || (w & 0xFF00_0010) == 0x5400_0010 { // B.cond / BC.cond
            let off = hcSignExtend(UInt64((w >> 5) & 0x7FFFF), bits: 19) * 4
            let target = hcAdd(addr, off)
            let bc = (w & 0x10) != 0
            return ins((bc ? "bc." : "b.") + hcCond(Int(w & 15)), hcHex(target), .conditional, t: target)
        }
        if (w & 0x7F00_0000) == 0x3400_0000 || (w & 0x7F00_0000) == 0x3500_0000 { // CBZ/CBNZ
            let off = hcSignExtend(UInt64((w >> 5) & 0x7FFFF), bits: 19) * 4
            let target = hcAdd(addr, off)
            let name = (w & 0x0100_0000) == 0 ? "cbz" : "cbnz"
            return ins(name, "\(r(rd, sf: sf)), \(hcHex(target))", .conditional, t: target, rd: [r(rd, sf: sf)])
        }
        if (w & 0x7F00_0000) == 0x3600_0000 || (w & 0x7F00_0000) == 0x3700_0000 { // TBZ/TBNZ
            let bit = (sf ? 32 : 0) + Int((w >> 19) & 31)
            let off = hcSignExtend(UInt64((w >> 5) & 0x3FFF), bits: 14) * 4
            let target = hcAdd(addr, off)
            let name = (w & 0x0100_0000) == 0 ? "tbz" : "tbnz"
            return ins(name, "\(x(rd)), #\(bit), \(hcHex(target))", .conditional, t: target, rd: [x(rd)])
        }
        // BR/BLR/RET 与 PAC 分支（BRAAZ/BLRAAZ/BRAA/BLRAA）
        if (w & 0xFFFF_FC1F) == 0xD61F_0000 { return ins("br", x(rn), .indirect, rd: [x(rn)]) }
        if (w & 0xFFFF_FC1F) == 0xD63F_0000 { return ins("blr", x(rn), .call, rd: [x(rn)], wr: ["lr"]) }
        if (w & 0xFFFF_FC1F) == 0xD65F_0000 {
            return ins("ret", rn == 30 ? "" : x(rn), .ret, rd: [x(rn)])
        }
        if (w & 0xFFFF_FC1F) == 0xD61F_081F { return ins("braaz", x(rn), .indirect, rd: [x(rn), "sp"]) }
        if (w & 0xFFFF_FC1F) == 0xD63F_081F { return ins("blraaz", x(rn), .call, rd: [x(rn), "sp"], wr: ["lr"]) }
        if (w & 0xFFFF_F800) == 0xD71F_0800 {
            return ins("braa", "\(x(rn)), \(x(Int((w >> 10) & 31)))", .indirect, rd: [x(rn)])
        }
        if (w & 0xFFFF_F800) == 0xD73F_0800 {
            return ins("blraa", "\(x(rn)), \(x(Int((w >> 10) & 31)))", .call, rd: [x(rn)], wr: ["lr"])
        }
        // PAC 数据处理：PACIA/PACIB/AUTIA/AUTIB/XPACI/XPACD
        if (w & 0xFFFF_FC00) == 0xDAC1_0000 { return ins("pacia", "\(x(rd)), \(x(rn))", rd: [x(rd), x(rn)], wr: [x(rd)]) }
        if (w & 0xFFFF_FC00) == 0xDAC1_0400 { return ins("pacib", "\(x(rd)), \(x(rn))", rd: [x(rd), x(rn)], wr: [x(rd)]) }
        if (w & 0xFFFF_FC00) == 0xDAC1_0800 { return ins("autia", "\(x(rd)), \(x(rn))", rd: [x(rd), x(rn)], wr: [x(rd)]) }
        if (w & 0xFFFF_FC00) == 0xDAC1_0C00 { return ins("autib", "\(x(rd)), \(x(rn))", rd: [x(rd), x(rn)], wr: [x(rd)]) }
        if (w & 0xFFFF_FFE0) == 0xDAC1_43E0 { return ins("xpaci", x(rd), rd: [x(rd)], wr: [x(rd)]) }
        if (w & 0xFFFF_FFE0) == 0xDAC1_47E0 { return ins("xpacd", x(rd), rd: [x(rd)], wr: [x(rd)]) }
        if (w & 0xFFFF_FC00) == 0xDAC1_1000 { return ins("paciza", x(rd), rd: [x(rd)], wr: [x(rd)]) }
        if (w & 0xFFFF_FC00) == 0xDAC1_1400 { return ins("pacizb", x(rd), rd: [x(rd)], wr: [x(rd)]) }

        // ---- ADR / ADRP ----
        if (w & 0x9F00_0000) == 0x1000_0000 || (w & 0x9F00_0000) == 0x9000_0000 {
            let isPage = (w & 0x8000_0000) != 0
            let immlo = UInt64((w >> 29) & 3), immhi = UInt64((w >> 5) & 0x7FFFF)
            let imm = hcSignExtend((immhi << 2) | immlo, bits: 21)
            let target = isPage ? hcAdd(addr & ~UInt64(0xFFF), imm * 4096) : hcAdd(addr, imm)
            return ins(isPage ? "adrp" : "adr", "\(x(rd)), \(hcHex(target))",
                       mem: [target], wr: [x(rd)])
        }

        // ---- 数据处理立即数 ----
        let dpImm = w & 0xFF80_0000
        if dpImm == 0x1100_0000 || dpImm == 0x9100_0000 || dpImm == 0x3100_0000 || dpImm == 0xB100_0000 ||
           dpImm == 0x5100_0000 || dpImm == 0xD100_0000 || dpImm == 0x7100_0000 || dpImm == 0xF100_0000 {
            let isSub = (w & 0x4000_0000) != 0, setFlags = (w & 0x2000_0000) != 0
            let imm12 = Int((w >> 10) & 0xFFF), sh = (w & 0x0040_0000) != 0
            let imm = sh ? imm12 << 12 : imm12
            let rdS = r(rd, sf: sf, sp: !setFlags), rnS = r(rn, sf: sf, sp: true)
            if setFlags && rd == 31 {
                return ins(isSub ? "cmp" : "cmn", "\(rnS), #\(hcHex(UInt64(imm)))", rd: [rnS])
            }
            if !isSub && !setFlags && imm == 0 && (rd == 31 || rn == 31) {
                return ins("mov", "\(rdS), \(rnS)", rd: [rnS], wr: [rdS])
            }
            let name = (isSub ? "sub" : "add") + (setFlags ? "s" : "")
            let immText = sh ? "#\(hcHex(UInt64(imm12))), lsl #12" : "#\(hcHex(UInt64(imm)))"
            return ins(name, "\(rdS), \(rnS), \(immText)", rd: [rnS], wr: setFlags ? [rdS] : [rdS])
        }
        if dpImm == 0x1200_0000 || dpImm == 0x9200_0000 || dpImm == 0x3200_0000 || dpImm == 0xB200_0000 ||
           dpImm == 0x5200_0000 || dpImm == 0xD200_0000 || dpImm == 0x7200_0000 || dpImm == 0xF200_0000 {
            let opc = Int((w >> 29) & 3)
            let nBit = Int((w >> 22) & 1), immr = Int((w >> 16) & 63), imms = Int((w >> 10) & 63)
            guard let mask = bitMask(sf: sf, n: nBit, immr: immr, imms: imms) else { return word() }
            let names = ["and", "orr", "eor", "ands"]
            let rdS = r(rd, sf: sf, sp: opc != 3), rnS = r(rn, sf: sf)
            if opc == 1 && rn == 31 { return ins("mov", "\(rdS), #\(hcHex(mask))", wr: [rdS]) }
            if opc == 3 && rd == 31 { return ins("tst", "\(rnS), #\(hcHex(mask))", rd: [rnS]) }
            return ins(names[opc], "\(rdS), \(rnS), #\(hcHex(mask))", rd: [rnS], wr: [rdS])
        }
        if dpImm == 0x1280_0000 || dpImm == 0x9280_0000 || dpImm == 0x5280_0000 || dpImm == 0xD280_0000 ||
           dpImm == 0x7280_0000 || dpImm == 0xF280_0000 { // MOVN/MOVZ/MOVK
            let opc = Int((w >> 29) & 3), hw = Int((w >> 21) & 3)
            let imm16 = Int((w >> 5) & 0xFFFF)
            if !sf && hw >= 2 { return word() }
            let names = [0: "movn", 2: "movz", 3: "movk"]
            guard let name = names[opc] else { return word() }
            let rdS = r(rd, sf: sf)
            let shift = hw * 16
            if opc == 2 && shift == 0 { return ins("mov", "\(rdS), #\(hcHex(UInt64(imm16)))", wr: [rdS]) }
            if opc == 0 && shift == 0 {
                let val = sf ? ~UInt64(imm16) : UInt64(~UInt32(imm16))
                return ins("mov", "\(rdS), #\(hcHex(val))", wr: [rdS])
            }
            let suffix = shift == 0 ? "" : ", lsl #\(shift)"
            return ins(name, "\(rdS), #\(hcHex(UInt64(imm16)))\(suffix)",
                       rd: opc == 3 ? [rdS] : [], wr: [rdS])
        }
        if dpImm == 0x1300_0000 || dpImm == 0x9300_0000 || dpImm == 0x3300_0000 || dpImm == 0xB300_0000 ||
           dpImm == 0x5300_0000 || dpImm == 0xD300_0000 { // SBFM/BFM/UBFM
            let opc = Int((w >> 29) & 3)
            let immr = Int((w >> 16) & 63), imms = Int((w >> 10) & 63)
            let rdS = r(rd, sf: sf), rnS = r(rn, sf: sf)
            let maxBit = sf ? 63 : 31
            if opc == 0 { // sbfm 别名
                if immr == 0 && imms == 7 { return ins("sxtb", "\(rdS), \(Self.w(rn))", rd: [Self.w(rn)], wr: [rdS]) }
                if immr == 0 && imms == 15 { return ins("sxth", "\(rdS), \(Self.w(rn))", rd: [Self.w(rn)], wr: [rdS]) }
                if sf && immr == 0 && imms == 31 { return ins("sxtw", "\(rdS), \(Self.w(rn))", rd: [Self.w(rn)], wr: [rdS]) }
                if imms == maxBit { return ins("asr", "\(rdS), \(rnS), #\(immr)", rd: [rnS], wr: [rdS]) }
                return ins("sbfm", "\(rdS), \(rnS), #\(immr), #\(imms)", rd: [rnS], wr: [rdS])
            }
            if opc == 2 { // ubfm 别名
                if immr == 0 && imms == 7 { return ins("uxtb", "\(rdS), \(Self.w(rn))", rd: [Self.w(rn)], wr: [rdS]) }
                if immr == 0 && imms == 15 { return ins("uxth", "\(rdS), \(Self.w(rn))", rd: [Self.w(rn)], wr: [rdS]) }
                if imms == maxBit { return ins("lsr", "\(rdS), \(rnS), #\(immr)", rd: [rnS], wr: [rdS]) }
                if imms + 1 == immr || (immr != 0 && imms == maxBit - immr) {
                    // lsl 别名条件：imms = maxBit-immr
                    if imms == maxBit - immr {
                        return ins("lsl", "\(rdS), \(rnS), #\(immr == 0 ? 0 : (maxBit + 1 - immr))", rd: [rnS], wr: [rdS])
                    }
                }
                if immr <= imms {
                    return ins("ubfx", "\(rdS), \(rnS), #\(immr), #\(imms - immr + 1)", rd: [rnS], wr: [rdS])
                }
                return ins("ubfm", "\(rdS), \(rnS), #\(immr), #\(imms)", rd: [rnS], wr: [rdS])
            }
            return ins("bfm", "\(rdS), \(rnS), #\(immr), #\(imms)", rd: [rnS], wr: [rdS])
        }
        if dpImm == 0x1380_0000 || dpImm == 0x9380_0000 { // EXTR
            let imms = Int((w >> 10) & 63)
            if rn == rm { return ins("ror", "\(r(rd, sf: sf)), \(r(rn, sf: sf)), #\(imms)", rd: [r(rn, sf: sf)], wr: [r(rd, sf: sf)]) }
            return ins("extr", "\(r(rd, sf: sf)), \(r(rn, sf: sf)), \(r(rm, sf: sf)), #\(imms)",
                       rd: [r(rn, sf: sf), r(rm, sf: sf)], wr: [r(rd, sf: sf)])
        }

        // ---- 数据处理寄存器 ----
        let topByte = w & 0xFF00_0000
        if [0x0B00_0000, 0x8B00_0000, 0x2B00_0000, 0xAB00_0000,
            0x4B00_0000, 0xCB00_0000, 0x6B00_0000, 0xEB00_0000].contains(topByte) {
            let isSub = (w & 0x4000_0000) != 0, setFlags = (w & 0x2000_0000) != 0
            let rdS = r(rd, sf: sf), rnS = r(rn, sf: sf)
            if (w & 0x0020_0000) != 0 { // 扩展寄存器形式
                let option = Int((w >> 13) & 7), amount = Int((w >> 10) & 7)
                let rmS = (option == 2 || option == 6) ? Self.w(rm) : ((option == 3 || option == 7) ? x(rm) : Self.w(rm))
                if setFlags && rd == 31 {
                    return ins(isSub ? "cmp" : "cmn", "\(rnS), \(rmS)\(extendText(option, amount))", rd: [rnS, rmS])
                }
                let name = (isSub ? "sub" : "add") + (setFlags ? "s" : "")
                return ins(name, "\(rdS), \(rnS), \(rmS)\(extendText(option, amount))", rd: [rnS, rmS], wr: [rdS])
            }
            let shift = Int((w >> 22) & 3), amount = Int((w >> 10) & 63)
            if shift == 3 { return word() }
            let rmS = r(rm, sf: sf)
            if setFlags && rd == 31 {
                return ins(isSub ? "cmp" : "cmn", "\(rnS), \(rmS)\(shiftText(shift, amount))", rd: [rnS, rmS])
            }
            if !isSub && !setFlags && rn == 31 && shift == 0 && amount == 0 {
                return ins("mov", "\(rdS), \(rmS)", rd: [rmS], wr: [rdS])
            }
            if isSub && !setFlags && rn == 31 && shift == 0 && amount == 0 {
                return ins("neg", "\(rdS), \(rmS)", rd: [rmS], wr: [rdS])
            }
            let name = (isSub ? "sub" : "add") + (setFlags ? "s" : "")
            return ins(name, "\(rdS), \(rnS), \(rmS)\(shiftText(shift, amount))", rd: [rnS, rmS], wr: [rdS])
        }
        if [0x0A00_0000, 0x8A00_0000, 0x2A00_0000, 0xAA00_0000,
            0x4A00_0000, 0xCA00_0000, 0x6A00_0000, 0xEA00_0000].contains(topByte) {
            let opc = Int((w >> 29) & 3), nBit = (w & 0x0020_0000) != 0
            let shift = Int((w >> 22) & 3), amount = Int((w >> 10) & 63)
            let base = [["and", "bic"], ["orr", "orn"], ["eor", "eon"], ["ands", "bics"]][opc][nBit ? 1 : 0]
            let rdS = r(rd, sf: sf), rnS = r(rn, sf: sf), rmS = r(rm, sf: sf)
            if opc == 1 && !nBit && rn == 31 && shift == 0 && amount == 0 {
                return ins("mov", "\(rdS), \(rmS)", rd: [rmS], wr: [rdS])
            }
            if opc == 1 && nBit && rn == 31 {
                return ins("mvn", "\(rdS), \(rmS)\(shiftText(shift, amount))", rd: [rmS], wr: [rdS])
            }
            if opc == 3 && !nBit && rd == 31 {
                return ins("tst", "\(rnS), \(rmS)\(shiftText(shift, amount))", rd: [rnS, rmS])
            }
            return ins(base, "\(rdS), \(rnS), \(rmS)\(shiftText(shift, amount))", rd: [rnS, rmS], wr: [rdS])
        }
        // ADC/SBC/条件选择/条件比较
        if (w & 0xFFE0_0000) == 0x1A00_0000 || (w & 0xFFE0_0000) == 0x9A00_0000 ||
           (w & 0xFFE0_0000) == 0x3A00_0000 || (w & 0xFFE0_0000) == 0xBA00_0000 ||
           (w & 0xFFE0_0000) == 0x5A00_0000 || (w & 0xFFE0_0000) == 0xDA00_0000 ||
           (w & 0xFFE0_0000) == 0x7A00_0000 || (w & 0xFFE0_0000) == 0xFA00_0000 {
            if ((w >> 10) & 0x3F) != 0 { return word() }
            let isSub = (w & 0x4000_0000) != 0, setFlags = (w & 0x2000_0000) != 0
            let name = (isSub ? "sbc" : "adc") + (setFlags ? "s" : "")
            let rdS = r(rd, sf: sf)
            if isSub && !setFlags && rn == 31 {
                return ins("ngc", "\(rdS), \(r(rm, sf: sf))", rd: [r(rm, sf: sf)], wr: [rdS])
            }
            return ins(name, "\(rdS), \(r(rn, sf: sf)), \(r(rm, sf: sf))",
                       rd: [r(rn, sf: sf), r(rm, sf: sf)], wr: [rdS])
        }
        if (w & 0xFFE0_0C00) == 0x1A80_0000 || (w & 0xFFE0_0C00) == 0x9A80_0000 ||
           (w & 0xFFE0_0C00) == 0x1A80_0400 || (w & 0xFFE0_0C00) == 0x9A80_0400 ||
           (w & 0xFFE0_0C00) == 0x5A80_0000 || (w & 0xFFE0_0C00) == 0xDA80_0000 ||
           (w & 0xFFE0_0C00) == 0x5A80_0400 || (w & 0xFFE0_0C00) == 0xDA80_0400 {
            let cond = Int((w >> 12) & 15)
            let isSub = (w & 0x4000_0000) != 0, inc = (w & 0x400) != 0
            let name = isSub ? (inc ? "csneg" : "csinv") : (inc ? "csinc" : "csel")
            let rdS = r(rd, sf: sf), rnS = r(rn, sf: sf), rmS = r(rm, sf: sf)
            if name == "csinc" && rn == 31 && rm == 31 {
                return ins("cset", "\(rdS), \(hcCond(cond ^ 1))", wr: [rdS])
            }
            if name == "csinc" && rn == rm {
                return ins("cinc", "\(rdS), \(rnS), \(hcCond(cond ^ 1))", rd: [rnS], wr: [rdS])
            }
            if name == "csinv" && rn == rm {
                return ins("cinv", "\(rdS), \(rnS), \(hcCond(cond ^ 1))", rd: [rnS], wr: [rdS])
            }
            if name == "csneg" && rn == rm {
                return ins("cneg", "\(rdS), \(rnS), \(hcCond(cond ^ 1))", rd: [rnS], wr: [rdS])
            }
            return ins(name, "\(rdS), \(rnS), \(rmS), \(hcCond(cond))", rd: [rnS, rmS], wr: [rdS])
        }
        if (w & 0xFFE0_0C00) == 0x3A40_0000 || (w & 0xFFE0_0C00) == 0xBA40_0000 ||
           (w & 0xFFE0_0C00) == 0x7A40_0000 || (w & 0xFFE0_0C00) == 0xFA40_0000 ||
           (w & 0xFFE0_0C00) == 0x3A40_0800 || (w & 0xFFE0_0C00) == 0xBA40_0800 ||
           (w & 0xFFE0_0C00) == 0x7A40_0800 || (w & 0xFFE0_0C00) == 0xFA40_0800 {
            let isSub = (w & 0x4000_0000) != 0, isImm = (w & 0x800) != 0
            let cond = Int((w >> 12) & 15), nzcv = Int(w & 15)
            let second = isImm ? "#\(rm)" : r(rm, sf: sf)
            return ins(isSub ? "ccmp" : "ccmn",
                       "\(r(rn, sf: sf)), \(second), #\(nzcv), \(hcCond(cond))",
                       rd: [r(rn, sf: sf)] + (isImm ? [] : [r(rm, sf: sf)]))
        }
        // 数据处理 1 源
        if (w & 0xFFFF_FC00) == 0x5AC0_0000 || (w & 0xFFFF_FC00) == 0xDAC0_0000 ||
           (w & 0xFFFF_FC00) == 0x5AC0_0400 || (w & 0xFFFF_FC00) == 0xDAC0_0400 ||
           (w & 0xFFFF_FC00) == 0x5AC0_0800 || (w & 0xFFFF_FC00) == 0xDAC0_0800 ||
           (w & 0xFFFF_FC00) == 0xDAC0_0C00 ||
           (w & 0xFFFF_FC00) == 0x5AC0_1000 || (w & 0xFFFF_FC00) == 0xDAC0_1000 ||
           (w & 0xFFFF_FC00) == 0x5AC0_1400 || (w & 0xFFFF_FC00) == 0xDAC0_1400 {
            let key = w & 0xFFFF_FC00
            let name: String
            switch key {
            case 0x5AC0_0000, 0xDAC0_0000: name = "rbit"
            case 0x5AC0_0400, 0xDAC0_0400: name = "rev16"
            case 0x5AC0_0800: name = "rev"
            case 0xDAC0_0800: name = "rev32"
            case 0xDAC0_0C00: name = "rev"
            case 0x5AC0_1000, 0xDAC0_1000: name = "clz"
            default: name = "cls"
            }
            return ins(name, "\(r(rd, sf: sf)), \(r(rn, sf: sf))", rd: [r(rn, sf: sf)], wr: [r(rd, sf: sf)])
        }
        // 数据处理 2 源
        if (w & 0xFFE0_0000) == 0x1AC0_0000 || (w & 0xFFE0_0000) == 0x9AC0_0000 {
            let opcode = Int((w >> 10) & 0x3F)
            let names = [2: "udiv", 3: "sdiv", 8: "lslv", 9: "lsrv", 10: "asrv", 11: "rorv",
                         16: "crc32b", 17: "crc32h", 18: "crc32w", 19: "crc32x",
                         20: "crc32cb", 21: "crc32ch", 22: "crc32cw", 23: "crc32cx"]
            if let name = names[opcode] {
                let alias = ["lslv": "lsl", "lsrv": "lsr", "asrv": "asr", "rorv": "ror"][name] ?? name
                return ins(alias, "\(r(rd, sf: sf)), \(r(rn, sf: sf)), \(r(rm, sf: sf))",
                           rd: [r(rn, sf: sf), r(rm, sf: sf)], wr: [r(rd, sf: sf)])
            }
            return word()
        }
        // 数据处理 3 源
        if topByte == 0x1B00_0000 || topByte == 0x9B00_0000 {
            let ra = Int((w >> 10) & 31)
            let key = w & 0xFFE0_8000
            let table: [UInt32: String] = [
                0x1B00_0000: "madd", 0x9B00_0000: "madd", 0x1B00_8000: "msub", 0x9B00_8000: "msub",
                0x9B20_0000: "smaddl", 0x9B20_8000: "smsubl", 0x9BA0_0000: "umaddl", 0x9BA0_8000: "umsubl",
                0x9B40_0000: "smulh", 0x9BC0_0000: "umulh",
            ]
            guard let name = table[key] else { return word() }
            let long = name.hasSuffix("l") || name.hasSuffix("h")
            let rnS = long ? Self.w(rn) : r(rn, sf: sf), rmS = long ? Self.w(rm) : r(rm, sf: sf)
            let rdS = r(rd, sf: sf)
            if (name == "madd" || name == "smaddl" || name == "umaddl") && ra == 31 {
                let alias = name == "madd" ? "mul" : (name == "smaddl" ? "smull" : "umull")
                return ins(alias, "\(rdS), \(rnS), \(rmS)", rd: [rnS, rmS], wr: [rdS])
            }
            if name == "msub" && ra == 31 {
                return ins("mneg", "\(rdS), \(rnS), \(rmS)", rd: [rnS, rmS], wr: [rdS])
            }
            if name == "smulh" || name == "umulh" {
                return ins(name, "\(rdS), \(x(rn)), \(x(rm))", rd: [x(rn), x(rm)], wr: [rdS])
            }
            return ins(name, "\(rdS), \(rnS), \(rmS), \(r(ra, sf: sf))",
                       rd: [rnS, rmS, r(ra, sf: sf)], wr: [rdS])
        }

        // ---- 加载 / 存储 ----
        if let decoded = decodeLoadStore(w, addr, bytes) { return decoded }
        // ---- FP / SIMD ----
        if let decoded = decodeFP(w, addr, bytes) { return decoded }
        return word()
    }

    // 加载存储：literal / pair / 单寄存器（无符号立即数、寄存器偏移、非缩放/前后索引）/ 独占
    static func decodeLoadStore(_ w: UInt32, _ addr: Address, _ bytes: [UInt8]) -> DecodedInstruction? {
        let rd = Int(w & 31), rn = Int((w >> 5) & 31), rm = Int((w >> 16) & 31)
        func ins(_ m: String, _ o: String = "", _ k: BranchKind = .none, t: Address? = nil,
                 mem: [Address] = [], rd rdRegs: [String] = [], wr: [String] = []) -> DecodedInstruction {
            hcInsn(addr, 4, m, o, k, target: t, mem: mem, reads: hcDedup(rdRegs), writes: hcDedup(wr), bytes: bytes)
        }
        // Literal 加载
        if (w & 0x3F00_0000) == 0x1800_0000 {
            let opc = Int((w >> 30) & 3), isFP = (w & 0x0400_0000) != 0
            let off = hcSignExtend(UInt64((w >> 5) & 0x7FFFF), bits: 19) * 4
            let target = hcAdd(addr, off)
            if isFP {
                let kind = ["s", "d", "q", ""][opc]
                if kind.isEmpty { return nil }
                return ins("ldr", "\(v(rd, kind)), \(hcHex(target))", mem: [target], wr: [v(rd, kind)])
            }
            switch opc {
            case 0: return ins("ldr", "\(Self.w(rd)), \(hcHex(target))", mem: [target], wr: [Self.w(rd)])
            case 1: return ins("ldr", "\(x(rd)), \(hcHex(target))", mem: [target], wr: [x(rd)])
            case 2: return ins("ldrsw", "\(x(rd)), \(hcHex(target))", mem: [target], wr: [x(rd)])
            default: return ins("prfm", "#\(rd), \(hcHex(target))", mem: [target])
            }
        }
        // Pair（STP/LDP/STNP/LDNP/LDPSW，含 FP）
        if (w & 0x3800_0000) == 0x2800_0000 {
            let opc = Int((w >> 30) & 3), isFP = (w & 0x0400_0000) != 0
            let mode = Int((w >> 23) & 7), isLoad = (w & 0x0040_0000) != 0
            let rt2 = Int((w >> 10) & 31)
            let scale: Int
            let regKind: (Int) -> String
            if isFP {
                scale = [2, 3, 4, 0][opc]
                let kind = ["s", "d", "q", ""][opc]
                if kind.isEmpty { return nil }
                regKind = { v($0, kind) }
            } else if opc == 0 {
                scale = 2; regKind = { Self.w($0) }
            } else if opc == 2 {
                scale = 3; regKind = { x($0) }
            } else if opc == 1 && isLoad {
                scale = 2; regKind = { x($0) } // ldpsw
            } else { return nil }
            let imm = hcSignExtend(UInt64((w >> 15) & 0x7F), bits: 7) << Int64(scale)
            let rnS = x(rn, sp: true)
            let memText: String
            switch mode {
            case 0: memText = "[\(rnS), #\(imm)]" // 非时态
            case 1: memText = "[\(rnS)], #\(imm)" // 后索引
            case 3: memText = "[\(rnS), #\(imm)]!" // 前索引
            case 2: memText = imm == 0 ? "[\(rnS)]" : "[\(rnS), #\(imm)]" // 有符号偏移
            default: return nil
            }
            let name: String
            if mode == 0 { name = isLoad ? "ldnp" : "stnp" }
            else if !isFP && opc == 1 { name = "ldpsw" }
            else { name = isLoad ? "ldp" : "stp" }
            let t1 = regKind(rd), t2 = regKind(rt2)
            var reads = [rnS], writes: [String] = []
            if isLoad { writes = [t1, t2] } else { reads += [t1, t2] }
            if mode == 1 || mode == 3 { writes.append(rnS) }
            return ins(name, "\(t1), \(t2), \(memText)", rd: reads, wr: writes)
        }
        // 独占 / 原子（基础形式）
        if (w & 0x3F00_0000) == 0x0800_0000 {
            let size = Int((w >> 30) & 3)
            let isLoad = (w & 0x0040_0000) != 0
            let acquire = (w & 0x8000) != 0 // o0
            let rs = Int((w >> 16) & 31), rt2 = Int((w >> 10) & 31)
            let suffix = ["b", "h", "", ""][size]
            let regS: (Int) -> String = { size == 3 ? x($0) : Self.w($0) }
            if rt2 != 31 { // pair 独占
                let name = (isLoad ? "ld" : "st") + (acquire ? (isLoad ? "axp" : "lxp") : "xp")
                if isLoad {
                    return ins(name, "\(regS(rd)), \(regS(rt2)), [\(x(rn, sp: true))]",
                               rd: [x(rn, sp: true)], wr: [regS(rd), regS(rt2)])
                }
                return ins(name, "\(Self.w(rs)), \(regS(rd)), \(regS(rt2)), [\(x(rn, sp: true))]",
                           rd: [x(rn, sp: true), regS(rd), regS(rt2)], wr: [Self.w(rs)])
            }
            let name = (isLoad ? "ld" : "st") + (acquire ? (isLoad ? "axr" : "lxr") : "xr") + suffix
            if isLoad {
                return ins(name, "\(regS(rd)), [\(x(rn, sp: true))]", rd: [x(rn, sp: true)], wr: [regS(rd)])
            }
            return ins(name, "\(Self.w(rs)), \(regS(rd)), [\(x(rn, sp: true))]",
                       rd: [x(rn, sp: true), regS(rd)], wr: [Self.w(rs)])
        }
        // 单寄存器加载存储
        let size = Int((w >> 30) & 3), isFP = (w & 0x0400_0000) != 0
        let opc = Int((w >> 22) & 3)
        // 名称与目标寄存器
        func nameAndReg() -> (String, String, Bool)? { // (助记符, 寄存器, 是否加载)
            if isFP {
                // opc 00 store / 01 load（s/d 按 size），10 store q / 11 load q（size=00）
                if opc == 2 || opc == 3 {
                    if size != 0 { return nil }
                    return (opc == 3 ? "ldr" : "str", v(rd, "q"), opc == 3)
                }
                let kind = size == 0 ? "s" : (size == 1 ? "d" : (size == 3 ? "h" : ""))
                if kind.isEmpty { return nil }
                return (opc == 1 ? "ldr" : "str", v(rd, kind), opc == 1)
            }
            let suffix = ["b", "h", "", ""][size]
            switch opc {
            case 0: return ("str" + suffix, size == 3 ? x(rd) : Self.w(rd), false)
            case 1: return ("ldr" + suffix, size == 3 ? x(rd) : Self.w(rd), true)
            case 2:
                if size == 3 { return ("prfm", "#\(rd)", false) }
                if size == 2 { return ("ldrsw", x(rd), true) }
                return ("ldrs" + suffix, x(rd), true)
            default:
                if size >= 2 { return nil }
                return ("ldrs" + suffix, Self.w(rd), true)
            }
        }
        if (w & 0x3F00_0000) == 0x3900_0000 { // 无符号立即数偏移
            guard let (name, reg, isLoad) = nameAndReg() else { return nil }
            let scale = isFP && opc >= 2 ? 4 : size
            let imm = Int((w >> 10) & 0xFFF) << scale
            let rnS = x(rn, sp: true)
            let memText = imm == 0 ? "[\(rnS)]" : "[\(rnS), #\(imm)]"
            return ins(name, "\(reg), \(memText)",
                       rd: [rnS] + (isLoad ? [] : [reg]), wr: isLoad ? [reg] : [])
        }
        if (w & 0x3F20_0000) == 0x3820_0000 && ((w >> 10) & 3) == 2 { // 寄存器偏移
            guard let (name, reg, isLoad) = nameAndReg() else { return nil }
            let option = Int((w >> 13) & 7), shiftAmt = (w & 0x1000) != 0 ? (isFP && opc >= 2 ? 4 : size) : 0
            let rmS = (option == 3 || option == 7) ? x(rm) : Self.w(rm)
            let rnS = x(rn, sp: true)
            var ext = ""
            if option != 3 || shiftAmt != 0 {
                ext = extendText(option, shiftAmt)
                if option == 3 { ext = shiftAmt == 0 ? "" : ", lsl #\(shiftAmt)" }
            }
            return ins(name, "\(reg), [\(rnS), \(rmS)\(ext)]",
                       rd: [rnS, rmS] + (isLoad ? [] : [reg]), wr: isLoad ? [reg] : [])
        }
        if (w & 0x3F20_0000) == 0x3800_0000 { // 非缩放 / 前后索引
            let mode = Int((w >> 10) & 3)
            if mode == 2 { return nil }
            guard let (baseName, reg, isLoad) = nameAndReg() else { return nil }
            let imm = hcSignExtend(UInt64((w >> 12) & 0x1FF), bits: 9)
            let rnS = x(rn, sp: true)
            var name = baseName
            let memText: String
            switch mode {
            case 0: // unscaled: stur/ldur/prfum
                if baseName == "prfm" { name = "prfum" }
                else if baseName.hasPrefix("str") { name = "stur" + String(baseName.dropFirst(3)) }
                else if baseName.hasPrefix("ldr") { name = "ldur" + String(baseName.dropFirst(3)) }
                memText = imm == 0 ? "[\(rnS)]" : "[\(rnS), #\(imm)]"
            case 1: memText = "[\(rnS)], #\(imm)"
            default: memText = "[\(rnS), #\(imm)]!"
            }
            var writes = isLoad ? [reg] : []
            if mode != 0 { writes.append(rnS) }
            return ins(name, "\(reg), \(memText)",
                       rd: [rnS] + (isLoad ? [] : [reg]), wr: writes)
        }
        return nil
    }

    // FP 标量与常见 SIMD
    static func decodeFP(_ w: UInt32, _ addr: Address, _ bytes: [UInt8]) -> DecodedInstruction? {
        let rd = Int(w & 31), rn = Int((w >> 5) & 31), rm = Int((w >> 16) & 31)
        func ins(_ m: String, _ o: String = "", rd rdRegs: [String] = [], wr: [String] = []) -> DecodedInstruction {
            hcInsn(addr, 4, m, o, .none, reads: hcDedup(rdRegs), writes: hcDedup(wr), bytes: bytes)
        }
        // FP 数据处理：00011110 type 1 ...
        if (w & 0xFF20_0000) == 0x1E20_0000 {
            let type = Int((w >> 22) & 3)
            let kind = ["s", "d", "", "h"][type]
            if kind.isEmpty { return nil }
            let rdS = v(rd, kind), rnS = v(rn, kind), rmS = v(rm, kind)
            let low2 = Int((w >> 10) & 3)
            if low2 == 2 { // 2 源
                let opcode = Int((w >> 12) & 15)
                let names = [0: "fmul", 1: "fdiv", 2: "fadd", 3: "fsub", 4: "fmax", 5: "fmin",
                             6: "fmaxnm", 7: "fminnm", 8: "fnmul"]
                if let name = names[opcode] {
                    return ins(name, "\(rdS), \(rnS), \(rmS)", rd: [rnS, rmS], wr: [rdS])
                }
                return nil
            }
            if low2 == 3 { // FCSEL
                if ((w >> 12) & 3) == 0 {
                    let cond = Int((w >> 12) & 15)
                    return ins("fcsel", "\(rdS), \(rnS), \(rmS), \(hcCond(cond))", rd: [rnS, rmS], wr: [rdS])
                }
                return nil
            }
            if low2 == 0 {
                // FCMP / FCMPE（rm 或 #0.0）
                if (w & 0xFF20_FC00) == 0x1E20_2000 || (w & 0xFF20_FC00) == 0x1E20_2010 {
                    let signal = (w & 0x10) != 0
                    let second = (w & 8) != 0 ? "#0.0" : rmS
                    return ins(signal ? "fcmpe" : "fcmp", "\(rnS), \(second)", rd: [rnS, rmS])
                }
                // FMOV 立即数
                if (w & 0xFF20_1C00) == 0x1E20_1000 {
                    let imm8 = Int((w >> 13) & 0xFF)
                    return ins("fmov", "\(rdS), #\(fpImmText(imm8))", wr: [rdS])
                }
                // 1 源
                let key = w & 0xFF3F_FC00 // 清 type/rn/rd
                let table: [UInt32: String] = [
                    0x1E20_4000: "fmov", 0x1E20_4400: "fcvt", 0x1E20_4800: "fcvt",
                    0x1E21_4000: "fabs", 0x1E21_C000: "fneg", 0x1E21_E000: "fsqrt",
                    0x1E22_4000: "fcvt", 0x1E23_4000: "fcvt",
                    0x1E24_4000: "frintn", 0x1E24_C000: "frintp", 0x1E25_4000: "frintm",
                    0x1E25_C000: "frintz", 0x1E26_4000: "frinta", 0x1E27_4000: "frintx",
                    0x1E27_C000: "frinti",
                ]
                if let name = table[key] {
                    if name == "fcvt" {
                        // 目标精度由 opcode 高位决定，近似显示源/目标
                        let dstKind = kind == "s" ? "d" : "s"
                        return ins("fcvt", "\(v(rd, dstKind)), \(rnS)", rd: [rnS], wr: [v(rd, dstKind)])
                    }
                    if name == "fmov" { return ins("fmov", "\(rdS), \(rnS)", rd: [rnS], wr: [rdS]) }
                    return ins(name, "\(rdS), \(rnS)", rd: [rnS], wr: [rdS])
                }
            }
            return nil
        }
        // FP <-> 整数转换与 FMOV GPR
        let convKey = w & 0xFF3F_FC00
        let convTable: [UInt32: String] = [
            0x1E21_0000: "scvtf", 0x1E23_0000: "ucvtf", 0x1E39_0000: "fcvtzs", 0x1E3B_0000: "fcvtzu",
            0x1E38_0000: "fcvtns", 0x1E3A_0000: "fcvtnu", 0x1E28_0000: "fcvtps", 0x1E2A_0000: "fcvtpu",
            0x1E30_0000: "fcvtms", 0x1E32_0000: "fcvtmu", 0x1E29_0000: "fcvtas", 0x1E2B_0000: "fcvtau",
        ]
        if let name = convTable[convKey] ?? convTable[w & 0x7F3F_FC00] {
            let sf = (w & 0x8000_0000) != 0
            let type = Int((w >> 22) & 3)
            let kind = ["s", "d", "", "h"][type]
            if !kind.isEmpty {
                let intReg = sf ? x(rn) : Self.w(rn)
                let intDst = sf ? x(rd) : Self.w(rd)
                if name.hasPrefix("fcvt") && !name.hasSuffix("f") {
                    return ins(name, "\(intDst), \(v(rn, kind))", rd: [v(rn, kind)], wr: [intDst])
                }
                return ins(name, "\(v(rd, kind)), \(intReg)", rd: [intReg], wr: [v(rd, kind)])
            }
        }
        // FMOV GPR<->FP
        let fmovTable: [UInt32: (String, String)] = [
            0x1E66_0000: ("w", "s"), 0x1E67_0000: ("s", "w"),
            0x9E66_0000: ("x", "d"), 0x9E67_0000: ("d", "x"),
            0x9E6E_0000: ("x", "v.d[1]"), 0x9E6F_0000: ("v.d[1]", "x"),
        ]
        if let (dstKind, srcKind) = fmovTable[w & 0xFFFF_FC00] {
            func fmt(_ kind: String, _ n: Int) -> String {
                if kind == "x" { return x(n) }
                if kind == "w" { return Self.w(n) }
                if kind == "v.d[1]" { return "v\(n).d[1]" }
                return v(n, kind)
            }
            let dst = fmt(dstKind, rd), src = fmt(srcKind, rn)
            return ins("fmov", "\(dst), \(src)", rd: [src], wr: [dst])
        }
        // 常见 Advanced SIMD（整数向量三寄存器 / MOVI / DUP / ZIP 等）
        if (w & 0x1F00_0000) == 0x0E00_0000 {
            let q = (w & 0x4000_0000) != 0
            let size = Int((w >> 22) & 3)
            let arr = [["8b", "16b"], ["4h", "8h"], ["2s", "4s"], ["1d", "2d"]][size][q ? 1 : 0]
            let rdV = "v\(rd).\(arr)", rnV = "v\(rn).\(arr)", rmV = "v\(rm).\(arr)"
            let key = w & 0xBF20_FC00
            let three: [UInt32: String] = [
                0x0E20_8400: "add", 0x2E20_8400: "sub", 0x0E20_1C00: "and", 0x0E60_1C00: "orr",
                0x2E20_1C00: "eor", 0x0E20_8C00: "mul", 0x0E20_9C00: "mla", 0x2E20_9C00: "mls",
                0x0E20_8C00 + 0x2000_0000: "cmeq", 0x0E20_3400: "cmtst",
                0x0E60_8400: "fadd", 0x2E60_8400: "fsub", 0x0E60_DC00: "fmul", 0x2E60_FC00: "fdiv",
            ]
            if let name = three[key] {
                let isFPVec = name.hasPrefix("f")
                let fArr = size == 2 ? (q ? "4s" : "2s") : (q ? "2d" : "1d")
                let a = isFPVec ? fArr : arr
                return ins(name, "v\(rd).\(a), v\(rn).\(a), v\(rm).\(a)",
                           rd: ["v\(rn)", "v\(rm)"], wr: ["v\(rd)"])
            }
            if (w & 0xBFE0_FC00) == 0x0E00_0400 { // DUP 元素（近似）
                return ins("dup", "\(rdV), \(rnV)", rd: ["v\(rn)"], wr: ["v\(rd)"])
            }
            if (w & 0x9FE0_F400) == 0x0F00_0400 { // MOVI 立即数
                let imm8 = Int(((w >> 16) & 0x1F) << 3) | Int((w >> 5) & 7)
                return ins("movi", "v\(rd).\(q ? "16b" : "8b"), #\(hcHex(UInt64(imm8)))", wr: ["v\(rd)"])
            }
            if (w & 0xBF20_FC00) == 0x0E20_3800 { return ins("zip1", "\(rdV), \(rnV), \(rmV)", rd: ["v\(rn)", "v\(rm)"], wr: ["v\(rd)"]) }
            if (w & 0xBF20_FC00) == 0x0E20_7800 { return ins("zip2", "\(rdV), \(rnV), \(rmV)", rd: ["v\(rn)", "v\(rm)"], wr: ["v\(rd)"]) }
            if (w & 0xBF20_FC00) == 0x0E20_1800 { return ins("uzp1", "\(rdV), \(rnV), \(rmV)", rd: ["v\(rn)", "v\(rm)"], wr: ["v\(rd)"]) }
            if (w & 0xBF20_FC00) == 0x0E20_5800 { return ins("uzp2", "\(rdV), \(rnV), \(rmV)", rd: ["v\(rn)", "v\(rm)"], wr: ["v\(rd)"]) }
            if (w & 0xBF20_FC00) == 0x0E00_0000 { return ins("ext", "v\(rd).16b, v\(rn).16b, v\(rm).16b, #\(Int((w >> 11) & 15))", rd: ["v\(rn)", "v\(rm)"], wr: ["v\(rd)"]) }
            // 其余 SIMD 编码未收录：按未知编码返回 .word
            return ins(".word", hcHex32(w))
        }
        return nil
    }

    /// FP 8 位立即数文本（符号/指数/尾数展开为十进制近似）。
    static func fpImmText(_ imm8: Int) -> String {
        let sign = (imm8 & 0x80) != 0 ? -1.0 : 1.0
        let exp = (imm8 >> 4) & 7
        let frac = imm8 & 15
        // value = sign * (16+frac)/16 * 2^(exp-3)（exp 已按 ARM 编码展开的近似映射）
        let e = exp < 4 ? exp - 3 : exp - 4
        var value = sign * Double(16 + frac) / 16.0
        if e >= 0 { for _ in 0..<e { value *= 2 } } else { for _ in 0..<(-e) { value /= 2 } }
        return String(format: "%g", value)
    }

    static func invertBranch(_ bytes: [UInt8]) -> [UInt8]? {
        guard let w = hcLE32(bytes) else { return nil }
        var nw: UInt32? = nil
        if (w & 0xFF00_0010) == 0x5400_0000 || (w & 0xFF00_0010) == 0x5400_0010 {
            // B.cond：cond 低位翻转（al/nv 不反转）
            if (w & 0xE) == 0xE { return nil }
            nw = w ^ 1
        } else if (w & 0x7E00_0000) == 0x3400_0000 {
            nw = w ^ 0x0100_0000 // CBZ <-> CBNZ
        } else if (w & 0x7E00_0000) == 0x3600_0000 {
            nw = w ^ 0x0100_0000 // TBZ <-> TBNZ
        }
        guard let v = nw else { return nil }
        return [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8((v >> 24) & 0xFF)]
    }
}

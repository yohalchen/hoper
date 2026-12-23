import Foundation

// CPU 后端入口：分发解码 / NOP / 条件跳转反转 / 寄存器类，并含 PowerPC 解码器。
// 具体后端：AArch64Backend（ARM64Decoder.swift）、X86Backend（X86Decoder.swift）、
// ARMBackend/ThumbBackend（ARMDecoder.swift）、AssemblerBackend（Assembler.swift）。

// MARK: - 共享工具（hc 前缀，避免与其它模块重名）

func hcSignExtend(_ value: UInt64, bits: Int) -> Int64 {
    if bits >= 64 { return Int64(bitPattern: value) }
    let shift = 64 - bits
    return Int64(bitPattern: value << UInt64(shift)) >> Int64(shift)
}
func hcHex(_ v: UInt64) -> String { String(format: "0x%llx", v) }
func hcHex32(_ v: UInt32) -> String { String(format: "0x%x", v) }
/// 地址加有符号偏移（防溢出回绕）。
func hcAdd(_ a: Address, _ off: Int64) -> Address {
    Address(bitPattern: Int64(bitPattern: a) &+ off)
}
func hcLE32(_ b: [UInt8], _ o: Int = 0) -> UInt32? {
    guard o >= 0, b.count - o >= 4 else { return nil }
    return UInt32(b[o]) | (UInt32(b[o + 1]) << 8) | (UInt32(b[o + 2]) << 16) | (UInt32(b[o + 3]) << 24)
}
func hcLE16(_ b: [UInt8], _ o: Int = 0) -> UInt16? {
    guard o >= 0, b.count - o >= 2 else { return nil }
    return UInt16(b[o]) | (UInt16(b[o + 1]) << 8)
}
func hcBE32(_ b: [UInt8], _ o: Int = 0) -> UInt32? {
    guard o >= 0, b.count - o >= 4 else { return nil }
    return (UInt32(b[o]) << 24) | (UInt32(b[o + 1]) << 16) | (UInt32(b[o + 2]) << 8) | UInt32(b[o + 3])
}
func hcInsn(_ address: Address, _ length: Int, _ mnemonic: String, _ operands: String = "",
            _ kind: BranchKind = .none, target: Address? = nil, mem: [Address] = [],
            reads: [String] = [], writes: [String] = [], bytes: [UInt8]) -> DecodedInstruction {
    DecodedInstruction(address: address, length: length, mnemonic: mnemonic, operandsText: operands,
                       branchKind: kind, branchTarget: target, memRefs: mem,
                       readsRegs: reads, writesRegs: writes,
                       rawBytes: Array(bytes.prefix(max(0, min(length, bytes.count)))))
}
/// 条件码名（ARM/ARM64 共用，0=eq … 14=al，15=nv）。
let hcCondNames = ["eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
                   "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"]
func hcCond(_ c: Int) -> String { hcCondNames[c & 15] }
/// 有符号立即数文本：#0x10 / #-0x10。
func hcImm(_ v: Int64) -> String {
    v >= 0 ? "#\(hcHex(UInt64(v)))" : "#-\(hcHex(UInt64(-(v &+ 1)) &+ 1))"
}
func hcDedup(_ regs: [String]) -> [String] {
    var seen = Set<String>(); var out: [String] = []
    for r in regs where !r.isEmpty && !seen.contains(r) { seen.insert(r); out.append(r) }
    return out
}

// MARK: - 公共 API

public enum CPU {
    public static func decode(bytes: [UInt8], at address: Address, arch: Architecture,
                              thumb: Bool = false, attSyntax: Bool = false) -> DecodedInstruction? {
        guard !bytes.isEmpty else { return nil }
        switch arch {
        case .aarch64: return AArch64Backend.decode(bytes, address)
        case .x86_64: return X86Backend.decode(bytes, address, is64: true, att: attSyntax)
        case .i386: return X86Backend.decode(bytes, address, is64: false, att: attSyntax)
        case .arm: return thumb ? ThumbBackend.decode(bytes, address) : ARMBackend.decode(bytes, address)
        case .armThumb: return ThumbBackend.decode(bytes, address)
        case .powerPC: return PPCBackend.decode(bytes, address)
        case .unknown: return nil
        }
    }

    public static func nopBytes(arch: Architecture, thumb: Bool = false) -> [UInt8] {
        switch arch {
        case .x86_64, .i386: return [0x90]
        case .aarch64: return [0x1F, 0x20, 0x03, 0xD5]          // NOP 0xD503201F 小端
        case .arm: return thumb ? [0x00, 0xBF] : [0x00, 0xF0, 0x20, 0xE3]
        case .armThumb: return [0x00, 0xBF]
        case .powerPC: return [0x60, 0x00, 0x00, 0x00]          // ori r0,r0,0 大端
        case .unknown: return []
        }
    }

    public static func invertBranch(bytes: [UInt8], at address: Address, arch: Architecture,
                                    thumb: Bool = false) -> [UInt8]? {
        switch arch {
        case .x86_64, .i386: return X86Backend.invertBranch(bytes)
        case .aarch64: return AArch64Backend.invertBranch(bytes)
        case .arm: return thumb ? ThumbBackend.invertBranch(bytes) : ARMBackend.invertBranch(bytes)
        case .armThumb: return ThumbBackend.invertBranch(bytes)
        case .powerPC: return PPCBackend.invertBranch(bytes)
        case .unknown: return nil
        }
    }

    public static func assemble(_ text: String, at address: Address, arch: Architecture,
                                thumb: Bool = false, symbols: [String: Address] = [:]) -> [UInt8]? {
        AssemblerBackend.assemble(text, at: address, arch: arch, thumb: thumb, symbols: symbols)
    }

    public static func registerClasses(arch: Architecture) -> [String: [String]] {
        switch arch {
        case .x86_64, .i386:
            let g64 = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                       "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
            return [
                "REGCLS_GENERAL_PURPOSE_REGISTER": arch == .x86_64 ? g64 : Array(g64.prefix(8)).map { "e" + String($0.dropFirst()) },
                "REGCLS_FPU": (0..<8).map { "st(\($0))" },
                "REGCLS_MMX": (0..<8).map { "mm\($0)" },
                "REGCLS_SSE": (0..<(arch == .x86_64 ? 16 : 8)).map { "xmm\($0)" },
                "REGCLS_AVX": (0..<(arch == .x86_64 ? 16 : 8)).map { "ymm\($0)" },
                "REGCLS_CR": ["cr0", "cr2", "cr3", "cr4", "cr8"],
                "REGCLS_DR": (0..<8).map { "dr\($0)" },
                "REGCLS_SEG": ["es", "cs", "ss", "ds", "fs", "gs"],
                "REGCLS_SPECIAL": ["rip", "eflags", "xcr0"],
                "REGCLS_MEMMGMT": ["gdtr", "idtr", "ldtr", "tr"],
            ]
        case .aarch64:
            return [
                "REGCLS_GENERAL_PURPOSE_REGISTER": (0..<31).map { "x\($0)" } + ["sp", "xzr", "pc"],
                "REGCLS_GENERAL_PURPOSE_REGISTER_32": (0..<31).map { "w\($0)" } + ["wsp", "wzr"],
                "REGCLS_FP_SIMD": (0..<32).map { "v\($0)" },
                "REGCLS_FP_SCALAR": (0..<32).map { "d\($0)" } + (0..<32).map { "s\($0)" },
                "REGCLS_SYSTEM": ["nzcv", "daif", "currentel", "sp_el0", "ctr_el0", "dczid_el0",
                                  "fpcr", "fpsr", "tpidr_el0", "tpidrro_el0", "cntvct_el0", "cntfrq_el0"],
                "REGCLS_SPECIAL": ["pc", "sp", "pstate"],
            ]
        case .arm, .armThumb:
            return [
                "REGCLS_GENERAL_PURPOSE_REGISTER": (0..<13).map { "r\($0)" } + ["sp", "lr", "pc"],
                "REGCLS_VFP": (0..<32).map { "d\($0)" } + (0..<32).map { "s\($0)" },
                "REGCLS_NEON": (0..<16).map { "q\($0)" },
                "REGCLS_SYSTEM": ["cpsr", "spsr", "apsr", "fpscr"],
                "REGCLS_COPROCESSOR": (0..<16).map { "p\($0)" },
            ]
        case .powerPC:
            return [
                "REGCLS_GENERAL_PURPOSE_REGISTER": (0..<32).map { "r\($0)" },
                "REGCLS_FP": (0..<32).map { "f\($0)" },
                "REGCLS_CR": (0..<8).map { "cr\($0)" },
                "REGCLS_SPR": ["lr", "ctr", "xer", "fpscr", "msr", "srr0", "srr1"],
                "REGCLS_SPECIAL": ["pc", "lr", "ctr"],
            ]
        case .unknown:
            return [:]
        }
    }
}

// MARK: - PowerPC（大端，基础常用指令）

enum PPCBackend {
    static func r(_ n: Int) -> String { "r\(n & 31)" }
    static func f(_ n: Int) -> String { "f\(n & 31)" }

    static func decode(_ bytes: [UInt8], _ addr: Address) -> DecodedInstruction? {
        guard let w = hcBE32(bytes) else { return nil }
        let op = Int(w >> 26)
        let rt = Int((w >> 21) & 31), ra = Int((w >> 16) & 31), rb = Int((w >> 11) & 31)
        let simm = hcSignExtend(UInt64(w & 0xFFFF), bits: 16)
        let uimm = Int(w & 0xFFFF)
        func ins(_ m: String, _ o: String = "", _ k: BranchKind = .none, t: Address? = nil,
                 mem: [Address] = [], rd: [String] = [], wr: [String] = []) -> DecodedInstruction {
            hcInsn(addr, 4, m, o, k, target: t, mem: mem, reads: hcDedup(rd), writes: hcDedup(wr), bytes: bytes)
        }
        // 分支
        if op == 18 { // b/bl/ba/bla
            let aa = (w & 2) != 0, lk = (w & 1) != 0
            let off = hcSignExtend(UInt64(w & 0x03FF_FFFC), bits: 26)
            let target = aa ? Address(bitPattern: off) : hcAdd(addr, off)
            let name = (lk ? "bl" : "b") + (aa ? "a" : "")
            return ins(name, hcHex(target), lk ? .call : .unconditional, t: target,
                       wr: lk ? ["lr"] : [])
        }
        if op == 16 { // bc/bcl/bca/bcla
            let bo = rt, bi = ra
            let aa = (w & 2) != 0, lk = (w & 1) != 0
            let off = hcSignExtend(UInt64(w & 0xFFFC), bits: 16)
            let target = aa ? Address(bitPattern: off) : hcAdd(addr, off)
            // 常用别名：beq/bne/blt/bgt/ble/bge（cr0）
            var name = (lk ? "bcl" : "bc") + (aa ? "a" : "")
            var ops = "\(bo), \(bi), \(hcHex(target))"
            if bi < 4 && (bo == 12 || bo == 4) {
                let cr = bi / 4
                let conds = bo == 12 ? ["blt", "bgt", "beq", "bso"] : ["bge", "ble", "bne", "bns"]
                name = conds[bi & 3] + (lk ? "l" : "") + (aa ? "a" : "")
                ops = (cr == 0 ? "" : "cr\(cr), ") + hcHex(target)
            } else if bo == 16 || bo == 18 { // bdnz/bdz
                name = (bo == 16 ? "bdnz" : "bdz") + (lk ? "l" : "")
                ops = hcHex(target)
            }
            return ins(name, ops, lk ? .call : .conditional, t: target, rd: ["cr", "ctr"], wr: lk ? ["lr"] : [])
        }
        if op == 19 { // 分支寄存器 / 同步
            let xo = Int((w >> 1) & 0x3FF)
            let bo = rt, bi = ra
            switch xo {
            case 16: // bclr
                if bo == 20 && bi == 0 { return ins("blr", "", .ret, rd: ["lr"]) }
                return ins("bclr", "\(bo), \(bi)", bo == 20 ? .unconditional : .conditional, rd: ["lr", "cr"])
            case 528: // bcctr
                if bo == 20 && bi == 0 { return ins("bctr", "", .indirect, rd: ["ctr"]) }
                return ins("bcctr", "\(bo), \(bi)", .conditional, rd: ["ctr", "cr"])
            case 150: return ins("isync")
            case 50: return ins("rfi", "", .ret)
            case 18: return ins("rfid", "", .ret)
            case 0: return ins("mcrf", "cr\(rt >> 2), cr\(ra >> 2)", rd: ["cr"], wr: ["cr"])
            default: break
            }
        }
        // 立即数 / 加载存储（D 形式）
        let memOps = "\(r(rt)), \(simm)(\(r(ra)))"
        let baseRead = ra == 0 ? [String]() : [r(ra)]
        switch op {
        case 14: // addi / li
            if ra == 0 { return ins("li", "\(r(rt)), \(simm)", wr: [r(rt)]) }
            return ins("addi", "\(r(rt)), \(r(ra)), \(simm)", rd: [r(ra)], wr: [r(rt)])
        case 15: // addis / lis
            if ra == 0 { return ins("lis", "\(r(rt)), \(simm)", wr: [r(rt)]) }
            return ins("addis", "\(r(rt)), \(r(ra)), \(simm)", rd: [r(ra)], wr: [r(rt)])
        case 12: return ins("addic", "\(r(rt)), \(r(ra)), \(simm)", rd: [r(ra)], wr: [r(rt)])
        case 13: return ins("addic.", "\(r(rt)), \(r(ra)), \(simm)", rd: [r(ra)], wr: [r(rt), "cr"])
        case 8: return ins("subfic", "\(r(rt)), \(r(ra)), \(simm)", rd: [r(ra)], wr: [r(rt)])
        case 7: return ins("mulli", "\(r(rt)), \(r(ra)), \(simm)", rd: [r(ra)], wr: [r(rt)])
        case 24: // ori / nop
            if w == 0x6000_0000 { return ins("nop") }
            return ins("ori", "\(r(ra)), \(r(rt)), \(hcHex(UInt64(uimm)))", rd: [r(rt)], wr: [r(ra)])
        case 25: return ins("oris", "\(r(ra)), \(r(rt)), \(hcHex(UInt64(uimm)))", rd: [r(rt)], wr: [r(ra)])
        case 26: return ins("xori", "\(r(ra)), \(r(rt)), \(hcHex(UInt64(uimm)))", rd: [r(rt)], wr: [r(ra)])
        case 27: return ins("xoris", "\(r(ra)), \(r(rt)), \(hcHex(UInt64(uimm)))", rd: [r(rt)], wr: [r(ra)])
        case 28: return ins("andi.", "\(r(ra)), \(r(rt)), \(hcHex(UInt64(uimm)))", rd: [r(rt)], wr: [r(ra), "cr"])
        case 29: return ins("andis.", "\(r(ra)), \(r(rt)), \(hcHex(UInt64(uimm)))", rd: [r(rt)], wr: [r(ra), "cr"])
        case 11: // cmpi
            let cr = rt >> 2
            return ins("cmpwi", (cr == 0 ? "" : "cr\(cr), ") + "\(r(ra)), \(simm)", rd: [r(ra)], wr: ["cr"])
        case 10:
            let cr = rt >> 2
            return ins("cmplwi", (cr == 0 ? "" : "cr\(cr), ") + "\(r(ra)), \(uimm)", rd: [r(ra)], wr: ["cr"])
        case 32: return ins("lwz", memOps, rd: baseRead, wr: [r(rt)])
        case 33: return ins("lwzu", memOps, rd: baseRead, wr: [r(rt), r(ra)])
        case 34: return ins("lbz", memOps, rd: baseRead, wr: [r(rt)])
        case 35: return ins("lbzu", memOps, rd: baseRead, wr: [r(rt), r(ra)])
        case 40: return ins("lhz", memOps, rd: baseRead, wr: [r(rt)])
        case 42: return ins("lha", memOps, rd: baseRead, wr: [r(rt)])
        case 36: return ins("stw", memOps, rd: [r(rt)] + baseRead)
        case 37: return ins("stwu", memOps, rd: [r(rt)] + baseRead, wr: [r(ra)])
        case 38: return ins("stb", memOps, rd: [r(rt)] + baseRead)
        case 44: return ins("sth", memOps, rd: [r(rt)] + baseRead)
        case 46: return ins("lmw", memOps, rd: baseRead, wr: (rt...31).map { r($0) })
        case 47: return ins("stmw", memOps, rd: (rt...31).map { r($0) } + baseRead)
        case 48: return ins("lfs", "\(f(rt)), \(simm)(\(r(ra)))", rd: baseRead, wr: [f(rt)])
        case 50: return ins("lfd", "\(f(rt)), \(simm)(\(r(ra)))", rd: baseRead, wr: [f(rt)])
        case 52: return ins("stfs", "\(f(rt)), \(simm)(\(r(ra)))", rd: [f(rt)] + baseRead)
        case 54: return ins("stfd", "\(f(rt)), \(simm)(\(r(ra)))", rd: [f(rt)] + baseRead)
        case 17: // sc
            if (w & 0x03FF_FFFC) == 0x0000_0004 || true { return ins("sc", "", .trap) }
        case 3: return ins("twi", "\(rt), \(r(ra)), \(simm)", .trap, rd: [r(ra)])
        case 20, 21, 23: // rlwimi/rlwinm/rlwnm
            let sh = rb, mb = Int((w >> 6) & 31), me = Int((w >> 1) & 31)
            let dot = (w & 1) != 0 ? "." : ""
            if op == 21 {
                if mb == 0 && me == 31 - sh && sh != 0 {
                    return ins("slwi" + dot, "\(r(ra)), \(r(rt)), \(sh)", rd: [r(rt)], wr: [r(ra)])
                }
                if me == 31 && mb == 32 - sh && sh != 0 {
                    return ins("srwi" + dot, "\(r(ra)), \(r(rt)), \(sh)", rd: [r(rt)], wr: [r(ra)])
                }
                return ins("rlwinm" + dot, "\(r(ra)), \(r(rt)), \(sh), \(mb), \(me)", rd: [r(rt)], wr: [r(ra)])
            }
            if op == 20 { return ins("rlwimi" + dot, "\(r(ra)), \(r(rt)), \(sh), \(mb), \(me)", rd: [r(rt), r(ra)], wr: [r(ra)]) }
            return ins("rlwnm" + dot, "\(r(ra)), \(r(rt)), \(r(rb)), \(mb), \(me)", rd: [r(rt), r(rb)], wr: [r(ra)])
        default: break
        }
        // opcode 31（X/XO 形式）
        if op == 31 {
            let xo = Int((w >> 1) & 0x3FF)
            let rc = (w & 1) != 0 ? "." : ""
            let oe = (w & 0x400) != 0 ? "o" : ""
            let three: [Int: String] = [266: "add", 40: "subf", 28: "and", 444: "or", 316: "xor",
                                        476: "nand", 124: "nor", 284: "eqv", 60: "andc", 412: "orc",
                                        235: "mullw", 491: "divw", 459: "divwu", 24: "slw", 536: "srw",
                                        792: "sraw", 10: "addc", 138: "adde", 202: "addze", 234: "addme",
                                        8: "subfc", 136: "subfe", 200: "subfze", 232: "subfme",
                                        75: "mulhw", 11: "mulhwu", 104: "neg"]
            if let name = three[xo] {
                if name == "or" && rt == rb { // mr ra, rs
                    return ins("mr" + rc, "\(r(ra)), \(r(rt))", rd: [r(rt)], wr: [r(ra)])
                }
                if name == "neg" || name == "addze" || name == "addme" || name == "subfze" || name == "subfme" {
                    return ins(name + oe + rc, "\(r(rt)), \(r(ra))", rd: [r(ra)], wr: [r(rt)])
                }
                // 逻辑类操作数顺序 ra, rs, rb；算术类 rt, ra, rb
                let logical: Set<String> = ["and", "or", "xor", "nand", "nor", "eqv", "andc", "orc", "slw", "srw", "sraw"]
                if logical.contains(name) {
                    return ins(name + rc, "\(r(ra)), \(r(rt)), \(r(rb))", rd: [r(rt), r(rb)], wr: [r(ra)])
                }
                return ins(name + oe + rc, "\(r(rt)), \(r(ra)), \(r(rb))", rd: [r(ra), r(rb)], wr: [r(rt)])
            }
            switch xo {
            case 824: return ins("srawi" + rc, "\(r(ra)), \(r(rt)), \(rb)", rd: [r(rt)], wr: [r(ra)])
            case 26: return ins("cntlzw" + rc, "\(r(ra)), \(r(rt))", rd: [r(rt)], wr: [r(ra)])
            case 954: return ins("extsb" + rc, "\(r(ra)), \(r(rt))", rd: [r(rt)], wr: [r(ra)])
            case 922: return ins("extsh" + rc, "\(r(ra)), \(r(rt))", rd: [r(rt)], wr: [r(ra)])
            case 0, 32: // cmp/cmpl
                let cr = rt >> 2
                return ins(xo == 0 ? "cmpw" : "cmplw",
                           (cr == 0 ? "" : "cr\(cr), ") + "\(r(ra)), \(r(rb))", rd: [r(ra), r(rb)], wr: ["cr"])
            case 339, 467: // mfspr/mtspr（spr 字段高低半交换）
                let sprField = Int((w >> 11) & 0x3FF)
                let spr = ((sprField & 31) << 5) | (sprField >> 5)
                let sprNames = [1: "xer", 8: "lr", 9: "ctr", 26: "srr0", 27: "srr1", 272: "sprg0"]
                let sname = sprNames[spr] ?? "spr\(spr)"
                if xo == 339 {
                    let alias = spr == 8 ? "mflr" : (spr == 9 ? "mfctr" : nil)
                    if let alias { return ins(alias, r(rt), rd: [sname], wr: [r(rt)]) }
                    return ins("mfspr", "\(r(rt)), \(sname)", rd: [sname], wr: [r(rt)])
                }
                let alias = spr == 8 ? "mtlr" : (spr == 9 ? "mtctr" : nil)
                if let alias { return ins(alias, r(rt), rd: [r(rt)], wr: [sname]) }
                return ins("mtspr", "\(sname), \(r(rt))", rd: [r(rt)], wr: [sname])
            case 19: return ins("mfcr", r(rt), rd: ["cr"], wr: [r(rt)])
            case 144: return ins("mtcrf", "\(hcHex(UInt64((w >> 12) & 0xFF))), \(r(rt))", rd: [r(rt)], wr: ["cr"])
            case 83: return ins("mfmsr", r(rt), wr: [r(rt)])
            case 146: return ins("mtmsr", r(rt), rd: [r(rt)])
            case 4: return ins("tw", "\(rt), \(r(ra)), \(r(rb))", .trap, rd: [r(ra), r(rb)])
            case 598: return ins("sync")
            case 854: return ins("eieio")
            case 86: return ins("dcbf", "\(r(ra)), \(r(rb))", rd: baseRead + [r(rb)])
            case 982: return ins("icbi", "\(r(ra)), \(r(rb))", rd: baseRead + [r(rb)])
            case 246: return ins("dcbt", "\(r(ra)), \(r(rb))", rd: baseRead + [r(rb)])
            case 23, 55, 87, 119, 215, 247, 279, 311, 343, 375, 407, 439, 471, 503, 535, 567, 599, 631, 663, 695, 727, 759, 791, 823, 855, 887, 919, 951, 983:
                break // 索引加载存储在下方按 xo 低位处理
            default: break
            }
            // 索引加载/存储：xo 低 9 位形如 xxx xxxxxxx，常用几个
            let idx: [Int: (String, Bool)] = [23: ("lwzx", true), 55: ("lwzux", true), 87: ("lbzx", true),
                                              119: ("lbzux", true), 279: ("lhzx", true), 343: ("lhax", true),
                                              151: ("stwx", false), 183: ("stwux", false), 215: ("stbx", false),
                                              407: ("sthx", false), 535: ("lfsx", true), 567: ("lfsux", true),
                                              599: ("lfdx", true), 663: ("stfsx", false), 727: ("stfdx", false),
                                              20: ("lwarx", true), 150: ("stwcx.", false)]
            if let (name, isLoad) = idx[xo] {
                let fp = name.hasPrefix("lf") || name.hasPrefix("stf")
                let first = fp ? f(rt) : r(rt)
                return ins(name, "\(first), \(r(ra)), \(r(rb))",
                           rd: baseRead + [r(rb)] + (isLoad ? [] : [first]),
                           wr: isLoad ? [first] : [])
            }
        }
        // 浮点 opcode 59/63
        if op == 59 || op == 63 {
            let xo = Int((w >> 1) & 0x1F)
            let rc = (w & 1) != 0 ? "." : ""
            let single = op == 59
            let names: [Int: String] = [21: "fadd", 20: "fsub", 25: "fmul", 18: "fdiv",
                                        22: "fsqrt", 24: "fres", 26: "frsqrte"]
            if let base = names[xo] {
                let name = base + (single ? "s" : "") + rc
                if xo == 25 { return ins(name, "\(f(rt)), \(f(ra)), \(f(Int((w >> 6) & 31)))", rd: [f(ra)], wr: [f(rt)]) }
                if xo == 22 || xo == 24 || xo == 26 {
                    return ins(name, "\(f(rt)), \(f(rb))", rd: [f(rb)], wr: [f(rt)])
                }
                return ins(name, "\(f(rt)), \(f(ra)), \(f(rb))", rd: [f(ra), f(rb)], wr: [f(rt)])
            }
            if op == 63 {
                let xo10 = Int((w >> 1) & 0x3FF)
                switch xo10 {
                case 72: return ins("fmr" + rc, "\(f(rt)), \(f(rb))", rd: [f(rb)], wr: [f(rt)])
                case 40: return ins("fneg" + rc, "\(f(rt)), \(f(rb))", rd: [f(rb)], wr: [f(rt)])
                case 264: return ins("fabs" + rc, "\(f(rt)), \(f(rb))", rd: [f(rb)], wr: [f(rt)])
                case 12: return ins("frsp" + rc, "\(f(rt)), \(f(rb))", rd: [f(rb)], wr: [f(rt)])
                case 14: return ins("fctiw" + rc, "\(f(rt)), \(f(rb))", rd: [f(rb)], wr: [f(rt)])
                case 15: return ins("fctiwz" + rc, "\(f(rt)), \(f(rb))", rd: [f(rb)], wr: [f(rt)])
                case 0: return ins("fcmpu", "cr\(rt >> 2), \(f(ra)), \(f(rb))", rd: [f(ra), f(rb)], wr: ["cr"])
                case 32: return ins("fcmpo", "cr\(rt >> 2), \(f(ra)), \(f(rb))", rd: [f(ra), f(rb)], wr: ["cr"])
                case 583: return ins("mffs" + rc, f(rt), wr: [f(rt)])
                default: break
                }
            }
        }
        return ins(".word", hcHex32(w))
    }

    static func invertBranch(_ bytes: [UInt8]) -> [UInt8]? {
        guard let w = hcBE32(bytes), (w >> 26) == 16 else { return nil }
        let bo = Int((w >> 21) & 31)
        // 仅反转“条件为真/假跳转”（BO=12/4），其余（计数器等）不反转
        guard bo == 12 || bo == 4 else { return nil }
        let nw = w ^ (UInt32(8) << 21)
        return [UInt8((nw >> 24) & 0xFF), UInt8((nw >> 16) & 0xFF), UInt8((nw >> 8) & 0xFF), UInt8(nw & 0xFF)]
    }
}

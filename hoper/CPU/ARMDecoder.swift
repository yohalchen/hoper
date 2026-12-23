import Foundation

// ARM（A32）与 Thumb（T16/T32）解码器。未知编码返回 ".word"/".hword"，保证线性扫描不中断。
// 分支目标已清 LSB（Thumb 模式位由调用方按目标 LSB 判定）。

func hcARMReg(_ n: Int) -> String {
    switch n & 15 {
    case 13: return "sp"
    case 14: return "lr"
    case 15: return "pc"
    default: return "r\(n & 15)"
    }
}
func hcRegList(_ mask: Int, includePC: Bool = true) -> String {
    var parts: [String] = []
    var i = 0
    while i < 16 {
        if (mask & (1 << i)) != 0 {
            var j = i
            while j + 1 < 16 && (mask & (1 << (j + 1))) != 0 { j += 1 }
            if j - i >= 2 { parts.append("\(hcARMReg(i))-\(hcARMReg(j))") }
            else { for k in i...j { parts.append(hcARMReg(k)) } }
            i = j + 1
        } else { i += 1 }
    }
    _ = includePC
    return "{" + parts.joined(separator: ", ") + "}"
}
func hcRegListNames(_ mask: Int) -> [String] {
    (0..<16).filter { (mask & (1 << $0)) != 0 }.map { hcARMReg($0) }
}

// MARK: - ARM A32

enum ARMBackend {
    static func decode(_ bytes: [UInt8], _ addr: Address) -> DecodedInstruction? {
        guard let w = hcLE32(bytes) else { return nil }
        let cond = Int(w >> 28)
        let condSuffix = cond == 14 ? "" : hcCond(cond)
        let rd = Int((w >> 12) & 15), rn = Int((w >> 16) & 15), rm = Int(w & 15)
        func ins(_ m: String, _ o: String = "", _ k: BranchKind = .none, t: Address? = nil,
                 mem: [Address] = [], rd rdRegs: [String] = [], wr: [String] = []) -> DecodedInstruction {
            // 条件后缀插在助记符主体后（mov + eq + s 的顺序由调用方拼好主体，这里只加 cond）
            hcInsn(addr, 4, m + condSuffix, o, k, target: t, mem: mem,
                   reads: hcDedup(rdRegs), writes: hcDedup(wr), bytes: bytes)
        }
        func insRaw(_ m: String, _ o: String = "", _ k: BranchKind = .none, t: Address? = nil,
                    mem: [Address] = [], rd rdRegs: [String] = [], wr: [String] = []) -> DecodedInstruction {
            hcInsn(addr, 4, m, o, k, target: t, mem: mem,
                   reads: hcDedup(rdRegs), writes: hcDedup(wr), bytes: bytes)
        }
        // BLX 立即数（cond=1111）
        if cond == 15 {
            if (w & 0x0E00_0000) == 0x0A00_0000 {
                let h = Int64((w >> 24) & 1) << 1
                let off = (hcSignExtend(UInt64(w & 0xFF_FFFF), bits: 24) << 2) | h
                let target = hcAdd(hcAdd(addr, 8), off) & ~UInt64(1)
                return insRaw("blx", hcHex(target), .call, t: target, wr: ["lr"])
            }
            // 无条件空间：PLD/PLI、SRS/RFE、NEON 等基础识别
            if (w & 0x0F70_0000) == 0x0570_0000 || (w & 0x0F70_0000) == 0x0550_0000 {
                let off = Int(w & 0xFFF)
                let up = (w & 0x0080_0000) != 0
                let name = (w & 0x0020_0000) != 0 ? "pli" : "pld"
                return insRaw(name, "[\(hcARMReg(rn)), #\(up ? off : -off)]", rd: [hcARMReg(rn)])
            }
            return insRaw(".word", hcHex32(w))
        }
        // BX / BLX 寄存器 / BXJ / CLZ / BKPT
        if (w & 0x0FFF_FFF0) == 0x012F_FF10 {
            let isReturn = rm == 14
            return ins("bx", hcARMReg(rm), isReturn ? .ret : .indirect, rd: [hcARMReg(rm)])
        }
        if (w & 0x0FFF_FFF0) == 0x012F_FF30 {
            return ins("blx", hcARMReg(rm), .call, rd: [hcARMReg(rm)], wr: ["lr"])
        }
        if (w & 0x0FFF_FFF0) == 0x012F_FF20 {
            return ins("bxj", hcARMReg(rm), .indirect, rd: [hcARMReg(rm)])
        }
        if (w & 0x0FFF_0FF0) == 0x016F_0F10 {
            return ins("clz", "\(hcARMReg(rd)), \(hcARMReg(rm))", rd: [hcARMReg(rm)], wr: [hcARMReg(rd)])
        }
        if (w & 0x0FF0_00F0) == 0x0120_0070 {
            let imm = (Int((w >> 8) & 0xFFF) << 4) | Int(w & 15)
            return ins("bkpt", "#\(imm)", .trap)
        }
        // MRS / MSR
        if (w & 0x0FBF_0000) == 0x010F_0000 {
            let psr = (w & 0x0040_0000) != 0 ? "spsr" : "cpsr"
            return ins("mrs", "\(hcARMReg(rd)), \(psr)", rd: [psr], wr: [hcARMReg(rd)])
        }
        if (w & 0x0FB0_0000) == 0x0120_0000 || (w & 0x0FB0_0000) == 0x0320_0000 {
            let psr = (w & 0x0040_0000) != 0 ? "spsr" : "cpsr"
            let fields = Int((w >> 16) & 15)
            var fieldText = ""
            if fields & 1 != 0 { fieldText += "c" }
            if fields & 2 != 0 { fieldText += "x" }
            if fields & 4 != 0 { fieldText += "s" }
            if fields & 8 != 0 { fieldText += "f" }
            if (w & 0x0200_0000) != 0 {
                let imm = armImm12(w)
                return ins("msr", "\(psr)_\(fieldText), #\(hcHex(UInt64(imm)))", wr: [psr])
            }
            return ins("msr", "\(psr)_\(fieldText), \(hcARMReg(rm))", rd: [hcARMReg(rm)], wr: [psr])
        }
        let top3 = Int((w >> 25) & 7)
        // SVC
        if (w >> 24) & 0xF == 0xF {
            return ins("svc", "#\(hcHex(UInt64(w & 0xFF_FFFF)))", .trap)
        }
        // 分支 B/BL
        if top3 == 0b101 {
            let link = (w & 0x0100_0000) != 0
            let off = hcSignExtend(UInt64(w & 0xFF_FFFF), bits: 24) << 2
            let target = hcAdd(hcAdd(addr, 8), off)
            let kind: BranchKind = link ? .call : (cond == 14 ? .unconditional : .conditional)
            return ins(link ? "bl" : "b", hcHex(target), kind, t: target, wr: link ? ["lr"] : [])
        }
        // 加载/存储多寄存器
        if top3 == 0b100 {
            let pre = (w & 0x0100_0000) != 0, up = (w & 0x0080_0000) != 0
            let sBit = (w & 0x0040_0000) != 0, writeback = (w & 0x0020_0000) != 0
            let load = (w & 0x0010_0000) != 0
            let list = Int(w & 0xFFFF)
            let mode = (pre, up) == (false, true) ? "ia" : (pre, up) == (true, true) ? "ib"
                : (pre, up) == (false, false) ? "da" : "db"
            // PUSH/POP 别名
            if !load && rn == 13 && pre && !up && writeback {
                return ins("push", hcRegList(list), rd: hcRegListNames(list) + ["sp"], wr: ["sp"])
            }
            if load && rn == 13 && !pre && up && writeback {
                let kind: BranchKind = (list & 0x8000) != 0 ? .ret : .none
                return ins("pop", hcRegList(list), kind, rd: ["sp"], wr: hcRegListNames(list) + ["sp"])
            }
            let name = (load ? "ldm" : "stm") + condSuffix + mode
            let ops = "\(hcARMReg(rn))\(writeback ? "!" : ""), \(hcRegList(list))\(sBit ? "^" : "")"
            let kind: BranchKind = load && (list & 0x8000) != 0 ? .indirect : .none
            if load {
                return insRaw(name, ops, kind, rd: [hcARMReg(rn)],
                           wr: hcRegListNames(list) + (writeback ? [hcARMReg(rn)] : []))
            }
            return insRaw(name, ops, kind, rd: hcRegListNames(list) + [hcARMReg(rn)],
                       wr: writeback ? [hcARMReg(rn)] : [])
        }
        // 加载/存储字/字节
        if (w >> 26) & 3 == 0b01 {
            let immOffset = (w & 0x0200_0000) == 0
            let pre = (w & 0x0100_0000) != 0, up = (w & 0x0080_0000) != 0
            let byte = (w & 0x0040_0000) != 0, writeback = (w & 0x0020_0000) != 0
            let load = (w & 0x0010_0000) != 0
            var name = (load ? "ldr" : "str") + condSuffix + (byte ? "b" : "")
            if !pre && writeback { name += "t" } // 后索引带 T
            var offsetText: String
            var memRefs: [Address] = []
            var offsetReads: [String] = []
            if immOffset {
                let off = Int(w & 0xFFF) * (up ? 1 : -1)
                offsetText = off == 0 ? "" : ", #\(off)"
                if rn == 15 {
                    let target = hcAdd(hcAdd(addr, 8), Int64(off))
                    memRefs = [target]
                    if load && pre && !writeback {
                        return insRaw(name, "\(hcARMReg(rd)), \(hcHex(target))", mem: memRefs, wr: [hcARMReg(rd)])
                    }
                }
            } else {
                if (w & 0x10) != 0 { return insRaw(".word", hcHex32(w)) }
                let shift = shiftOperand(w)
                offsetText = ", \(up ? "" : "-")\(hcARMReg(rm))\(shift.text)"
                offsetReads = [hcARMReg(rm)] + shift.regs
            }
            let memText = pre ? "[\(hcARMReg(rn))\(offsetText)]\(writeback ? "!" : "")"
                              : "[\(hcARMReg(rn))]\(offsetText)"
            let kind: BranchKind = load && rd == 15 ? .indirect : .none
            if load {
                var writes = [hcARMReg(rd)]
                if pre && writeback || !pre { writes.append(hcARMReg(rn)) }
                return insRaw(name, "\(hcARMReg(rd)), \(memText)", kind, mem: memRefs,
                           rd: [hcARMReg(rn)] + offsetReads, wr: writes)
            }
            var writes: [String] = []
            if pre && writeback || !pre { writes.append(hcARMReg(rn)) }
            return insRaw(name, "\(hcARMReg(rd)), \(memText)", kind, mem: memRefs,
                       rd: [hcARMReg(rd), hcARMReg(rn)] + offsetReads, wr: writes)
        }
        // 协处理器加载/存储与数据处理（VFP/NEON 基础识别）
        if (w >> 25) & 7 == 0b110 {
            let load = (w & 0x0010_0000) != 0
            let cp = Int((w >> 8) & 15)
            let up = (w & 0x0080_0000) != 0, pre = (w & 0x0100_0000) != 0
            let writeback = (w & 0x0020_0000) != 0
            let off = Int(w & 0xFF) * 4 * (up ? 1 : -1)
            // VFP 单/双精度加载存储与 push/pop 常见形式
            if cp == 10 || cp == 11 {
                let isDouble = cp == 11
                let regName = isDouble ? "d\(rd)" : "s\(rd * 2 + Int((w >> 22) & 1))"
                if rn == 13 && ((load && !pre && up) || (!load && pre && !up)) && writeback {
                    let count = Int(w & 0xFF) / (isDouble ? 2 : 1)
                    let list = (0..<max(count, 1)).map { isDouble ? "d\(rd + $0)" : "s\(rd * 2 + $0)" }
                    return ins(load ? "vpop" : "vpush",
                               "{" + list.joined(separator: ", ") + "}",
                               rd: load ? ["sp"] : list + ["sp"], wr: load ? list + ["sp"] : ["sp"])
                }
                let memText = pre ? "[\(hcARMReg(rn)), #\(off)]\(writeback ? "!" : "")"
                                  : "[\(hcARMReg(rn))], #\(off)"
                return ins(load ? "vldr" : "vstr", "\(regName), \(memText)",
                           rd: [hcARMReg(rn)] + (load ? [] : [regName]),
                           wr: load ? [regName] : [])
            }
            let memText = "[\(hcARMReg(rn)), #\(off)]\(writeback ? "!" : "")"
            return ins(load ? "ldc" : "stc", "p\(cp), c\(rd), \(memText)", rd: [hcARMReg(rn)])
        }
        if (w >> 24) & 0xF == 0xE {
            let cp = Int((w >> 8) & 15)
            if (w & 0x10) != 0 { // MRC/MCR
                let load = (w & 0x0010_0000) != 0
                let op1 = Int((w >> 21) & 7), crn = rn, crm = rm, op2 = Int((w >> 5) & 7)
                if (cp == 10 || cp == 11) && rd != 15 {
                    // VMOV core <-> scalar 常见形式
                    if op1 == 0 && op2 == 1 {
                        let scalar = cp == 11 ? "d\(crn)" : "s\(crn * 2 + Int((w >> 7) & 1))"
                        if load {
                            return ins("vmov", "\(hcARMReg(rd)), \(scalar)", rd: [scalar], wr: [hcARMReg(rd)])
                        }
                        return ins("vmov", "\(scalar), \(hcARMReg(rd))", rd: [hcARMReg(rd)], wr: [scalar])
                    }
                }
                if load {
                    return ins("mrc", "p\(cp), #\(op1), \(hcARMReg(rd)), c\(crn), c\(crm), #\(op2)",
                               wr: rd == 15 ? [] : [hcARMReg(rd)])
                }
                return ins("mcr", "p\(cp), #\(op1), \(hcARMReg(rd)), c\(crn), c\(crm), #\(op2)",
                           rd: [hcARMReg(rd)])
            }
            let op1 = Int((w >> 20) & 15), crn = rn, crm = rm, op2 = Int((w >> 5) & 7)
            if cp == 10 || cp == 11 {
                return insRaw(".word", hcHex32(w))
            }
            return ins("cdp", "p\(cp), #\(op1), c\(rd), c\(crn), c\(crm), #\(op2)")
        }
        // MOVW / MOVT
        if (w & 0x0FF0_0000) == 0x0300_0000 || (w & 0x0FF0_0000) == 0x0340_0000 {
            let imm16 = (Int((w >> 16) & 15) << 12) | Int(w & 0xFFF)
            let name = (w & 0x0040_0000) != 0 ? "movt" : "movw"
            return ins(name, "\(hcARMReg(rd)), #\(hcHex(UInt64(imm16)))",
                       rd: name == "movt" ? [hcARMReg(rd)] : [], wr: [hcARMReg(rd)])
        }
        // 乘法 / 长乘法 / 交换 / 半字加载存储（bits27-25=000 且 bit7,bit4 置位等）
        if top3 == 0 {
            let bit7 = (w & 0x80) != 0, bit4 = (w & 0x10) != 0
            if bit7 && bit4 {
                let halfOp = Int((w >> 5) & 3)
                if halfOp == 0 {
                    // 乘法家族
                    let opcode = Int((w >> 21) & 15)
                    let setFlags = (w & 0x0010_0000) != 0
                    let rs = Int((w >> 8) & 15)
                    let sSuffix = setFlags ? "s" : ""
                    switch opcode {
                    case 0:
                        return ins("mul" + sSuffix, "\(hcARMReg(rn)), \(hcARMReg(rm)), \(hcARMReg(rs))",
                                   rd: [hcARMReg(rm), hcARMReg(rs)], wr: [hcARMReg(rn)])
                    case 1:
                        return ins("mla" + sSuffix, "\(hcARMReg(rn)), \(hcARMReg(rm)), \(hcARMReg(rs)), \(hcARMReg(rd))",
                                   rd: [hcARMReg(rm), hcARMReg(rs), hcARMReg(rd)], wr: [hcARMReg(rn)])
                    case 2:
                        return ins("mls", "\(hcARMReg(rn)), \(hcARMReg(rm)), \(hcARMReg(rs)), \(hcARMReg(rd))",
                                   rd: [hcARMReg(rm), hcARMReg(rs), hcARMReg(rd)], wr: [hcARMReg(rn)])
                    case 4, 5, 6, 7:
                        let names = [4: "umull", 5: "umlal", 6: "smull", 7: "smlal"]
                        return ins(names[opcode]! + sSuffix,
                                   "\(hcARMReg(rd)), \(hcARMReg(rn)), \(hcARMReg(rm)), \(hcARMReg(rs))",
                                   rd: [hcARMReg(rm), hcARMReg(rs)], wr: [hcARMReg(rd), hcARMReg(rn)])
                    case 8:
                        if rd == 0 {
                            return ins("swp", "\(hcARMReg(rd)), \(hcARMReg(rm)), [\(hcARMReg(rn))]",
                                       rd: [hcARMReg(rn), hcARMReg(rm)], wr: [hcARMReg(rd)])
                        }
                        return insRaw(".word", hcHex32(w))
                    case 9:
                        return ins("swpb", "\(hcARMReg(rd)), \(hcARMReg(rm)), [\(hcARMReg(rn))]",
                                   rd: [hcARMReg(rn), hcARMReg(rm)], wr: [hcARMReg(rd)])
                    default:
                        return insRaw(".word", hcHex32(w))
                    }
                }
                // 半字/有符号字节加载存储
                let pre = (w & 0x0100_0000) != 0, up = (w & 0x0080_0000) != 0
                let immOffset = (w & 0x0040_0000) != 0, writeback = (w & 0x0020_0000) != 0
                let load = (w & 0x0010_0000) != 0
                let name: String
                switch (load, halfOp) {
                case (false, 1): name = "strh"
                case (true, 1): name = "ldrh"
                case (true, 2): name = "ldrsb"
                case (true, 3): name = "ldrsh"
                case (false, 2): name = "ldrd"
                case (false, 3): name = "strd"
                default: return insRaw(".word", hcHex32(w))
                }
                var offsetText: String
                var offsetReads: [String] = []
                if immOffset {
                    let off = ((Int((w >> 8) & 15) << 4) | Int(w & 15)) * (up ? 1 : -1)
                    offsetText = off == 0 ? "" : ", #\(off)"
                } else {
                    offsetText = ", \(up ? "" : "-")\(hcARMReg(rm))"
                    offsetReads = [hcARMReg(rm)]
                }
                let memText = pre ? "[\(hcARMReg(rn))\(offsetText)]\(writeback ? "!" : "")"
                                  : "[\(hcARMReg(rn))]\(offsetText)"
                let isLoad = name.hasPrefix("ldr")
                if isLoad {
                    return ins(name, "\(hcARMReg(rd)), \(memText)",
                               rd: [hcARMReg(rn)] + offsetReads, wr: [hcARMReg(rd)])
                }
                return ins(name, "\(hcARMReg(rd)), \(memText)",
                           rd: [hcARMReg(rd), hcARMReg(rn)] + offsetReads, wr: [])
            }
            // 数据处理寄存器移位（下方统一处理）
            return decodeDataProc(w, addr, bytes, condSuffix, immediate: false)
        }
        if top3 == 0b001 {
            // 数据处理立即数（MOVW/MOVT 已在上方处理；未定义空间 bits24-23=10 且 S=0 部分）
            let opcode = Int((w >> 21) & 15)
            if (opcode == 8 || opcode == 9 || opcode == 10 || opcode == 11) && (w & 0x0010_0000) == 0 {
                return insRaw(".word", hcHex32(w))
            }
            return decodeDataProc(w, addr, bytes, condSuffix, immediate: true)
        }
        return insRaw(".word", hcHex32(w))
    }

    static func armImm12(_ w: UInt32) -> UInt32 {
        let imm8 = w & 0xFF
        let rot = Int((w >> 8) & 15) * 2
        if rot == 0 { return imm8 }
        return (imm8 >> UInt32(rot)) | (imm8 << UInt32(32 - rot))
    }

    /// 移位操作数文本与涉及寄存器（寄存器移位形式）。
    static func shiftOperand(_ w: UInt32) -> (text: String, regs: [String]) {
        let shiftType = Int((w >> 5) & 3)
        let names = ["lsl", "lsr", "asr", "ror"]
        if (w & 0x10) != 0 {
            let rs = Int((w >> 8) & 15)
            return (", \(names[shiftType]) \(hcARMReg(rs))", [hcARMReg(rs)])
        }
        let amount = Int((w >> 7) & 31)
        if amount == 0 {
            if shiftType == 0 { return ("", []) }
            if shiftType == 3 { return (", rrx", []) }
            return (", \(names[shiftType]) #32", [])
        }
        return (", \(names[shiftType]) #\(amount)", [])
    }

    static func decodeDataProc(_ w: UInt32, _ addr: Address, _ bytes: [UInt8],
                               _ condSuffix: String, immediate: Bool) -> DecodedInstruction {
        let opcode = Int((w >> 21) & 15)
        let setFlags = (w & 0x0010_0000) != 0
        let rn = Int((w >> 16) & 15), rd = Int((w >> 12) & 15), rm = Int(w & 15)
        let names = ["and", "eor", "sub", "rsb", "add", "adc", "sbc", "rsc",
                     "tst", "teq", "cmp", "cmn", "orr", "mov", "bic", "mvn"]
        let base = names[opcode]
        let isTest = opcode >= 8 && opcode <= 11
        let isMove = opcode == 13 || opcode == 15
        let operand2: String
        var operand2Regs: [String] = []
        if immediate {
            operand2 = "#\(hcHex(UInt64(armImm12(w))))"
        } else {
            let shift = shiftOperand(w)
            operand2 = hcARMReg(rm) + shift.text
            operand2Regs = [hcARMReg(rm)] + shift.regs
        }
        var name = base + condSuffix
        if setFlags && !isTest { name += "s" }
        let ops: String
        var reads: [String] = []
        var writes: [String] = []
        if isTest {
            ops = "\(hcARMReg(rn)), \(operand2)"
            reads = [hcARMReg(rn)] + operand2Regs
        } else if isMove {
            ops = "\(hcARMReg(rd)), \(operand2)"
            reads = operand2Regs
            writes = [hcARMReg(rd)]
        } else {
            ops = "\(hcARMReg(rd)), \(hcARMReg(rn)), \(operand2)"
            reads = [hcARMReg(rn)] + operand2Regs
            writes = [hcARMReg(rd)]
        }
        let kind: BranchKind = rd == 15 && !isTest ? .indirect : .none
        return hcInsn(addr, 4, name, ops, kind, reads: hcDedup(reads), writes: hcDedup(writes), bytes: bytes)
    }

    static func invertBranch(_ bytes: [UInt8]) -> [UInt8]? {
        guard let w = hcLE32(bytes) else { return nil }
        let cond = Int(w >> 28)
        // 仅条件指令可反转；AL(14)/NV(15) 不反转。且必须是分支类：
        // B/BL（101）、BX/BLX 寄存器、数据处理写 PC 的条件指令近似不处理。
        guard cond < 14 else { return nil }
        let isBranch = ((w >> 25) & 7) == 0b101
            || (w & 0x0FFF_FFF0) == 0x012F_FF10
            || (w & 0x0FFF_FFF0) == 0x012F_FF30
        guard isBranch else { return nil }
        let nw = (w & 0x0FFF_FFFF) | (UInt32(cond ^ 1) << 28)
        return [UInt8(nw & 0xFF), UInt8((nw >> 8) & 0xFF), UInt8((nw >> 16) & 0xFF), UInt8((nw >> 24) & 0xFF)]
    }
}

// MARK: - Thumb T16 / T32

enum ThumbBackend {
    static func decode(_ bytes: [UInt8], _ addr: Address) -> DecodedInstruction? {
        guard let hw = hcLE16(bytes) else { return nil }
        let top5 = Int(hw >> 11)
        if top5 == 0b11101 || top5 == 0b11110 || top5 == 0b11111 {
            return decode32(bytes, addr, hw)
        }
        return decode16(bytes, addr, hw)
    }

    static func decode16(_ bytes: [UInt8], _ addr: Address, _ hw: UInt16) -> DecodedInstruction {
        let w = Int(hw)
        func ins(_ m: String, _ o: String = "", _ k: BranchKind = .none, t: Address? = nil,
                 mem: [Address] = [], rd rdRegs: [String] = [], wr: [String] = []) -> DecodedInstruction {
            hcInsn(addr, 2, m, o, k, target: t, mem: mem,
                   reads: hcDedup(rdRegs), writes: hcDedup(wr), bytes: bytes)
        }
        let rd = w & 7, rm = (w >> 3) & 7, rn = (w >> 6) & 7
        // 移位立即数 / 加减
        if w >> 13 == 0 {
            if (w >> 11) & 3 == 3 { // add/sub reg/imm3
                let isSub = (w & 0x0200) != 0
                let immForm = (w & 0x0400) != 0
                let name = isSub ? "subs" : "adds"
                if immForm {
                    return ins(name, "\(hcARMReg(rd)), \(hcARMReg(rm)), #\(rn)",
                               rd: [hcARMReg(rm)], wr: [hcARMReg(rd)])
                }
                return ins(name, "\(hcARMReg(rd)), \(hcARMReg(rm)), \(hcARMReg(rn))",
                           rd: [hcARMReg(rm), hcARMReg(rn)], wr: [hcARMReg(rd)])
            }
            let imm5 = (w >> 6) & 31
            let names = ["lsls", "lsrs", "asrs"]
            let name = names[(w >> 11) & 3]
            if name == "lsls" && imm5 == 0 {
                return ins("movs", "\(hcARMReg(rd)), \(hcARMReg(rm))", rd: [hcARMReg(rm)], wr: [hcARMReg(rd)])
            }
            let amount = imm5 == 0 ? 32 : imm5
            return ins(name, "\(hcARMReg(rd)), \(hcARMReg(rm)), #\(amount)",
                       rd: [hcARMReg(rm)], wr: [hcARMReg(rd)])
        }
        // 立即数 mov/cmp/add/sub
        if w >> 13 == 1 {
            let rdn = (w >> 8) & 7, imm8 = w & 0xFF
            switch (w >> 11) & 3 {
            case 0: return ins("movs", "\(hcARMReg(rdn)), #\(imm8)", wr: [hcARMReg(rdn)])
            case 1: return ins("cmp", "\(hcARMReg(rdn)), #\(imm8)", rd: [hcARMReg(rdn)])
            case 2: return ins("adds", "\(hcARMReg(rdn)), #\(imm8)", rd: [hcARMReg(rdn)], wr: [hcARMReg(rdn)])
            default: return ins("subs", "\(hcARMReg(rdn)), #\(imm8)", rd: [hcARMReg(rdn)], wr: [hcARMReg(rdn)])
            }
        }
        // 数据处理寄存器
        if w >> 10 == 0b010000 {
            let opcode = (w >> 6) & 15
            let names = ["ands", "eors", "lsls", "lsrs", "asrs", "adcs", "sbcs", "rors",
                         "tst", "rsbs", "cmp", "cmn", "orrs", "muls", "bics", "mvns"]
            let name = names[opcode]
            if name == "tst" || name == "cmp" || name == "cmn" {
                return ins(name, "\(hcARMReg(rd)), \(hcARMReg(rm))", rd: [hcARMReg(rd), hcARMReg(rm)])
            }
            if name == "rsbs" {
                return ins(name, "\(hcARMReg(rd)), \(hcARMReg(rm)), #0",
                           rd: [hcARMReg(rm)], wr: [hcARMReg(rd)])
            }
            if name == "muls" {
                return ins(name, "\(hcARMReg(rd)), \(hcARMReg(rm)), \(hcARMReg(rd))",
                           rd: [hcARMReg(rd), hcARMReg(rm)], wr: [hcARMReg(rd)])
            }
            if name == "mvns" {
                return ins(name, "\(hcARMReg(rd)), \(hcARMReg(rm))", rd: [hcARMReg(rm)], wr: [hcARMReg(rd)])
            }
            return ins(name, "\(hcARMReg(rd)), \(hcARMReg(rm))",
                       rd: [hcARMReg(rd), hcARMReg(rm)], wr: [hcARMReg(rd)])
        }
        // 特殊数据处理 / 分支交换
        if w >> 10 == 0b010001 {
            let opcode = (w >> 8) & 3
            if opcode == 3 { // BX/BLX
                let link = (w & 0x80) != 0
                let reg = (w >> 3) & 15
                if (w & 7) != 0 { return ins(".hword", hcHex(UInt64(hw))) }
                if link {
                    return ins("blx", hcARMReg(reg), .call, rd: [hcARMReg(reg)], wr: ["lr"])
                }
                return ins("bx", hcARMReg(reg), reg == 14 ? .ret : .indirect, rd: [hcARMReg(reg)])
            }
            let dBit = (w & 0x80) != 0
            let rdn = rd + (dBit ? 8 : 0)
            let reg = (w >> 3) & 15
            switch opcode {
            case 0:
                return ins("add", "\(hcARMReg(rdn)), \(hcARMReg(reg))",
                           rd: [hcARMReg(rdn), hcARMReg(reg)], wr: [hcARMReg(rdn)])
            case 1:
                return ins("cmp", "\(hcARMReg(rdn)), \(hcARMReg(reg))",
                           rd: [hcARMReg(rdn), hcARMReg(reg)])
            default:
                return ins("mov", "\(hcARMReg(rdn)), \(hcARMReg(reg))",
                           rd: [hcARMReg(reg)], wr: [hcARMReg(rdn)],
                           )
            }
        }
        // LDR literal
        if w >> 11 == 0b01001 {
            let rt = (w >> 8) & 7, imm = (w & 0xFF) * 4
            let target = hcAdd((hcAdd(addr, 4) & ~UInt64(3)), Int64(imm))
            return ins("ldr", "\(hcARMReg(rt)), \(hcHex(target))", mem: [target], wr: [hcARMReg(rt)])
        }
        // 加载/存储寄存器偏移
        if w >> 12 == 0b0101 {
            let opcode = (w >> 9) & 7
            let names = ["str", "strh", "strb", "ldrsb", "ldr", "ldrh", "ldrb", "ldrsh"]
            let name = names[opcode]
            let isLoad = name.hasPrefix("ldr")
            let memText = "[\(hcARMReg(rm)), \(hcARMReg(rn))]"
            if isLoad {
                return ins(name, "\(hcARMReg(rd)), \(memText)", rd: [hcARMReg(rm), hcARMReg(rn)], wr: [hcARMReg(rd)])
            }
            return ins(name, "\(hcARMReg(rd)), \(memText)", rd: [hcARMReg(rd), hcARMReg(rm), hcARMReg(rn)])
        }
        // 加载/存储立即数偏移（字/字节/半字）
        if w >> 13 == 0b011 || w >> 12 == 0b1000 {
            let imm5 = (w >> 6) & 31
            let name: String
            let offset: Int
            if w >> 12 == 0b1000 {
                name = (w & 0x0800) != 0 ? "ldrh" : "strh"
                offset = imm5 * 2
            } else {
                let byte = (w & 0x1000) != 0
                name = ((w & 0x0800) != 0 ? "ldr" : "str") + (byte ? "b" : "")
                offset = byte ? imm5 : imm5 * 4
            }
            let memText = offset == 0 ? "[\(hcARMReg(rm))]" : "[\(hcARMReg(rm)), #\(offset)]"
            if name.hasPrefix("ldr") {
                return ins(name, "\(hcARMReg(rd)), \(memText)", rd: [hcARMReg(rm)], wr: [hcARMReg(rd)])
            }
            return ins(name, "\(hcARMReg(rd)), \(memText)", rd: [hcARMReg(rd), hcARMReg(rm)])
        }
        // SP 相对加载/存储
        if w >> 12 == 0b1001 {
            let rt = (w >> 8) & 7, offset = (w & 0xFF) * 4
            let load = (w & 0x0800) != 0
            let memText = offset == 0 ? "[sp]" : "[sp, #\(offset)]"
            if load {
                return ins("ldr", "\(hcARMReg(rt)), \(memText)", rd: ["sp"], wr: [hcARMReg(rt)])
            }
            return ins("str", "\(hcARMReg(rt)), \(memText)", rd: [hcARMReg(rt), "sp"])
        }
        // ADR / ADD SP
        if w >> 12 == 0b1010 {
            let rdn = (w >> 8) & 7, imm = (w & 0xFF) * 4
            if (w & 0x0800) == 0 {
                let target = hcAdd((hcAdd(addr, 4) & ~UInt64(3)), Int64(imm))
                return ins("adr", "\(hcARMReg(rdn)), \(hcHex(target))", mem: [target], wr: [hcARMReg(rdn)])
            }
            return ins("add", "\(hcARMReg(rdn)), sp, #\(imm)", rd: ["sp"], wr: [hcARMReg(rdn)])
        }
        // 杂项
        if w >> 12 == 0b1011 {
            if w >> 7 == 0b101100000 { // add/sub sp, imm7
                let imm = (w & 0x7F) * 4
                let isSub = (w & 0x80) != 0
                return ins(isSub ? "sub" : "add", "sp, #\(imm)", rd: ["sp"], wr: ["sp"])
            }
            if (w & 0xFF00) == 0xB200 || (w & 0xFF00) == 0xB240 || (w & 0xFF00) == 0xB280 || (w & 0xFF00) == 0xB2C0 {
                let names = [0xB200: "sxth", 0xB240: "sxtb", 0xB280: "uxth", 0xB2C0: "uxtb"]
                return ins(names[w & 0xFFC0] ?? "sxth", "\(hcARMReg(rd)), \(hcARMReg(rm))",
                           rd: [hcARMReg(rm)], wr: [hcARMReg(rd)])
            }
            if (w & 0xF500) == 0xB100 { // CBZ/CBNZ
                let nonzero = (w & 0x0800) != 0
                let imm = (((w >> 9) & 1) << 6) | (((w >> 3) & 31) << 1)
                let target = hcAdd(hcAdd(addr, 4), Int64(imm)) & ~UInt64(1)
                return ins(nonzero ? "cbnz" : "cbz", "\(hcARMReg(rd)), \(hcHex(target))",
                           .conditional, t: target, rd: [hcARMReg(rd)])
            }
            if (w & 0xFE00) == 0xB400 { // PUSH
                var list = w & 0xFF
                if (w & 0x0100) != 0 { list |= 1 << 14 }
                return ins("push", hcRegList(list), rd: hcRegListNames(list) + ["sp"], wr: ["sp"])
            }
            if (w & 0xFE00) == 0xBC00 { // POP
                var list = w & 0xFF
                if (w & 0x0100) != 0 { list |= 1 << 15 }
                let kind: BranchKind = (list & 0x8000) != 0 ? .ret : .none
                return ins("pop", hcRegList(list), kind, rd: ["sp"], wr: hcRegListNames(list) + ["sp"])
            }
            if (w & 0xFF00) == 0xBA00 || (w & 0xFF00) == 0xBA40 || (w & 0xFF00) == 0xBA80 || (w & 0xFF00) == 0xBAC0 {
                let names = [0xBA00: "rev", 0xBA40: "rev16", 0xBA80: "rev", 0xBAC0: "revsh"]
                return ins(names[w & 0xFFC0] ?? "rev", "\(hcARMReg(rd)), \(hcARMReg(rm))",
                           rd: [hcARMReg(rm)], wr: [hcARMReg(rd)])
            }
            if (w & 0xFF00) == 0xBE00 { // BKPT
                return ins("bkpt", "#\(w & 0xFF)", .trap)
            }
            if (w & 0xFF00) == 0xBF00 { // IT / 提示
                let mask = w & 15, firstCond = (w >> 4) & 15
                if mask == 0 {
                    let hints = [0: "nop", 1: "yield", 2: "wfe", 3: "wfi", 4: "sev"]
                    if let name = hints[firstCond] { return ins(name) }
                    return ins("hint", "#\(firstCond)")
                }
                return ins("it", hcCond(firstCond))
            }
            if (w & 0xFF00) == 0xB600 { // CPS
                return ins("cps", (w & 0x10) != 0 ? "id" : "ie")
            }
            if (w & 0xFFF0) == 0xB650 { return ins("setend", (w & 8) != 0 ? "be" : "le") }
            return ins(".hword", hcHex(UInt64(hw)))
        }
        // STMIA/LDMIA
        if w >> 12 == 0b1100 {
            let rnReg = (w >> 8) & 7, list = w & 0xFF
            let load = (w & 0x0800) != 0
            if load {
                return ins("ldmia", "\(hcARMReg(rnReg))!, \(hcRegList(list))",
                           rd: [hcARMReg(rnReg)], wr: hcRegListNames(list) + [hcARMReg(rnReg)])
            }
            return ins("stmia", "\(hcARMReg(rnReg))!, \(hcRegList(list))",
                       rd: hcRegListNames(list) + [hcARMReg(rnReg)], wr: [hcARMReg(rnReg)])
        }
        // 条件分支 / SVC / UDF
        if w >> 12 == 0b1101 {
            let cond = (w >> 8) & 15
            if cond == 15 { return ins("svc", "#\(w & 0xFF)", .trap) }
            if cond == 14 { return ins("udf", "#\(w & 0xFF)", .trap) }
            let off = hcSignExtend(UInt64(w & 0xFF), bits: 8) * 2
            let target = hcAdd(hcAdd(addr, 4), off) & ~UInt64(1)
            return ins("b" + hcCond(cond), hcHex(target), .conditional, t: target)
        }
        // 无条件分支
        if w >> 11 == 0b11100 {
            let off = hcSignExtend(UInt64(w & 0x7FF), bits: 11) * 2
            let target = hcAdd(hcAdd(addr, 4), off) & ~UInt64(1)
            return ins("b", hcHex(target), .unconditional, t: target)
        }
        return ins(".hword", hcHex(UInt64(hw)))
    }

    static func decode32(_ bytes: [UInt8], _ addr: Address, _ hw1: UInt16) -> DecodedInstruction? {
        guard let hw2 = hcLE16(bytes, 2) else { return nil }
        let w1 = Int(hw1), w2 = Int(hw2)
        func ins(_ m: String, _ o: String = "", _ k: BranchKind = .none, t: Address? = nil,
                 mem: [Address] = [], rd rdRegs: [String] = [], wr: [String] = []) -> DecodedInstruction {
            hcInsn(addr, 4, m, o, k, target: t, mem: mem,
                   reads: hcDedup(rdRegs), writes: hcDedup(wr), bytes: bytes)
        }
        func word() -> DecodedInstruction {
            ins(".word", hcHex(UInt64((UInt32(hw2) << 16) | UInt32(hw1))))
        }
        let rd = (w2 >> 8) & 15, rn = w1 & 15, rm = w2 & 15, rt = (w2 >> 12) & 15
        // BL / BLX 立即数
        if (w1 & 0xF800) == 0xF000 && (w2 & 0xD000) == 0xD000 {
            let s = (w1 >> 10) & 1, j1 = (w2 >> 13) & 1, j2 = (w2 >> 11) & 1
            let i1 = (j1 ^ s) == 0 ? 1 : 0, i2 = (j2 ^ s) == 0 ? 1 : 0
            let imm = (s << 24) | (i1 << 23) | (i2 << 22) | ((w1 & 0x3FF) << 12) | ((w2 & 0x7FF) << 1)
            let off = hcSignExtend(UInt64(imm), bits: 25)
            let target = hcAdd(hcAdd(addr, 4), off) & ~UInt64(1)
            return ins("bl", hcHex(target), .call, t: target, wr: ["lr"])
        }
        if (w1 & 0xF800) == 0xF000 && (w2 & 0xD000) == 0xC000 {
            let s = (w1 >> 10) & 1, j1 = (w2 >> 13) & 1, j2 = (w2 >> 11) & 1
            let i1 = (j1 ^ s) == 0 ? 1 : 0, i2 = (j2 ^ s) == 0 ? 1 : 0
            let imm = (s << 24) | (i1 << 23) | (i2 << 22) | ((w1 & 0x3FF) << 12) | ((w2 & 0x7FE) << 1)
            let off = hcSignExtend(UInt64(imm), bits: 25)
            let target = hcAdd((hcAdd(addr, 4) & ~UInt64(3)), off) & ~UInt64(1)
            return ins("blx", hcHex(target), .call, t: target, wr: ["lr"])
        }
        // B.W 条件 / 无条件
        if (w1 & 0xF800) == 0xF000 && (w2 & 0xD000) == 0x8000 {
            let s = (w1 >> 10) & 1, cond = (w1 >> 6) & 15
            let j1 = (w2 >> 13) & 1, j2 = (w2 >> 11) & 1
            if cond < 14 {
                let imm = (s << 20) | (j2 << 19) | (j1 << 18) | ((w1 & 0x3F) << 12) | ((w2 & 0x7FF) << 1)
                let off = hcSignExtend(UInt64(imm), bits: 21)
                let target = hcAdd(hcAdd(addr, 4), off) & ~UInt64(1)
                return ins("b" + hcCond(cond) + ".w", hcHex(target), .conditional, t: target)
            }
            return word()
        }
        if (w1 & 0xF800) == 0xF000 && (w2 & 0xD000) == 0x9000 {
            let s = (w1 >> 10) & 1, j1 = (w2 >> 13) & 1, j2 = (w2 >> 11) & 1
            let i1 = (j1 ^ s) == 0 ? 1 : 0, i2 = (j2 ^ s) == 0 ? 1 : 0
            let imm = (s << 24) | (i1 << 23) | (i2 << 22) | ((w1 & 0x3FF) << 12) | ((w2 & 0x7FF) << 1)
            let off = hcSignExtend(UInt64(imm), bits: 25)
            let target = hcAdd(hcAdd(addr, 4), off) & ~UInt64(1)
            return ins("b.w", hcHex(target), .unconditional, t: target)
        }
        // MOVW / MOVT
        if (w1 & 0xFBF0) == 0xF240 || (w1 & 0xFBF0) == 0xF2C0 {
            let imm4 = w1 & 15, i = (w1 >> 10) & 1
            let imm16 = (imm4 << 12) | (i << 11) | (((w2 >> 12) & 7) << 8) | (w2 & 0xFF)
            let name = (w1 & 0xFBF0) == 0xF2C0 ? "movt" : "movw"
            return ins(name, "\(hcARMReg(rd)), #\(hcHex(UInt64(imm16)))",
                       rd: name == "movt" ? [hcARMReg(rd)] : [], wr: [hcARMReg(rd)])
        }
        // 数据处理修正立即数（11110 i 0 opcode S Rn / 0 imm3 Rd imm8）
        if (w1 & 0xF800) == 0xF000 && (w1 & 0x0200) == 0 {
            let opcode = (w1 >> 5) & 15
            let setFlags = (w1 & 0x10) != 0
            let imm = thumbExpandImm(w1, w2)
            let names = [0: "and", 1: "bic", 2: "orr", 3: "orn", 4: "eor", 8: "add",
                         10: "adc", 11: "sbc", 13: "sub", 14: "rsb"]
            if opcode == 2 && rn == 15 {
                return ins(setFlags ? "movs.w" : "mov.w", "\(hcARMReg(rd)), #\(hcHex(UInt64(imm)))",
                           wr: [hcARMReg(rd)])
            }
            if opcode == 3 && rn == 15 {
                return ins(setFlags ? "mvns.w" : "mvn.w", "\(hcARMReg(rd)), #\(hcHex(UInt64(imm)))",
                           wr: [hcARMReg(rd)])
            }
            if opcode == 0 && rd == 15 && setFlags {
                return ins("tst.w", "\(hcARMReg(rn)), #\(hcHex(UInt64(imm)))", rd: [hcARMReg(rn)])
            }
            if opcode == 4 && rd == 15 && setFlags {
                return ins("teq.w", "\(hcARMReg(rn)), #\(hcHex(UInt64(imm)))", rd: [hcARMReg(rn)])
            }
            if opcode == 8 && rd == 15 && setFlags {
                return ins("cmn.w", "\(hcARMReg(rn)), #\(hcHex(UInt64(imm)))", rd: [hcARMReg(rn)])
            }
            if opcode == 13 && rd == 15 && setFlags {
                return ins("cmp.w", "\(hcARMReg(rn)), #\(hcHex(UInt64(imm)))", rd: [hcARMReg(rn)])
            }
            guard let base = names[opcode] else { return word() }
            return ins(base + (setFlags ? "s" : "") + ".w",
                       "\(hcARMReg(rd)), \(hcARMReg(rn)), #\(hcHex(UInt64(imm)))",
                       rd: [hcARMReg(rn)], wr: [hcARMReg(rd)])
        }
        // 数据处理寄存器（1110101 opcode Rn / imm3 Rd imm2 type Rm）
        if (w1 & 0xFE00) == 0xEA00 {
            let opcode = (w1 >> 5) & 15
            let setFlags = (w1 & 0x10) != 0
            let shiftType = (w2 >> 4) & 3
            let shiftAmt = (((w2 >> 12) & 7) << 2) | ((w2 >> 6) & 3)
            let shiftNames = ["lsl", "lsr", "asr", "ror"]
            var shiftText = ""
            if shiftAmt != 0 || shiftType != 0 {
                shiftText = ", \(shiftNames[shiftType]) #\(shiftAmt == 0 ? 32 : shiftAmt)"
            }
            let names = [0: "and", 1: "bic", 2: "orr", 3: "orn", 4: "eor", 6: "pkh",
                         8: "add", 10: "adc", 11: "sbc", 13: "sub", 14: "rsb"]
            if opcode == 2 && rn == 15 {
                let name = shiftText.isEmpty ? (setFlags ? "movs.w" : "mov.w")
                    : shiftNames[shiftType] + (setFlags ? "s" : "") + ".w"
                if shiftText.isEmpty {
                    return ins(name, "\(hcARMReg(rd)), \(hcARMReg(rm))", rd: [hcARMReg(rm)], wr: [hcARMReg(rd)])
                }
                return ins(name, "\(hcARMReg(rd)), \(hcARMReg(rm)), #\(shiftAmt == 0 ? 32 : shiftAmt)",
                           rd: [hcARMReg(rm)], wr: [hcARMReg(rd)])
            }
            if opcode == 13 && rd == 15 && setFlags {
                return ins("cmp.w", "\(hcARMReg(rn)), \(hcARMReg(rm))\(shiftText)",
                           rd: [hcARMReg(rn), hcARMReg(rm)])
            }
            guard let base = names[opcode] else { return word() }
            return ins(base + (setFlags ? "s" : "") + ".w",
                       "\(hcARMReg(rd)), \(hcARMReg(rn)), \(hcARMReg(rm))\(shiftText)",
                       rd: [hcARMReg(rn), hcARMReg(rm)], wr: [hcARMReg(rd)])
        }
        // 乘法 / 长乘法 / 除法
        if (w1 & 0xFF00) == 0xFB00 || (w1 & 0xFF00) == 0xFB90 || (w1 & 0xFF00) == 0xFBB0 {
            let ra = (w2 >> 12) & 15
            if (w1 & 0xFF00) == 0xFB90 {
                return ins("sdiv", "\(hcARMReg(rd)), \(hcARMReg(rn)), \(hcARMReg(rm))",
                           rd: [hcARMReg(rn), hcARMReg(rm)], wr: [hcARMReg(rd)])
            }
            if (w1 & 0xFF00) == 0xFBB0 {
                return ins("udiv", "\(hcARMReg(rd)), \(hcARMReg(rn)), \(hcARMReg(rm))",
                           rd: [hcARMReg(rn), hcARMReg(rm)], wr: [hcARMReg(rd)])
            }
            if ra == 15 {
                return ins("mul", "\(hcARMReg(rd)), \(hcARMReg(rn)), \(hcARMReg(rm))",
                           rd: [hcARMReg(rn), hcARMReg(rm)], wr: [hcARMReg(rd)])
            }
            let mls = (w2 & 0x10) != 0
            return ins(mls ? "mls" : "mla",
                       "\(hcARMReg(rd)), \(hcARMReg(rn)), \(hcARMReg(rm)), \(hcARMReg(ra))",
                       rd: [hcARMReg(rn), hcARMReg(rm), hcARMReg(ra)], wr: [hcARMReg(rd)])
        }
        if (w1 & 0xFF80) == 0xFB80 || (w1 & 0xFF80) == 0xFBA0 {
            let rdHi = (w2 >> 8) & 15, rdLo = (w2 >> 12) & 15
            let name = (w1 & 0xFF80) == 0xFB80 ? "smull" : "umull"
            return ins(name, "\(hcARMReg(rdLo)), \(hcARMReg(rdHi)), \(hcARMReg(rn)), \(hcARMReg(rm))",
                       rd: [hcARMReg(rn), hcARMReg(rm)], wr: [hcARMReg(rdLo), hcARMReg(rdHi)])
        }
        // 加载/存储多寄存器、PUSH.W/POP.W、LDRD/STRD、TBB/TBH
        if (w1 & 0xFE00) == 0xE800 {
            let pre = (w1 & 0x0100) != 0, up = (w1 & 0x0080) != 0
            let writeback = (w1 & 0x0020) != 0, load = (w1 & 0x0010) != 0
            if (w1 & 0xFF70) == 0xE8D0 && rn == 15 { // TBB/TBH
                let half = (w2 & 0x10) != 0
                return ins(half ? "tbh" : "tbb", "[pc, \(hcARMReg(rm))\(half ? ", lsl #1" : "")]",
                           .indirect, rd: ["pc", hcARMReg(rm)])
            }
            if (w1 & 0xFE40) == 0xE840 || (w1 & 0xFE40) == 0xE940 { // LDRD/STRD 近似
                let rt2 = (w2 >> 8) & 15
                let imm = (w2 & 0xFF) * 4
                let isLoad = (w1 & 0x0010) != 0
                let memText = "[\(hcARMReg(rn)), #\(up ? imm : -imm)]\(writeback ? "!" : "")"
                return ins(isLoad ? "ldrd" : "strd", "\(hcARMReg(rt)), \(hcARMReg(rt2)), \(memText)",
                           rd: [hcARMReg(rn)] + (isLoad ? [] : [hcARMReg(rt), hcARMReg(rt2)]),
                           wr: isLoad ? [hcARMReg(rt), hcARMReg(rt2)] : [])
            }
            let list = w2 & 0xFFFF
            if !load && rn == 13 && pre && !up && writeback {
                return ins("push.w", hcRegList(list), rd: hcRegListNames(list) + ["sp"], wr: ["sp"])
            }
            if load && rn == 13 && !pre && up && writeback {
                let kind: BranchKind = (list & 0x8000) != 0 ? .ret : .none
                return ins("pop.w", hcRegList(list), kind, rd: ["sp"], wr: hcRegListNames(list) + ["sp"])
            }
            let mode = (pre, up) == (false, true) ? "ia" : (pre, up) == (true, true) ? "ib"
                : (pre, up) == (false, false) ? "da" : "db"
            let name = (load ? "ldm" : "stm") + mode + ".w"
            let ops = "\(hcARMReg(rn))\(writeback ? "!" : ""), \(hcRegList(list))"
            if load {
                return ins(name, ops, rd: [hcARMReg(rn)], wr: hcRegListNames(list))
            }
            return ins(name, ops, rd: hcRegListNames(list) + [hcARMReg(rn)])
        }
        // 单寄存器加载/存储宽形式
        if (w1 & 0xFE00) == 0xF800 {
            return decodeLoadStore32(bytes, addr, w1, w2)
        }
        // 协处理器 / VFP（ECxx-EDxx 常见形式）
        if (w1 & 0xEE00) == 0xEC00 {
            let cp = (w1 >> 4) & 15
            if cp == 10 || cp == 11 {
                let load = (w1 & 0x0010) != 0
                let isDouble = cp == 11
                let vd = (w2 >> 12) & 15
                let regName = isDouble ? "d\(vd + ((w1 & 0x0040) != 0 ? 16 : 0))"
                                       : "s\(vd * 2 + ((w1 & 0x0040) != 0 ? 1 : 0))"
                if (w1 & 0x0F00) == 0x0D00 || (w1 & 0x0F00) == 0x0900 {
                    // VLDR/VSTR 或 VPUSH/VPOP（rn=sp 且前后索引）
                    let up = (w1 & 0x0080) != 0, pre = (w1 & 0x0100) != 0
                    let writeback = (w1 & 0x0020) != 0
                    let imm = (w2 & 0xFF) * 4
                    if rn == 13 && writeback && ((load && !pre && up) || (!load && pre && !up)) {
                        let count = (w2 & 0xFF) / (isDouble ? 2 : 1)
                        let start = isDouble ? vd + ((w1 & 0x0040) != 0 ? 16 : 0) : vd * 2 + ((w1 & 0x0040) != 0 ? 1 : 0)
                        let list = (0..<max(count, 1)).map { isDouble ? "d\(start + $0)" : "s\(start + $0)" }
                        return ins(load ? "vpop" : "vpush", "{" + list.joined(separator: ", ") + "}",
                                   rd: load ? ["sp"] : list + ["sp"], wr: load ? list + ["sp"] : ["sp"])
                    }
                    let memText = "[\(hcARMReg(rn)), #\(up ? imm : -imm)]\(writeback ? "!" : "")"
                    return ins(load ? "vldr" : "vstr", "\(regName), \(memText)",
                               rd: [hcARMReg(rn)] + (load ? [] : [regName]),
                               wr: load ? [regName] : [])
                }
                return ins(".word", hcHex(UInt64((UInt32(hw2) << 16) | UInt32(hw1))))
            }
            let load = (w1 & 0x0010) != 0
            return ins(load ? "ldc" : "stc", "p\(cp), c\(rt), [\(hcARMReg(rn)), #\((w2 & 0xFF) * 4)]",
                       rd: [hcARMReg(rn)])
        }
        // 系统：MSR/MRS、屏障、提示宽形式
        if (w1 & 0xFFF0) == 0xF380 {
            return ins("msr", "\(sysRegThumb(w2)), \(hcARMReg(rn))", rd: [hcARMReg(rn)])
        }
        if (w1 & 0xFFF0) == 0xF3E0 {
            return ins("mrs", "\(hcARMReg(rd)), \(sysRegThumb(w2))", wr: [hcARMReg(rd)])
        }
        if w1 == 0xF3BF {
            let op = (w2 >> 4) & 15, opt = w2 & 15
            if op == 4 { return ins("dsb", barrierOpt(opt)) }
            if op == 5 { return ins("dmb", barrierOpt(opt)) }
            if op == 6 { return ins("isb", opt == 15 ? "sy" : "#\(opt)") }
            return ins("hint.w", "#\(w2 & 0xFF)")
        }
        if w1 == 0xF3AF {
            let hints = [0x8000: "nop.w", 0x8001: "yield.w", 0x8002: "wfe.w", 0x8003: "wfi.w", 0x8004: "sev.w"]
            if let name = hints[w2] { return ins(name) }
            return ins("hint.w", "#\(w2 & 0xFF)")
        }
        if (w1 & 0xFFF0) == 0xF7F0 { // UDF.W
            return ins("udf.w", "#\(w2)", .trap)
        }
        // 位域 / 扩展（SBFX/UBFX/BFI/SXTB.W 等基础）
        if (w1 & 0xFBF0) == 0xF340 || (w1 & 0xFBF0) == 0xF3C0 {
            let lsb = (((w2 >> 12) & 7) << 2) | ((w2 >> 6) & 3)
            let width = (w2 & 31) + 1
            let name = (w1 & 0xFBF0) == 0xF340 ? "sbfx" : "ubfx"
            return ins(name, "\(hcARMReg(rd)), \(hcARMReg(rn)), #\(lsb), #\(width)",
                       rd: [hcARMReg(rn)], wr: [hcARMReg(rd)])
        }
        if (w1 & 0xFBF0) == 0xF360 {
            let lsb = (((w2 >> 12) & 7) << 2) | ((w2 >> 6) & 3)
            let msb = w2 & 31
            if rn == 15 {
                return ins("bfc", "\(hcARMReg(rd)), #\(lsb), #\(msb - lsb + 1)",
                           rd: [hcARMReg(rd)], wr: [hcARMReg(rd)])
            }
            return ins("bfi", "\(hcARMReg(rd)), \(hcARMReg(rn)), #\(lsb), #\(msb - lsb + 1)",
                       rd: [hcARMReg(rd), hcARMReg(rn)], wr: [hcARMReg(rd)])
        }
        if (w1 & 0xFF80) == 0xFA00 || (w1 & 0xFF80) == 0xFA80 {
            // CLZ / REV.W / RBIT 等单源
            let sub = (w1 >> 4) & 15
            let names = [0: "clz", 4: "rev.w", 5: "rev16.w", 6: "rbit", 7: "revsh.w"]
            if let name = names[sub] {
                return ins(name, "\(hcARMReg(rd)), \(hcARMReg(rm))", rd: [hcARMReg(rm)], wr: [hcARMReg(rd)])
            }
        }
        return word()
    }

    static func barrierOpt(_ opt: Int) -> String {
        ["", "", "", "", "oshld", "oshst", "osh", "nshld", "nshst", "nsh",
         "ishld", "ishst", "ish", "ld", "st", "sy"][opt & 15]
    }
    static func sysRegThumb(_ w2: Int) -> String {
        let names = [0: "apsr", 1: "iapsr", 2: "eapsr", 3: "xpsr", 5: "ipsr", 6: "epsr",
                     7: "iepsr", 8: "msp", 9: "psp", 16: "primask", 17: "basepri",
                     18: "basepri_max", 19: "faultmask", 20: "control"]
        return names[w2 & 0xFF] ?? "sysreg\(w2 & 0xFF)"
    }
    /// ThumbExpandImm：12 位修正立即数展开。
    static func thumbExpandImm(_ w1: Int, _ w2: Int) -> UInt32 {
        let i = (w1 >> 10) & 1
        let imm3 = (w2 >> 12) & 7
        let imm8 = w2 & 0xFF
        let imm12 = (i << 11) | (imm3 << 8) | imm8
        switch imm12 >> 10 {
        case 0:
            switch (imm12 >> 8) & 3 {
            case 0: return UInt32(imm8)
            case 1: return UInt32(imm8) | (UInt32(imm8) << 16)
            case 2: return (UInt32(imm8) << 8) | (UInt32(imm8) << 24)
            default: return UInt32(imm8) | (UInt32(imm8) << 8) | (UInt32(imm8) << 16) | (UInt32(imm8) << 24)
            }
        default:
            let unrotated = UInt32(0x80 | (imm12 & 0x7F))
            let rot = imm12 >> 7
            return (unrotated >> UInt32(rot)) | (unrotated << UInt32(32 - rot))
        }
    }

    static func decodeLoadStore32(_ bytes: [UInt8], _ addr: Address, _ w1: Int, _ w2: Int) -> DecodedInstruction {
        let rn = w1 & 15, rt = (w2 >> 12) & 15, rm = w2 & 15
        func ins(_ m: String, _ o: String = "", _ k: BranchKind = .none, t: Address? = nil,
                 mem: [Address] = [], rd rdRegs: [String] = [], wr: [String] = []) -> DecodedInstruction {
            hcInsn(addr, 4, m, o, k, target: t, mem: mem,
                   reads: hcDedup(rdRegs), writes: hcDedup(wr), bytes: bytes)
        }
        // 编码族（w1>>4）：imm12 形式 F88-F8D/F99/F9B，imm8/寄存器形式 F80-F85/F91/F93
        let family = (w1 >> 4) & 0xFFF
        let names: [Int: String] = [
            0xF88: "strb", 0xF80: "strb", 0xF89: "ldrb", 0xF81: "ldrb",
            0xF8A: "strh", 0xF82: "strh", 0xF8B: "ldrh", 0xF83: "ldrh",
            0xF8C: "str", 0xF84: "str", 0xF8D: "ldr", 0xF85: "ldr",
            0xF99: "ldrsb", 0xF91: "ldrsb", 0xF9B: "ldrsh", 0xF93: "ldrsh",
            0xF8F: "pld", 0xF87: "pld",
        ]
        let imm12Families: Set<Int> = [0xF88, 0xF89, 0xF8A, 0xF8B, 0xF8C, 0xF8D, 0xF99, 0xF9B, 0xF8F]
        guard let name = names[family] else {
            return ins(".word", hcHex(UInt64((UInt32(w2) << 16) | UInt32(w1))))
        }
        let isLoad = name.hasPrefix("ldr")
        if name == "pld" {
            if imm12Families.contains(family) {
                return ins("pld", "[\(hcARMReg(rn)), #\(w2 & 0xFFF)]", rd: [hcARMReg(rn)])
            }
            return ins("pld", "[\(hcARMReg(rn)), \(hcARMReg(rm))]", rd: [hcARMReg(rn), hcARMReg(rm)])
        }
        if isLoad && rt == 15 && rn != 15 && imm12Families.contains(family) {
            return ins("pld", "[\(hcARMReg(rn)), #\(w2 & 0xFFF)]", rd: [hcARMReg(rn)])
        }
        // LDR literal 宽形式（rn=pc，U 位在 w1 bit7）
        if isLoad && rn == 15 {
            let imm12 = w2 & 0xFFF
            let up = (w1 & 0x0080) != 0
            let target = hcAdd((hcAdd(addr, 4) & ~UInt64(3)), Int64(up ? imm12 : -imm12))
            return ins(name + ".w", "\(hcARMReg(rt)), \(hcHex(target))", mem: [target], wr: [hcARMReg(rt)])
        }
        if imm12Families.contains(family) {
            let imm12 = w2 & 0xFFF
            let memText = imm12 == 0 ? "[\(hcARMReg(rn))]" : "[\(hcARMReg(rn)), #\(imm12)]"
            if isLoad {
                return ins(name + ".w", "\(hcARMReg(rt)), \(memText)", rd: [hcARMReg(rn)], wr: [hcARMReg(rt)])
            }
            return ins(name + ".w", "\(hcARMReg(rt)), \(memText)", rd: [hcARMReg(rt), hcARMReg(rn)])
        }
        // imm8 / 寄存器偏移形式：w2 = Rt 1PUW imm8 或 Rt 0000 imm2 Rm
        let modeBits = (w2 >> 8) & 0xF
        if modeBits == 0 {
            let shift = (w2 >> 4) & 3
            let shiftText = shift == 0 ? "" : ", lsl #\(shift)"
            let memText = "[\(hcARMReg(rn)), \(hcARMReg(rm))\(shiftText)]"
            if isLoad {
                return ins(name + ".w", "\(hcARMReg(rt)), \(memText)",
                           rd: [hcARMReg(rn), hcARMReg(rm)], wr: [hcARMReg(rt)])
            }
            return ins(name + ".w", "\(hcARMReg(rt)), \(memText)",
                       rd: [hcARMReg(rt), hcARMReg(rn), hcARMReg(rm)])
        }
        let pre = (modeBits & 4) != 0, up = (modeBits & 2) != 0, writeback = (modeBits & 1) != 0
        let imm8 = w2 & 0xFF
        let signedImm = up ? imm8 : -imm8
        var suffix = ""
        if !pre && !writeback { suffix = "t" } // 非特权形式
        let memText: String
        if pre {
            memText = "[\(hcARMReg(rn)), #\(signedImm)]\(writeback ? "!" : "")"
        } else if writeback {
            memText = "[\(hcARMReg(rn))], #\(signedImm)"
        } else {
            memText = "[\(hcARMReg(rn)), #\(signedImm)]"
        }
        var writes: [String] = isLoad ? [hcARMReg(rt)] : []
        if writeback { writes.append(hcARMReg(rn)) }
        if isLoad {
            return ins(name + suffix + ".w", "\(hcARMReg(rt)), \(memText)", rd: [hcARMReg(rn)], wr: writes)
        }
        return ins(name + suffix + ".w", "\(hcARMReg(rt)), \(memText)",
                   rd: [hcARMReg(rt), hcARMReg(rn)], wr: writes)
    }

    static func invertBranch(_ bytes: [UInt8]) -> [UInt8]? {
        guard let hw = hcLE16(bytes) else { return nil }
        let w = Int(hw)
        // CBZ <-> CBNZ
        if (w & 0xF500) == 0xB100 {
            let nw = hw ^ 0x0800
            return [UInt8(nw & 0xFF), UInt8(nw >> 8)]
        }
        // 16 位条件分支
        if (w >> 12) == 0b1101 {
            let cond = (w >> 8) & 15
            guard cond < 14 else { return nil }
            let nw = hw ^ 0x0100
            return [UInt8(nw & 0xFF), UInt8(nw >> 8)]
        }
        // 32 位 B.W 条件分支：cond 在第一半字 bits9-6
        if (w & 0xF800) == 0xF000, let hw2 = hcLE16(bytes, 2), (Int(hw2) & 0xD000) == 0x8000 {
            let cond = (w >> 6) & 15
            guard cond < 14 else { return nil }
            let nw = hw ^ 0x0040
            return [UInt8(nw & 0xFF), UInt8(nw >> 8), UInt8(hw2 & 0xFF), UInt8(hw2 >> 8)]
        }
        return nil
    }
}

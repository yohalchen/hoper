import Foundation

// Mach-O 32/64 加载器：段/节、符号、间接符号、入口、函数起始、
// dyld info opcode 流、chained fixups、exports trie、代码签名/加密标记。

enum MachOLoaderImpl {
    struct SectionRaw {
        var name: String
        var segName: String
        var addr: UInt64
        var size: UInt64
        var offset: UInt64
        var flags: UInt32
        var reserved1: UInt32
        var reserved2: UInt32
    }
    struct SymbolRaw {
        var name: String
        var type: UInt8
        var sect: UInt8
        var desc: UInt16
        var value: UInt64
    }

    static func load(data: Data, name: String, options: LoadOptions) throws -> Document {
        guard data.count >= 28 else { throw HoperError.message("Mach-O 文件过小") }
        let head = [UInt8](data.prefix(4))
        let is64: Bool
        let bigEndian: Bool
        switch head {
        case [0xFE, 0xED, 0xFA, 0xCF]: is64 = true; bigEndian = true
        case [0xFE, 0xED, 0xFA, 0xCE]: is64 = false; bigEndian = true
        case [0xCF, 0xFA, 0xED, 0xFE]: is64 = true; bigEndian = false
        case [0xCE, 0xFA, 0xED, 0xFE]: is64 = false; bigEndian = false
        default: throw HoperError.message("不是有效的 Mach-O 魔数")
        }
        let r = HLDReader(data, bigEndian: bigEndian)
        let cpuType = r.i32(4)
        let cpuSub = r.i32(8)
        let fileType = r.u32(12)
        let ncmds = Int(r.u32(16))
        let headerSize = is64 ? 32 : 28
        var arch = HLDUtil.arch(cpuType: cpuType)
        if arch == .arm && (cpuSub & 0xFF) >= 9 { arch = .armThumb } // armv7+ 多为 Thumb
        if let pref = options.archPreference, arch == .unknown { arch = pref }

        // 第一遍：收集 load commands 原始信息
        struct SegCmd {
            var name: String; var vmaddr: UInt64; var vmsize: UInt64
            var fileoff: UInt64; var filesize: UInt64
            var maxprot: Int32; var initprot: Int32
            var sections: [SectionRaw]
        }
        var segCmds: [SegCmd] = []
        var symtab: (off: Int, nsyms: Int, stroff: Int, strsize: Int)? = nil
        var dysymtabOff: Int? = nil
        var dyldInfo: (rebaseOff: Int, rebaseSize: Int, bindOff: Int, bindSize: Int,
                       weakOff: Int, weakSize: Int, lazyOff: Int, lazySize: Int,
                       exportOff: Int, exportSize: Int)? = nil
        var chainedFixups: (off: Int, size: Int)? = nil
        var exportsTrie: (off: Int, size: Int)? = nil
        var functionStartsRange: (off: Int, size: Int)? = nil
        var dataInCodeRange: (off: Int, size: Int)? = nil
        var libraries: [String] = []
        var entryOff: UInt64? = nil
        var threadEntry: UInt64? = nil
        var codeSig: (off: UInt64, size: UInt64)? = nil
        var cryptId: UInt32 = 0

        var cmdOff = headerSize
        var parsedCmds = 0
        while parsedCmds < ncmds && cmdOff + 8 <= r.count {
            let cmd = r.u32(cmdOff)
            let cmdSize = Int(r.u32(cmdOff + 4))
            guard cmdSize >= 8 && cmdOff + cmdSize <= r.count else { break }
            let base = cmd & ~0x8000_0000 // 去掉 LC_REQ_DYLD
            switch base {
            case 0x1, 0x19: // LC_SEGMENT / LC_SEGMENT_64
                let seg64 = base == 0x19
                let segName = r.fixedString(cmdOff + 8, width: 16)
                var vmaddr: UInt64 = 0, vmsize: UInt64 = 0, fileoff: UInt64 = 0, filesize: UInt64 = 0
                var maxprot: Int32 = 0, initprot: Int32 = 0, nsects = 0
                if seg64 {
                    vmaddr = r.u64(cmdOff + 24); vmsize = r.u64(cmdOff + 32)
                    fileoff = r.u64(cmdOff + 40); filesize = r.u64(cmdOff + 48)
                    maxprot = r.i32(cmdOff + 56); initprot = r.i32(cmdOff + 60)
                    nsects = Int(r.u32(cmdOff + 64))
                } else {
                    vmaddr = UInt64(r.u32(cmdOff + 24)); vmsize = UInt64(r.u32(cmdOff + 28))
                    fileoff = UInt64(r.u32(cmdOff + 32)); filesize = UInt64(r.u32(cmdOff + 36))
                    maxprot = r.i32(cmdOff + 40); initprot = r.i32(cmdOff + 44)
                    nsects = Int(r.u32(cmdOff + 48))
                }
                var sections: [SectionRaw] = []
                let sectBase = cmdOff + (seg64 ? 72 : 56)
                let sectSize = seg64 ? 80 : 68
                if nsects > 0 && nsects <= 512 {
                    for i in 0..<nsects {
                        let o = sectBase + i * sectSize
                        guard o + sectSize <= cmdOff + cmdSize else { break }
                        let sname = r.fixedString(o, width: 16)
                        let sgname = r.fixedString(o + 16, width: 16)
                        if seg64 {
                            sections.append(SectionRaw(
                                name: sname, segName: sgname,
                                addr: r.u64(o + 32), size: r.u64(o + 40),
                                offset: UInt64(r.u32(o + 48)), flags: r.u32(o + 64),
                                reserved1: r.u32(o + 68), reserved2: r.u32(o + 72)))
                        } else {
                            sections.append(SectionRaw(
                                name: sname, segName: sgname,
                                addr: UInt64(r.u32(o + 32)), size: UInt64(r.u32(o + 36)),
                                offset: UInt64(r.u32(o + 40)), flags: r.u32(o + 52),
                                reserved1: r.u32(o + 56), reserved2: r.u32(o + 60)))
                        }
                    }
                }
                segCmds.append(SegCmd(name: segName, vmaddr: vmaddr, vmsize: vmsize,
                                      fileoff: fileoff, filesize: filesize,
                                      maxprot: maxprot, initprot: initprot, sections: sections))
            case 0x2: // LC_SYMTAB
                symtab = (Int(r.u32(cmdOff + 8)), Int(r.u32(cmdOff + 12)),
                          Int(r.u32(cmdOff + 16)), Int(r.u32(cmdOff + 20)))
            case 0xB: // LC_DYSYMTAB
                dysymtabOff = cmdOff
            case 0x22: // LC_DYLD_INFO / LC_DYLD_INFO_ONLY
                dyldInfo = (Int(r.u32(cmdOff + 8)), Int(r.u32(cmdOff + 12)),
                            Int(r.u32(cmdOff + 16)), Int(r.u32(cmdOff + 20)),
                            Int(r.u32(cmdOff + 24)), Int(r.u32(cmdOff + 28)),
                            Int(r.u32(cmdOff + 32)), Int(r.u32(cmdOff + 36)),
                            Int(r.u32(cmdOff + 40)), Int(r.u32(cmdOff + 44)))
            case 0x34: // LC_DYLD_CHAINED_FIXUPS
                chainedFixups = (Int(r.u32(cmdOff + 8)), Int(r.u32(cmdOff + 12)))
            case 0x33: // LC_DYLD_EXPORTS_TRIE
                exportsTrie = (Int(r.u32(cmdOff + 8)), Int(r.u32(cmdOff + 12)))
            case 0x26: // LC_FUNCTION_STARTS
                functionStartsRange = (Int(r.u32(cmdOff + 8)), Int(r.u32(cmdOff + 12)))
            case 0x29: // LC_DATA_IN_CODE
                dataInCodeRange = (Int(r.u32(cmdOff + 8)), Int(r.u32(cmdOff + 12)))
            case 0x1D: // LC_CODE_SIGNATURE
                codeSig = (UInt64(r.u32(cmdOff + 8)), UInt64(r.u32(cmdOff + 12)))
            case 0x21, 0x2C: // LC_ENCRYPTION_INFO(_64)
                cryptId = r.u32(cmdOff + 16)
            case 0x28: // LC_MAIN
                entryOff = r.u64(cmdOff + 8)
            case 0x5: // LC_UNIXTHREAD
                threadEntry = parseThreadEntry(r: r, cmdOff: cmdOff, arch: arch)
            case 0xC, 0x18, 0x1F, 0x20, 0x23, 0x1E: // 各类 dylib 加载命令
                let nameOff = Int(r.u32(cmdOff + 8))
                if nameOff >= 12 && nameOff < cmdSize,
                   let lib = r.cstring(cmdOff + nameOff, maxLength: cmdSize - nameOff) {
                    libraries.append(lib)
                }
            case 0xD: // LC_ID_DYLIB：自身 id，不计入依赖库
                break
            default:
                break
            }
            cmdOff += cmdSize
            parsedCmds += 1
        }

        // 基址：__TEXT vmaddr，否则第一个非 __PAGEZERO 段
        var baseAddress: UInt64 = 0
        if let text = segCmds.first(where: { $0.name == "__TEXT" }) {
            baseAddress = text.vmaddr
        } else if let first = segCmds.first(where: { $0.name != "__PAGEZERO" }) {
            baseAddress = first.vmaddr
        }

        let doc = Document(name: name, arch: arch,
                           endianness: bigEndian ? .big : .little,
                           entryPoint: 0, baseAddress: baseAddress)
        doc.loaderName = "Mach-O"
        doc.libraries = libraries
        if let cs = codeSig { doc.codeSignatureFileRange = (offset: cs.off, length: cs.size) }
        if cryptId != 0 {
            doc.isEncrypted = true
            doc.problems.append("二进制已加密（cryptid=\(cryptId)），代码段可能无法正确反汇编")
        }
        if fileType == 1 { doc.problems.append("目标文件（MH_OBJECT）：段地址为链接前地址") }

        // 建段：length 恒等于实际映射字节数，避免 Segment 按 vmsize 分配内存。
        // __PAGEZERO 保留段记录但 length=0（不映射）；vmsize>filesize 的段只映射文件部分。
        for (i, sc) in segCmds.enumerated() {
            let perm = HLDUtil.permString(read: sc.initprot & 1 != 0,
                                          write: sc.initprot & 2 != 0,
                                          exec: sc.initprot & 4 != 0)
            if sc.name == "__PAGEZERO" {
                let seg = Segment(id: i, name: sc.name, start: sc.vmaddr, length: 0,
                                  fileOffset: sc.fileoff, permissions: "---", bytes: [])
                doc.segments.append(seg)
                continue
            }
            var mapSize = sc.filesize
            if mapSize > HLDUtil.maxSegmentBytes {
                doc.problems.append("段 \(sc.name) 文件尺寸过大，仅映射前 \(HLDUtil.maxSegmentBytes) 字节")
                mapSize = HLDUtil.maxSegmentBytes
            }
            let bytes = r.slice(offset: sc.fileoff, size: mapSize)
            if sc.vmsize > sc.filesize {
                doc.problems.append("段 \(sc.name) vmsize（\(sc.vmsize)）大于 filesize（\(sc.filesize)），仅映射文件部分，尾部为零填充区")
            }
            let seg = Segment(id: i, name: sc.name, start: sc.vmaddr,
                              length: UInt64(bytes.count), fileOffset: sc.fileoff,
                              permissions: perm, bytes: bytes)
            for s in sc.sections {
                seg.sections.append(SectionInfo(name: s.name, segmentName: sc.name,
                                                start: s.addr, length: s.size,
                                                fileOffset: s.offset,
                                                flags: UInt64(s.flags)))
            }
            doc.segments.append(seg)
        }
        if doc.segments.isEmpty {
            throw HoperError.message("Mach-O 无可映射段")
        }

        // 入口点
        if let off = entryOff {
            doc.entryPoint = baseAddress &+ off
        } else if let te = threadEntry {
            doc.entryPoint = te
        }
        if doc.entryPoint != 0 {
            HLDUtil.addFunctionStart(doc, doc.entryPoint)
            HLDUtil.setLabel(doc, at: doc.entryPoint, name: "entrypoint")
        }

        // LC_FUNCTION_STARTS：ULEB128 增量，基准为 __TEXT vmaddr
        if let fs = functionStartsRange, fs.size > 0 {
            var pos = fs.off
            let limit = min(r.count, fs.off + fs.size)
            var addr = baseAddress
            var guardCount = 0
            while pos < limit && guardCount < 2_000_000 {
                guard let (delta, next) = HLDUtil.uleb(r, at: pos, limit: limit) else { break }
                pos = next
                if delta == 0 { break }
                addr = addr &+ delta
                HLDUtil.addFunctionStart(doc, addr)
                guardCount += 1
            }
        }
        // LC_DATA_IN_CODE
        if let dic = dataInCodeRange, dic.size >= 8 {
            var pos = dic.off
            let limit = min(r.count, dic.off + dic.size)
            while pos + 8 <= limit {
                let off = UInt64(r.u32(pos))
                let len = UInt64(r.u16(pos + 4))
                doc.dataInCodeRanges.append((start: baseAddress &+ off, length: len))
                pos += 8
            }
        }

        // 符号表
        var symbols: [SymbolRaw] = []
        if let st = symtab, st.nsyms > 0, st.nsyms <= 4_000_000 {
            let entrySize = is64 ? 16 : 12
            symbols.reserveCapacity(min(st.nsyms, 1_000_000))
            for i in 0..<st.nsyms {
                let o = st.off + i * entrySize
                guard o + entrySize <= r.count else { break }
                let strx = Int(r.u32(o))
                var symName = ""
                if strx > 0 && strx < st.strsize {
                    symName = r.cstring(st.stroff + strx, maxLength: st.strsize - strx) ?? ""
                }
                let value = is64 ? r.u64(o + 8) : UInt64(r.u32(o + 8))
                symbols.append(SymbolRaw(name: symName, type: r.u8(o + 4),
                                         sect: r.u8(o + 5), desc: r.u16(o + 6),
                                         value: value))
            }
        }
        var importedNames = Set<String>()
        for sym in symbols {
            if sym.name.isEmpty { continue }
            if sym.type & 0xE0 != 0 { continue } // N_STAB 调试符号跳过
            let nType = sym.type & 0x0E
            let isExt = sym.type & 0x01 != 0
            let defined = nType == 0x0E || nType == 0x02 || (nType == 0x00 && sym.value != 0)
            if defined && sym.value != 0 {
                // Thumb 函数地址低位为 1，标签打在偶地址并标记 thumb
                var addr = sym.value
                if (arch == .arm || arch == .armThumb) && addr & 1 == 1 {
                    addr &= ~1
                    doc.setThumb(at: addr, true)
                }
                HLDUtil.setLabel(doc, at: addr, name: sym.name)
                if isExt {
                    doc.exports.append(SymbolInfo(name: sym.name,
                                                  demangled: Demangler.demangle(sym.name),
                                                  address: addr, kind: "export"))
                }
            } else if nType == 0x00 || nType == 0x0C {
                // 未定义 / 预绑定：导入符号；n_desc 高字节为库序号
                if importedNames.insert(sym.name).inserted {
                    let ordinal = Int(sym.desc >> 8)
                    let lib = (ordinal >= 1 && ordinal <= libraries.count)
                        ? libraries[ordinal - 1] : nil
                    doc.imports.append(SymbolInfo(name: sym.name,
                                                  demangled: Demangler.demangle(sym.name),
                                                  address: 0, kind: "import", library: lib))
                }
            }
        }

        // 间接符号：__stubs / __la_symbol_ptr / __got 等
        if let dysym = dysymtabOff {
            let indirectOff = Int(r.u32(dysym + 8 + 12 * 4))
            let indirectCount = Int(r.u32(dysym + 8 + 13 * 4))
            if indirectOff > 0 && indirectCount > 0 {
                let ptrSize = is64 ? 8 : 4
                for sc in segCmds {
                    for s in sc.sections {
                        let sectType = s.flags & 0xFF
                        // S_SYMBOL_STUBS=0x8, S_LAZY_SYMBOL_POINTERS=0x7, S_NON_LAZY_SYMBOL_POINTERS=0x6
                        guard sectType == 0x8 || sectType == 0x7 || sectType == 0x6 else { continue }
                        let entrySize = sectType == 0x8
                            ? (s.reserved2 > 0 ? Int(s.reserved2) : 16) : ptrSize
                        guard entrySize > 0 else { continue }
                        let count = HLDUtil.intClamp(s.size) / entrySize
                        for i in 0..<count {
                            let idxPos = indirectOff + (Int(s.reserved1) + i) * 4
                            guard idxPos + 4 <= r.count else { break }
                            let symIdx = r.u32(idxPos)
                            if symIdx & 0xC000_0000 != 0 { continue } // LOCAL/ABS 特殊标记
                            guard Int(symIdx) < symbols.count else { continue }
                            let symName = symbols[Int(symIdx)].name
                            if symName.isEmpty { continue }
                            let addr = s.addr &+ UInt64(i * entrySize)
                            HLDUtil.setLabel(doc, at: addr, name: symName)
                            if sectType == 0x8 {
                                HLDUtil.addFunctionStart(doc, addr)
                                doc.imports.append(SymbolInfo(
                                    name: symName, demangled: Demangler.demangle(symName),
                                    address: addr, kind: "stub"))
                            }
                        }
                    }
                }
            }
        }

        // dyld info opcode 流（rebase/bind/weak/lazy）
        if let info = dyldInfo {
            applyDyldInfo(doc: doc, r: r, segCmds: segCmds.map { ($0.name, $0.vmaddr) },
                          range: (info.rebaseOff, info.rebaseSize), isBind: false,
                          libraries: libraries, importedNames: &importedNames)
            for range in [(info.bindOff, info.bindSize), (info.weakOff, info.weakSize),
                          (info.lazyOff, info.lazySize)] where range.1 > 0 {
                applyDyldInfo(doc: doc, r: r, segCmds: segCmds.map { ($0.name, $0.vmaddr) },
                              range: range, isBind: true,
                              libraries: libraries, importedNames: &importedNames)
            }
        }
        // chained fixups
        if let cf = chainedFixups, cf.size > 0 {
            applyChainedFixups(doc: doc, r: r, range: cf,
                               libraries: libraries, importedNames: &importedNames)
        }
        // exports trie（LC_DYLD_EXPORTS_TRIE 优先，否则 dyld_info 的 export 区间）
        let trieRange = exportsTrie ?? dyldInfo.map { ($0.exportOff, $0.exportSize) }
        if let trie = trieRange, trie.size > 0 {
            parseExportsTrie(doc: doc, r: r, range: trie, base: baseAddress)
        }
        return doc
    }

    static func parseThreadEntry(r: HLDReader, cmdOff: Int, arch: Architecture) -> UInt64? {
        // cmd, cmdsize, flavor, count, 然后线程状态
        let state = cmdOff + 16
        switch arch {
        case .x86_64:
            let v = r.u64(state + 16 * 8) // rip
            return v != 0 ? v : nil
        case .aarch64:
            let v = r.u64(state + 32 * 8) // pc（x0..x28, fp, lr, sp, pc）
            return v != 0 ? v : nil
        case .i386:
            let v = UInt64(r.u32(state + 10 * 4)) // eip
            return v != 0 ? v : nil
        case .arm, .armThumb:
            let v = UInt64(r.u32(state + 15 * 4)) // pc
            return v != 0 ? v & ~1 : nil
        default:
            return nil
        }
    }

    // MARK: dyld info opcode 流

    static func applyDyldInfo(doc: Document, r: HLDReader,
                              segCmds: [(name: String, vmaddr: UInt64)],
                              range: (off: Int, size: Int), isBind: Bool,
                              libraries: [String], importedNames: inout Set<String>) {
        guard range.off > 0 && range.size > 0 && range.off < r.count else { return }
        let limit = min(r.count, range.off + range.size)
        var pos = range.off
        let ptrSize = doc.is64Bit ? 8 : 4
        var segIndex = 0
        var segOffset: UInt64 = 0
        var symName = ""
        var libOrdinal = 0
        var addend: Int64 = 0
        var steps = 0

        func slotAddress() -> Address? {
            guard segIndex >= 0 && segIndex < segCmds.count else { return nil }
            return segCmds[segIndex].vmaddr &+ segOffset
        }
        func doRebase() {
            if let addr = slotAddress(), let raw = doc.readPointer(at: addr), raw != 0 {
                // 文件内指针已是未滑动的绝对地址；若为相对偏移则补基址
                if doc.segment(containing: raw) == nil {
                    let fixed = HLDUtil.cleanPointer(raw, doc: doc)
                    if fixed != raw { HLDUtil.writePointer(doc, at: addr, value: fixed) }
                }
            }
            segOffset &+= UInt64(ptrSize)
        }
        func doBind() {
            if let addr = slotAddress(), !symName.isEmpty {
                HLDUtil.setLabel(doc, at: addr, name: symName)
                let lib = (libOrdinal >= 1 && libOrdinal <= libraries.count)
                    ? libraries[libOrdinal - 1] : nil
                var comment = "绑定 " + symName
                if addend != 0 { comment += (addend > 0 ? " +\(addend)" : " \(addend)") }
                HLDUtil.setInlineComment(doc, at: addr, text: comment)
                if importedNames.insert(symName).inserted {
                    doc.imports.append(SymbolInfo(name: symName,
                                                  demangled: Demangler.demangle(symName),
                                                  address: addr, kind: "import", library: lib))
                }
                HLDUtil.writePointer(doc, at: addr, value: 0)
            }
            segOffset &+= UInt64(ptrSize)
        }

        while pos < limit && steps < 4_000_000 {
            steps += 1
            let byte = r.bytes[pos]; pos += 1
            let opcode = byte & 0xF0
            let imm = Int(byte & 0x0F)
            if !isBind {
                switch opcode {
                case 0x00: return // DONE
                case 0x10: break // SET_TYPE_IMM
                case 0x20: // SET_SEGMENT_AND_OFFSET_ULEB
                    segIndex = imm
                    guard let (v, n) = HLDUtil.uleb(r, at: pos, limit: limit) else { return }
                    segOffset = v; pos = n
                case 0x30:
                    guard let (v, n) = HLDUtil.uleb(r, at: pos, limit: limit) else { return }
                    segOffset &+= v; pos = n
                case 0x40:
                    segOffset &+= UInt64(imm * ptrSize)
                case 0x50:
                    for _ in 0..<imm { doRebase() }
                case 0x60:
                    guard let (v, n) = HLDUtil.uleb(r, at: pos, limit: limit) else { return }
                    pos = n
                    var i: UInt64 = 0
                    while i < v && i < 1_000_000 { doRebase(); i += 1 }
                case 0x70:
                    guard let (v, n) = HLDUtil.uleb(r, at: pos, limit: limit) else { return }
                    pos = n; doRebase(); segOffset &+= v
                case 0x80:
                    guard let (count, n1) = HLDUtil.uleb(r, at: pos, limit: limit),
                          let (skip, n2) = HLDUtil.uleb(r, at: n1, limit: limit) else { return }
                    pos = n2
                    var i: UInt64 = 0
                    while i < count && i < 1_000_000 {
                        doRebase(); segOffset &+= skip; i += 1
                    }
                default: return
                }
            } else {
                switch opcode {
                case 0x00: return
                case 0x10: libOrdinal = imm // SET_DYLIB_ORDINAL_IMM
                case 0x20:
                    guard let (v, n) = HLDUtil.uleb(r, at: pos, limit: limit) else { return }
                    libOrdinal = HLDUtil.intClamp(v); pos = n
                case 0x30: // SET_DYLIB_SPECIAL_IMM（符号扩展）
                    libOrdinal = imm == 0 ? 0 : imm - 16
                case 0x40: // SET_SYMBOL_TRAILING_FLAGS_IMM + cstring
                    guard let s = r.cstring(pos, maxLength: limit - pos) else { return }
                    symName = s
                    pos += s.utf8.count + 1
                case 0x50: break // SET_TYPE_IMM
                case 0x60:
                    guard let (v, n) = HLDUtil.sleb(r, at: pos, limit: limit) else { return }
                    addend = v; pos = n
                case 0x70:
                    segIndex = imm
                    guard let (v, n) = HLDUtil.uleb(r, at: pos, limit: limit) else { return }
                    segOffset = v; pos = n
                case 0x80:
                    guard let (v, n) = HLDUtil.uleb(r, at: pos, limit: limit) else { return }
                    segOffset &+= v; pos = n
                case 0x90: doBind()
                case 0xA0:
                    guard let (v, n) = HLDUtil.uleb(r, at: pos, limit: limit) else { return }
                    pos = n; doBind(); segOffset &+= v
                case 0xB0:
                    doBind(); segOffset &+= UInt64(imm * ptrSize)
                case 0xC0:
                    guard let (count, n1) = HLDUtil.uleb(r, at: pos, limit: limit),
                          let (skip, n2) = HLDUtil.uleb(r, at: n1, limit: limit) else { return }
                    pos = n2
                    var i: UInt64 = 0
                    while i < count && i < 1_000_000 {
                        doBind(); segOffset &+= skip; i += 1
                    }
                case 0xD0: // THREADED
                    if imm == 0 {
                        guard let (_, n) = HLDUtil.uleb(r, at: pos, limit: limit) else { return }
                        pos = n // bind ordinal 表大小，静态分析无需
                    } else if imm == 1 {
                        // 沿段内链式指针应用 bind（DYLD_CHAINED_PTR_64 式编码）
                        applyThreadedBind(doc: doc, segCmds: segCmds, segIndex: segIndex,
                                          segOffset: segOffset, libraries: libraries,
                                          importedNames: &importedNames)
                    }
                default: return
                }
            }
        }
    }

    /// LC_DYLD_INFO threaded bind：链上指针低 16 位为 bind ordinal（1 起，指向未定义符号序），
    /// next 在 bits 51..62（步长 4）。符号名由导入表顺序近似还原，无法精确时仅清零并注释。
    static func applyThreadedBind(doc: Document, segCmds: [(name: String, vmaddr: UInt64)],
                                  segIndex: Int, segOffset: UInt64,
                                  libraries: [String], importedNames: inout Set<String>) {
        guard segIndex >= 0 && segIndex < segCmds.count else { return }
        var addr = segCmds[segIndex].vmaddr &+ segOffset
        var steps = 0
        while steps < 1_000_000 {
            steps += 1
            guard let raw = doc.readPointer(at: addr), raw != 0 else { break }
            let next = (raw >> 51) & 0xFFF
            let ordinal = Int(raw & 0xFFFF)
            let undef = doc.imports.filter { $0.address == 0 }
            if ordinal >= 1 && ordinal <= undef.count {
                let symName = undef[ordinal - 1].name
                HLDUtil.setLabel(doc, at: addr, name: symName)
                HLDUtil.setInlineComment(doc, at: addr, text: "绑定 " + symName)
            } else {
                HLDUtil.setInlineComment(doc, at: addr, text: "threaded bind ordinal \(ordinal)")
            }
            HLDUtil.writePointer(doc, at: addr, value: 0)
            if next == 0 { break }
            addr = addr &+ next * 4
        }
    }

    // MARK: chained fixups

    static func applyChainedFixups(doc: Document, r: HLDReader,
                                   range: (off: Int, size: Int),
                                   libraries: [String], importedNames: inout Set<String>) {
        let base = range.off
        guard base > 0 && base + 28 <= r.count else { return }
        let startsOff = base + Int(r.u32(base + 4))
        let importsOff = base + Int(r.u32(base + 8))
        let symbolsOff = base + Int(r.u32(base + 12))
        let importsCount = Int(r.u32(base + 16))
        // imports 表：每项 u32，lib 低 8 位，weak bit8，name_offset bits 9..31
        var importNames: [(name: String, lib: Int)] = []
        if importsCount > 0 && importsCount <= 1_000_000 {
            for i in 0..<importsCount {
                let o = importsOff + i * 4
                guard o + 4 <= r.count else { break }
                let entry = r.u32(o)
                let lib = Int(entry & 0xFF)
                let nameOff = Int(entry >> 9)
                let symName = r.cstring(symbolsOff + nameOff) ?? ""
                importNames.append((symName, lib))
            }
        }
        guard startsOff + 4 <= r.count else { return }
        let segCount = Int(r.u32(startsOff))
        guard segCount > 0 && segCount <= 256 else { return }
        var multiPageSkipped = false
        for segIdx in 0..<segCount {
            let infoOffPos = startsOff + 4 + segIdx * 4
            guard infoOffPos + 4 <= r.count else { break }
            let infoRel = Int(r.u32(infoOffPos))
            if infoRel == 0 { continue }
            let info = startsOff + infoRel
            guard info + 22 <= r.count else { break }
            let pageSize = Int(r.u16(info + 4))
            let pointerFormat = Int(r.u16(info + 6))
            let segmentOffset = r.u64(info + 8)
            let pageCount = Int(r.u16(info + 20))
            guard pageSize > 0 && pageCount > 0 && pageCount <= 1_000_000 else { continue }
            // 段虚拟地址：doc.segments 与 load command 顺序一致
            guard segIdx < doc.segments.count else { continue }
            let segVM = doc.segments[segIdx].start
            _ = segmentOffset
            for page in 0..<pageCount {
                let psPos = info + 22 + page * 2
                guard psPos + 2 <= r.count else { break }
                let pageStart = r.u16(psPos)
                if pageStart == 0xFFFF { continue }
                if pageStart == 0xFFFE { multiPageSkipped = true; continue }
                var addr = segVM &+ UInt64(page * pageSize) &+ UInt64(pageStart)
                var steps = 0
                while steps < 100_000 {
                    steps += 1
                    guard let raw = doc.readPointer(at: addr) else { break }
                    let isBind = raw & (1 << 63) != 0
                    let next: UInt64
                    if pointerFormat == 2 {
                        next = (raw >> 51) & 0xFFF // DYLD_CHAINED_PTR_64
                    } else {
                        next = (raw >> 51) & 0x7FF // ARM64E / ARM64E_OFFSET
                    }
                    if isBind {
                        let ordinal = Int(raw & 0xFFFF)
                        if ordinal >= 0 && ordinal < importNames.count {
                            let (symName, lib) = importNames[ordinal]
                            if !symName.isEmpty {
                                HLDUtil.setLabel(doc, at: addr, name: symName)
                                HLDUtil.setInlineComment(doc, at: addr, text: "绑定 " + symName)
                                if importedNames.insert(symName).inserted {
                                    let libName = (lib >= 1 && lib <= libraries.count)
                                        ? libraries[lib - 1] : nil
                                    doc.imports.append(SymbolInfo(
                                        name: symName, demangled: Demangler.demangle(symName),
                                        address: addr, kind: "import", library: libName))
                                }
                            }
                        }
                        HLDUtil.writePointer(doc, at: addr, value: 0)
                    } else {
                        // rebase：target 低 43 位 + high8；auth 形式 target 低 32 位
                        let isAuth = raw & (1 << 62) != 0
                        var target: UInt64
                        if isAuth {
                            target = raw & 0xFFFF_FFFF
                        } else {
                            target = (raw & 0x7FF_FFFF_FFFF) | (((raw >> 43) & 0xFF) << 56)
                        }
                        if doc.segment(containing: target) == nil {
                            let withBase = doc.baseAddress &+ target
                            if doc.segment(containing: withBase) != nil { target = withBase }
                        }
                        HLDUtil.writePointer(doc, at: addr, value: target)
                    }
                    if next == 0 { break }
                    addr = addr &+ next * 4
                }
            }
        }
        if multiPageSkipped {
            doc.problems.append("chained fixups 含 multi-page start（0xFFFE）页，已跳过该页指针修正")
        }
    }

    // MARK: exports trie

    static func parseExportsTrie(doc: Document, r: HLDReader,
                                 range: (off: Int, size: Int), base: UInt64) {
        guard range.off > 0 && range.size > 0 && range.off < r.count else { return }
        let trieStart = range.off
        let limit = min(r.count, range.off + range.size)
        var nodeCount = 0
        var exportedNames = Set(doc.exports.map { $0.name })
        // 迭代式 DFS，避免深递归
        var stack: [(nodeOff: Int, prefix: String)] = [(trieStart, "")]
        while let (nodeOff, prefix) = stack.popLast() {
            nodeCount += 1
            if nodeCount > 2_000_000 { break }
            guard nodeOff >= trieStart && nodeOff < limit else { continue }
            guard let (terminalSize, afterSize) = HLDUtil.uleb(r, at: nodeOff, limit: limit) else { continue }
            var pos = afterSize
            if terminalSize > 0 && !prefix.isEmpty {
                if let (flags, n1) = HLDUtil.uleb(r, at: pos, limit: limit) {
                    pos = n1
                    if flags & 0x02 != 0 {
                        // re-export：ordinal + 可选导入名
                        if let (_, n2) = HLDUtil.uleb(r, at: pos, limit: limit) {
                            pos = n2
                            let importName = r.cstring(pos, maxLength: limit - pos) ?? ""
                            pos += importName.utf8.count + 1
                            if exportedNames.insert(prefix).inserted {
                                doc.exports.append(SymbolInfo(
                                    name: prefix, demangled: Demangler.demangle(prefix),
                                    address: 0, kind: "export"))
                            }
                        }
                    } else if let (addrOff, n2) = HLDUtil.uleb(r, at: pos, limit: limit) {
                        pos = n2
                        if flags & 0x10 != 0 {
                            // stub-and-resolver：再读两个偏移
                            if let (_, n3) = HLDUtil.uleb(r, at: pos, limit: limit),
                               let (_, n4) = HLDUtil.uleb(r, at: n3, limit: limit) {
                                pos = n4
                            }
                        }
                        let addr = base &+ addrOff
                        HLDUtil.setLabel(doc, at: addr, name: prefix)
                        HLDUtil.addFunctionStart(doc, addr)
                        if exportedNames.insert(prefix).inserted {
                            doc.exports.append(SymbolInfo(
                                name: prefix, demangled: Demangler.demangle(prefix),
                                address: addr, kind: "export"))
                        }
                    }
                }
                pos = afterSize + HLDUtil.intClamp(terminalSize)
            }
            guard pos < limit else { continue }
            let childCount = Int(r.bytes[pos]); pos += 1
            // 逆序压栈保持正序处理
            var children: [(Int, String)] = []
            var ok = true
            for _ in 0..<childCount {
                guard let label = r.cstring(pos, maxLength: limit - pos) else { ok = false; break }
                pos += label.utf8.count + 1
                guard let (childOff, n) = HLDUtil.uleb(r, at: pos, limit: limit) else { ok = false; break }
                pos = n
                children.append((trieStart + HLDUtil.intClamp(childOff), prefix + label))
            }
            if ok {
                for child in children.reversed() { stack.append(child) }
            }
        }
    }
}

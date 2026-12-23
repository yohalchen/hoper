import Foundation

// ELF 32/64、LE/BE 加载器：PT_LOAD 段、节头、符号表、重定位 PLT 绑定、
// 动态库依赖、入口、.init_array 等函数指针。

enum ELFLoaderImpl {
    struct SectionRaw {
        var name: String = ""
        var type: UInt32 = 0
        var flags: UInt64 = 0
        var addr: UInt64 = 0
        var offset: UInt64 = 0
        var size: UInt64 = 0
        var link: UInt32 = 0
        var info: UInt32 = 0
        var entsize: UInt64 = 0
    }
    struct SymbolRaw {
        var name: String = ""
        var info: UInt8 = 0
        var shndx: UInt16 = 0
        var value: UInt64 = 0
        var size: UInt64 = 0
    }

    static func load(data: Data, name: String, options: LoadOptions) throws -> Document {
        guard data.count >= 52 else { throw HoperError.message("ELF 文件过小") }
        let ident = [UInt8](data.prefix(16))
        guard ident[0] == 0x7F && ident[1] == 0x45 && ident[2] == 0x4C && ident[3] == 0x46 else {
            throw HoperError.message("不是有效的 ELF 魔数")
        }
        let is64 = ident[4] == 2
        let bigEndian = ident[5] == 2
        let r = HLDReader(data, bigEndian: bigEndian)
        let machine = r.u16(18)
        var arch: Architecture
        switch machine {
        case 3: arch = .i386
        case 62: arch = .x86_64
        case 40: arch = .arm
        case 183: arch = .aarch64
        case 20, 21: arch = .powerPC
        default: arch = .unknown
        }
        if arch == .unknown, let pref = options.archPreference { arch = pref }
        let entry: UInt64
        let phoff: UInt64
        let shoff: UInt64
        let phentsize: Int
        var phnum: Int
        let shentsize: Int
        var shnum: Int
        var shstrndx: Int
        if is64 {
            entry = r.u64(24); phoff = r.u64(32); shoff = r.u64(40)
            phentsize = Int(r.u16(54)); phnum = Int(r.u16(56))
            shentsize = Int(r.u16(58)); shnum = Int(r.u16(60)); shstrndx = Int(r.u16(62))
        } else {
            entry = UInt64(r.u32(24)); phoff = UInt64(r.u32(28)); shoff = UInt64(r.u32(32))
            phentsize = Int(r.u16(42)); phnum = Int(r.u16(44))
            shentsize = Int(r.u16(46)); shnum = Int(r.u16(48)); shstrndx = Int(r.u16(50))
        }
        if phnum > 4096 { phnum = 4096 }

        // 程序头
        struct Phdr {
            var type: UInt32; var flags: UInt32; var offset: UInt64
            var vaddr: UInt64; var filesz: UInt64; var memsz: UInt64
        }
        var phdrs: [Phdr] = []
        if phoff > 0 && phoff < UInt64(r.count) && phentsize >= (is64 ? 56 : 32) {
            let phBase = Int(phoff)
            for i in 0..<phnum {
                let (o, ov) = phBase.addingReportingOverflow(i * phentsize)
                guard !ov, o >= 0, o + (is64 ? 56 : 32) <= r.count else { break }
                if is64 {
                    phdrs.append(Phdr(type: r.u32(o), flags: r.u32(o + 4),
                                      offset: r.u64(o + 8), vaddr: r.u64(o + 16),
                                      filesz: r.u64(o + 32), memsz: r.u64(o + 40)))
                } else {
                    phdrs.append(Phdr(type: r.u32(o), flags: r.u32(o + 24),
                                      offset: UInt64(r.u32(o + 4)), vaddr: UInt64(r.u32(o + 8)),
                                      filesz: UInt64(r.u32(o + 16)), memsz: UInt64(r.u32(o + 20))))
                }
            }
        }
        let loads = phdrs.filter { $0.type == 1 } // PT_LOAD
        let baseAddress = loads.map { $0.vaddr & ~0xFFF }.min() ?? 0
        let doc = Document(name: name, arch: arch,
                           endianness: bigEndian ? .big : .little,
                           entryPoint: entry, baseAddress: baseAddress)
        doc.loaderName = "ELF"

        // 节头（先解析，段命名与节挂载都要用）
        var sections: [SectionRaw] = []
        let sectEntryMin = is64 ? 64 : 40
        if shoff > 0 && shoff < UInt64(r.count) && shentsize >= sectEntryMin {
            let shBase = Int(shoff)
            // 扩展节数：shnum==0 时节 0 的 size 为真实节数
            if shnum == 0 {
                let real = is64 ? r.u64(shBase + 32) : UInt64(r.u32(shBase + 20))
                shnum = min(HLDUtil.intClamp(real), 8192)
            }
            if shnum > 8192 { shnum = 8192 }
            for i in 0..<shnum {
                let (o, ov) = shBase.addingReportingOverflow(i * shentsize)
                guard !ov, o >= 0, o + sectEntryMin <= r.count else { break }
                var s = SectionRaw()
                if is64 {
                    s.type = r.u32(o + 4); s.flags = r.u64(o + 8); s.addr = r.u64(o + 16)
                    s.offset = r.u64(o + 24); s.size = r.u64(o + 32)
                    s.link = r.u32(o + 40); s.info = r.u32(o + 44); s.entsize = r.u64(o + 56)
                    s.name = "" // 名字偏移暂存于 link 之外，见下
                    sections.append(s)
                    sections[i].name = String(r.u32(o)) // 临时存 name offset
                } else {
                    s.type = r.u32(o + 4); s.flags = UInt64(r.u32(o + 8))
                    s.addr = UInt64(r.u32(o + 12)); s.offset = UInt64(r.u32(o + 16))
                    s.size = UInt64(r.u32(o + 20)); s.link = r.u32(o + 24)
                    s.info = r.u32(o + 28); s.entsize = UInt64(r.u32(o + 36))
                    sections.append(s)
                    sections[i].name = String(r.u32(o))
                }
            }
            // shstrndx 扩展：0xFFFF 时节 0 的 link 为真实索引
            if shstrndx == 0xFFFF && !sections.isEmpty {
                shstrndx = Int(sections[0].link)
            }
            if shstrndx >= 0 && shstrndx < sections.count && sections[shstrndx].offset < UInt64(r.count) {
                let strOff = Int(sections[shstrndx].offset)
                let strSize = min(HLDUtil.intClamp(sections[shstrndx].size), r.count - strOff)
                for i in sections.indices {
                    if let nameOff = Int(sections[i].name), nameOff >= 0, nameOff < strSize {
                        sections[i].name = r.cstring(strOff + nameOff,
                                                     maxLength: strSize - nameOff) ?? ""
                    } else {
                        sections[i].name = ""
                    }
                }
            } else {
                for i in sections.indices { sections[i].name = "" }
            }
        }

        // 建段（PT_LOAD）；无 PT_LOAD 时退化为按节建段
        if !loads.isEmpty {
            for (i, p) in loads.enumerated() {
                var mapSize = p.filesz
                if mapSize > HLDUtil.maxSegmentBytes {
                    doc.problems.append("PT_LOAD \(i) 过大，仅映射前 \(HLDUtil.maxSegmentBytes) 字节")
                    mapSize = HLDUtil.maxSegmentBytes
                }
                let bytes = r.slice(offset: p.offset, size: mapSize)
                if p.memsz > p.filesz {
                    doc.problems.append("PT_LOAD \(i) memsz 大于 filesz，仅映射文件部分，尾部为 BSS 零填充区")
                }
                let perm = HLDUtil.permString(read: p.flags & 4 != 0,
                                              write: p.flags & 2 != 0,
                                              exec: p.flags & 1 != 0)
                let seg = Segment(id: i, name: "LOAD\(i)", start: p.vaddr,
                                  length: UInt64(bytes.count), fileOffset: p.offset,
                                  permissions: perm, bytes: bytes)
                doc.segments.append(seg)
            }
        } else {
            var id = 0
            for s in sections where s.flags & 0x2 != 0 && s.size > 0 && s.type != 8 {
                let bytes = r.slice(offset: s.offset, size: min(s.size, HLDUtil.maxSegmentBytes))
                let perm = HLDUtil.permString(read: true, write: s.flags & 0x1 != 0,
                                              exec: s.flags & 0x4 != 0)
                let seg = Segment(id: id, name: s.name.isEmpty ? "SEC\(id)" : s.name,
                                  start: s.addr, length: UInt64(bytes.count),
                                  fileOffset: s.offset, permissions: perm, bytes: bytes)
                doc.segments.append(seg)
                id += 1
            }
            if doc.segments.isEmpty { throw HoperError.message("ELF 无可映射段") }
            doc.problems.append("ELF 无 PT_LOAD，已按 alloc 节建段")
        }
        // 节挂载到包含其地址的段；非 alloc 节（调试/符号）不挂载
        for s in sections where s.flags & 0x2 != 0 && s.size > 0 {
            if let seg = doc.segments.first(where: { s.addr >= $0.start && s.addr < $0.start &+ max($0.length, 1) }) {
                seg.sections.append(SectionInfo(name: s.name, segmentName: seg.name,
                                                start: s.addr, length: s.size,
                                                fileOffset: s.offset, flags: s.flags))
            }
        }
        if entry != 0 {
            HLDUtil.addFunctionStart(doc, entry)
            HLDUtil.setLabel(doc, at: entry, name: "entrypoint")
        }

        // PT_INTERP
        for p in phdrs where p.type == 3 {
            if let interp = r.cstring(HLDUtil.intClamp(p.offset),
                                      maxLength: HLDUtil.intClamp(p.filesz)) {
                doc.libraries.append(interp)
            }
        }
        // PT_DYNAMIC：DT_NEEDED / DT_SONAME
        func vaddrToOffset(_ vaddr: UInt64) -> Int? {
            for p in loads where vaddr >= p.vaddr && vaddr < p.vaddr &+ p.filesz {
                return HLDUtil.intClamp(p.offset &+ (vaddr - p.vaddr))
            }
            return nil
        }
        for p in phdrs where p.type == 2 { // PT_DYNAMIC
            let dynOff = HLDUtil.intClamp(p.offset)
            let dynSize = HLDUtil.intClamp(p.filesz)
            let entSize = is64 ? 16 : 8
            var strtabVaddr: UInt64 = 0
            var neededOffsets: [Int] = []
            var sonameOffset: Int? = nil
            var pos = dynOff
            while pos + entSize <= min(r.count, dynOff + dynSize) {
                let tag: Int64
                let val: UInt64
                if is64 { tag = r.i64(pos); val = r.u64(pos + 8) }
                else { tag = Int64(r.i32(pos)); val = UInt64(r.u32(pos + 4)) }
                if tag == 0 { break }
                if tag == 1 { neededOffsets.append(HLDUtil.intClamp(val)) }       // DT_NEEDED
                if tag == 5 { strtabVaddr = val }                                 // DT_STRTAB
                if tag == 14 { sonameOffset = HLDUtil.intClamp(val) }             // DT_SONAME
                pos += entSize
            }
            if let strOff = vaddrToOffset(strtabVaddr) {
                for no in neededOffsets {
                    if let lib = r.cstring(strOff + no) { doc.libraries.append(lib) }
                }
                if let so = sonameOffset, let soname = r.cstring(strOff + so) {
                    HLDUtil.setInlineComment(doc, at: baseAddress, text: "SONAME: " + soname)
                }
            }
        }

        // 符号表
        func parseSymbols(_ section: SectionRaw) -> [SymbolRaw] {
            var out: [SymbolRaw] = []
            let linkIdx = Int(section.link)
            guard linkIdx >= 0 && linkIdx < sections.count else { return out }
            let strSec = sections[linkIdx]
            let strOff = HLDUtil.intClamp(strSec.offset)
            let strSize = HLDUtil.intClamp(strSec.size)
            let entSize = section.entsize > 0 ? HLDUtil.intClamp(section.entsize) : (is64 ? 24 : 16)
            guard entSize >= (is64 ? 24 : 16) else { return out }
            let count = HLDUtil.intClamp(section.size) / entSize
            guard count > 0 && count <= 4_000_000 else { return out }
            for i in 0..<count {
                let o = HLDUtil.intClamp(section.offset) + i * entSize
                guard o + entSize <= r.count else { break }
                var sym = SymbolRaw()
                let nameOff = Int(r.u32(o))
                if nameOff > 0 && nameOff < strSize {
                    sym.name = r.cstring(strOff + nameOff, maxLength: strSize - nameOff) ?? ""
                }
                if is64 {
                    sym.info = r.u8(o + 4); sym.shndx = r.u16(o + 6)
                    sym.value = r.u64(o + 8); sym.size = r.u64(o + 16)
                } else {
                    sym.value = UInt64(r.u32(o + 4)); sym.size = UInt64(r.u32(o + 8))
                    sym.info = r.u8(o + 12); sym.shndx = r.u16(o + 14)
                }
                out.append(sym)
            }
            return out
        }
        var symtabBySection: [Int: [SymbolRaw]] = [:]
        var importedNames = Set<String>()
        for (idx, s) in sections.enumerated() where s.type == 2 || s.type == 11 {
            let syms = parseSymbols(s)
            symtabBySection[idx] = syms
            for sym in syms {
                if sym.name.isEmpty { continue }
                let symType = sym.info & 0x0F
                let bind = sym.info >> 4
                if sym.shndx == 0 && sym.value == 0 {
                    if importedNames.insert(sym.name).inserted {
                        doc.imports.append(SymbolInfo(name: sym.name,
                                                      demangled: Demangler.demangle(sym.name),
                                                      address: 0, kind: "import"))
                    }
                } else if sym.value != 0 {
                    var addr = sym.value
                    if (arch == .arm || arch == .armThumb) && symType == 2 && addr & 1 == 1 {
                        addr &= ~1
                        doc.setThumb(at: addr, true)
                    }
                    HLDUtil.setLabel(doc, at: addr, name: sym.name)
                    if symType == 2 { HLDUtil.addFunctionStart(doc, addr) }
                    if bind != 0 && s.type == 11 {
                        doc.exports.append(SymbolInfo(name: sym.name,
                                                      demangled: Demangler.demangle(sym.name),
                                                      address: addr, kind: "export"))
                    }
                }
            }
        }

        // 重定位：.rela.plt/.rela.dyn/.rel.* 绑定 GOT 槽与 PLT stub
        let pltSection = sections.first(where: { $0.name == ".plt" })
        let pltEntrySize = (arch == .arm || arch == .armThumb) ? 12 : 16
        for s in sections where s.type == 4 || s.type == 9 { // SHT_RELA / SHT_REL
            let isRela = s.type == 4
            let linkIdx = Int(s.link)
            guard let syms = symtabBySection[linkIdx] else { continue }
            let entSize = s.entsize > 0 ? HLDUtil.intClamp(s.entsize)
                : (is64 ? (isRela ? 24 : 16) : (isRela ? 12 : 8))
            guard entSize > 0 else { continue }
            let count = HLDUtil.intClamp(s.size) / entSize
            guard count > 0 && count <= 2_000_000 else { continue }
            let isPltReloc = s.name.contains(".plt")
            for i in 0..<count {
                let o = HLDUtil.intClamp(s.offset) + i * entSize
                guard o + entSize <= r.count else { break }
                let relOffset: UInt64
                let symIndex: Int
                if is64 {
                    relOffset = r.u64(o)
                    symIndex = Int(r.u64(o + 8) >> 32)
                } else {
                    relOffset = UInt64(r.u32(o))
                    symIndex = Int(r.u32(o + 4) >> 8)
                }
                guard symIndex >= 0 && symIndex < syms.count else { continue }
                let symName = syms[symIndex].name
                if symName.isEmpty { continue }
                // GOT 槽打标签 + 内联注释
                HLDUtil.setLabel(doc, at: relOffset, name: symName)
                HLDUtil.setInlineComment(doc, at: relOffset, text: "重定位绑定 " + symName)
                if isPltReloc, let plt = pltSection {
                    // PLT0 占第一项，stub i 对应 .rela.plt 第 i 项（x86_64/aarch64 惯例）
                    let stubAddr = plt.addr &+ UInt64((i + 1) * pltEntrySize)
                    if stubAddr < plt.addr &+ plt.size {
                        HLDUtil.setLabel(doc, at: stubAddr, name: symName)
                        HLDUtil.addFunctionStart(doc, stubAddr)
                        doc.imports.append(SymbolInfo(name: symName,
                                                      demangled: Demangler.demangle(symName),
                                                      address: stubAddr, kind: "stub"))
                    }
                }
            }
        }

        // .init_array / .fini_array / .preinit_array 函数指针
        let ptrSize = is64 ? 8 : 4
        for s in sections where s.type == 14 || s.type == 15 || s.type == 16
            || s.name == ".init_array" || s.name == ".fini_array" || s.name == ".preinit_array" {
            let count = HLDUtil.intClamp(s.size) / ptrSize
            guard count > 0 && count <= 100_000 else { continue }
            for i in 0..<count {
                let slot = s.addr &+ UInt64(i * ptrSize)
                guard let raw = doc.readPointer(at: slot), raw != 0, raw != UInt64.max else { continue }
                var target = raw
                if (arch == .arm || arch == .armThumb) && target & 1 == 1 {
                    target &= ~1
                    doc.setThumb(at: target, true)
                }
                if doc.segment(containing: target) != nil {
                    HLDUtil.addFunctionStart(doc, target)
                    if doc.label(at: target) == nil {
                        HLDUtil.setLabel(doc, at: target,
                                         name: "sub_" + String(target, radix: 16))
                    }
                    HLDUtil.setInlineComment(doc, at: slot,
                                             text: s.name + " → " + hexAddr(target))
                }
            }
        }
        for s in sections where s.name == ".init" || s.name == ".fini" {
            if s.addr != 0 {
                HLDUtil.setLabel(doc, at: s.addr, name: s.name == ".init" ? "_init" : "_fini")
                HLDUtil.addFunctionStart(doc, s.addr)
            }
        }
        return doc
    }
}

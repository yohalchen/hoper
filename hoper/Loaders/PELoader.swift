import Foundation

// PE / PE32+ 加载器：DOS/NT/Optional 头、节、导入/延迟导入、导出、
// 基址重定位记录、.pdata 函数边界、TLS 回调、COFF 符号表。

enum PELoaderImpl {
    static func load(data: Data, name: String, options: LoadOptions) throws -> Document {
        let r = HLDReader(data)
        guard r.count >= 0x40, r.bytes[0] == 0x4D, r.bytes[1] == 0x5A else {
            throw HoperError.message("不是有效的 PE 文件（缺少 MZ）")
        }
        let lfanew = Int(r.u32(0x3C))
        guard lfanew >= 0 && lfanew + 24 <= r.count,
              r.bytes[lfanew] == 0x50, r.bytes[lfanew + 1] == 0x45,
              r.bytes[lfanew + 2] == 0, r.bytes[lfanew + 3] == 0 else {
            throw HoperError.message("PE 签名无效")
        }
        let coff = lfanew + 4
        let machine = r.u16(coff)
        let numSections = min(Int(r.u16(coff + 2)), 96)
        let symtabPtr = Int(r.u32(coff + 8))
        let numSymbols = Int(r.u32(coff + 12))
        let optSize = Int(r.u16(coff + 16))
        let opt = coff + 20
        guard opt + 2 <= r.count else { throw HoperError.message("PE Optional 头缺失") }
        let optMagic = r.u16(opt)
        let is64 = optMagic == 0x20B
        guard optMagic == 0x10B || is64 else {
            throw HoperError.message("PE Optional 头魔数无效")
        }
        var arch: Architecture
        switch machine {
        case 0x014C: arch = .i386
        case 0x8664: arch = .x86_64
        case 0x01C0, 0x01C4, 0x01F0: arch = .arm
        case 0xAA64: arch = .aarch64
        default: arch = .unknown
        }
        if arch == .unknown, let pref = options.archPreference { arch = pref }
        let entryRVA = UInt64(r.u32(opt + 16))
        let imageBase: UInt64 = is64 ? r.u64(opt + 24) : UInt64(r.u32(opt + 28))
        let sizeOfHeaders = UInt64(r.u32(opt + 60))
        let numDirs = Int(r.u32(opt + (is64 ? 108 : 92)))
        let dirsBase = opt + (is64 ? 112 : 96)
        func directory(_ index: Int) -> (rva: UInt64, size: UInt64) {
            guard index < numDirs && index < 16 else { return (0, 0) }
            let o = dirsBase + index * 8
            guard o + 8 <= r.count else { return (0, 0) }
            return (UInt64(r.u32(o)), UInt64(r.u32(o + 4)))
        }

        let doc = Document(name: name, arch: arch, endianness: .little,
                           entryPoint: entryRVA != 0 ? imageBase &+ entryRVA : 0,
                           baseAddress: imageBase)
        doc.loaderName = "PE"

        // 节表
        struct SectionRaw {
            var name: String; var vsize: UInt64; var vaddr: UInt64
            var rawSize: UInt64; var rawPtr: UInt64; var characteristics: UInt32
        }
        var sections: [SectionRaw] = []
        let sectBase = opt + optSize
        for i in 0..<numSections {
            let o = sectBase + i * 40
            guard o + 40 <= r.count else { break }
            sections.append(SectionRaw(
                name: r.fixedString(o, width: 8),
                vsize: UInt64(r.u32(o + 8)), vaddr: UInt64(r.u32(o + 12)),
                rawSize: UInt64(r.u32(o + 16)), rawPtr: UInt64(r.u32(o + 20)),
                characteristics: r.u32(o + 36)))
        }
        guard !sections.isEmpty else { throw HoperError.message("PE 无节") }

        func rvaToOffset(_ rva: UInt64) -> Int? {
            if rva < sizeOfHeaders && rva < UInt64(r.count) { return Int(rva) }
            for s in sections {
                let span = max(s.vsize, s.rawSize)
                if rva >= s.vaddr && rva < s.vaddr &+ span {
                    let off = s.rawPtr &+ (rva - s.vaddr)
                    return off < UInt64(r.count) ? Int(off) : nil
                }
            }
            return nil
        }

        // 头部段（不与首节重叠时）
        var segId = 0
        let firstSectRVA = sections.map { $0.vaddr }.min() ?? 0
        if sizeOfHeaders > 0 && sizeOfHeaders <= firstSectRVA {
            let bytes = r.slice(offset: 0, size: min(sizeOfHeaders, HLDUtil.maxSegmentBytes))
            let seg = Segment(id: segId, name: "PE Header", start: imageBase,
                              length: UInt64(bytes.count), fileOffset: 0,
                              permissions: "r--", bytes: bytes)
            doc.segments.append(seg)
            segId += 1
        }
        for s in sections {
            var mapSize = s.rawSize
            if s.vsize > 0 && s.vsize < mapSize { mapSize = s.vsize }
            if mapSize > HLDUtil.maxSegmentBytes {
                doc.problems.append("节 \(s.name) 过大，仅映射前 \(HLDUtil.maxSegmentBytes) 字节")
                mapSize = HLDUtil.maxSegmentBytes
            }
            let bytes = s.rawPtr == 0 ? [] : r.slice(offset: s.rawPtr, size: mapSize)
            if s.vsize > s.rawSize {
                doc.problems.append("节 \(s.name) 虚拟尺寸大于原始尺寸，仅映射文件部分，尾部为零填充区")
            }
            let perm = HLDUtil.permString(read: s.characteristics & 0x4000_0000 != 0,
                                          write: s.characteristics & 0x8000_0000 != 0,
                                          exec: s.characteristics & 0x2000_0000 != 0)
            let seg = Segment(id: segId, name: s.name.isEmpty ? "SEC\(segId)" : s.name,
                              start: imageBase &+ s.vaddr,
                              length: UInt64(bytes.count), fileOffset: s.rawPtr,
                              permissions: perm, bytes: bytes)
            seg.sections.append(SectionInfo(name: s.name, segmentName: seg.name,
                                            start: imageBase &+ s.vaddr,
                                            length: max(s.vsize, UInt64(bytes.count)),
                                            fileOffset: s.rawPtr,
                                            flags: UInt64(s.characteristics)))
            doc.segments.append(seg)
            segId += 1
        }
        if doc.entryPoint != 0 {
            HLDUtil.addFunctionStart(doc, doc.entryPoint)
            HLDUtil.setLabel(doc, at: doc.entryPoint, name: "entrypoint")
        }

        let ptrSize = is64 ? 8 : 4
        let ordinalFlag: UInt64 = is64 ? (1 << 63) : (1 << 31)

        // 导入目录（含延迟导入共用逻辑）
        func parseImports(dirIndex: Int, delay: Bool) {
            let dir = directory(dirIndex)
            guard dir.rva != 0, let baseOff = rvaToOffset(dir.rva) else { return }
            let descSize = delay ? 32 : 20
            var descPos = baseOff
            var descCount = 0
            while descPos + descSize <= r.count && descCount < 4096 {
                descCount += 1
                let nameRVA: UInt64
                let intRVA: UInt64 // 名称表
                let iatRVA: UInt64 // 地址表
                if delay {
                    nameRVA = UInt64(r.u32(descPos + 4))
                    iatRVA = UInt64(r.u32(descPos + 12))
                    intRVA = UInt64(r.u32(descPos + 16))
                } else {
                    intRVA = UInt64(r.u32(descPos))
                    nameRVA = UInt64(r.u32(descPos + 12))
                    iatRVA = UInt64(r.u32(descPos + 16))
                }
                if nameRVA == 0 && intRVA == 0 && iatRVA == 0 { break }
                let dllName = rvaToOffset(nameRVA).flatMap { r.cstring($0) } ?? "未知 DLL"
                if !doc.libraries.contains(dllName) { doc.libraries.append(dllName) }
                let lookupRVA = intRVA != 0 ? intRVA : iatRVA
                if let lookupOff = rvaToOffset(lookupRVA) {
                    var i = 0
                    while i < 100_000 {
                        let o = lookupOff + i * ptrSize
                        guard o + ptrSize <= r.count else { break }
                        let thunk = is64 ? r.u64(o) : UInt64(r.u32(o))
                        if thunk == 0 { break }
                        let symName: String
                        if thunk & ordinalFlag != 0 {
                            symName = dllName + "_Ordinal_" + String(thunk & 0xFFFF)
                        } else {
                            let hintNameRVA = thunk & 0x7FFF_FFFF
                            if let hnOff = rvaToOffset(hintNameRVA),
                               let s = r.cstring(hnOff + 2) {
                                symName = s
                            } else {
                                symName = "import_" + String(i)
                            }
                        }
                        let iatAddr = imageBase &+ iatRVA &+ UInt64(i * ptrSize)
                        HLDUtil.setLabel(doc, at: iatAddr, name: symName)
                        HLDUtil.setInlineComment(doc, at: iatAddr,
                                                 text: "导入 " + dllName + "!" + symName)
                        doc.imports.append(SymbolInfo(name: symName,
                                                      demangled: Demangler.demangle(symName),
                                                      address: iatAddr, kind: "import",
                                                      library: dllName))
                        i += 1
                    }
                }
                descPos += descSize
            }
        }
        parseImports(dirIndex: 1, delay: false)
        parseImports(dirIndex: 13, delay: true)

        // 导出目录
        let exportDir = directory(0)
        if exportDir.rva != 0, let eo = rvaToOffset(exportDir.rva), eo + 40 <= r.count {
            let ordinalBase = r.u32(eo + 16)
            let numFuncs = Int(r.u32(eo + 20))
            let numNames = Int(r.u32(eo + 24))
            let addrFuncs = UInt64(r.u32(eo + 28))
            let addrNames = UInt64(r.u32(eo + 32))
            let addrOrdinals = UInt64(r.u32(eo + 36))
            var namedOrdinals = Set<Int>()
            if numNames > 0 && numNames <= 1_000_000,
               let namesOff = rvaToOffset(addrNames),
               let ordOff = rvaToOffset(addrOrdinals),
               let funcsOff = rvaToOffset(addrFuncs) {
                for i in 0..<numNames {
                    guard namesOff + i * 4 + 4 <= r.count,
                          ordOff + i * 2 + 2 <= r.count else { break }
                    let nameRVA = UInt64(r.u32(namesOff + i * 4))
                    let ordIdx = Int(r.u16(ordOff + i * 2))
                    guard ordIdx >= 0 && ordIdx < numFuncs,
                          funcsOff + ordIdx * 4 + 4 <= r.count else { continue }
                    let funcRVA = UInt64(r.u32(funcsOff + ordIdx * 4))
                    let symName = rvaToOffset(nameRVA).flatMap { r.cstring($0) }
                        ?? "export_" + String(ordIdx)
                    namedOrdinals.insert(ordIdx)
                    if funcRVA >= exportDir.rva && funcRVA < exportDir.rva &+ exportDir.size {
                        // 转发导出：字符串如 "NTDLL.RtlFoo"
                        let fwd = rvaToOffset(funcRVA).flatMap { r.cstring($0) } ?? ""
                        doc.exports.append(SymbolInfo(name: symName,
                                                      demangled: Demangler.demangle(symName),
                                                      address: 0, kind: "export",
                                                      library: fwd))
                    } else if funcRVA != 0 {
                        let addr = imageBase &+ funcRVA
                        HLDUtil.setLabel(doc, at: addr, name: symName)
                        HLDUtil.addFunctionStart(doc, addr)
                        doc.exports.append(SymbolInfo(name: symName,
                                                      demangled: Demangler.demangle(symName),
                                                      address: addr, kind: "export"))
                    }
                }
            }
            // 仅序号导出
            if numFuncs > 0 && numFuncs <= 1_000_000, let funcsOff = rvaToOffset(addrFuncs) {
                for i in 0..<numFuncs where !namedOrdinals.contains(i) {
                    guard funcsOff + i * 4 + 4 <= r.count else { break }
                    let funcRVA = UInt64(r.u32(funcsOff + i * 4))
                    if funcRVA == 0 { continue }
                    if funcRVA >= exportDir.rva && funcRVA < exportDir.rva &+ exportDir.size { continue }
                    let addr = imageBase &+ funcRVA
                    let symName = "Ordinal_" + String(ordinalBase + UInt32(i))
                    HLDUtil.setLabel(doc, at: addr, name: symName)
                    HLDUtil.addFunctionStart(doc, addr)
                    doc.exports.append(SymbolInfo(name: symName, address: addr, kind: "export"))
                }
            }
        }

        // 基址重定位：统计记录（静态基址即 imageBase，无需实际修正）
        let relocDir = directory(5)
        if relocDir.rva != 0, let ro = rvaToOffset(relocDir.rva) {
            var pos = ro
            let limit = min(r.count, ro + HLDUtil.intClamp(relocDir.size))
            var total = 0
            var typeCounts: [Int: Int] = [:]
            while pos + 8 <= limit {
                let blockSize = Int(r.u32(pos + 4))
                if blockSize < 8 { break }
                let entryCount = (blockSize - 8) / 2
                for i in 0..<entryCount {
                    let o = pos + 8 + i * 2
                    guard o + 2 <= r.count else { break }
                    let entry = r.u16(o)
                    let type = Int(entry >> 12)
                    if type != 0 {
                        total += 1
                        typeCounts[type, default: 0] += 1
                    }
                }
                pos += blockSize
            }
            if total > 0 {
                let detail = typeCounts.sorted { $0.key < $1.key }
                    .map { "类型\($0.key)×\($0.value)" }.joined(separator: "，")
                doc.problems.append("基址重定位共 \(total) 条（\(detail)）；静态分析以 imageBase 为基址，未做重定位修正")
            }
        }

        // 异常目录 .pdata 函数边界（x64/ARM64：begin/end/unwind RVA 三元组）
        let exceptDir = directory(3)
        if exceptDir.rva != 0, let xo = rvaToOffset(exceptDir.rva) {
            let count = HLDUtil.intClamp(exceptDir.size) / 12
            if count > 0 && count <= 2_000_000 {
                for i in 0..<count {
                    let o = xo + i * 12
                    guard o + 12 <= r.count else { break }
                    let begin = UInt64(r.u32(o))
                    let end = UInt64(r.u32(o + 4))
                    if begin != 0 && end > begin {
                        HLDUtil.addFunctionStart(doc, imageBase &+ begin)
                    }
                }
            }
        }

        // TLS 回调
        let tlsDir = directory(9)
        if tlsDir.rva != 0, let to = rvaToOffset(tlsDir.rva) {
            let callbacksVA: UInt64
            if is64 {
                callbacksVA = to + 32 <= r.count ? r.u64(to + 24) : 0
            } else {
                callbacksVA = to + 16 <= r.count ? UInt64(r.u32(to + 12)) : 0
            }
            if callbacksVA > imageBase {
                let callbacksRVA = callbacksVA - imageBase
                if let co = rvaToOffset(callbacksRVA) {
                    var i = 0
                    while i < 1024 {
                        let o = co + i * ptrSize
                        guard o + ptrSize <= r.count else { break }
                        let cb = is64 ? r.u64(o) : UInt64(r.u32(o))
                        if cb == 0 { break }
                        HLDUtil.addFunctionStart(doc, cb)
                        HLDUtil.setLabel(doc, at: cb, name: "tls_callback_" + String(i))
                        i += 1
                    }
                }
            }
        }

        // COFF 符号表（若存在）
        if symtabPtr > 0 && numSymbols > 0 && numSymbols <= 1_000_000 {
            let strtabOff = symtabPtr + numSymbols * 18
            var i = 0
            while i < numSymbols {
                let o = symtabPtr + i * 18
                guard o + 18 <= r.count else { break }
                var symName = ""
                if r.u32(o) == 0 {
                    let nameOff = Int(r.u32(o + 4))
                    if nameOff >= 4 { symName = r.cstring(strtabOff + nameOff) ?? "" }
                } else {
                    symName = r.fixedString(o, width: 8)
                }
                let value = UInt64(r.u32(o + 8))
                let sectNum = Int16(bitPattern: r.u16(o + 12))
                let auxCount = Int(r.u8(o + 17))
                if !symName.isEmpty && sectNum > 0 && value != 0 {
                    let addr = value >= imageBase ? value : imageBase &+ value
                    HLDUtil.setLabel(doc, at: addr, name: symName)
                }
                i += 1 + auxCount
            }
        }
        return doc
    }
}

import Foundation

// 文件加载器总入口：格式探测、FAT/AR/dyld_shared_cache 容器解包、RAW、附加加载。
// Mach-O / ELF / PE 的具体解析分别在 MachOLoader.swift / ELFLoader.swift / PELoader.swift。

// MARK: - 共享字节读取工具（本模块内部使用）

/// 带边界检查的字节读取器，所有越界读取返回 0 / nil，绝不崩溃。
struct HLDReader {
    let bytes: [UInt8]
    var bigEndian: Bool
    init(_ data: Data, bigEndian: Bool = false) {
        self.bytes = [UInt8](data)
        self.bigEndian = bigEndian
    }
    init(bytes: [UInt8], bigEndian: Bool = false) {
        self.bytes = bytes
        self.bigEndian = bigEndian
    }
    var count: Int { bytes.count }
    func u8(_ off: Int) -> UInt8 {
        guard off >= 0 && off < bytes.count else { return 0 }
        return bytes[off]
    }
    func u16(_ off: Int) -> UInt16 {
        guard off >= 0 && off + 1 < bytes.count else { return 0 }
        let a = UInt16(bytes[off]), b = UInt16(bytes[off + 1])
        return bigEndian ? (a << 8) | b : (b << 8) | a
    }
    func u32(_ off: Int) -> UInt32 {
        guard off >= 0 && off + 3 < bytes.count else { return 0 }
        var v: UInt32 = 0
        if bigEndian {
            for i in 0..<4 { v = (v << 8) | UInt32(bytes[off + i]) }
        } else {
            for i in (0..<4).reversed() { v = (v << 8) | UInt32(bytes[off + i]) }
        }
        return v
    }
    func u64(_ off: Int) -> UInt64 {
        guard off >= 0 && off + 7 < bytes.count else { return 0 }
        var v: UInt64 = 0
        if bigEndian {
            for i in 0..<8 { v = (v << 8) | UInt64(bytes[off + i]) }
        } else {
            for i in (0..<8).reversed() { v = (v << 8) | UInt64(bytes[off + i]) }
        }
        return v
    }
    func i32(_ off: Int) -> Int32 { Int32(bitPattern: u32(off)) }
    func i64(_ off: Int) -> Int64 { Int64(bitPattern: u64(off)) }
    /// 读取以 NUL 结尾的字符串；off 越界返回 nil。
    func cstring(_ off: Int, maxLength: Int = 4096) -> String? {
        guard off >= 0 && off < bytes.count else { return nil }
        var out: [UInt8] = []
        var i = off
        while i < bytes.count && out.count < maxLength && bytes[i] != 0 {
            out.append(bytes[i]); i += 1
        }
        if out.isEmpty { return nil }
        return String(bytes: out, encoding: .utf8) ?? String(bytes: out, encoding: .isoLatin1)
    }
    /// 固定宽度字段里的字符串（遇 NUL 截断，去掉尾部空格）。
    func fixedString(_ off: Int, width: Int) -> String {
        guard off >= 0 && off < bytes.count && width > 0 else { return "" }
        let end = min(bytes.count, off + width)
        var out: [UInt8] = []
        var i = off
        while i < end && bytes[i] != 0 { out.append(bytes[i]); i += 1 }
        var s = String(bytes: out, encoding: .utf8) ?? String(bytes: out, encoding: .isoLatin1) ?? ""
        while s.hasSuffix(" ") || s.hasSuffix("\n") || s.hasSuffix("\r") { s.removeLast() }
        return s
    }
    /// 安全截取字节区间，全部钳制到文件范围内。
    func slice(offset: UInt64, size: UInt64) -> [UInt8] {
        guard offset < UInt64(bytes.count) else { return [] }
        let start = Int(offset)
        let avail = bytes.count - start
        let n = size > UInt64(avail) ? avail : Int(size)
        if n <= 0 { return [] }
        return Array(bytes[start..<(start + n)])
    }
}

enum HLDUtil {
    /// 单个段映射字节上限，防止畸形文件声明超大尺寸导致内存爆炸。
    static let maxSegmentBytes: UInt64 = 256 * 1024 * 1024

    static func intClamp(_ v: UInt64) -> Int {
        if v > UInt64(Int.max) { return Int.max }
        return Int(v)
    }
    static func intClamp(_ v: Int64) -> Int {
        if v > Int64(Int.max) { return Int.max }
        if v < Int64(Int.min) { return Int.min }
        return Int(v)
    }
    /// Mach-O CPU type / 通用映射到 Architecture。
    static func arch(cpuType: Int32) -> Architecture {
        switch cpuType {
        case 7: return .i386
        case 0x0100_0007: return .x86_64
        case 12: return .arm
        case 0x0100_000C: return .aarch64
        case 18, 0x0100_0012: return .powerPC
        default: return .unknown
        }
    }
    static func permString(read: Bool, write: Bool, exec: Bool) -> String {
        (read ? "r" : "-") + (write ? "w" : "-") + (exec ? "x" : "-")
    }
    /// 直接给段打标签（不走 Document.setLabel，避免加载期污染撤销栈）。
    /// 已有标签时不覆盖（除非 force）；同时填 demangled。
    static func setLabel(_ doc: Document, at addr: Address, name: String, force: Bool = false) {
        guard !name.isEmpty, let seg = doc.segment(containing: addr) else { return }
        if let existing = seg.labels[addr], !force {
            if seg.demangledLabels[addr] == nil, let d = Demangler.demangle(existing) {
                seg.demangledLabels[addr] = d
            }
            return
        }
        seg.labels[addr] = name
        if let o = seg.offset(of: addr) { seg.byteFlags[o] |= ByteFlags.hasLabel }
        if let d = Demangler.demangle(name), d != name {
            seg.demangledLabels[addr] = d
        }
    }
    static func setInlineComment(_ doc: Document, at addr: Address, text: String) {
        guard let seg = doc.segment(containing: addr) else { return }
        if seg.inlineComments[addr] == nil { seg.inlineComments[addr] = text }
        if let o = seg.offset(of: addr) { seg.byteFlags[o] |= ByteFlags.hasComment }
    }
    /// 把修正后的指针写回段字节，并同步 originalBytes（不算用户补丁）。
    static func writePointer(_ doc: Document, at addr: Address, value: UInt64) {
        guard let seg = doc.segment(containing: addr), let o = seg.offset(of: addr) else { return }
        let size = doc.is64Bit ? 8 : 4
        guard o + size <= seg.bytes.count else { return }
        for i in 0..<size {
            let shift = doc.endianness == .little ? i * 8 : (size - 1 - i) * 8
            let b = UInt8(truncatingIfNeeded: value >> UInt64(shift))
            seg.bytes[o + i] = b
            seg.originalBytes[o + i] = b
        }
    }
    /// 清洗可能带 chained-fixup tag / PAC 高位的指针，返回候选虚拟地址。
    static func cleanPointer(_ raw: UInt64, doc: Document) -> Address {
        if raw == 0 { return 0 }
        if doc.segment(containing: raw) != nil { return raw }
        // chained fixup rebase 编码：target 低 43 位 + high8
        let target = raw & 0x7FF_FFFF_FFFF
        let high8 = (raw >> 43) & 0xFF
        let chained = (high8 << 56) | target
        if doc.segment(containing: chained) != nil { return chained }
        // 相对基址的偏移形式
        let withBase = doc.baseAddress &+ target
        if doc.segment(containing: withBase) != nil { return withBase }
        // PAC / tag 高位掩码（47 位虚拟地址）
        let masked = raw & 0x7FFF_FFFF_FFFF
        if doc.segment(containing: masked) != nil { return masked }
        let maskedBase = doc.baseAddress &+ masked
        if doc.segment(containing: maskedBase) != nil { return maskedBase }
        // 都不在已映射段内：返回掩码后的值，调用方自行判断
        return masked
    }
    static func addFunctionStart(_ doc: Document, _ addr: Address) {
        if addr != 0 && addr != BAD_ADDRESS { doc.functionStarts.append(addr) }
    }
    static func finishFunctionStarts(_ doc: Document) {
        var seen = Set<Address>()
        doc.functionStarts = doc.functionStarts.filter { seen.insert($0).inserted }.sorted()
    }
    /// ULEB128 解码，返回 (值, 下一位置)；失败返回 nil。
    static func uleb(_ r: HLDReader, at pos: Int, limit: Int) -> (UInt64, Int)? {
        var result: UInt64 = 0
        var shift: UInt64 = 0
        var p = pos
        while p < limit && p < r.count {
            let b = r.bytes[p]; p += 1
            if shift < 64 {
                result |= UInt64(b & 0x7F) << shift
                shift += 7
            }
            if b & 0x80 == 0 { return (result, p) }
            if shift >= 70 { return nil }
        }
        return nil
    }
    static func sleb(_ r: HLDReader, at pos: Int, limit: Int) -> (Int64, Int)? {
        var result: Int64 = 0
        var shift: Int64 = 0
        var p = pos
        var b: UInt8 = 0
        while p < limit && p < r.count {
            b = r.bytes[p]; p += 1
            if shift < 64 {
                result |= Int64(b & 0x7F) << shift
                shift += 7
            }
            if b & 0x80 == 0 {
                if shift < 64 && (b & 0x40) != 0 { result |= Int64(-1) << shift }
                return (result, p)
            }
            if shift >= 70 { return nil }
        }
        return nil
    }
}

// MARK: - Loader 入口

public enum Loader {
    public static func detect(data: Data) -> String {
        let r = HLDReader(data)
        if r.count >= 7 {
            let magic = r.fixedString(0, width: 7)
            if magic.hasPrefix("dyld_v1") { return "DYLD" }
        }
        if r.count >= 8 {
            let head = r.fixedString(0, width: 8)
            if head == "!<arch>" || head == "!<thin>" { return "AR" }
        }
        guard r.count >= 4 else { return "RAW" }
        let b0 = r.bytes[0], b1 = r.bytes[1], b2 = r.bytes[2], b3 = r.bytes[3]
        // FAT / FAT64（大端魔数）
        if b0 == 0xCA && b1 == 0xFE && b2 == 0xBA && (b3 == 0xBE || b3 == 0xBF) { return "FAT" }
        // ELF
        if b0 == 0x7F && b1 == 0x45 && b2 == 0x4C && b3 == 0x46 { return "ELF" }
        // Mach-O 四种魔数
        let machMagics: [[UInt8]] = [
            [0xFE, 0xED, 0xFA, 0xCE], [0xFE, 0xED, 0xFA, 0xCF],
            [0xCE, 0xFA, 0xED, 0xFE], [0xCF, 0xFA, 0xED, 0xFE],
        ]
        if machMagics.contains([b0, b1, b2, b3]) { return "Mach-O" }
        // PE：MZ + PE 签名
        if b0 == 0x4D && b1 == 0x5A && r.count >= 0x40 {
            let lfanew = Int(r.u32(0x3C))
            if lfanew >= 0 && lfanew + 4 <= r.count
                && r.bytes[lfanew] == 0x50 && r.bytes[lfanew + 1] == 0x45
                && r.bytes[lfanew + 2] == 0 && r.bytes[lfanew + 3] == 0 {
                return "PE"
            }
        }
        return "RAW"
    }

    // MARK: FAT

    public static func fatSlices(data: Data) -> [FatSlice] {
        let r = HLDReader(data, bigEndian: true)
        guard r.count >= 8 else { return [] }
        let magic = r.u32(0)
        guard magic == 0xCAFE_BABE || magic == 0xCAFE_BABF else { return [] }
        let is64 = magic == 0xCAFE_BABF
        let n = Int(r.u32(4))
        guard n > 0 && n <= 64 else { return [] }
        var out: [FatSlice] = []
        var off = 8
        let entrySize = is64 ? 32 : 20
        for i in 0..<n {
            guard off + entrySize <= r.count else { break }
            let cpu = r.i32(off)
            let offset: UInt64
            let size: UInt64
            let align: UInt32
            if is64 {
                offset = r.u64(off + 8)
                size = r.u64(off + 16)
                align = r.u32(off + 24)
            } else {
                offset = UInt64(r.u32(off + 8))
                size = UInt64(r.u32(off + 12))
                align = r.u32(off + 16)
            }
            out.append(FatSlice(index: i, arch: HLDUtil.arch(cpuType: cpu),
                                cpuType: cpu, offset: offset, size: size, align: align))
            off += entrySize
        }
        return out
    }

    // MARK: AR

    public static func arMembers(data: Data) -> [ARMember] {
        let r = HLDReader(data)
        guard r.count >= 8 else { return [] }
        let head = r.fixedString(0, width: 8)
        guard head == "!<arch>" || head == "!<thin>" else { return [] }
        var members: [ARMember] = []
        var gnuNames: [UInt8] = []
        var pos = 8
        var index = 0
        while pos + 60 <= r.count {
            // 头部结束标记 "`\n"
            guard r.bytes[pos + 58] == 0x60 && r.bytes[pos + 59] == 0x0A else { break }
            let rawName = r.fixedString(pos, width: 16)
            let sizeText = r.fixedString(pos + 48, width: 10)
            guard let sizeVal = UInt64(sizeText.trimmingCharacters(in: .whitespaces)) else { break }
            let dataOff = pos + 60
            var name = rawName
            var memberDataOff = dataOff
            var memberSize = sizeVal
            var isTable = false
            if rawName == "//" {
                // GNU 长文件名表
                gnuNames = r.slice(offset: UInt64(dataOff), size: sizeVal)
                isTable = true
            } else if rawName == "/" || rawName == "/SYM64/" {
                isTable = true // 符号表，不作为成员列出
            } else if rawName.hasPrefix("#1/") {
                // BSD 长名：名字占数据区前 N 字节
                let n = Int(rawName.dropFirst(3)) ?? 0
                if n > 0 && dataOff + n <= r.count {
                    name = r.fixedString(dataOff, width: n)
                    memberDataOff = dataOff + n
                    memberSize = sizeVal > UInt64(n) ? sizeVal - UInt64(n) : 0
                }
            } else if rawName.hasPrefix("/") {
                // GNU 长名引用：/<字符串表偏移>
                if let nameOff = Int(rawName.dropFirst()), nameOff >= 0 && nameOff < gnuNames.count {
                    var end = nameOff
                    while end < gnuNames.count && gnuNames[end] != 0x0A && gnuNames[end] != 0 { end += 1 }
                    var slice = Array(gnuNames[nameOff..<end])
                    if slice.last == 0x2F { slice.removeLast() } // 结尾 '/'
                    name = String(bytes: slice, encoding: .utf8) ?? rawName
                }
            } else if name.hasSuffix("/") {
                name.removeLast() // GNU 短名以 '/' 结尾
            }
            if !isTable {
                members.append(ARMember(index: index, name: name,
                                        offset: UInt64(memberDataOff), size: memberSize))
                index += 1
            }
            let (advRaw, ov1) = UInt64(60).addingReportingOverflow(sizeVal)
            guard !ov1, advRaw > 0 else { break }
            let alignedAdv = advRaw &+ (advRaw & 1)
            let (nextPos, ov2) = UInt64(pos).addingReportingOverflow(alignedAdv)
            guard !ov2, nextPos <= UInt64(r.count) else { break }
            pos = Int(nextPos)
        }
        return members
    }

    // MARK: dyld_shared_cache

    struct DyldMapping {
        var address: UInt64
        var size: UInt64
        var fileOffset: UInt64
        var maxProt: UInt32
        var initProt: UInt32
    }
    struct DyldImage {
        var address: UInt64
        var path: String
    }

    static func dyldParse(data: Data) -> (mappings: [DyldMapping], images: [DyldImage], arch: Architecture) {
        let r = HLDReader(data)
        guard r.count >= 32 else { return ([], [], .unknown) }
        let magic = r.fixedString(0, width: 16)
        var arch: Architecture = .unknown
        if magic.contains("arm64") { arch = .aarch64 }
        else if magic.contains("x86_64") { arch = .x86_64 }
        else if magic.contains("arm") { arch = .arm }
        else if magic.contains("i386") { arch = .i386 }
        let mappingOffset = Int(r.u32(16))
        let mappingCount = Int(r.u32(20))
        var imagesOffset = Int(r.u32(24))
        var imagesCount = Int(r.u32(28))
        // 新版 header 在偏移 448/452 处有 imagesOffset/imagesCount（旧字段可能为 0）
        if r.count > 456 {
            let newOff = Int(r.u32(448))
            let newCount = Int(r.u32(452))
            if newOff > 0 && newOff < r.count && newCount > 0 && newCount < 100_000 {
                imagesOffset = newOff
                imagesCount = newCount
            }
        }
        var mappings: [DyldMapping] = []
        if mappingOffset > 0 && mappingCount > 0 && mappingCount <= 1024 {
            for i in 0..<mappingCount {
                let o = mappingOffset + i * 32
                guard o + 32 <= r.count else { break }
                mappings.append(DyldMapping(address: r.u64(o), size: r.u64(o + 8),
                                            fileOffset: r.u64(o + 16),
                                            maxProt: r.u32(o + 24), initProt: r.u32(o + 28)))
            }
        }
        var images: [DyldImage] = []
        if imagesOffset > 0 && imagesCount > 0 && imagesCount <= 100_000 {
            for i in 0..<imagesCount {
                let o = imagesOffset + i * 32
                guard o + 32 <= r.count else { break }
                let addr = r.u64(o)
                let pathOff = Int(r.u32(o + 24))
                let path = r.cstring(pathOff) ?? ""
                images.append(DyldImage(address: addr, path: path))
            }
        }
        return (mappings, images, arch)
    }

    public static func dyldImages(data: Data) -> [String] {
        dyldParse(data: data).images.map { $0.path }
    }

    // MARK: load 分发

    public static func load(data: Data, name: String, options: LoadOptions) throws -> Document {
        try loadInternal(data: data, name: name, options: options,
                         original: data, sliceOffset: 0, sliceLength: UInt64(data.count), depth: 0)
    }

    static func loadInternal(data: Data, name: String, options: LoadOptions,
                             original: Data, sliceOffset: UInt64, sliceLength: UInt64,
                             depth: Int) throws -> Document {
        guard depth <= 4 else { throw HoperError.message("容器嵌套层级过深") }
        guard !data.isEmpty else { throw HoperError.message("文件为空") }
        let kind = options.forceLoader ?? detect(data: data)
        switch kind {
        case "FAT":
            let slices = fatSlices(data: data)
            guard !slices.isEmpty else { throw HoperError.message("FAT 文件无有效切片") }
            let chosen: FatSlice
            if let idx = options.sliceIndex, idx >= 0, idx < slices.count {
                chosen = slices[idx]
            } else if let pref = options.archPreference,
                      let hit = slices.first(where: { $0.arch == pref }) {
                chosen = hit
            } else if let hit = slices.first(where: { $0.arch == .aarch64 }) {
                chosen = hit
            } else if let hit = slices.first(where: { $0.arch == .x86_64 }) {
                chosen = hit
            } else {
                chosen = slices[0]
            }
            let r = HLDReader(data)
            let sub = Data(r.slice(offset: chosen.offset, size: chosen.size))
            guard !sub.isEmpty else { throw HoperError.message("FAT 切片数据为空") }
            var subOptions = options
            subOptions.forceLoader = nil
            subOptions.sliceIndex = nil
            let doc = try loadInternal(data: sub, name: name, options: subOptions,
                                       original: original,
                                       sliceOffset: sliceOffset &+ chosen.offset,
                                       sliceLength: UInt64(sub.count), depth: depth + 1)
            doc.loaderName = "FAT → " + doc.loaderName
            return doc
        case "AR":
            let members = arMembers(data: data)
            guard !members.isEmpty else { throw HoperError.message("AR 静态库无有效成员") }
            let chosen: ARMember
            if let idx = options.memberIndex, idx >= 0, idx < members.count {
                chosen = members[idx]
            } else {
                chosen = members[0]
            }
            let r = HLDReader(data)
            let sub = Data(r.slice(offset: chosen.offset, size: chosen.size))
            guard !sub.isEmpty else { throw HoperError.message("AR 成员数据为空") }
            var subOptions = options
            subOptions.forceLoader = nil
            subOptions.memberIndex = nil
            let doc = try loadInternal(data: sub, name: chosen.name, options: subOptions,
                                       original: original,
                                       sliceOffset: sliceOffset &+ chosen.offset,
                                       sliceLength: UInt64(sub.count), depth: depth + 1)
            doc.loaderName = "AR → " + doc.loaderName
            return doc
        case "Mach-O":
            let doc = try MachOLoaderImpl.load(data: data, name: name, options: options)
            finish(doc, original: original, sliceOffset: sliceOffset, sliceLength: sliceLength)
            return doc
        case "ELF":
            let doc = try ELFLoaderImpl.load(data: data, name: name, options: options)
            finish(doc, original: original, sliceOffset: sliceOffset, sliceLength: sliceLength)
            return doc
        case "PE":
            let doc = try PELoaderImpl.load(data: data, name: name, options: options)
            finish(doc, original: original, sliceOffset: sliceOffset, sliceLength: sliceLength)
            return doc
        case "DYLD":
            let doc = try loadDyld(data: data, name: name, options: options)
            finish(doc, original: original, sliceOffset: sliceOffset, sliceLength: sliceLength)
            return doc
        default:
            let doc = loadRaw(data: data, name: name, options: options)
            finish(doc, original: original, sliceOffset: sliceOffset, sliceLength: sliceLength)
            return doc
        }
    }

    static func finish(_ doc: Document, original: Data, sliceOffset: UInt64, sliceLength: UInt64) {
        doc.originalFileData = original
        doc.sliceOffsetInFile = sliceOffset
        doc.sliceLengthInFile = sliceLength
        HLDUtil.finishFunctionStarts(doc)
    }

    // MARK: RAW

    static func loadRaw(data: Data, name: String, options: LoadOptions) -> Document {
        let arch = options.archPreference ?? .unknown
        let endian: Endianness = arch == .powerPC ? .big : .little
        let r = HLDReader(data)
        let offset = options.rawOffset
        var length = options.rawLength
        if length == 0 {
            length = offset < UInt64(data.count) ? UInt64(data.count) - offset : 0
        }
        if length > HLDUtil.maxSegmentBytes { length = HLDUtil.maxSegmentBytes }
        let bytes = r.slice(offset: offset, size: length)
        let entry = options.rawEntry != 0 ? options.rawEntry : options.rawBase
        let doc = Document(name: name, arch: arch, endianness: endian,
                           entryPoint: entry, baseAddress: options.rawBase)
        doc.loaderName = "RAW"
        let perm = options.rawContainsCode ? "r-x" : "r--"
        let seg = Segment(id: 0, name: "RAW", start: options.rawBase,
                          length: UInt64(bytes.count), fileOffset: offset,
                          permissions: perm, bytes: bytes)
        seg.sections.append(SectionInfo(name: options.rawContainsCode ? ".text" : ".data",
                                        segmentName: "RAW", start: options.rawBase,
                                        length: UInt64(bytes.count), fileOffset: offset))
        doc.segments.append(seg)
        if options.rawContainsCode {
            HLDUtil.setLabel(doc, at: entry, name: "entrypoint")
            HLDUtil.addFunctionStart(doc, entry)
        }
        return doc
    }

    // MARK: dyld_shared_cache 加载
    // 简化实现：映射全部 cache mapping 为段，给所选镜像及其余镜像打标签；
    // 不逐镜像重建 Mach-O 段表（镜像的段已包含在共享 mapping 中）。

    static func loadDyld(data: Data, name: String, options: LoadOptions) throws -> Document {
        let parsed = dyldParse(data: data)
        guard !parsed.mappings.isEmpty else {
            throw HoperError.message("dyld_shared_cache 无有效 mapping")
        }
        let r = HLDReader(data)
        let imageIndex = options.memberIndex ?? options.sliceIndex ?? 0
        let chosen: DyldImage? = (imageIndex >= 0 && imageIndex < parsed.images.count)
            ? parsed.images[imageIndex] : parsed.images.first
        let base = chosen?.address ?? parsed.mappings[0].address
        let doc = Document(name: chosen?.path.isEmpty == false ? (chosen?.path ?? name) : name,
                           arch: options.archPreference ?? parsed.arch,
                           endianness: .little, entryPoint: base, baseAddress: base)
        doc.loaderName = "DYLD"
        for (i, m) in parsed.mappings.enumerated() {
            var size = m.size
            if size > HLDUtil.maxSegmentBytes {
                doc.problems.append("dyld mapping \(i) 过大，仅映射前 \(HLDUtil.maxSegmentBytes) 字节")
                size = HLDUtil.maxSegmentBytes
            }
            let bytes = r.slice(offset: m.fileOffset, size: size)
            let perm = HLDUtil.permString(read: m.initProt & 1 != 0,
                                          write: m.initProt & 2 != 0,
                                          exec: m.initProt & 4 != 0)
            let segName: String
            if m.initProt & 4 != 0 { segName = "__TEXT" }
            else if m.initProt & 2 != 0 { segName = "__DATA" }
            else { segName = "__LINKEDIT" }
            let seg = Segment(id: i, name: segName, start: m.address,
                              length: UInt64(bytes.count), fileOffset: m.fileOffset,
                              permissions: perm, bytes: bytes)
            doc.segments.append(seg)
        }
        for image in parsed.images {
            if !image.path.isEmpty {
                let short = (image.path as NSString).lastPathComponent
                HLDUtil.setLabel(doc, at: image.address, name: short)
                HLDUtil.setInlineComment(doc, at: image.address, text: image.path)
            }
        }
        if let c = chosen {
            HLDUtil.addFunctionStart(doc, c.address)
            doc.problems.append("dyld_shared_cache：已映射共享段并定位镜像 \(c.path)；未逐镜像重建 Mach-O 段表/符号表")
        }
        return doc
    }

    // MARK: 附加加载

    public static func loadAdditional(into doc: Document, data: Data, name: String,
                                      options: LoadOptions) throws {
        let extra = try load(data: data, name: name, options: options)
        for seg in extra.segments where seg.length > 0 {
            for existing in doc.segments where existing.length > 0 {
                if seg.start < existing.end && existing.start < seg.end {
                    throw HoperError.message(
                        "附加二进制段 \(seg.name)（\(hexAddr(seg.start))–\(hexAddr(seg.end))）" +
                        "与已有段 \(existing.name)（\(hexAddr(existing.start))–\(hexAddr(existing.end))）地址冲突")
                }
            }
        }
        var nextId = (doc.segments.map { $0.id }.max() ?? -1) + 1
        for seg in extra.segments {
            seg.id = nextId; nextId += 1
            if doc.segments.contains(where: { $0.name == seg.name }) {
                seg.name = seg.name + " (" + name + ")"
                seg.sections = seg.sections.map {
                    var s = $0; s.segmentName = seg.name; return s
                }
            }
            doc.segments.append(seg)
        }
        doc.segments.sort { $0.start < $1.start }
        doc.imports.append(contentsOf: extra.imports)
        doc.exports.append(contentsOf: extra.exports)
        for lib in extra.libraries where !doc.libraries.contains(lib) {
            doc.libraries.append(lib)
        }
        doc.functionStarts.append(contentsOf: extra.functionStarts)
        doc.dataInCodeRanges.append(contentsOf: extra.dataInCodeRanges)
        doc.problems.append(contentsOf: extra.problems)
        doc.objcClasses.append(contentsOf: extra.objcClasses)
        for t in extra.swiftTypeNames where !doc.swiftTypeNames.contains(t) {
            doc.swiftTypeNames.append(t)
        }
        HLDUtil.finishFunctionStarts(doc)
        doc.dirty = true
    }
}

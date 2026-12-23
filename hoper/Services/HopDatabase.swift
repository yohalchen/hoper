import Foundation

// .hop 单文件数据库持久化。
//
// 与规格 3.5 节的差异：规格建议 SQLite3 + zstd。无第三方依赖且 swiftc
// 直接编译时链接 -lsqlite3 不确定，故采用自研格式（更稳、零链接依赖）：
//   [magic "HOPERHOP1"][version: UInt32 LE][metaLen: UInt64 LE]
//   [meta JSON][blob 区：各段 bytes/originalBytes/byteTypes/byteFlags
//               与 originalFileData 依次拼接，meta 里有偏移/长度表]
// meta 里含 blob 区的 FNV-1a 64 校验和，加载时校验。
// 无压缩（zstd 需第三方库）；指令表不存（可由分析重建），其余完整往返。
// UInt64 字典键一律编码为 {addr, ...} 数组，避免 JSON 字典键问题。

public enum HopDatabase {

    private static let magic: [UInt8] = Array("HOPERHOP1".utf8) // 9 字节
    private static let formatVersion: UInt32 = 1

    // MARK: - DTO

    private struct AddrText: Codable { var addr: Address; var text: String }
    private struct AddrTags: Codable { var addr: Address; var tags: [String] }
    private struct AddrColor: Codable { var addr: Address; var value: UInt32 }
    private struct AddrRange: Codable { var start: Address; var length: UInt64 }

    private struct SectionDTO: Codable {
        var name: String; var segmentName: String; var start: Address
        var length: UInt64; var fileOffset: UInt64; var flags: UInt64
    }
    private struct XRefDTO: Codable {
        var from: Address; var to: Address; var kind: String; var manual: Bool
    }
    private struct AddrXRefs: Codable { var addr: Address; var xrefs: [XRefDTO] }
    private struct BlockDTO: Codable {
        var start: Address; var end: Address
        var successors: [Address]; var predecessors: [Address]
    }
    private struct LocalDTO: Codable {
        var name: String; var displacement: Int; var typeName: String
    }
    private struct ProcedureDTO: Codable {
        var entry: Address; var end: Address; var name: String
        var blocks: [BlockDTO]; var locals: [LocalDTO]
        var signature: String?; var stackSize: Int; var tags: [String]
        var registerOverrides: [String: String]; var localLabels: [AddrText]
    }
    private struct ArrayDTO: Codable {
        var addr: Address; var elementType: UInt8
        var elementSize: Int; var count: Int
    }
    private struct SegmentDTO: Codable {
        var id: Int; var name: String; var start: Address; var length: UInt64
        var fileOffset: UInt64; var permissions: String
        var sections: [SectionDTO]
        var labels: [AddrText]; var demangledLabels: [AddrText]
        var prefixComments: [AddrText]; var inlineComments: [AddrText]
        var xrefsTo: [AddrXRefs]; var xrefsFrom: [AddrXRefs]
        var procedures: [ProcedureDTO]; var arrays: [ArrayDTO]
        var structsAt: [AddrText]; var stringsIndex: [Address]
    }
    private struct SymbolDTO: Codable {
        var name: String; var demangled: String?; var address: Address
        var kind: String; var library: String?
    }
    private struct ObjCMethodDTO: Codable {
        var className: String; var selector: String; var imp: Address
        var isClassMethod: Bool; var typeEncoding: String
    }
    private struct ObjCIvarDTO: Codable {
        var name: String; var type: String; var offset: Int
    }
    private struct ObjCPropertyDTO: Codable { var name: String; var attributes: String }
    private struct ObjCClassDTO: Codable {
        var name: String; var superclassName: String; var protocols: [String]
        var ivars: [ObjCIvarDTO]; var properties: [ObjCPropertyDTO]
        var methods: [ObjCMethodDTO]; var address: Address
    }
    private struct TypeFieldDTO: Codable {
        var name: String; var typeName: String; var offset: Int; var size: Int
    }
    private struct EnumCaseDTO: Codable { var name: String; var value: Int64 }
    private struct TypeDefDTO: Codable {
        var name: String; var kind: String; var fields: [TypeFieldDTO]
        var enumCases: [EnumCaseDTO]; var underlying: String; var size: Int
    }
    private struct BlobDTO: Codable { var name: String; var offset: UInt64; var length: UInt64 }

    private struct Meta: Codable {
        var version: UInt32
        var name: String
        var executablePath: String?
        var arch: String
        var endianness: String
        var entryPoint: Address
        var baseAddress: Address
        var loaderName: String
        var isEncrypted: Bool
        var sliceOffsetInFile: UInt64
        var sliceLengthInFile: UInt64
        var codeSignatureOffset: UInt64?
        var codeSignatureLength: UInt64?
        var swiftTypeNames: [String]
        var problems: [String]
        var libraries: [String]
        var functionStarts: [Address]
        var dataInCodeRanges: [AddrRange]
        var tagsByAddress: [AddrTags]
        var bookmarks: [AddrText]
        var colors: [AddrColor]
        var operandFormats: [String: OperandFormatSpec]
        var typeLibrary: [TypeDefDTO]
        var objcClasses: [ObjCClassDTO]
        var imports: [SymbolDTO]
        var exports: [SymbolDTO]
        var segments: [SegmentDTO]
        var blobs: [BlobDTO]
        var blobChecksum: UInt64
    }

    // MARK: - 保存

    public static func save(doc: Document, to url: URL) throws {
        var blobs: [BlobDTO] = []
        var blobData = Data()
        func addBlob(_ name: String, _ data: Data) {
            blobs.append(BlobDTO(name: name,
                                 offset: UInt64(blobData.count),
                                 length: UInt64(data.count)))
            blobData.append(data)
        }
        for (i, seg) in doc.segments.enumerated() {
            addBlob("seg\(i).bytes", Data(seg.bytes))
            addBlob("seg\(i).originalBytes", Data(seg.originalBytes))
            addBlob("seg\(i).byteTypes", Data(seg.byteTypes.map { $0.rawValue }))
            addBlob("seg\(i).byteFlags", Data(seg.byteFlags))
        }
        addBlob("originalFileData", doc.originalFileData)

        func addrTexts(_ dict: [Address: String]) -> [AddrText] {
            dict.sorted { $0.key < $1.key }.map { AddrText(addr: $0.key, text: $0.value) }
        }
        func addrXRefs(_ dict: [Address: [XRef]]) -> [AddrXRefs] {
            dict.sorted { $0.key < $1.key }.map { pair in
                AddrXRefs(addr: pair.key, xrefs: pair.value.map {
                    XRefDTO(from: $0.from, to: $0.to, kind: $0.kind, manual: $0.manual)
                })
            }
        }
        func symbolDTO(_ s: SymbolInfo) -> SymbolDTO {
            SymbolDTO(name: s.name, demangled: s.demangled, address: s.address,
                      kind: s.kind, library: s.library)
        }

        let segmentDTOs: [SegmentDTO] = doc.segments.map { seg in
            SegmentDTO(
                id: seg.id, name: seg.name, start: seg.start, length: seg.length,
                fileOffset: seg.fileOffset, permissions: seg.permissions,
                sections: seg.sections.map {
                    SectionDTO(name: $0.name, segmentName: $0.segmentName, start: $0.start,
                               length: $0.length, fileOffset: $0.fileOffset, flags: $0.flags)
                },
                labels: addrTexts(seg.labels),
                demangledLabels: addrTexts(seg.demangledLabels),
                prefixComments: addrTexts(seg.prefixComments),
                inlineComments: addrTexts(seg.inlineComments),
                xrefsTo: addrXRefs(seg.xrefsTo),
                xrefsFrom: addrXRefs(seg.xrefsFrom),
                procedures: seg.procedures.values.sorted { $0.entry < $1.entry }.map { p in
                    ProcedureDTO(
                        entry: p.entry, end: p.end, name: p.name,
                        blocks: p.blocks.map {
                            BlockDTO(start: $0.start, end: $0.end,
                                     successors: $0.successors, predecessors: $0.predecessors)
                        },
                        locals: p.locals.map {
                            LocalDTO(name: $0.name, displacement: $0.displacement, typeName: $0.typeName)
                        },
                        signature: p.signature, stackSize: p.stackSize, tags: p.tags,
                        registerOverrides: p.registerOverrides,
                        localLabels: addrTexts(p.localLabels))
                },
                arrays: seg.arrays.sorted { $0.key < $1.key }.map {
                    ArrayDTO(addr: $0.key, elementType: $0.value.elementType.rawValue,
                             elementSize: $0.value.elementSize, count: $0.value.count)
                },
                structsAt: addrTexts(seg.structsAt),
                stringsIndex: seg.stringsIndex)
        }

        let meta = Meta(
            version: formatVersion,
            name: doc.name,
            executablePath: doc.executablePath,
            arch: doc.arch.rawValue,
            endianness: doc.endianness.rawValue,
            entryPoint: doc.entryPoint,
            baseAddress: doc.baseAddress,
            loaderName: doc.loaderName,
            isEncrypted: doc.isEncrypted,
            sliceOffsetInFile: doc.sliceOffsetInFile,
            sliceLengthInFile: doc.sliceLengthInFile,
            codeSignatureOffset: doc.codeSignatureFileRange?.offset,
            codeSignatureLength: doc.codeSignatureFileRange?.length,
            swiftTypeNames: doc.swiftTypeNames,
            problems: doc.problems,
            libraries: doc.libraries,
            functionStarts: doc.functionStarts,
            dataInCodeRanges: doc.dataInCodeRanges.map { AddrRange(start: $0.start, length: $0.length) },
            tagsByAddress: doc.tagsByAddress.sorted { $0.key < $1.key }
                .map { AddrTags(addr: $0.key, tags: $0.value) },
            bookmarks: addrTexts(doc.bookmarks),
            colors: doc.colors.sorted { $0.key < $1.key }
                .map { AddrColor(addr: $0.key, value: $0.value) },
            operandFormats: doc.operandFormats,
            typeLibrary: doc.typeLibrary.values.sorted { $0.name < $1.name }.map { t in
                TypeDefDTO(name: t.name, kind: t.kind,
                           fields: t.fields.map {
                               TypeFieldDTO(name: $0.name, typeName: $0.typeName,
                                            offset: $0.offset, size: $0.size)
                           },
                           enumCases: t.enumCases.map { EnumCaseDTO(name: $0.name, value: $0.value) },
                           underlying: t.underlying, size: t.size)
            },
            objcClasses: doc.objcClasses.map { c in
                ObjCClassDTO(
                    name: c.name, superclassName: c.superclassName, protocols: c.protocols,
                    ivars: c.ivars.map { ObjCIvarDTO(name: $0.name, type: $0.type, offset: $0.offset) },
                    properties: c.properties.map { ObjCPropertyDTO(name: $0.name, attributes: $0.attributes) },
                    methods: c.methods.map {
                        ObjCMethodDTO(className: $0.className, selector: $0.selector, imp: $0.imp,
                                      isClassMethod: $0.isClassMethod, typeEncoding: $0.typeEncoding)
                    },
                    address: c.address)
            },
            imports: doc.imports.map(symbolDTO),
            exports: doc.exports.map(symbolDTO),
            segments: segmentDTOs,
            blobs: blobs,
            blobChecksum: fnv1a(blobData))

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let metaData = try encoder.encode(meta)

        var out = Data()
        out.append(contentsOf: magic)
        appendLE32(formatVersion, to: &out)
        appendLE64(UInt64(metaData.count), to: &out)
        out.append(metaData)
        out.append(blobData)

        let dir = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try out.write(to: url, options: [.atomic])
        doc.databasePath = url.path
        doc.dirty = false
    }

    // MARK: - 加载

    public static func load(from url: URL) throws -> Document {
        let data: Data
        do {
            data = try Data(contentsOf: url)
        } catch {
            throw HoperError.message("无法读取数据库文件 \(url.path)：\(error.localizedDescription)")
        }
        let headerSize = magic.count + 4 + 8
        guard data.count >= headerSize else {
            throw HoperError.message("不是有效的 .hop 文件（太小）：\(url.lastPathComponent)")
        }
        let fileMagic = [UInt8](data.prefix(magic.count))
        guard fileMagic == magic else {
            throw HoperError.message("不是 hoper 数据库文件（magic 不匹配）：\(url.lastPathComponent)")
        }
        let version = readLE32(data, at: magic.count)
        guard version == formatVersion else {
            throw HoperError.message("不支持的 .hop 格式版本 \(version)（本版本支持 \(formatVersion)）")
        }
        let metaLen = readLE64(data, at: magic.count + 4)
        guard metaLen <= UInt64(data.count - headerSize) else {
            throw HoperError.message(".hop 文件损坏（元数据长度越界）")
        }
        let metaStart = headerSize
        let metaEnd = metaStart + Int(metaLen)
        let meta: Meta
        do {
            meta = try JSONDecoder().decode(Meta.self, from: data.subdata(in: metaStart..<metaEnd))
        } catch {
            throw HoperError.message(".hop 元数据解析失败：\(error.localizedDescription)")
        }
        let blobRegion = data.subdata(in: metaEnd..<data.count)
        guard fnv1a(blobRegion) == meta.blobChecksum else {
            throw HoperError.message(".hop 文件校验和不匹配，文件可能已损坏")
        }
        var blobByName: [String: Data] = [:]
        for blob in meta.blobs {
            guard blob.offset <= UInt64(blobRegion.count),
                  blob.length <= UInt64(blobRegion.count) - blob.offset else {
                throw HoperError.message(".hop 文件损坏（blob \(blob.name) 越界）")
            }
            let start = Int(blob.offset)
            blobByName[blob.name] = blobRegion.subdata(in: start..<(start + Int(blob.length)))
        }
        func blobBytes(_ name: String) -> [UInt8] {
            blobByName[name].map { [UInt8]($0) } ?? []
        }
        func textDict(_ items: [AddrText]) -> [Address: String] {
            var dict: [Address: String] = [:]
            for item in items { dict[item.addr] = item.text }
            return dict
        }
        func xrefDict(_ items: [AddrXRefs]) -> [Address: [XRef]] {
            var dict: [Address: [XRef]] = [:]
            for item in items {
                dict[item.addr] = item.xrefs.map {
                    XRef(from: $0.from, to: $0.to, kind: $0.kind, manual: $0.manual)
                }
            }
            return dict
        }
        func symbolInfo(_ s: SymbolDTO) -> SymbolInfo {
            SymbolInfo(name: s.name, demangled: s.demangled, address: s.address,
                       kind: s.kind, library: s.library)
        }

        let doc = Document(name: meta.name,
                           arch: Architecture(rawValue: meta.arch) ?? .unknown,
                           endianness: Endianness(rawValue: meta.endianness) ?? .little,
                           entryPoint: meta.entryPoint,
                           baseAddress: meta.baseAddress)
        doc.executablePath = meta.executablePath
        doc.databasePath = url.path
        doc.loaderName = meta.loaderName
        doc.isEncrypted = meta.isEncrypted
        doc.sliceOffsetInFile = meta.sliceOffsetInFile
        doc.sliceLengthInFile = meta.sliceLengthInFile
        if let off = meta.codeSignatureOffset, let len = meta.codeSignatureLength {
            doc.codeSignatureFileRange = (offset: off, length: len)
        }
        doc.swiftTypeNames = meta.swiftTypeNames
        doc.problems = meta.problems
        doc.libraries = meta.libraries
        doc.functionStarts = meta.functionStarts
        doc.dataInCodeRanges = meta.dataInCodeRanges.map { (start: $0.start, length: $0.length) }
        for item in meta.tagsByAddress { doc.tagsByAddress[item.addr] = item.tags }
        doc.bookmarks = textDict(meta.bookmarks)
        for item in meta.colors { doc.colors[item.addr] = item.value }
        doc.operandFormats = meta.operandFormats
        for t in meta.typeLibrary {
            var def = TypeDef(name: t.name, kind: t.kind)
            def.fields = t.fields.map {
                TypeField(name: $0.name, typeName: $0.typeName, offset: $0.offset, size: $0.size)
            }
            def.enumCases = t.enumCases.map { (name: $0.name, value: $0.value) }
            def.underlying = t.underlying
            def.size = t.size
            doc.typeLibrary[t.name] = def
        }
        doc.objcClasses = meta.objcClasses.map { c in
            var cls = ObjCClassInfo(name: c.name)
            cls.superclassName = c.superclassName
            cls.protocols = c.protocols
            cls.ivars = c.ivars.map { (name: $0.name, type: $0.type, offset: $0.offset) }
            cls.properties = c.properties.map { (name: $0.name, attributes: $0.attributes) }
            cls.methods = c.methods.map {
                ObjCMethodInfo(className: $0.className, selector: $0.selector, imp: $0.imp,
                               isClassMethod: $0.isClassMethod, typeEncoding: $0.typeEncoding)
            }
            cls.address = c.address
            return cls
        }
        doc.imports = meta.imports.map(symbolInfo)
        doc.exports = meta.exports.map(symbolInfo)
        doc.originalFileData = blobByName["originalFileData"] ?? Data()

        for (i, dto) in meta.segments.enumerated() {
            let bytes = blobBytes("seg\(i).bytes")
            guard dto.length <= HLDUtil.maxSegmentBytes else {
                throw HoperError.message(".hop 文件损坏（段 \(dto.name) 长度超限）")
            }
            let safeLen = min(dto.length, UInt64(bytes.count))
            let seg = Segment(id: dto.id, name: dto.name, start: dto.start,
                              length: safeLen, fileOffset: dto.fileOffset,
                              permissions: dto.permissions, bytes: bytes)
            // Segment.init 会把 bytes 截断/补零到 length；其余数组同样对齐。
            seg.originalBytes = resized(blobBytes("seg\(i).originalBytes"), to: seg.bytes.count)
            seg.byteTypes = resized(blobBytes("seg\(i).byteTypes"), to: seg.bytes.count)
                .map { ByteType(rawValue: $0) ?? .undefined }
            seg.byteFlags = resized(blobBytes("seg\(i).byteFlags"), to: seg.bytes.count)
            seg.sections = dto.sections.map {
                SectionInfo(name: $0.name, segmentName: $0.segmentName, start: $0.start,
                            length: $0.length, fileOffset: $0.fileOffset, flags: $0.flags)
            }
            seg.labels = textDict(dto.labels)
            seg.demangledLabels = textDict(dto.demangledLabels)
            seg.prefixComments = textDict(dto.prefixComments)
            seg.inlineComments = textDict(dto.inlineComments)
            seg.xrefsTo = xrefDict(dto.xrefsTo)
            seg.xrefsFrom = xrefDict(dto.xrefsFrom)
            for p in dto.procedures {
                var proc = Procedure(entry: p.entry, end: p.end, name: p.name)
                proc.blocks = p.blocks.map {
                    BasicBlock(start: $0.start, end: $0.end,
                               successors: $0.successors, predecessors: $0.predecessors)
                }
                proc.locals = p.locals.map {
                    LocalVariable(name: $0.name, displacement: $0.displacement, typeName: $0.typeName)
                }
                proc.signature = p.signature
                proc.stackSize = p.stackSize
                proc.tags = p.tags
                proc.registerOverrides = p.registerOverrides
                proc.localLabels = textDict(p.localLabels)
                seg.procedures[p.entry] = proc
            }
            for a in dto.arrays {
                seg.arrays[a.addr] = ArrayMeta(elementType: ByteType(rawValue: a.elementType) ?? .undefined,
                                               elementSize: a.elementSize, count: a.count)
            }
            seg.structsAt = textDict(dto.structsAt)
            seg.stringsIndex = dto.stringsIndex
            // instructions 不持久化，由分析重建。
            doc.segments.append(seg)
        }
        doc.dirty = false
        return doc
    }

    // MARK: - 工具

    private static func resized(_ bytes: [UInt8], to count: Int) -> [UInt8] {
        if bytes.count == count { return bytes }
        if bytes.count > count { return Array(bytes.prefix(count)) }
        return bytes + [UInt8](repeating: 0, count: count - bytes.count)
    }

    private static func fnv1a(_ data: Data) -> UInt64 {
        var hash: UInt64 = 14695981039346656037
        for byte in data {
            hash ^= UInt64(byte)
            hash = hash &* 1099511628211
        }
        return hash
    }

    private static func appendLE32(_ value: UInt32, to data: inout Data) {
        var v = value.littleEndian
        withUnsafeBytes(of: &v) { data.append(contentsOf: $0) }
    }

    private static func appendLE64(_ value: UInt64, to data: inout Data) {
        var v = value.littleEndian
        withUnsafeBytes(of: &v) { data.append(contentsOf: $0) }
    }

    private static func readLE32(_ data: Data, at offset: Int) -> UInt32 {
        var v: UInt32 = 0
        for i in 0..<4 {
            v |= UInt32(data[offset + i]) << UInt32(i * 8)
        }
        return v
    }

    private static func readLE64(_ data: Data, at offset: Int) -> UInt64 {
        var v: UInt64 = 0
        for i in 0..<8 {
            v |= UInt64(data[offset + i]) << UInt64(i * 8)
        }
        return v
    }
}

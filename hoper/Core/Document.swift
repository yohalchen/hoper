import Foundation

public final class Segment: Identifiable {
    public var id: Int
    public var name: String
    public var start: Address
    public var length: UInt64
    public var fileOffset: UInt64
    public var permissions: String // e.g. "r-x"
    public var sections: [SectionInfo] = []
    public var bytes: [UInt8]
    public var originalBytes: [UInt8]
    public var byteTypes: [ByteType]
    public var byteFlags: [UInt8]
    public var labels: [Address: String] = [:]
    public var demangledLabels: [Address: String] = [:]
    public var prefixComments: [Address: String] = [:]
    public var inlineComments: [Address: String] = [:]
    public var xrefsTo: [Address: [XRef]] = [:]
    public var xrefsFrom: [Address: [XRef]] = [:]
    public var procedures: [Address: Procedure] = [:]
    public var arrays: [Address: ArrayMeta] = [:]
    public var structsAt: [Address: String] = [:]
    public var stringsIndex: [Address] = []
    public var instructions: [Address: DecodedInstruction] = [:]

    public init(id: Int, name: String, start: Address, length: UInt64, fileOffset: UInt64,
                permissions: String, bytes: [UInt8]) {
        self.id = id; self.name = name; self.start = start; self.length = length
        self.fileOffset = fileOffset; self.permissions = permissions
        var b = bytes
        if UInt64(b.count) < length { b += [UInt8](repeating: 0, count: Int(length) - b.count) }
        if UInt64(b.count) > length { b = Array(b.prefix(Int(length))) }
        self.bytes = b
        self.originalBytes = b
        self.byteTypes = [ByteType](repeating: .undefined, count: b.count)
        self.byteFlags = [UInt8](repeating: 0, count: b.count)
    }
    public var end: Address { start &+ length }
    public func contains(_ a: Address) -> Bool { a >= start && a < end }
    public func offset(of a: Address) -> Int? { contains(a) ? Int(a - start) : nil }
    public func byte(at a: Address) -> UInt8? { offset(of: a).map { bytes[$0] } }
    public func bytes(at a: Address, count: Int) -> [UInt8] {
        guard let o = offset(of: a) else { return [] }
        return Array(bytes[o..<min(bytes.count, o + count)])
    }
    public func section(containing a: Address) -> SectionInfo? {
        sections.first { a >= $0.start && a < $0.end }
    }
    public var isExecutable: Bool { permissions.contains("x") }
    public var isWritable: Bool { permissions.contains("w") }
}

public final class Document {
    public var name: String
    public var executablePath: String?
    public var databasePath: String?
    public var arch: Architecture
    public var endianness: Endianness
    public var entryPoint: Address
    public var baseAddress: Address
    public var segments: [Segment] = []
    public var tagsByAddress: [Address: [String]] = [:]
    public var bookmarks: [Address: String] = [:]
    public var colors: [Address: UInt32] = [:] // 0xAARRGGBB
    public var operandFormats: [String: OperandFormatSpec] = [:] // "addr:index"
    public var typeLibrary: [String: TypeDef] = [:]
    public var objcClasses: [ObjCClassInfo] = []
    public var swiftTypeNames: [String] = []
    public var problems: [String] = []
    public var imports: [SymbolInfo] = []
    public var exports: [SymbolInfo] = []
    public var libraries: [String] = []
    public var dirty: Bool = false
    public var originalFileData: Data = Data()
    public var sliceOffsetInFile: UInt64 = 0 // FAT/AR slice offset inside originalFileData
    public var sliceLengthInFile: UInt64 = 0
    public var codeSignatureFileRange: (offset: UInt64, length: UInt64)? = nil
    public var isEncrypted: Bool = false
    public var loaderName: String = ""
    public var functionStarts: [Address] = []
    public var dataInCodeRanges: [(start: Address, length: UInt64)] = []

    private var undoStack: [(label: String, undo: () -> Void, redo: () -> Void)] = []
    private var redoStack: [(label: String, undo: () -> Void, redo: () -> Void)] = []
    public var canUndo: Bool { !undoStack.isEmpty }
    public var canRedo: Bool { !redoStack.isEmpty }
    public var undoLabel: String? { undoStack.last?.label }
    public var redoLabel: String? { redoStack.last?.label }

    public init(name: String, arch: Architecture, endianness: Endianness = .little,
                entryPoint: Address = 0, baseAddress: Address = 0) {
        self.name = name; self.arch = arch; self.endianness = endianness
        self.entryPoint = entryPoint; self.baseAddress = baseAddress
    }
    public var is64Bit: Bool { arch.is64Bit }

    public func pushUndo(_ label: String, undo: @escaping () -> Void, redo: @escaping () -> Void) {
        undoStack.append((label, undo, redo))
        if undoStack.count > 500 { undoStack.removeFirst() }
        redoStack.removeAll()
        dirty = true
    }
    @discardableResult
    public func performUndo() -> String? {
        guard let item = undoStack.popLast() else { return nil }
        item.undo(); redoStack.append(item); dirty = true
        return item.label
    }
    @discardableResult
    public func performRedo() -> String? {
        guard let item = redoStack.popLast() else { return nil }
        item.redo(); undoStack.append(item); dirty = true
        return item.label
    }

    public func segment(containing a: Address) -> Segment? { segments.first { $0.contains(a) } }
    public func byte(at a: Address) -> UInt8? { segment(containing: a)?.byte(at: a) }
    public func bytes(at a: Address, count: Int) -> [UInt8] { segment(containing: a)?.bytes(at: a, count: count) ?? [] }
    public func readUInt(at a: Address, size: Int) -> UInt64? {
        let b = bytes(at: a, count: size)
        guard b.count == size else { return nil }
        var v: UInt64 = 0
        if endianness == .little {
            for i in (0..<size).reversed() { v = (v << 8) | UInt64(b[i]) }
        } else {
            for i in 0..<size { v = (v << 8) | UInt64(b[i]) }
        }
        return v
    }
    public func readPointer(at a: Address) -> Address? { readUInt(at: a, size: is64Bit ? 8 : 4) }
    public func readCString(at a: Address, maxLength: Int = 4096) -> String? {
        guard let seg = segment(containing: a), let o = seg.offset(of: a) else { return nil }
        var out: [UInt8] = []
        var i = o
        while i < seg.bytes.count && out.count < maxLength && seg.bytes[i] != 0 {
            out.append(seg.bytes[i]); i += 1
        }
        if out.isEmpty { return nil }
        return String(bytes: out, encoding: .utf8) ?? String(bytes: out, encoding: .isoLatin1)
    }

    public func label(at a: Address) -> String? { segment(containing: a)?.labels[a] }
    public func displayLabel(at a: Address) -> String? {
        guard let seg = segment(containing: a) else { return nil }
        return seg.demangledLabels[a] ?? seg.labels[a]
    }
    public func address(forLabel name: String) -> Address? {
        for seg in segments {
            if let hit = seg.labels.first(where: { $0.value == name }) { return hit.key }
            if let hit = seg.demangledLabels.first(where: { $0.value == name }) { return hit.key }
        }
        return nil
    }
    public var allLabels: [(address: Address, name: String)] {
        segments.flatMap { seg in seg.labels.map { (address: $0.key, name: seg.demangledLabels[$0.key] ?? $0.value) } }
            .sorted { $0.address < $1.address }
    }
    public var allProcedures: [Procedure] {
        segments.flatMap { Array($0.procedures.values) }.sorted { $0.entry < $1.entry }
    }
    public func procedure(containing a: Address) -> Procedure? {
        guard let seg = segment(containing: a) else { return nil }
        if let p = seg.procedures[a] { return p }
        return seg.procedures.values.filter { a >= $0.entry && ($0.end == 0 || a < $0.end) }
            .max { $0.entry < $1.entry }
    }
    public func instruction(at a: Address) -> DecodedInstruction? {
        segment(containing: a)?.instructions[a]
    }
    public var allStrings: [(address: Address, value: String)] {
        var out: [(Address, String)] = []
        for seg in segments {
            for a in seg.stringsIndex {
                if let s = readCString(at: a) { out.append((a, s)) }
            }
        }
        return out.sorted { $0.0 < $1.0 }
    }
    public func xrefs(to a: Address) -> [XRef] { segment(containing: a)?.xrefsTo[a] ?? [] }
    public func xrefs(from a: Address) -> [XRef] { segment(containing: a)?.xrefsFrom[a] ?? [] }

    public func addXRef(_ x: XRef) {
        if let seg = segment(containing: x.to), !(seg.xrefsTo[x.to]?.contains(x) ?? false) {
            seg.xrefsTo[x.to, default: []].append(x)
            if let o = seg.offset(of: x.to) { seg.byteFlags[o] |= ByteFlags.hasXrefTo }
        }
        if let seg = segment(containing: x.from), !(seg.xrefsFrom[x.from]?.contains(x) ?? false) {
            seg.xrefsFrom[x.from, default: []].append(x)
            if let o = seg.offset(of: x.from) { seg.byteFlags[o] |= ByteFlags.hasXrefFrom }
        }
    }
    public func removeXRef(_ x: XRef) {
        segment(containing: x.to)?.xrefsTo[x.to]?.removeAll { $0 == x }
        segment(containing: x.from)?.xrefsFrom[x.from]?.removeAll { $0 == x }
    }

    // MARK: - 可撤销编辑
    public func setLabel(at a: Address, name: String?, recordUndo: Bool = true) {
        guard let seg = segment(containing: a) else { return }
        let old = seg.labels[a]
        let apply: (String?) -> Void = { [weak seg] v in
            guard let seg else { return }
            seg.labels[a] = v
            if let o = seg.offset(of: a) {
                if v == nil { seg.byteFlags[o] &= ~ByteFlags.hasLabel } else { seg.byteFlags[o] |= ByteFlags.hasLabel }
            }
            if let p = seg.procedures[a], let v { var np = p; np.name = v; seg.procedures[a] = np }
        }
        apply(name)
        if recordUndo { pushUndo("重命名", undo: { apply(old) }, redo: { apply(name) }) }
    }
    public func setComment(at a: Address, prefix: String?, inline: String?, recordUndo: Bool = true) {
        guard let seg = segment(containing: a) else { return }
        let oldP = seg.prefixComments[a]; let oldI = seg.inlineComments[a]
        let apply: (String?, String?) -> Void = { [weak seg] p, i in
            guard let seg else { return }
            seg.prefixComments[a] = (p?.isEmpty == true) ? nil : p
            seg.inlineComments[a] = (i?.isEmpty == true) ? nil : i
            if let o = seg.offset(of: a) {
                if seg.prefixComments[a] == nil && seg.inlineComments[a] == nil {
                    seg.byteFlags[o] &= ~ByteFlags.hasComment
                } else { seg.byteFlags[o] |= ByteFlags.hasComment }
            }
        }
        apply(prefix, inline)
        if recordUndo { pushUndo("编辑注释", undo: { apply(oldP, oldI) }, redo: { apply(prefix, inline) }) }
    }
    public func writeBytes(at a: Address, _ newBytes: [UInt8], recordUndo: Bool = true) {
        guard let seg = segment(containing: a), let o = seg.offset(of: a) else { return }
        let count = min(newBytes.count, seg.bytes.count - o)
        guard count > 0 else { return }
        let old = Array(seg.bytes[o..<(o + count)])
        let apply: ([UInt8]) -> Void = { [weak seg] v in
            guard let seg else { return }
            for i in 0..<count {
                seg.bytes[o + i] = v[i]
                if seg.bytes[o + i] != seg.originalBytes[o + i] {
                    seg.byteFlags[o + i] |= ByteFlags.patched
                } else {
                    seg.byteFlags[o + i] &= ~ByteFlags.patched
                }
            }
        }
        apply(Array(newBytes.prefix(count)))
        if recordUndo { pushUndo("修改字节", undo: { apply(old) }, redo: { apply(Array(newBytes.prefix(count))) }) }
    }
    public func setByteTypes(at a: Address, types: [ByteType], recordUndo: Bool = true) {
        guard let seg = segment(containing: a), let o = seg.offset(of: a) else { return }
        let count = min(types.count, seg.byteTypes.count - o)
        guard count > 0 else { return }
        let old = Array(seg.byteTypes[o..<(o + count)])
        let apply: ([ByteType]) -> Void = { [weak seg] v in
            guard let seg else { return }
            for i in 0..<count { seg.byteTypes[o + i] = v[i] }
        }
        apply(Array(types.prefix(count)))
        if recordUndo { pushUndo("标记类型", undo: { apply(old) }, redo: { apply(Array(types.prefix(count))) }) }
    }
    public func byteType(at a: Address) -> ByteType {
        guard let seg = segment(containing: a), let o = seg.offset(of: a) else { return .outside }
        return seg.byteTypes[o]
    }
    public func isThumb(at a: Address) -> Bool {
        guard let seg = segment(containing: a), let o = seg.offset(of: a) else { return arch == .armThumb }
        return seg.byteFlags[o] & ByteFlags.thumb != 0
    }
    public func setThumb(at a: Address, _ thumb: Bool) {
        guard let seg = segment(containing: a), let o = seg.offset(of: a) else { return }
        if thumb { seg.byteFlags[o] |= ByteFlags.thumb } else { seg.byteFlags[o] &= ~ByteFlags.thumb }
        dirty = true
    }
    public func rebase(to newBase: Address) {
        let delta = Int64(bitPattern: newBase) &- Int64(bitPattern: baseAddress)
        guard delta != 0 else { return }
        func shift(_ a: Address) -> Address { Address(bitPattern: Int64(bitPattern: a) &+ delta) }
        for seg in segments {
            seg.start = shift(seg.start)
            seg.sections = seg.sections.map { var s = $0; s.start = shift(s.start); return s }
            seg.labels = Dictionary(uniqueKeysWithValues: seg.labels.map { (shift($0.key), $0.value) })
            seg.demangledLabels = Dictionary(uniqueKeysWithValues: seg.demangledLabels.map { (shift($0.key), $0.value) })
            seg.prefixComments = Dictionary(uniqueKeysWithValues: seg.prefixComments.map { (shift($0.key), $0.value) })
            seg.inlineComments = Dictionary(uniqueKeysWithValues: seg.inlineComments.map { (shift($0.key), $0.value) })
            seg.procedures = Dictionary(uniqueKeysWithValues: seg.procedures.map { k, v in
                var p = v; p.entry = shift(v.entry); if p.end != 0 { p.end = shift(p.end) }
                p.blocks = v.blocks.map { BasicBlock(start: shift($0.start), end: shift($0.end),
                                                     successors: $0.successors.map(shift),
                                                     predecessors: $0.predecessors.map(shift)) }
                return (shift(k), p)
            })
            seg.instructions = Dictionary(uniqueKeysWithValues: seg.instructions.map { k, v in
                var ins = v; ins.address = shift(v.address)
                ins.branchTarget = v.branchTarget.map(shift); ins.memRefs = v.memRefs.map(shift)
                return (shift(k), ins)
            })
            seg.stringsIndex = seg.stringsIndex.map(shift)
            seg.xrefsTo = [:]; seg.xrefsFrom = [:]
        }
        entryPoint = shift(entryPoint)
        functionStarts = functionStarts.map(shift)
        baseAddress = newBase
        dirty = true
    }
    public var patchedByteCount: Int {
        segments.reduce(0) { acc, seg in
            acc + zip(seg.bytes, seg.originalBytes).filter { $0 != $1 }.count
        }
    }
}

import Foundation

// Swift 元数据解析：扫描 __swift5_types 等节的相对指针描述符，
// 并对符号表中的 $s 符号做 demangle，填 doc.swiftTypeNames 与 demangledLabels。

public enum SwiftMetadata {
    public static func parse(doc: Document) {
        var typeNames = Set(doc.swiftTypeNames)

        // 1) __swift5_types / __swift5_proto：i32 相对指针数组 -> context descriptor
        for sectionName in ["__swift5_types", "__swift5_proto", "__swift5_protos"] {
            guard let section = findSection(doc: doc, named: sectionName) else { continue }
            let count = HLDUtil.intClamp(section.length) / 4
            guard count > 0 && count <= 500_000 else { continue }
            for i in 0..<count {
                let slot = section.start &+ UInt64(i * 4)
                guard let rel = readI32(doc: doc, at: slot), rel != 0 else { continue }
                let descAddr = Address(bitPattern: Int64(bitPattern: slot) &+ Int64(rel))
                if let full = descriptorName(doc: doc, at: descAddr, depth: 0) {
                    typeNames.insert(full)
                }
            }
        }

        // 2) 符号表 $s 符号：demangle 填 demangledLabels，并收集类型名
        for seg in doc.segments {
            for (addr, label) in seg.labels {
                guard isSwiftSymbol(label) else { continue }
                if let demangled = Demangler.demangle(label) {
                    if seg.demangledLabels[addr] == nil {
                        seg.demangledLabels[addr] = demangled
                    }
                    collectTypeName(fromDemangled: demangled, into: &typeNames)
                }
            }
        }
        for i in doc.exports.indices where isSwiftSymbol(doc.exports[i].name) {
            if doc.exports[i].demangled == nil {
                doc.exports[i].demangled = Demangler.demangle(doc.exports[i].name)
            }
            if let d = doc.exports[i].demangled {
                collectTypeName(fromDemangled: d, into: &typeNames)
            }
        }
        for i in doc.imports.indices where isSwiftSymbol(doc.imports[i].name) {
            if doc.imports[i].demangled == nil {
                doc.imports[i].demangled = Demangler.demangle(doc.imports[i].name)
            }
        }

        doc.swiftTypeNames = typeNames.sorted()
    }

    static func isSwiftSymbol(_ name: String) -> Bool {
        name.hasPrefix("$s") || name.hasPrefix("_$s")
            || name.hasPrefix("$S") || name.hasPrefix("_$S")
            || name.hasPrefix("_T0")
    }

    static func collectTypeName(fromDemangled demangled: String, into set: inout Set<String>) {
        // 取 "模块.类型" 前两段作为类型名候选
        var cleaned = demangled
        if let paren = cleaned.firstIndex(of: "(") {
            cleaned = String(cleaned[..<paren])
        }
        let parts = cleaned.split(separator: ".").map(String.init)
        if parts.count >= 2 {
            set.insert(parts[0] + "." + parts[1])
        } else if parts.count == 1 {
            set.insert(parts[0])
        }
    }

    static func findSection(doc: Document, named name: String) -> SectionInfo? {
        for seg in doc.segments {
            if let s = seg.sections.first(where: { $0.name == name }) { return s }
        }
        return nil
    }

    static func readI32(doc: Document, at addr: Address) -> Int32? {
        guard let v = doc.readUInt(at: addr, size: 4) else { return nil }
        return Int32(bitPattern: UInt32(truncatingIfNeeded: v))
    }

    /// ContextDescriptor: flags u32, parent i32(相对), name i32(相对，nominal/protocol/module)
    /// kind = flags & 0x1F：0 module, 1 extension, 2 anonymous, 3 protocol,
    /// 4 opaque, 16 class, 17 struct, 18 enum。
    static func descriptorName(doc: Document, at addr: Address, depth: Int) -> String? {
        guard depth <= 8, doc.segment(containing: addr) != nil else { return nil }
        guard let flagsRaw = doc.readUInt(at: addr, size: 4) else { return nil }
        let flags = UInt32(truncatingIfNeeded: flagsRaw)
        let kind = flags & 0x1F
        // 仅 module/protocol/class/struct/enum 有名字段
        guard kind == 0 || kind == 3 || kind == 16 || kind == 17 || kind == 18 else { return nil }
        let nameField = addr &+ 8
        guard let nameRel = readI32(doc: doc, at: nameField), nameRel != 0 else { return nil }
        let nameAddr = Address(bitPattern: Int64(bitPattern: nameField) &+ Int64(nameRel))
        guard let name = doc.readCString(at: nameAddr), !name.isEmpty else { return nil }
        if kind == 0 { return name } // module 本身
        // 父上下文（通常是模块）
        let parentField = addr &+ 4
        if let parentRel = readI32(doc: doc, at: parentField), parentRel != 0 {
            let parentAddr = Address(bitPattern: Int64(bitPattern: parentField) &+ Int64(parentRel))
            if let parentName = descriptorName(doc: doc, at: parentAddr, depth: depth + 1) {
                return parentName + "." + name
            }
        }
        return name
    }
}

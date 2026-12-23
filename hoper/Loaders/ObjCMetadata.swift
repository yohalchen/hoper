import Foundation

// Objective-C 元数据解析：__objc_classlist / catlist / selrefs / classrefs /
// superrefs / cfstring。64 位为主，32 位合理支持。指针经 cleanPointer 清洗
// （chained fixup 未修正 / PAC 高位 tag 均可）。失败不崩溃，记 problems。

public enum ObjCMetadata {
    public static func parse(doc: Document) {
        let ctx = ObjCContext(doc: doc)
        ctx.run()
    }
}

final class ObjCContext {
    let doc: Document
    let ptrSize: Int
    var visitedClasses = Set<Address>()
    var classesByAddress: [Address: Int] = [:] // 地址 -> doc.objcClasses 下标

    init(doc: Document) {
        self.doc = doc
        self.ptrSize = doc.is64Bit ? 8 : 4
    }

    func section(named name: String) -> SectionInfo? {
        for seg in doc.segments {
            if let s = seg.sections.first(where: { $0.name == name }) { return s }
        }
        return nil
    }
    func readPtr(_ addr: Address) -> Address {
        guard let raw = doc.readPointer(at: addr) else { return 0 }
        return HLDUtil.cleanPointer(raw, doc: doc)
    }
    func readU32(_ addr: Address) -> UInt32 {
        UInt32(truncatingIfNeeded: doc.readUInt(at: addr, size: 4) ?? 0)
    }
    func readI32(_ addr: Address) -> Int32 {
        Int32(bitPattern: readU32(addr))
    }
    func readCString(_ addr: Address) -> String? {
        if addr == 0 { return nil }
        return doc.readCString(at: addr)
    }
    func pointerArray(section: SectionInfo) -> [Address] {
        let count = HLDUtil.intClamp(section.length) / ptrSize
        guard count > 0 && count <= 200_000 else { return [] }
        var out: [Address] = []
        for i in 0..<count {
            let slot = section.start &+ UInt64(i * ptrSize)
            let v = readPtr(slot)
            if v != 0 { out.append(v) }
        }
        return out
    }

    func run() {
        var foundAny = false
        if let s = section(named: "__objc_classlist") {
            foundAny = true
            for clsAddr in pointerArray(section: s) {
                _ = parseClass(at: clsAddr, depth: 0)
            }
        }
        if let s = section(named: "__objc_nlclslist") {
            foundAny = true
            for clsAddr in pointerArray(section: s) {
                _ = parseClass(at: clsAddr, depth: 0)
            }
        }
        if let s = section(named: "__objc_catlist") {
            foundAny = true
            for catAddr in pointerArray(section: s) {
                parseCategory(at: catAddr)
            }
        }
        if let s = section(named: "__objc_selrefs") {
            foundAny = true
            parseSelrefs(section: s)
        }
        if let s = section(named: "__objc_classrefs") {
            foundAny = true
            parseClassRefs(section: s, kind: "classref")
        }
        if let s = section(named: "__objc_superrefs") {
            foundAny = true
            parseClassRefs(section: s, kind: "superref")
        }
        if let s = section(named: "__cfstring") {
            foundAny = true
            parseCFStrings(section: s)
        }
        if !foundAny {
            // 无 ObjC 节：静默返回，不污染 problems
            return
        }
        if doc.objcClasses.isEmpty && section(named: "__objc_classlist") != nil {
            doc.problems.append("ObjC 元数据：存在 __objc_classlist 但未能还原任何类")
        }
    }

    // MARK: 类结构
    // class_t: isa, superclass, cache, vtable, data(class_ro_t* | flags)
    // class_ro_t(64): flags u32, instanceStart u32, instanceSize u32, reserved u32,
    //   ivarLayout*, name*, baseMethods*, baseProtocols*, ivars*, weakIvarLayout*, baseProperties*
    // class_ro_t(32): flags, instanceStart, instanceSize, ivarLayout*, name*, ...

    func classRO(at classAddr: Address) -> (roAddr: Address, flags: UInt32)? {
        let dataOff = UInt64(ptrSize * 4)
        guard let rawData = doc.readPointer(at: classAddr &+ dataOff) else { return nil }
        let roAddr = HLDUtil.cleanPointer(rawData & ~UInt64(7), doc: doc)
        guard roAddr != 0, doc.segment(containing: roAddr) != nil else { return nil }
        return (roAddr, readU32(roAddr))
    }
    func roField(_ roAddr: Address, index64: Int, index32: Int) -> Address {
        // index 为指针字段序号（64 位布局含 16 字节头，32 位含 12 字节头）
        if doc.is64Bit {
            return readPtr(roAddr &+ UInt64(16 + index64 * 8))
        } else {
            return readPtr(roAddr &+ UInt64(12 + index32 * 4))
        }
    }
    func className(at classAddr: Address) -> String? {
        guard let (ro, _) = classRO(at: classAddr) else { return nil }
        // name 是 ivarLayout 之后的指针字段
        let namePtr = roField(ro, index64: 1, index32: 1)
        return readCString(namePtr)
    }

    @discardableResult
    func parseClass(at classAddr: Address, depth: Int) -> Int? {
        guard depth <= 8, classAddr != 0,
              doc.segment(containing: classAddr) != nil else { return nil }
        if let existing = classesByAddress[classAddr] { return existing }
        guard let (ro, roFlags) = classRO(at: classAddr) else { return nil }
        let namePtr = roField(ro, index64: 1, index32: 1)
        guard let name = readCString(namePtr), !name.isEmpty else { return nil }
        if visitedClasses.contains(classAddr) { return classesByAddress[classAddr] }
        visitedClasses.insert(classAddr)

        var info = ObjCClassInfo(name: name)
        info.address = classAddr
        // 超类
        let superAddr = readPtr(classAddr &+ UInt64(ptrSize))
        if superAddr != 0 {
            if let superName = className(at: superAddr) {
                info.superclassName = superName
            }
            // 超类若在本二进制内也一并解析（深度受限）
            if depth < 4 && doc.segment(containing: superAddr) != nil {
                _ = parseClass(at: superAddr, depth: depth + 1)
            }
        }
        // 协议
        let protocolsPtr = roField(ro, index64: 3, index32: 3)
        info.protocols = parseProtocolList(at: protocolsPtr)
        // ivar / property
        info.ivars = parseIvars(at: roField(ro, index64: 4, index32: 4))
        info.properties = parseProperties(at: roField(ro, index64: 6, index32: 6))
        // 实例方法
        let isMeta = roFlags & 0x1 != 0 // RO_META
        info.methods = parseMethods(at: roField(ro, index64: 2, index32: 2),
                                    className: name, isClassMethod: isMeta)
        // 类方法：isa 指向元类
        let isaAddr = readPtr(classAddr)
        if !isMeta && isaAddr != 0 && isaAddr != classAddr
            && doc.segment(containing: isaAddr) != nil {
            if let (metaRO, _) = classRO(at: isaAddr) {
                let metaMethods = parseMethods(at: roField(metaRO, index64: 2, index32: 2),
                                               className: name, isClassMethod: true)
                info.methods.append(contentsOf: metaMethods)
            }
        }
        // 合并或新增
        if let idx = doc.objcClasses.firstIndex(where: { $0.name == name && $0.address == classAddr }) {
            classesByAddress[classAddr] = idx
            return idx
        }
        doc.objcClasses.append(info)
        let idx = doc.objcClasses.count - 1
        classesByAddress[classAddr] = idx
        HLDUtil.setLabel(doc, at: classAddr, name: "_OBJC_CLASS_$_" + name)
        return idx
    }

    func parseProtocolList(at addr: Address) -> [String] {
        guard addr != 0, doc.segment(containing: addr) != nil else { return [] }
        let count = doc.is64Bit
            ? HLDUtil.intClamp(doc.readUInt(at: addr, size: 8) ?? 0)
            : Int(readU32(addr))
        guard count > 0 && count <= 1024 else { return [] }
        var out: [String] = []
        for i in 0..<count {
            let protoAddr = readPtr(addr &+ UInt64(ptrSize + i * ptrSize))
            guard protoAddr != 0 else { continue }
            // protocol_t: isa, name, ...
            let namePtr = readPtr(protoAddr &+ UInt64(ptrSize))
            if let pname = readCString(namePtr) { out.append(pname) }
        }
        return out
    }

    func parseMethods(at addr: Address, className: String, isClassMethod: Bool) -> [ObjCMethodInfo] {
        guard addr != 0, doc.segment(containing: addr) != nil else { return [] }
        let entsizeAndFlags = readU32(addr)
        let count = Int(readU32(addr &+ 4))
        guard count > 0 && count <= 100_000 else { return [] }
        let isSmall = entsizeAndFlags & 0x8000_0000 != 0
        let entsize = Int(entsizeAndFlags & 0xFFFF)
        var out: [ObjCMethodInfo] = []
        if isSmall {
            // 相对方法列表：每项 3 个 i32 偏移，相对项起始地址
            let entrySize = entsize >= 12 ? entsize : 12
            for i in 0..<count {
                let entry = addr &+ UInt64(8 + i * entrySize)
                let nameOff = Int64(readI32(entry))
                let typesOff = Int64(readI32(entry &+ 4))
                let impOff = Int64(readI32(entry &+ 8))
                let selAddr = Address(bitPattern: Int64(bitPattern: entry) &+ nameOff)
                let typesAddr = Address(bitPattern: Int64(bitPattern: entry &+ 4) &+ typesOff)
                var imp = Address(bitPattern: Int64(bitPattern: entry) &+ impOff)
                imp = HLDUtil.cleanPointer(imp, doc: doc)
                guard let selector = readCString(selAddr) ?? readCString(HLDUtil.cleanPointer(selAddr, doc: doc))
                else { continue }
                let types = readCString(typesAddr) ?? ""
                out.append(ObjCMethodInfo(className: className, selector: selector,
                                          imp: imp, isClassMethod: isClassMethod,
                                          typeEncoding: types))
                labelIMP(imp, className: className, selector: selector, isClassMethod: isClassMethod)
            }
        } else {
            let entrySize = entsize >= ptrSize * 3 ? entsize : ptrSize * 3
            for i in 0..<count {
                let entry = addr &+ UInt64(8 + i * entrySize)
                let namePtr = readPtr(entry)
                let typesPtr = readPtr(entry &+ UInt64(ptrSize))
                let imp = readPtr(entry &+ UInt64(ptrSize * 2))
                guard let selector = readCString(namePtr) else { continue }
                let types = readCString(typesPtr) ?? ""
                out.append(ObjCMethodInfo(className: className, selector: selector,
                                          imp: imp, isClassMethod: isClassMethod,
                                          typeEncoding: types))
                labelIMP(imp, className: className, selector: selector, isClassMethod: isClassMethod)
            }
        }
        return out
    }

    func labelIMP(_ imp: Address, className: String, selector: String, isClassMethod: Bool) {
        guard imp != 0, doc.segment(containing: imp) != nil else { return }
        let display = (isClassMethod ? "+[" : "-[") + className + " " + selector + "]"
        if let existing = doc.label(at: imp), !existing.hasPrefix("sub_") {
            return
        }
        HLDUtil.setLabel(doc, at: imp, name: display, force: true)
        HLDUtil.addFunctionStart(doc, imp)
    }

    func parseIvars(at addr: Address) -> [(name: String, type: String, offset: Int)] {
        guard addr != 0, doc.segment(containing: addr) != nil else { return [] }
        let entsize = Int(readU32(addr) & 0xFFFF)
        let count = Int(readU32(addr &+ 4))
        guard count > 0 && count <= 100_000 else { return [] }
        // 64 位项：offset*, name*, type*, alignment u32, size u32 = 32
        // 32 位项：offset*, name*, type*, alignment u32, size u32 = 20
        let entrySize = entsize >= (doc.is64Bit ? 32 : 20) ? entsize : (doc.is64Bit ? 32 : 20)
        var out: [(name: String, type: String, offset: Int)] = []
        for i in 0..<count {
            let entry = addr &+ UInt64(8 + i * entrySize)
            let offsetPtr = readPtr(entry)
            let namePtr = readPtr(entry &+ UInt64(ptrSize))
            let typePtr = readPtr(entry &+ UInt64(ptrSize * 2))
            guard let iname = readCString(namePtr) else { continue }
            let itype = readCString(typePtr) ?? ""
            var offsetVal = 0
            if offsetPtr != 0 {
                offsetVal = Int(readI32(offsetPtr))
            }
            out.append((name: iname, type: itype, offset: offsetVal))
        }
        return out
    }

    func parseProperties(at addr: Address) -> [(name: String, attributes: String)] {
        guard addr != 0, doc.segment(containing: addr) != nil else { return [] }
        let entsize = Int(readU32(addr) & 0xFFFF)
        let count = Int(readU32(addr &+ 4))
        guard count > 0 && count <= 100_000 else { return [] }
        let entrySize = entsize >= ptrSize * 2 ? entsize : ptrSize * 2
        var out: [(name: String, attributes: String)] = []
        for i in 0..<count {
            let entry = addr &+ UInt64(8 + i * entrySize)
            let namePtr = readPtr(entry)
            let attrPtr = readPtr(entry &+ UInt64(ptrSize))
            guard let pname = readCString(namePtr) else { continue }
            out.append((name: pname, attributes: readCString(attrPtr) ?? ""))
        }
        return out
    }

    // MARK: 分类
    // category_t: name*, cls*, instanceMethods*, classMethods*, protocols*, instanceProperties*, ...

    func parseCategory(at catAddr: Address) {
        guard doc.segment(containing: catAddr) != nil else { return }
        let namePtr = readPtr(catAddr)
        let clsAddr = readPtr(catAddr &+ UInt64(ptrSize))
        let instMethods = readPtr(catAddr &+ UInt64(ptrSize * 2))
        let clsMethods = readPtr(catAddr &+ UInt64(ptrSize * 3))
        let protocolsPtr = readPtr(catAddr &+ UInt64(ptrSize * 4))
        let propsPtr = readPtr(catAddr &+ UInt64(ptrSize * 5))
        let catName = readCString(namePtr) ?? "Category"
        var targetName = "Unknown"
        if clsAddr != 0, let cn = className(at: clsAddr) { targetName = cn }
        var methods = parseMethods(at: instMethods, className: targetName, isClassMethod: false)
        methods.append(contentsOf: parseMethods(at: clsMethods, className: targetName,
                                                isClassMethod: true))
        let protocols = parseProtocolList(at: protocolsPtr)
        let properties = parseProperties(at: propsPtr)
        if let idx = doc.objcClasses.firstIndex(where: { $0.name == targetName }) {
            doc.objcClasses[idx].methods.append(contentsOf: methods)
            for p in protocols where !doc.objcClasses[idx].protocols.contains(p) {
                doc.objcClasses[idx].protocols.append(p)
            }
            doc.objcClasses[idx].properties.append(contentsOf: properties)
        } else {
            var info = ObjCClassInfo(name: targetName + "(" + catName + ")")
            info.address = catAddr
            info.methods = methods
            info.protocols = protocols
            info.properties = properties
            doc.objcClasses.append(info)
        }
    }

    // MARK: selrefs / classrefs / superrefs / cfstring

    func sanitize(_ s: String) -> String {
        var out = ""
        for ch in s {
            if ch.isLetter || ch.isNumber || ch == "_" {
                out.append(ch)
            } else if ch == ":" {
                out.append("_")
            }
        }
        return out.isEmpty ? "unnamed" : out
    }

    func parseSelrefs(section: SectionInfo) {
        let count = HLDUtil.intClamp(section.length) / ptrSize
        guard count > 0 && count <= 500_000 else { return }
        for i in 0..<count {
            let slot = section.start &+ UInt64(i * ptrSize)
            let selPtr = readPtr(slot)
            guard selPtr != 0, let selector = readCString(selPtr) else { continue }
            HLDUtil.setLabel(doc, at: slot, name: "selRef_" + sanitize(selector))
            HLDUtil.setInlineComment(doc, at: slot, text: "@selector(" + selector + ")")
        }
    }

    func parseClassRefs(section: SectionInfo, kind: String) {
        let count = HLDUtil.intClamp(section.length) / ptrSize
        guard count > 0 && count <= 500_000 else { return }
        for i in 0..<count {
            let slot = section.start &+ UInt64(i * ptrSize)
            let clsAddr = readPtr(slot)
            guard clsAddr != 0 else { continue }
            if let cname = className(at: clsAddr) {
                HLDUtil.setLabel(doc, at: slot, name: "_OBJC_CLASS_$_" + cname)
                HLDUtil.setInlineComment(doc, at: slot,
                                         text: kind + " " + cname)
            }
        }
    }

    func parseCFStrings(section: SectionInfo) {
        // CFString: isa*, flags, str*, length（64 位 32 字节，32 位 16 字节）
        let entrySize = ptrSize * 4
        let count = HLDUtil.intClamp(section.length) / entrySize
        guard count > 0 && count <= 500_000 else { return }
        for i in 0..<count {
            let entry = section.start &+ UInt64(i * entrySize)
            let strPtr = readPtr(entry &+ UInt64(ptrSize * 2))
            let length = doc.is64Bit
                ? HLDUtil.intClamp(doc.readUInt(at: entry &+ 24, size: 8) ?? 0)
                : Int(readU32(entry &+ 12))
            guard strPtr != 0, length > 0, length <= 8192 else { continue }
            let rawBytes = doc.bytes(at: strPtr, count: length)
            guard rawBytes.count == length else { continue }
            var text = String(bytes: rawBytes, encoding: .utf8)
                ?? String(bytes: rawBytes, encoding: .isoLatin1) ?? ""
            if text.count > 120 { text = String(text.prefix(120)) + "…" }
            let escaped = text.replacingOccurrences(of: "\n", with: "\\n")
                .replacingOccurrences(of: "\"", with: "\\\"")
            HLDUtil.setInlineComment(doc, at: entry, text: "CFString \"" + escaped + "\"")
            HLDUtil.setLabel(doc, at: entry, name: "cfstr_" + sanitize(String(text.prefix(32))))
        }
    }
}

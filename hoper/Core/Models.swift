import Foundation

// hoper 核心数据模型（对齐 HOPPER_CLONE_SPEC.md 第 3 节）
// 本文件是全工程的接口契约：所有模块只依赖这里定义的类型与签名。

public typealias Address = UInt64
public let BAD_ADDRESS: Address = UInt64.max

public func hexAddr(_ a: Address) -> String { String(format: "0x%llx", a) }
public func hexAddrPadded(_ a: Address, width: Int = 12) -> String {
    let s = String(a, radix: 16)
    return String(repeating: "0", count: max(0, width - s.count)) + s
}

public enum Architecture: String, Codable, CaseIterable {
    case unknown, i386, x86_64, arm, armThumb, aarch64, powerPC
    public var displayName: String {
        switch self {
        case .unknown: return "未知"
        case .i386: return "Intel 32-bit (i386)"
        case .x86_64: return "Intel 64-bit (x86_64)"
        case .arm: return "ARM"
        case .armThumb: return "ARM Thumb"
        case .aarch64: return "AArch64 (ARM64)"
        case .powerPC: return "PowerPC"
        }
    }
    public var is64Bit: Bool { self == .x86_64 || self == .aarch64 || self == .powerPC }
    public var fixedInstructionLength: Int? {
        switch self {
        case .aarch64, .arm, .powerPC: return 4
        case .armThumb: return 2
        default: return nil
        }
    }
}

public enum Endianness: String, Codable { case little, big }

public enum ByteType: UInt8, Codable {
    case undefined = 0, outside = 1, next = 2
    case int8 = 3, int16 = 4, int32 = 5, int64 = 6
    case ascii = 7, unicode = 8
    case align = 63, code = 65, procedure = 66, structure = 67
    public var displayName: String {
        switch self {
        case .undefined: return "未定义"
        case .outside: return "未映射"
        case .next: return "后续字节"
        case .int8: return "int8 (db)"
        case .int16: return "int16 (dw)"
        case .int32: return "int32 (dd)"
        case .int64: return "int64 (dq)"
        case .ascii: return "ASCII 字符串"
        case .unicode: return "Unicode 字符串"
        case .align: return "对齐填充"
        case .code: return "代码"
        case .procedure: return "过程代码"
        case .structure: return "结构体"
        }
    }
    public var objectLength: Int? {
        switch self {
        case .int8: return 1
        case .int16: return 2
        case .int32: return 4
        case .int64: return 8
        default: return nil
        }
    }
}

public struct ByteFlags {
    public static let thumb: UInt8 = 1 << 0
    public static let arrayElem: UInt8 = 1 << 1
    public static let patched: UInt8 = 1 << 2
    public static let hasXrefTo: UInt8 = 1 << 3
    public static let hasXrefFrom: UInt8 = 1 << 4
    public static let hasComment: UInt8 = 1 << 5
    public static let hasLabel: UInt8 = 1 << 6
    public static let hasBreakpoint: UInt8 = 1 << 7
}

public enum OperandFormatKind: UInt8, Codable, CaseIterable {
    case `default` = 0, hexadecimal = 1, decimal = 2, octal = 3, character = 4
    case stackVariable = 5, offset = 6, address = 7, float = 8, binary = 9
    case structured = 10, `enum` = 11, addressDiff = 12
    public var displayName: String {
        switch self {
        case .default: return "默认"
        case .hexadecimal: return "十六进制"
        case .decimal: return "十进制"
        case .octal: return "八进制"
        case .character: return "字符"
        case .stackVariable: return "栈变量"
        case .offset: return "偏移"
        case .address: return "地址"
        case .float: return "浮点"
        case .binary: return "二进制"
        case .structured: return "结构体"
        case .enum: return "枚举"
        case .addressDiff: return "地址差"
        }
    }
}

public struct OperandFormatSpec: Codable, Equatable {
    public var kind: OperandFormatKind = .default
    public var negate: Bool = false
    public var leadingZeroes: Bool = false
    public var signed: Bool = false
    public var relativeTo: Address? = nil
    public var typeName: String? = nil
    public init(kind: OperandFormatKind = .default) { self.kind = kind }
}

public struct SectionInfo: Identifiable, Equatable {
    public var id: String { segmentName + "/" + name + "@" + String(start) }
    public var name: String
    public var segmentName: String
    public var start: Address
    public var length: UInt64
    public var fileOffset: UInt64
    public var flags: UInt64
    public init(name: String, segmentName: String, start: Address, length: UInt64, fileOffset: UInt64, flags: UInt64 = 0) {
        self.name = name; self.segmentName = segmentName; self.start = start
        self.length = length; self.fileOffset = fileOffset; self.flags = flags
    }
    public var end: Address { start &+ length }
}

public struct XRef: Equatable, Hashable {
    public var from: Address
    public var to: Address
    public var kind: String // call / jump / condJump / data / objc / manual / string
    public var manual: Bool
    public init(from: Address, to: Address, kind: String, manual: Bool = false) {
        self.from = from; self.to = to; self.kind = kind; self.manual = manual
    }
}

public struct BasicBlock: Identifiable, Equatable {
    public var id: Address { start }
    public var start: Address
    public var end: Address // exclusive
    public var successors: [Address]
    public var predecessors: [Address]
    public init(start: Address, end: Address, successors: [Address] = [], predecessors: [Address] = []) {
        self.start = start; self.end = end; self.successors = successors; self.predecessors = predecessors
    }
}

public struct LocalVariable: Identifiable, Equatable {
    public var id: String { name + "@" + String(displacement) }
    public var name: String
    public var displacement: Int
    public var typeName: String = "int64_t"
    public init(name: String, displacement: Int, typeName: String = "int64_t") {
        self.name = name; self.displacement = displacement; self.typeName = typeName
    }
}

public struct Procedure: Identifiable, Equatable {
    public var id: Address { entry }
    public var entry: Address
    public var end: Address // exclusive, 0 = unknown
    public var name: String
    public var blocks: [BasicBlock] = []
    public var locals: [LocalVariable] = []
    public var signature: String? = nil
    public var stackSize: Int = 0
    public var tags: [String] = []
    public var registerOverrides: [String: String] = [:]
    public var localLabels: [Address: String] = [:]
    public init(entry: Address, end: Address = 0, name: String) {
        self.entry = entry; self.end = end; self.name = name
    }
}

public struct ArrayMeta: Equatable {
    public var elementType: ByteType
    public var elementSize: Int
    public var count: Int
    public init(elementType: ByteType, elementSize: Int, count: Int) {
        self.elementType = elementType; self.elementSize = elementSize; self.count = count
    }
}

public struct SymbolInfo: Identifiable, Equatable {
    public var id: String { name + "@" + String(address) }
    public var name: String
    public var demangled: String?
    public var address: Address
    public var kind: String // function / object / import / export / stub / objcMethod
    public var library: String?
    public init(name: String, demangled: String? = nil, address: Address, kind: String, library: String? = nil) {
        self.name = name; self.demangled = demangled; self.address = address; self.kind = kind; self.library = library
    }
    public var displayName: String { demangled ?? name }
}

public struct ObjCMethodInfo: Identifiable, Equatable {
    public var id: String { className + selector + String(imp) }
    public var className: String
    public var selector: String
    public var imp: Address
    public var isClassMethod: Bool
    public var typeEncoding: String = ""
    public init(className: String, selector: String, imp: Address, isClassMethod: Bool, typeEncoding: String = "") {
        self.className = className; self.selector = selector; self.imp = imp
        self.isClassMethod = isClassMethod; self.typeEncoding = typeEncoding
    }
    public var displayName: String { (isClassMethod ? "+[" : "-[") + className + " " + selector + "]" }
}

public struct ObjCClassInfo: Identifiable, Equatable {
    public var id: String { name }
    public var name: String
    public var superclassName: String = ""
    public var protocols: [String] = []
    public var ivars: [(name: String, type: String, offset: Int)] = []
    public var properties: [(name: String, attributes: String)] = []
    public var methods: [ObjCMethodInfo] = []
    public var address: Address = 0
    public init(name: String) { self.name = name }
    public static func == (l: ObjCClassInfo, r: ObjCClassInfo) -> Bool { l.name == r.name && l.address == r.address }
}

public enum BranchKind: String, Codable {
    case none, conditional, unconditional, call, ret, indirect, trap
}

public struct DecodedInstruction: Identifiable, Equatable {
    public var id: Address { address }
    public var address: Address
    public var length: Int
    public var mnemonic: String
    public var operandsText: String
    public var branchKind: BranchKind
    public var branchTarget: Address?
    public var memRefs: [Address]
    public var readsRegs: [String]
    public var writesRegs: [String]
    public var rawBytes: [UInt8]
    public init(address: Address, length: Int, mnemonic: String, operandsText: String,
                branchKind: BranchKind = .none, branchTarget: Address? = nil,
                memRefs: [Address] = [], readsRegs: [String] = [], writesRegs: [String] = [],
                rawBytes: [UInt8] = []) {
        self.address = address; self.length = length; self.mnemonic = mnemonic
        self.operandsText = operandsText; self.branchKind = branchKind
        self.branchTarget = branchTarget; self.memRefs = memRefs
        self.readsRegs = readsRegs; self.writesRegs = writesRegs; self.rawBytes = rawBytes
    }
    public var text: String { operandsText.isEmpty ? mnemonic : mnemonic + " " + operandsText }
    public var nextAddress: Address { address &+ Address(length) }
    public var fallsThrough: Bool { branchKind != .unconditional && branchKind != .ret && branchKind != .indirect && branchKind != .trap }
}

public struct TypeField: Identifiable, Equatable {
    public var id: String { name + "@" + String(offset) }
    public var name: String
    public var typeName: String
    public var offset: Int
    public var size: Int
    public init(name: String, typeName: String, offset: Int, size: Int) {
        self.name = name; self.typeName = typeName; self.offset = offset; self.size = size
    }
}

public struct TypeDef: Identifiable, Equatable {
    public var id: String { name }
    public var name: String
    public var kind: String // struct / union / enum / typedef
    public var fields: [TypeField] = []
    public var enumCases: [(name: String, value: Int64)] = []
    public var underlying: String = ""
    public var size: Int = 0
    public init(name: String, kind: String) { self.name = name; self.kind = kind }
    public static func == (l: TypeDef, r: TypeDef) -> Bool { l.name == r.name && l.kind == r.kind && l.fields == r.fields }
}

public struct PseudoLine: Identifiable, Equatable {
    public var id: Int
    public var address: Address?
    public var text: String
    public var indent: Int
    public init(id: Int, address: Address?, text: String, indent: Int) {
        self.id = id; self.address = address; self.text = text; self.indent = indent
    }
}

public struct LoadOptions {
    public var archPreference: Architecture? = nil
    public var sliceIndex: Int? = nil
    public var memberIndex: Int? = nil
    public var rawBase: UInt64 = 0x100000000
    public var rawEntry: UInt64 = 0
    public var rawOffset: UInt64 = 0
    public var rawLength: UInt64 = 0
    public var rawContainsCode: Bool = true
    public var forceLoader: String? = nil // Mach-O / ELF / PE / FAT / AR / RAW / DYLD
    public init() {}
}

public struct FatSlice: Identifiable, Equatable {
    public var id: Int { index }
    public var index: Int
    public var arch: Architecture
    public var cpuType: Int32
    public var offset: UInt64
    public var size: UInt64
    public var align: UInt32
    public init(index: Int, arch: Architecture, cpuType: Int32, offset: UInt64, size: UInt64, align: UInt32) {
        self.index = index; self.arch = arch; self.cpuType = cpuType
        self.offset = offset; self.size = size; self.align = align
    }
}

public struct ARMember: Identifiable, Equatable {
    public var id: Int { index }
    public var index: Int
    public var name: String
    public var offset: UInt64 // data offset in file
    public var size: UInt64
    public init(index: Int, name: String, offset: UInt64, size: UInt64) {
        self.index = index; self.name = name; self.offset = offset; self.size = size
    }
}

public struct AnalysisOptions {
    public var parseObjectiveC: Bool = true
    public var parseSwift: Bool = true
    public var parseExceptions: Bool = true
    public var onlyProcedures: Bool = false
    public var branchAlwaysStopsProcedures: Bool = false
    public init() {}
}

public struct DecompilerOptions {
    public var removeDeadCode: Bool = true
    public var showAddresses: Bool = false
    public var hideARCCalls: Bool = true
    public var showCasts: Bool = false
    public init() {}
}

public enum HoperError: Error, LocalizedError {
    case message(String)
    public var errorDescription: String? {
        switch self { case .message(let m): return m }
    }
}

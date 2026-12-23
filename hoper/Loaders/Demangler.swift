import Foundation

// 符号还原：Swift（$s/_$s/_T0 常见模式子集）与 Itanium C++（_Z）。
// 纯 Swift 实现，不调用外部进程。ObjC 方法名等非 mangled 名返回 nil。

public enum Demangler {
    public static func demangle(_ name: String) -> String? {
        if name.isEmpty { return nil }
        if name.hasPrefix("-[") || name.hasPrefix("+[") { return nil }
        var s = name
        // Mach-O 符号多一个前导下划线
        if s.hasPrefix("_$s") || s.hasPrefix("_$S") {
            s = String(s.dropFirst())
        } else if s.hasPrefix("__Z") {
            s = String(s.dropFirst())
        } else if s.hasPrefix("_T") && !s.hasPrefix("_T0") && s.count > 2 {
            // 旧式 Swift _T...（非 _T0）也尝试
        }
        if s.hasPrefix("$s") || s.hasPrefix("$S") {
            return demangleSwift(Array(s.utf8), shorthand: s.hasPrefix("$S"))
        }
        if s.hasPrefix("_T0") {
            return demangleSwiftOld(Array(s.utf8))
        }
        if s.hasPrefix("_Z") {
            return demangleItanium(Array(s.utf8))
        }
        if s.hasPrefix("_T") {
            return demangleSwiftOld(Array(s.utf8))
        }
        return nil
    }

    // MARK: - Swift

    static let swiftStandardTypes: [UInt8: String] = [
        0x53: "String",   // SS
        0x69: "Int",      // Si
        0x75: "UInt",     // Su
        0x62: "Bool",     // Sb
        0x66: "Float",    // Sf
        0x64: "Double",   // Sd
        0x61: "Array",    // Sa
        0x44: "Dictionary", // SD
        0x68: "Set",      // Sh
        0x51: "Equatable", // SQ
        0x48: "Hashable", // SH
        0x76: "Void",     // Sv（近似）
    ]

    /// 解析长度前缀标识符，返回 (标识符, 下一位置)
    static func swiftIdentifier(_ b: [UInt8], at pos: Int) -> (String, Int)? {
        var p = pos
        var len = 0
        var digits = 0
        while p < b.count && b[p] >= 0x30 && b[p] <= 0x39 {
            len = len * 10 + Int(b[p] - 0x30)
            if len > 4096 { return nil }
            p += 1; digits += 1
        }
        guard digits > 0 && len > 0 && p + len <= b.count else { return nil }
        let name = String(bytes: Array(b[p..<(p + len)]), encoding: .utf8) ?? ""
        if name.isEmpty { return nil }
        return (name, p + len)
    }

    static func demangleSwift(_ b: [UInt8], shorthand: Bool) -> String? {
        // b 以 "$s" 或 "$S" 开头
        var pos = 2
        var components: [String] = []
        // 收集标识符链：模块 / 类型 / 成员 / 参数标签
        while pos < b.count {
            let c = b[pos]
            if c >= 0x30 && c <= 0x39 {
                guard let (ident, next) = swiftIdentifier(b, at: pos) else { break }
                components.append(ident)
                pos = next
            } else if c == 0x73 && components.isEmpty { // 's' = Swift 模块
                components.append("Swift")
                pos += 1
            } else if c == 0x53 && components.count < 2 && pos + 1 < b.count, // 'S' 标准替换（仅上下文位置）
                      let std = swiftStandardTypes[b[pos + 1]] {
                components.append(std)
                pos += 2
            } else if c == 0x41 && components.count < 2 && pos + 1 < b.count { // 'A' 回引替换
                let idxByte = b[pos + 1]
                let idx: Int
                if idxByte >= 0x61 && idxByte <= 0x7A { idx = Int(idxByte - 0x61) }
                else if idxByte >= 0x41 && idxByte <= 0x5A { idx = Int(idxByte - 0x41) + 26 }
                else { break }
                if idx < components.count {
                    components.append(components[idx])
                    pos += 2
                } else { break }
            } else if c == 0x4F || c == 0x43 || c == 0x56 || c == 0x50 {
                // 类型上下文标记 O/C/V/P 出现在标识符后，跳过继续收集
                // 仅当后面还跟标识符时才跳过，避免吞掉实体后缀
                if pos + 1 < b.count && b[pos + 1] >= 0x30 && b[pos + 1] <= 0x39 {
                    pos += 1
                } else { break }
            } else {
                break
            }
            if components.count > 32 { break }
        }
        guard !components.isEmpty else { return nil }
        let suffix = pos < b.count ? String(bytes: Array(b[pos...]), encoding: .utf8) ?? "" : ""
        return formatSwift(components: components, suffix: suffix)
    }

    static func demangleSwiftOld(_ b: [UInt8]) -> String? {
        // _T0 / _T 旧式：跳过前缀后收集标识符链
        var pos = b.count >= 3 && b[2] == 0x30 ? 3 : 2
        var components: [String] = []
        while pos < b.count {
            let c = b[pos]
            if c >= 0x30 && c <= 0x39 {
                guard let (ident, next) = swiftIdentifier(b, at: pos) else { break }
                components.append(ident)
                pos = next
            } else if c == 0x73 && components.isEmpty {
                components.append("Swift"); pos += 1
            } else {
                break
            }
            if components.count > 32 { break }
        }
        guard components.count >= 2 else { return nil }
        let suffix = pos < b.count ? String(bytes: Array(b[pos...]), encoding: .utf8) ?? "" : ""
        return formatSwift(components: components, suffix: suffix)
    }

    static func formatSwift(components: [String], suffix: String) -> String? {
        var parts = components
        var tail = ""
        if suffix.contains("fC") {
            tail = ".init"
            if parts.last == "init" { parts.removeLast() }
        } else if suffix.contains("fD") || suffix.contains("fd") {
            tail = ".deinit"
        } else if suffix.hasPrefix("vg") || suffix.contains("vg") && suffix.count <= 4 {
            tail = " { get }"
        } else if suffix.hasPrefix("vs") {
            tail = " { set }"
        } else if suffix.hasPrefix("vp") || suffix.hasPrefix("vP") {
            tail = ""
        } else if suffix.contains("Ma") {
            tail = " (metadata)"
        } else if suffix.contains("F") || suffix.contains("f") {
            tail = "()"
        }
        // 去掉尾部重复的 AC/yc 等构造器残留标识
        let joined = parts.joined(separator: ".")
        if joined.isEmpty { return nil }
        return joined + tail
    }

    // MARK: - Itanium C++

    static func demangleItanium(_ b: [UInt8]) -> String? {
        var parser = ItaniumParser(b: b)
        return parser.parse()
    }
}

/// Itanium C++ ABI mangling 子集解析器：嵌套名、模板、基本类型、
/// 指针/引用/const、运算符、构造/析构、替换、std 缩写。
struct ItaniumParser {
    let b: [UInt8]
    var pos: Int = 2 // 跳过 _Z
    var substitutions: [String] = []

    mutating func parse() -> String? {
        guard b.count > 2 else { return nil }
        // 特殊名：TV vtable, TT VTT, TS typeinfo name, TI typeinfo, Th/Tc thunk
        if peek() == 0x54 { // 'T'
            pos += 1
            guard pos < b.count else { return nil }
            let kind = b[pos]; pos += 1
            let inner = parseName() ?? parseType() ?? ""
            switch kind {
            case 0x56: return "vtable for " + inner
            case 0x54: return "VTT for " + inner
            case 0x49: return "typeinfo for " + inner
            case 0x53: return "typeinfo name for " + inner
            case 0x68, 0x63: return "thunk for " + inner
            default: return inner.isEmpty ? nil : inner
            }
        }
        guard let name = parseName() else { return nil }
        if pos >= b.count { return name }
        // 函数参数类型列表；模板函数可能先有返回类型，这里做启发：
        // 若剩余恰好解析出多个类型且第一个不是 void 占位，全部当参数展示。
        var params: [String] = []
        var guardCount = 0
        while pos < b.count && guardCount < 128 {
            guardCount += 1
            if peek() == 0x76 && params.isEmpty && pos == b.count - 1 { // 单个 v = 无参
                pos += 1
                break
            }
            guard let t = parseType() else { break }
            params.append(t)
        }
        if params.isEmpty { return name }
        return name + "(" + params.joined(separator: ", ") + ")"
    }

    func peek() -> UInt8 { pos < b.count ? b[pos] : 0 }

    mutating func parseSourceName() -> String? {
        var len = 0
        var digits = 0
        var p = pos
        while p < b.count && b[p] >= 0x30 && b[p] <= 0x39 {
            len = len * 10 + Int(b[p] - 0x30)
            if len > 4096 { return nil }
            p += 1; digits += 1
        }
        guard digits > 0 && len > 0 && p + len <= b.count else { return nil }
        let name = String(bytes: Array(b[p..<(p + len)]), encoding: .utf8) ?? ""
        pos = p + len
        return name.isEmpty ? nil : name
    }

    static let operators: [String: String] = [
        "nw": "operator new", "na": "operator new[]",
        "dl": "operator delete", "da": "operator delete[]",
        "ps": "operator+", "ng": "operator-", "ad": "operator&", "de": "operator*",
        "co": "operator~", "pl": "operator+", "mi": "operator-",
        "ml": "operator*", "dv": "operator/", "rm": "operator%",
        "an": "operator&", "or": "operator|", "eo": "operator^",
        "aS": "operator=", "pL": "operator+=", "mI": "operator-=",
        "mL": "operator*=", "dV": "operator/=", "rM": "operator%=",
        "aN": "operator&=", "oR": "operator|=", "eO": "operator^=",
        "ls": "operator<<", "rs": "operator>>", "lS": "operator<<=", "rS": "operator>>=",
        "eq": "operator==", "ne": "operator!=", "lt": "operator<", "gt": "operator>",
        "le": "operator<=", "ge": "operator>=", "nt": "operator!",
        "aa": "operator&&", "oo": "operator||", "pp": "operator++", "mm": "operator--",
        "cm": "operator,", "pm": "operator->*", "pt": "operator->",
        "cl": "operator()", "ix": "operator[]", "qu": "operator?",
        "ss": "operator<=>",
    ]

    /// 解析名字（嵌套/非嵌套/模板/运算符/构造析构），返回可读名。
    mutating func parseName() -> String? {
        guard pos < b.count else { return nil }
        let c = peek()
        if c == 0x4E { // 'N' 嵌套名
            pos += 1
            var isConst = false
            if peek() == 0x4B { isConst = true; pos += 1 } // K const 成员
            if peek() == 0x56 { pos += 1 } // V volatile
            if peek() == 0x72 { pos += 1 } // r restrict
            var parts: [String] = []
            var guardCount = 0
            while pos < b.count && peek() != 0x45 && guardCount < 64 { // 直到 'E'
                guardCount += 1
                if let part = parseNameComponent(context: parts.last) {
                    parts.append(part)
                    substitutions.append(parts.joined(separator: "::"))
                } else {
                    break
                }
            }
            if peek() == 0x45 { pos += 1 }
            guard !parts.isEmpty else { return nil }
            var result = parts.joined(separator: "::")
            if isConst { result += " const" }
            return result
        }
        if c == 0x5A { // 'Z' 局部名 Z <encoding> E <name>
            pos += 1
            _ = parseName()
            // 跳过参数类型直到 E（粗略）
            var depth = 0
            while pos < b.count {
                if peek() == 0x49 { depth += 1 }
                if peek() == 0x45 && depth == 0 { break }
                if peek() == 0x45 { depth -= 1 }
                pos += 1
            }
            if peek() == 0x45 { pos += 1 }
            return parseName()
        }
        if c == 0x53 { // 'S' 替换 / std 缩写
            return parseSubstitution()
        }
        return parseNameComponent(context: nil)
    }

    mutating func parseNameComponent(context: String?) -> String? {
        guard pos < b.count else { return nil }
        let c = peek()
        if c >= 0x30 && c <= 0x39 {
            guard var name = parseSourceName() else { return nil }
            if peek() == 0x49 { // 模板参数 I...E
                if let args = parseTemplateArgs() {
                    name += "<" + args + ">"
                }
            }
            return name
        }
        if c == 0x53 { // 替换作为组件
            if var sub = parseSubstitution() {
                if peek() == 0x49, let args = parseTemplateArgs() {
                    sub += "<" + args + ">"
                }
                return sub
            }
            return nil
        }
        if c == 0x43 || c == 0x44 { // C1/C2 构造, D1/D2 析构
            let isCtor = c == 0x43
            pos += 1
            if pos < b.count { pos += 1 } // 变体数字
            let base = context ?? "?"
            // 取上下文最后一段类名（去掉模板参数）
            var cls = base
            if let lt = cls.firstIndex(of: "<") { cls = String(cls[..<lt]) }
            if let scope = cls.range(of: "::", options: .backwards) {
                cls = String(cls[scope.upperBound...])
            }
            return isCtor ? cls : "~" + cls
        }
        if c == 0x63 && pos + 1 < b.count && b[pos + 1] == 0x76 { // cv 转换运算符
            pos += 2
            let t = parseType() ?? "?"
            return "operator " + t
        }
        // 运算符（两字母）
        if pos + 1 < b.count {
            let two = String(bytes: [b[pos], b[pos + 1]], encoding: .ascii) ?? ""
            if let op = ItaniumParser.operators[two] {
                pos += 2
                var result = op
                if peek() == 0x49, let args = parseTemplateArgs() {
                    result += "<" + args + ">"
                }
                return result
            }
        }
        return nil
    }

    mutating func parseTemplateArgs() -> String? {
        guard peek() == 0x49 else { return nil } // 'I'
        pos += 1
        var args: [String] = []
        var guardCount = 0
        while pos < b.count && peek() != 0x45 && guardCount < 64 {
            guardCount += 1
            if peek() == 0x4C { // 'L' 字面量 L <type> <value> E
                pos += 1
                _ = parseType()
                var value = ""
                var neg = false
                if peek() == 0x6E { neg = true; pos += 1 } // 'n' 负号
                while pos < b.count && peek() != 0x45 {
                    value.append(Character(UnicodeScalar(b[pos])))
                    pos += 1
                }
                if peek() == 0x45 { pos += 1 }
                args.append((neg ? "-" : "") + value)
            } else if peek() == 0x58 { // 'X' 表达式，粗略跳到配平 E
                pos += 1
                var depth = 1
                while pos < b.count && depth > 0 {
                    if peek() == 0x49 { depth += 1 }
                    if peek() == 0x45 { depth -= 1 }
                    pos += 1
                }
                args.append("…")
            } else if let t = parseType() {
                args.append(t)
            } else {
                break
            }
        }
        if peek() == 0x45 { pos += 1 }
        return args.joined(separator: ", ")
    }

    mutating func parseSubstitution() -> String? {
        guard peek() == 0x53 else { return nil } // 'S'
        pos += 1
        guard pos < b.count else { return nil }
        let c = peek()
        // std 缩写
        switch c {
        case 0x74: pos += 1; return "std" // St
        case 0x61: pos += 1; return "std::allocator" // Sa
        case 0x62: pos += 1; return "std::basic_string" // Sb
        case 0x73: pos += 1; return "std::string" // Ss
        case 0x69: pos += 1; return "std::istream" // Si
        case 0x6F: pos += 1; return "std::ostream" // So
        case 0x64: pos += 1; return "std::iostream" // Sd
        case 0x5F: // S_ 第一个替换
            pos += 1
            return substitutions.first
        default:
            // S <base36> _ 形式
            var idx = 0
            var digits = 0
            while pos < b.count {
                let ch = b[pos]
                if ch >= 0x30 && ch <= 0x39 {
                    idx = idx * 36 + Int(ch - 0x30); digits += 1; pos += 1
                } else if ch >= 0x41 && ch <= 0x5A {
                    idx = idx * 36 + Int(ch - 0x41) + 10; digits += 1; pos += 1
                } else { break }
            }
            if peek() == 0x5F { pos += 1 }
            let realIdx = idx + 1
            if digits > 0 && realIdx < substitutions.count {
                return substitutions[realIdx]
            }
            return substitutions.last
        }
    }

    static let builtinTypes: [UInt8: String] = [
        0x76: "void", 0x77: "wchar_t", 0x62: "bool", 0x63: "char",
        0x61: "signed char", 0x68: "unsigned char",
        0x73: "short", 0x74: "unsigned short",
        0x69: "int", 0x6A: "unsigned int",
        0x6C: "long", 0x6D: "unsigned long",
        0x78: "long long", 0x79: "unsigned long long",
        0x6E: "__int128", 0x6F: "unsigned __int128",
        0x66: "float", 0x64: "double", 0x65: "long double",
        0x67: "__float128", 0x7A: "...",
        0x44: "decimal64", // Dd 等近似，见下
    ]

    mutating func parseType() -> String? {
        guard pos < b.count else { return nil }
        let c = peek()
        switch c {
        case 0x50: // P 指针
            pos += 1
            guard let inner = parseType() else { return nil }
            let result = inner + "*"
            substitutions.append(result)
            return result
        case 0x52: // R 引用
            pos += 1
            guard let inner = parseType() else { return nil }
            let result = inner + "&"
            substitutions.append(result)
            return result
        case 0x4F: // O 右值引用
            pos += 1
            guard let inner = parseType() else { return nil }
            let result = inner + "&&"
            substitutions.append(result)
            return result
        case 0x4B: // K const
            pos += 1
            guard let inner = parseType() else { return nil }
            return inner + " const"
        case 0x56: // V volatile
            pos += 1
            guard let inner = parseType() else { return nil }
            return inner + " volatile"
        case 0x72: // r restrict
            pos += 1
            guard let inner = parseType() else { return nil }
            return inner + " restrict"
        case 0x41: // A 数组 A <size> _ <elem> 或 A _ <elem>
            pos += 1
            var size = ""
            while pos < b.count && peek() >= 0x30 && peek() <= 0x39 {
                size.append(Character(UnicodeScalar(peek())))
                pos += 1
            }
            if peek() == 0x5F { pos += 1 }
            guard let elem = parseType() else { return nil }
            return elem + "[" + size + "]"
        case 0x46: // F 函数类型 F [Y] <ret> <params> E
            pos += 1
            if peek() == 0x59 { pos += 1 }
            let ret = parseType() ?? "void"
            var params: [String] = []
            var guardCount = 0
            while pos < b.count && peek() != 0x45 && guardCount < 64 {
                guardCount += 1
                guard let p = parseType() else { break }
                params.append(p)
            }
            if peek() == 0x45 { pos += 1 }
            return ret + " (" + params.joined(separator: ", ") + ")"
        case 0x4D: // M 成员指针
            pos += 1
            let cls = parseType() ?? "?"
            let member = parseType() ?? "?"
            return member + " " + cls + "::*"
        case 0x54: // T 模板参数 T_ / T0_ ...
            pos += 1
            var idx = ""
            while pos < b.count && peek() != 0x5F {
                idx.append(Character(UnicodeScalar(peek())))
                pos += 1
            }
            if peek() == 0x5F { pos += 1 }
            return idx.isEmpty ? "T" : "T" + idx
        case 0x75: // u 厂商扩展类型
            pos += 1
            return parseSourceName()
        case 0x44: // D 开头的扩展类型（Dd/De/Df/Dh/Di/Dn/Ds/Du 等）
            pos += 1
            guard pos < b.count else { return nil }
            let d = peek(); pos += 1
            switch d {
            case 0x64: return "decimal64"
            case 0x65: return "decimal128"
            case 0x66: return "decimal32"
            case 0x68: return "half"
            case 0x69: return "char32_t"
            case 0x73: return "char16_t"
            case 0x75: return "char8_t"
            case 0x6E: return "std::nullptr_t"
            default: return "auto"
            }
        default:
            if let builtin = ItaniumParser.builtinTypes[c] {
                pos += 1
                return builtin
            }
            // 类类型：名字
            if let name = parseName() {
                substitutions.append(name)
                return name
            }
            return nil
        }
    }
}

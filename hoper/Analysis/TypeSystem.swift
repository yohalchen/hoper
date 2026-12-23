import Foundation

// C 头文件解析（合理子集）：struct / union / enum / typedef / 函数指针字段，
// 按 64 位 LP64 对齐规则计算字段 offset 与总 size。

public enum CHeaderParser {
    public static func parse(_ text: String) -> [TypeDef] {
        var parser = TSParser(text: text)
        return parser.parseAll()
    }
}

// 基础类型 (size, align)，LP64
private let tsPrimitive: [String: (Int, Int)] = [
    "void": (0, 1), "bool": (1, 1), "_Bool": (1, 1), "BOOL": (1, 1),
    "char": (1, 1), "signed char": (1, 1), "unsigned char": (1, 1),
    "int8_t": (1, 1), "uint8_t": (1, 1), "u_int8_t": (1, 1),
    "short": (2, 2), "unsigned short": (2, 2), "signed short": (2, 2),
    "int16_t": (2, 2), "uint16_t": (2, 2), "u_int16_t": (2, 2),
    "int": (4, 4), "unsigned int": (4, 4), "unsigned": (4, 4), "signed int": (4, 4),
    "int32_t": (4, 4), "uint32_t": (4, 4), "u_int32_t": (4, 4),
    "float": (4, 4), "pid_t": (4, 4), "uid_t": (4, 4), "gid_t": (4, 4),
    "long": (8, 8), "unsigned long": (8, 8), "signed long": (8, 8),
    "long long": (8, 8), "unsigned long long": (8, 8),
    "int64_t": (8, 8), "uint64_t": (8, 8), "u_int64_t": (8, 8),
    "double": (8, 8), "size_t": (8, 8), "ssize_t": (8, 8), "ptrdiff_t": (8, 8),
    "intptr_t": (8, 8), "uintptr_t": (8, 8), "off_t": (8, 8), "time_t": (8, 8),
    "NSInteger": (8, 8), "NSUInteger": (8, 8), "CGFloat": (8, 8),
    "id": (8, 8), "SEL": (8, 8), "Class": (8, 8), "IMP": (8, 8),
    "intmax_t": (8, 8), "uintmax_t": (8, 8),
]

private func tsAlignUp(_ v: Int, _ a: Int) -> Int {
    a <= 1 ? v : ((v + a - 1) / a) * a
}

private struct TSParser {
    var tokens: [String]
    var pos = 0
    var defs: [TypeDef] = []
    var byName: [String: TypeDef] = [:]
    var anonCounter = 0

    init(text: String) {
        tokens = TSParser.tokenize(TSParser.strip(text))
    }

    // 去注释、预处理行、属性宏
    static func strip(_ text: String) -> String {
        var out = ""
        var i = text.startIndex
        let end = text.endIndex
        var lineStart = true
        while i < end {
            let c = text[i]
            let next = text.index(after: i)
            if lineStart, c == "#" { // 预处理整行跳过（保留换行）
                while i < end, text[i] != "\n" { i = text.index(after: i) }
                continue
            }
            if c == "/", next < end, text[next] == "/" {
                while i < end, text[i] != "\n" { i = text.index(after: i) }
                continue
            }
            if c == "/", next < end, text[next] == "*" {
                i = text.index(after: next)
                while i < end {
                    let n2 = text.index(after: i)
                    if text[i] == "*", n2 < end, text[n2] == "/" { i = text.index(after: n2); break }
                    i = n2
                }
                out.append(" ")
                continue
            }
            if c == "\"" || c == "'" { // 字符串/字符字面量整体保留为占位
                let quote = c
                i = next
                while i < end, text[i] != quote {
                    if text[i] == "\\", text.index(after: i) < end { i = text.index(after: i) }
                    i = text.index(after: i)
                }
                if i < end { i = text.index(after: i) }
                out.append(" 0 ")
                lineStart = false
                continue
            }
            out.append(c)
            lineStart = (c == "\n")
            i = next
        }
        return out
    }

    static func tokenize(_ s: String) -> [String] {
        var toks: [String] = []
        var cur = ""
        func flush() { if !cur.isEmpty { toks.append(cur); cur = "" } }
        var prev: Character = " "
        for c in s {
            if c.isWhitespace { flush() }
            else if c.isLetter || c == "_" || (c.isNumber && !cur.isEmpty) {
                cur.append(c)
            } else if c.isNumber || (c == "-" && cur.isEmpty && prev != "-") {
                // 数字（含负号、0x 前缀由字母续接）
                if cur.isEmpty, c == "-" { cur.append(c) }
                else if cur == "-" || cur.allSatisfy({ $0.isNumber || $0 == "x" || $0 == "X" || ($0.hexDigitValue != nil) }) {
                    cur.append(c)
                } else { flush(); cur.append(c) }
            } else {
                flush()
                toks.append(String(c))
            }
            if !c.isWhitespace { prev = c }
        }
        flush()
        // 剥离 __attribute__((...)) 与 __declspec(...)
        var filtered: [String] = []
        var i = 0
        while i < toks.count {
            if toks[i] == "__attribute__" || toks[i] == "__declspec" {
                i += 1
                if i < toks.count, toks[i] == "(" {
                    var depth = 0
                    while i < toks.count {
                        if toks[i] == "(" { depth += 1 }
                        else if toks[i] == ")" { depth -= 1; if depth == 0 { i += 1; break } }
                        i += 1
                    }
                }
                continue
            }
            filtered.append(toks[i])
            i += 1
        }
        return filtered
    }

    var peek: String? { pos < tokens.count ? tokens[pos] : nil }
    func peekAt(_ k: Int) -> String? { pos + k < tokens.count ? tokens[pos + k] : nil }
    @discardableResult mutating func next() -> String? {
        defer { pos += 1 }
        return peek
    }
    mutating func expect(_ t: String) -> Bool {
        if peek == t { pos += 1; return true }
        return false
    }
    static func isIdent(_ t: String?) -> Bool {
        guard let t, let f = t.first else { return false }
        return f.isLetter || f == "_"
    }
    static func intValue(_ t: String?) -> Int64? {
        guard var t else { return nil }
        while let l = t.last, "uUlL".contains(l) { t.removeLast() }
        if t.hasPrefix("0x") || t.hasPrefix("0X") { return Int64(t.dropFirst(2), radix: 16) }
        if t.hasPrefix("-0x") || t.hasPrefix("-0X") {
            return Int64(t.dropFirst(3), radix: 16).map { -$0 }
        }
        return Int64(t)
    }

    mutating func register(_ def: TypeDef) {
        if let idx = defs.firstIndex(where: { $0.name == def.name }) {
            defs[idx] = def
        } else {
            defs.append(def)
        }
        byName[def.name] = def
    }

    // 类型名 → (size, align)；指针在调用处处理
    func sizeAlign(of typeName: String) -> (Int, Int) {
        var t = typeName.trimmingCharacters(in: .whitespaces)
        if t.hasSuffix("*") { return (8, 8) }
        for kw in ["const ", "volatile ", "struct ", "union ", "enum ", "signed "] where t.hasPrefix(kw) {
            if kw != "signed " { t = String(t.dropFirst(kw.count)) }
        }
        if let p = tsPrimitive[t] { return p }
        if let d = byName[t] {
            let a = d.fields.map { sizeAlign(of: $0.typeName).1 }.max() ?? (d.kind == "enum" ? 4 : 8)
            return (d.size, max(1, a))
        }
        // 未知类型（多半是对象指针别名）：按指针大小估算
        return (8, 8)
    }

    mutating func parseAll() -> [TypeDef] {
        while pos < tokens.count {
            let start = pos
            parseTopLevel()
            if pos == start { pos += 1 } // 防死循环
        }
        return defs
    }

    mutating func parseTopLevel() {
        guard let t = peek else { return }
        switch t {
        case "typedef":
            pos += 1
            parseTypedef()
        case "struct", "union":
            pos += 1
            parseAggregate(kind: t, typedefName: nil)
            skipToSemicolon()
        case "enum":
            pos += 1
            parseEnum(typedefName: nil)
            skipToSemicolon()
        default:
            // 函数声明/变量/extern 等：跳过到分号（花括号体整体跳过）
            skipToSemicolon()
        }
    }

    mutating func skipToSemicolon() {
        var depth = 0
        while let t = peek {
            pos += 1
            if t == "{" { depth += 1 }
            else if t == "}" { depth = max(0, depth - 1) }
            else if t == ";", depth == 0 { return }
        }
    }

    mutating func skipBalancedParens() {
        guard expect("(") else { return }
        var depth = 1
        while let t = peek, depth > 0 {
            pos += 1
            if t == "(" { depth += 1 } else if t == ")" { depth -= 1 }
        }
    }

    mutating func parseTypedef() {
        guard let t = peek else { return }
        if t == "NS_ENUM" || t == "NS_OPTIONS" || t == "NS_TYPED_ENUM" || t == "NS_TYPED_EXTENSIBLE_ENUM" {
            pos += 1
            var underlying = "NSInteger"
            var enumName: String? = nil
            if expect("(") {
                var parts: [String] = []
                var depth = 1
                while let tk = peek, depth > 0 {
                    pos += 1
                    if tk == "(" { depth += 1 }
                    else if tk == ")" { depth -= 1 }
                    else if depth == 1 { parts.append(tk) }
                }
                let idents = parts.filter { TSParser.isIdent($0) }
                if idents.count >= 2 { underlying = idents[0]; enumName = idents[1] }
                else if idents.count == 1 { enumName = idents[0] }
            }
            // 随后是 { cases } ;
            if peek == "{" {
                // 借用 enum 解析：伪造 tag
                if let enumName { tokens.insert(enumName, at: pos) }
                parseEnum(typedefName: nil)
                if let enumName, var d = byName[enumName] {
                    d.underlying = underlying
                    d.size = sizeAlign(of: underlying).0
                    register(d)
                }
            }
            skipToSemicolon()
            return
        }
        if t == "struct" || t == "union" {
            pos += 1
            // 先看是否带标签名再决定是否匿名；parseAggregate 内部处理尾随别名
            parseAggregate(kind: t, typedefName: "")
            return
        }
        if t == "enum" {
            pos += 1
            parseEnum(typedefName: "")
            return
        }
        // typedef <underlying...> [*]Name [ [N] ] ;  或 typedef ret (*Name)(args);
        var words: [String] = []
        var stars = 0
        while let tk = peek {
            if tk == "(" {
                // 函数指针 typedef：ret (*Name)(...)
                if peekAt(1) == "*", TSParser.isIdent(peekAt(2)) {
                    pos += 2
                    let name = next() ?? ""
                    _ = expect(")")
                    skipBalancedParens()
                    var def = TypeDef(name: name, kind: "typedef")
                    def.underlying = words.joined(separator: " ") + " (*)()"
                    def.size = 8
                    if !name.isEmpty { register(def) }
                    skipToSemicolon()
                    return
                }
                break
            }
            if tk == ";" || tk == "[" { break }
            if tk == "*" { stars += 1; pos += 1; continue }
            if TSParser.isIdent(tk) { words.append(tk); pos += 1; continue }
            break
        }
        // 最后一个标识符是新名字，其余是底层类型（stars 属于名字或底层均按指针处理）
        guard words.count >= 2, let name = words.last else { skipToSemicolon(); return }
        var underlying = words.dropLast().joined(separator: " ")
        if stars > 0 { underlying += " " + String(repeating: "*", count: stars) }
        var arrayCount = 1
        if expect("[") {
            if let v = TSParser.intValue(peek) { arrayCount = max(1, Int(v)); pos += 1 }
            _ = expect("]")
        }
        var def = TypeDef(name: name, kind: "typedef")
        def.underlying = underlying
        def.size = sizeAlign(of: underlying).0 * arrayCount
        register(def)
        skipToSemicolon()
    }

    // 已消费 struct/union 关键字。typedefName: nil=非 typedef，""=typedef 待读尾随别名
    @discardableResult
    mutating func parseAggregate(kind: String, typedefName: String?) -> String {
        var tag: String? = nil
        if TSParser.isIdent(peek), peekAt(1) == "{" || peekAt(1) == ";" {
            tag = next()
        } else if TSParser.isIdent(peek), typedefName == nil {
            // struct Foo bar; 之类声明，非定义
            return peek ?? kind
        }
        guard expect("{") else {
            // 前向声明 struct Foo; —— 登记占位（指针大小由调用处处理）
            if let tag, byName[tag] == nil {
                var def = TypeDef(name: tag, kind: kind)
                def.size = 0
                register(def)
            }
            return tag ?? kind
        }
        let fields = parseFields(kind: kind)
        _ = expect("}")
        var alias: String? = nil
        if typedefName != nil {
            // 尾随别名可能多个，取第一个，其余跳过
            if TSParser.isIdent(peek) { alias = next() }
            skipToSemicolon()
        }
        let name = alias ?? tag ?? {
            anonCounter += 1
            return "anon_\(kind)_\(anonCounter)"
        }()
        var def = TypeDef(name: name, kind: kind)
        def.fields = layout(fields: fields, kind: kind)
        def.size = aggregateSize(fields: def.fields, kind: kind)
        register(def)
        if let tag, tag != name {
            var tagDef = def
            tagDef.name = tag
            register(tagDef)
        }
        return name
    }

    // 解析字段列表（已消费 '{'，停在 '}' 前）
    mutating func parseFields(kind: String) -> [(name: String, type: String, count: Int, bitWidth: Int?)] {
        var out: [(String, String, Int, Int?)] = []
        while let t = peek, t != "}" {
            let start = pos
            if t == "struct" || t == "union" {
                // 内嵌定义或 struct Foo field;
                let save = pos
                pos += 1
                var tag: String? = nil
                if TSParser.isIdent(peek) { tag = next() }
                if peek == "{" {
                    pos = save + 1
                    let innerName = parseAggregate(kind: t, typedefName: nil)
                    // 之后可能是字段名
                    if TSParser.isIdent(peek) {
                        let fname = next() ?? ""
                        var count = 1
                        if expect("[") {
                            if let v = TSParser.intValue(peek) { count = max(1, Int(v)); pos += 1 }
                            _ = expect("]")
                        }
                        out.append((fname, innerName, count, nil))
                    }
                    _ = expect(";")
                    continue
                }
                // struct Tag *field; / struct Tag field;
                var typeName = tag ?? t
                var stars = 0
                while peek == "*" { stars += 1; pos += 1 }
                if stars > 0 { typeName += " " + String(repeating: "*", count: stars) }
                if TSParser.isIdent(peek) {
                    let fname = next() ?? ""
                    var count = 1
                    if expect("[") {
                        if let v = TSParser.intValue(peek) { count = max(1, Int(v)); pos += 1 }
                        _ = expect("]")
                    }
                    out.append((fname, typeName, count, nil))
                }
                skipToSemicolon()
                continue
            }
            if t == "enum" {
                pos += 1
                parseEnum(typedefName: nil)
                if TSParser.isIdent(peek) {
                    out.append((next() ?? "", "int", 1, nil))
                }
                skipToSemicolon()
                continue
            }
            // 普通字段：type words... [*]name [ [N] | :bits ] (, [*]name ...)* ;
            var words: [String] = []
            var stars = 0
            var fieldName: String? = nil
            var isFuncPtr = false
            var guardCount = 0
            while let tk = peek, tk != ";", tk != "}" {
                guardCount += 1
                if guardCount > 64 { break }
                if tk == "(" {
                    if peekAt(1) == "*", TSParser.isIdent(peekAt(2)) {
                        pos += 2
                        fieldName = next()
                        _ = expect(")")
                        skipBalancedParens()
                        isFuncPtr = true
                    } else {
                        skipBalancedParens()
                    }
                    continue
                }
                if tk == "*" { stars += 1; pos += 1; continue }
                if tk == "[" || tk == ":" || tk == "," { break }
                if TSParser.isIdent(tk) { words.append(tk); pos += 1; continue }
                pos += 1
            }
            if fieldName == nil {
                guard words.count >= 2, let last = words.last else {
                    skipToSemicolon()
                    if pos == start { pos += 1 }
                    continue
                }
                fieldName = last
                words.removeLast()
            }
            var typeName = isFuncPtr ? words.joined(separator: " ") + " (*)()" : words.joined(separator: " ")
            if stars > 0, !isFuncPtr { typeName += " " + String(repeating: "*", count: stars) }
            if typeName.isEmpty { typeName = "int" }
            // 第一个声明符的数组/位域
            var count = 1
            var bitWidth: Int? = nil
            if expect("[") {
                if let v = TSParser.intValue(peek) { count = max(1, Int(v)); pos += 1 }
                _ = expect("]")
            } else if expect(":") {
                if let v = TSParser.intValue(peek) { bitWidth = Int(v); pos += 1 }
            }
            if let fn = fieldName { out.append((fn, typeName, count, bitWidth)) }
            // 逗号分隔的后续声明符（同类型）
            while expect(",") {
                var s2 = 0
                while peek == "*" { s2 += 1; pos += 1 }
                guard TSParser.isIdent(peek), let fn2 = next() else { break }
                var c2 = 1
                var b2: Int? = nil
                if expect("[") {
                    if let v = TSParser.intValue(peek) { c2 = max(1, Int(v)); pos += 1 }
                    _ = expect("]")
                } else if expect(":") {
                    if let v = TSParser.intValue(peek) { b2 = Int(v); pos += 1 }
                }
                let tn2 = s2 > 0 ? words.joined(separator: " ") + " " + String(repeating: "*", count: s2) : typeName
                out.append((fn2, tn2, c2, b2))
            }
            _ = expect(";")
            if pos == start { pos += 1 }
        }
        return out
    }

    mutating func layout(fields: [(name: String, type: String, count: Int, bitWidth: Int?)], kind: String) -> [TypeField] {
        var out: [TypeField] = []
        var offset = 0
        var bitCursor: (byteOffset: Int, bitsUsed: Int, unitSize: Int)? = nil
        for f in fields {
            let (elemSize, elemAlign) = sizeAlign(of: f.type)
            if let bits = f.bitWidth {
                // 位域：在底层类型单元内打包，跨单元则新起一单元
                let unit = max(1, elemSize)
                if var bc = bitCursor, bc.unitSize == unit, bc.bitsUsed + bits <= unit * 8 {
                    out.append(TypeField(name: f.name, typeName: f.type, offset: bc.byteOffset, size: unit))
                    bc.bitsUsed += bits
                    bitCursor = bc
                } else {
                    offset = tsAlignUp(offset, max(1, elemAlign))
                    out.append(TypeField(name: f.name, typeName: f.type, offset: offset, size: unit))
                    bitCursor = (offset, bits, unit)
                    offset += unit
                }
                continue
            }
            bitCursor = nil
            let size = elemSize * max(1, f.count)
            if kind == "union" {
                out.append(TypeField(name: f.name, typeName: f.type, offset: 0, size: size))
            } else {
                offset = tsAlignUp(offset, max(1, elemAlign))
                out.append(TypeField(name: f.name, typeName: f.type, offset: offset, size: size))
                offset += size
            }
        }
        return out
    }

    func aggregateSize(fields: [TypeField], kind: String) -> Int {
        guard !fields.isEmpty else { return 0 }
        let maxAlign = fields.map { sizeAlign(of: $0.typeName).1 }.max() ?? 1
        if kind == "union" {
            return tsAlignUp(fields.map { $0.size }.max() ?? 0, max(1, maxAlign))
        }
        let end = fields.map { $0.offset + $0.size }.max() ?? 0
        return tsAlignUp(end, max(1, maxAlign))
    }

    // 已消费 enum 关键字
    mutating func parseEnum(typedefName: String?) {
        var tag: String? = nil
        if TSParser.isIdent(peek) { tag = next() }
        // enum Name : underlying { ... }（C++ 风格，容忍）
        if expect(":") {
            while let t = peek, t != "{", t != ";" { pos += 1 }
        }
        guard expect("{") else {
            if let tag, byName[tag] == nil {
                var def = TypeDef(name: tag, kind: "enum")
                def.size = 4
                register(def)
            }
            return
        }
        var cases: [(name: String, value: Int64)] = []
        var value: Int64 = 0
        while let t = peek, t != "}" {
            if t == "," { pos += 1; continue }
            guard TSParser.isIdent(t) else { pos += 1; continue }
            let name = next() ?? ""
            if expect("=") {
                // 表达式：取首个整数（支持负号与简单移位 1<<n）
                var sign: Int64 = 1
                if expect("-") { sign = -1 }
                if let v = TSParser.intValue(peek) {
                    value = sign * v
                    pos += 1
                    if peek == "<", peekAt(1) == "<" {
                        pos += 2
                        if let sh = TSParser.intValue(peek) {
                            value = (sign * v) << max(0, min(62, sh))
                            pos += 1
                        }
                    }
                }
                // 跳过表达式剩余 token 到 , 或 }
                var depth = 0
                while let tk = peek, !(depth == 0 && (tk == "," || tk == "}")) {
                    if tk == "(" { depth += 1 } else if tk == ")" { depth = max(0, depth - 1) }
                    pos += 1
                }
            }
            cases.append((name, value))
            value += 1
            _ = expect(",")
        }
        _ = expect("}")
        var alias: String? = nil
        if typedefName != nil {
            if TSParser.isIdent(peek) { alias = next() }
            skipToSemicolon()
        }
        let name = alias ?? tag ?? {
            anonCounter += 1
            return "anon_enum_\(anonCounter)"
        }()
        var def = TypeDef(name: name, kind: "enum")
        def.enumCases = cases
        def.size = cases.contains { $0.value > Int64(Int32.max) || $0.value < Int64(Int32.min) } ? 8 : 4
        register(def)
        if let tag, tag != name {
            var tagDef = def
            tagDef.name = tag
            register(tagDef)
        }
    }
}

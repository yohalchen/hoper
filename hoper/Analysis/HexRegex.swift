import Foundation

// 十六进制正则（规格 10.1）：nibble 级 AST → Thompson NFA → 子集构造 DFA → 线性扫描。
// 语法：hex 数字 / '.'（任意 nibble）/ [集合与范围] / * + ? / | / (分组)。
// 命中要求起点与终点都字节对齐，且匹配非空。

private indirect enum HRNode {
    case atom(UInt16)            // nibble 掩码（bit n = nibble n 可匹配）
    case concat([HRNode])
    case alt([HRNode])
    case star(HRNode)
    case plus(HRNode)
    case opt(HRNode)
    case empty
}

private struct HRParser {
    let chars: [Character]
    var pos = 0
    init(_ s: String) { chars = Array(s.filter { !$0.isWhitespace }) }
    var peek: Character? { pos < chars.count ? chars[pos] : nil }

    static func nibbleValue(_ c: Character) -> Int? {
        guard let v = c.hexDigitValue, v < 16 else { return nil }
        return v
    }

    mutating func parse() throws -> HRNode {
        if chars.isEmpty { throw HoperError.message("十六进制正则为空") }
        let n = try parseAlt()
        if pos != chars.count {
            throw HoperError.message("十六进制正则语法错误：位置 \(pos) 附近有多余字符 '\(chars[pos])'")
        }
        return n
    }

    mutating func parseAlt() throws -> HRNode {
        var branches = [try parseConcat()]
        while peek == "|" {
            pos += 1
            branches.append(try parseConcat())
        }
        return branches.count == 1 ? branches[0] : .alt(branches)
    }

    mutating func parseConcat() throws -> HRNode {
        var items: [HRNode] = []
        while let c = peek, c != "|", c != ")" {
            items.append(try parseRepeat())
        }
        if items.isEmpty { return .empty }
        return items.count == 1 ? items[0] : .concat(items)
    }

    mutating func parseRepeat() throws -> HRNode {
        var node = try parseAtom()
        while let c = peek, c == "*" || c == "+" || c == "?" {
            pos += 1
            switch c {
            case "*": node = .star(node)
            case "+": node = .plus(node)
            default: node = .opt(node)
            }
        }
        return node
    }

    mutating func parseAtom() throws -> HRNode {
        guard let c = peek else { throw HoperError.message("十六进制正则语法错误：表达式意外结束") }
        switch c {
        case "(":
            pos += 1
            let n = try parseAlt()
            guard peek == ")" else { throw HoperError.message("十六进制正则语法错误：缺少右括号") }
            pos += 1
            return n
        case ".":
            pos += 1
            return .atom(0xFFFF)
        case "[":
            return .atom(try parseClass())
        case "*", "+", "?", "|", ")":
            throw HoperError.message("十六进制正则语法错误：'\(c)' 前缺少可重复的表达式")
        default:
            guard let v = HRParser.nibbleValue(c) else {
                throw HoperError.message("十六进制正则语法错误：非法字符 '\(c)'（只允许 0-9 a-f . [] () | * + ?）")
            }
            pos += 1
            return .atom(UInt16(1) << UInt16(v))
        }
    }

    mutating func parseClass() throws -> UInt16 {
        // chars[pos] == '['
        pos += 1
        var negate = false
        if peek == "^" { negate = true; pos += 1 }
        var mask: UInt16 = 0
        var count = 0
        while let c = peek, c != "]" {
            guard let lo = HRParser.nibbleValue(c) else {
                throw HoperError.message("十六进制正则语法错误：字符集内非法字符 '\(c)'")
            }
            pos += 1
            if peek == "-", pos + 1 < chars.count, chars[pos + 1] != "]" {
                pos += 1 // '-'
                guard let hc = peek, let hi = HRParser.nibbleValue(hc) else {
                    throw HoperError.message("十六进制正则语法错误：范围上限非法")
                }
                pos += 1
                guard lo <= hi else {
                    throw HoperError.message("十六进制正则语法错误：范围 \(String(lo, radix: 16))-\(String(hi, radix: 16)) 为空")
                }
                for v in lo...hi { mask |= UInt16(1) << UInt16(v) }
            } else {
                mask |= UInt16(1) << UInt16(lo)
            }
            count += 1
        }
        guard peek == "]" else { throw HoperError.message("十六进制正则语法错误：字符集缺少 ']'") }
        pos += 1
        guard count > 0 else { throw HoperError.message("十六进制正则语法错误：空字符集") }
        return negate ? ~mask : mask
    }
}

// Thompson NFA
private struct HRNFA {
    var epsilon: [[Int]] = []
    var trans: [[(mask: UInt16, to: Int)]] = []
    mutating func newState() -> Int {
        epsilon.append([]); trans.append([])
        return epsilon.count - 1
    }
    // 返回 (start, accept) 片段
    mutating func build(_ node: HRNode) -> (Int, Int) {
        switch node {
        case .empty:
            let s = newState(), e = newState()
            epsilon[s].append(e)
            return (s, e)
        case .atom(let mask):
            let s = newState(), e = newState()
            trans[s].append((mask, e))
            return (s, e)
        case .concat(let items):
            var first: Int? = nil
            var prevEnd: Int? = nil
            for item in items {
                let (s, e) = build(item)
                if first == nil { first = s }
                if let p = prevEnd { epsilon[p].append(s) }
                prevEnd = e
            }
            if let f = first, let l = prevEnd { return (f, l) }
            return build(.empty)
        case .alt(let branches):
            let s = newState(), e = newState()
            for b in branches {
                let (bs, be) = build(b)
                epsilon[s].append(bs)
                epsilon[be].append(e)
            }
            return (s, e)
        case .star(let inner):
            let s = newState(), e = newState()
            let (is_, ie) = build(inner)
            epsilon[s].append(contentsOf: [is_, e])
            epsilon[ie].append(contentsOf: [is_, e])
            return (s, e)
        case .plus(let inner):
            let (is_, ie) = build(inner)
            let e = newState()
            epsilon[ie].append(contentsOf: [is_, e])
            return (is_, e)
        case .opt(let inner):
            let s = newState(), e = newState()
            let (is_, ie) = build(inner)
            epsilon[s].append(contentsOf: [is_, e])
            epsilon[ie].append(e)
            return (s, e)
        }
    }
}

// 子集构造 DFA（按需展开并缓存转移）
private final class HRDFA {
    let nfa: HRNFA
    let acceptState: Int
    private var stateSets: [[Int]] = []          // dfaId -> 排序后的 NFA 状态集
    private var idByKey: [String: Int] = [:]
    private var transitions: [[Int]] = []        // dfaId -> 16 个目标（-1 = 死）
    private var accepting: [Bool] = []
    let startId: Int

    init(pattern: String) throws {
        var parser = HRParser(pattern)
        let ast = try parser.parse()
        var n = HRNFA()
        let (s, e) = n.build(ast)
        nfa = n
        acceptState = e
        startId = 0
        _ = intern(closure([s]))
    }

    private func closure(_ seeds: [Int]) -> [Int] {
        var seen = Set<Int>()
        var stack = seeds
        while let s = stack.popLast() {
            if seen.insert(s).inserted {
                stack.append(contentsOf: nfa.epsilon[s])
            }
        }
        return seen.sorted()
    }

    private func intern(_ set: [Int]) -> Int {
        let key = set.map(String.init).joined(separator: ",")
        if let id = idByKey[key] { return id }
        let id = stateSets.count
        idByKey[key] = id
        stateSets.append(set)
        transitions.append([Int](repeating: -2, count: 16)) // -2 未计算
        accepting.append(set.contains(acceptState))
        return id
    }

    func isAccepting(_ id: Int) -> Bool { id >= 0 && accepting[id] }

    func step(_ id: Int, nibble: Int) -> Int {
        if id < 0 { return -1 }
        let cached = transitions[id][nibble]
        if cached != -2 { return cached }
        var targets: [Int] = []
        for s in stateSets[id] {
            for t in nfa.trans[s] where (t.mask >> UInt16(nibble)) & 1 == 1 {
                targets.append(t.to)
            }
        }
        let next = targets.isEmpty ? -1 : intern(closure(targets))
        transitions[id][nibble] = next
        return next
    }
}

public enum HexRegex {
    public static func search(pattern: String, in doc: Document, limit: Int) throws -> [Address] {
        let dfa = try HRDFA(pattern: pattern)
        var out: [Address] = []
        let cap = limit > 0 ? limit : Int.max
        for seg in doc.segments {
            if out.count >= cap { break }
            out.append(contentsOf: scan(dfa: dfa, bytes: seg.bytes, base: seg.start, limit: cap - out.count))
        }
        return out
    }

    public static func searchBytes(pattern: String, in bytes: [UInt8], base: Address, limit: Int) throws -> [Address] {
        let dfa = try HRDFA(pattern: pattern)
        return scan(dfa: dfa, bytes: bytes, base: base, limit: limit > 0 ? limit : Int.max)
    }

    // 从每个字节对齐起点驱动 DFA；一旦在字节对齐位置接受即记录该起点（每起点至多一条），
    // 转移死亡即换下一个起点。典型模式死亡很快，整体接近线性。
    private static func scan(dfa: HRDFA, bytes: [UInt8], base: Address, limit: Int) -> [Address] {
        guard limit > 0, !bytes.isEmpty else { return [] }
        var out: [Address] = []
        let n = bytes.count
        var start = 0
        while start < n, out.count < limit {
            var state = dfa.startId
            var i = start
            var matched = false
            while i < n {
                let b = bytes[i]
                state = dfa.step(state, nibble: Int(b >> 4))
                if state < 0 { break }
                state = dfa.step(state, nibble: Int(b & 0x0F))
                if state < 0 { break }
                i += 1
                if dfa.isAccepting(state) { matched = true; break }
            }
            if matched { out.append(base &+ Address(start)) }
            start += 1
        }
        return out
    }
}

public enum FuzzySearch {
    /// 子序列模糊匹配：query 的每个字符须按序出现在候选串中（大小写不敏感），
    /// 按连续命中、词首/驼峰命中、靠前位置加分排序。
    public static func matches(query: String, candidates: [String]) -> [String] {
        let q = Array(query.lowercased())
        if q.isEmpty { return candidates }
        var scored: [(String, Int, Int)] = [] // 候选、分数、原序
        for (idx, cand) in candidates.enumerated() {
            if let s = score(query: q, candidate: cand) {
                scored.append((cand, s, idx))
            }
        }
        scored.sort { $0.1 != $1.1 ? $0.1 > $1.1 : $0.2 < $1.2 }
        return scored.map { $0.0 }
    }

    private static func score(query q: [Character], candidate: String) -> Int? {
        let orig = Array(candidate)
        let lower = Array(candidate.lowercased())
        guard lower.count >= q.count else { return nil }
        // 贪心找最早匹配位置序列，再算分；足够区分质量且 O(n)
        var positions: [Int] = []
        var qi = 0
        for i in 0..<lower.count where qi < q.count {
            if lower[i] == q[qi] {
                positions.append(i)
                qi += 1
            }
        }
        guard qi == q.count else { return nil }
        var s = 100
        s -= positions[0] * 2                       // 越靠前越好
        s -= (lower.count - q.count)                // 越短越好
        for k in 0..<positions.count {
            let p = positions[k]
            if k > 0, positions[k - 1] == p - 1 { s += 15 }   // 连续命中
            if p == 0 { s += 20 }
            else {
                let prev = orig[p - 1]
                if prev == "_" || prev == "-" || prev == " " || prev == "." || prev == "/" || prev == ":" {
                    s += 12                                   // 词首
                } else if prev.isLowercase, orig[p].isUppercase {
                    s += 10                                   // 驼峰
                }
            }
        }
        if lower == q { s += 50 }                   // 完全相等
        return s
    }
}

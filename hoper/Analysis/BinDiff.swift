import Foundation

// 函数级 BinDiff（规格 10.2）：CFG 拓扑 + 助记符 n-gram + 调用/字符串集合相似度，贪心匹配。

public struct BinDiffMatch: Identifiable {
    public var id: String
    public var primary: Address?
    public var secondary: Address?
    public var primaryName: String
    public var secondaryName: String
    public var similarity: Double
    public var status: String // matched / changed / unmatchedPrimary / unmatchedSecondary
    public init(id: String, primary: Address?, secondary: Address?,
                primaryName: String, secondaryName: String, similarity: Double, status: String) {
        self.id = id; self.primary = primary; self.secondary = secondary
        self.primaryName = primaryName; self.secondaryName = secondaryName
        self.similarity = similarity; self.status = status
    }
}

private struct BDFeature {
    var proc: Procedure
    var name: String
    var blockCount: Int
    var edgeCount: Int
    var instrCount: Int
    var bigrams: Set<String>
    var mnemonics: [String: Int]
    var callees: Set<String>
    var strings: Set<String>
    var constants: Set<UInt64>
    var degreeSeq: [Int]
}

public enum BinDiff {
    public static func compare(primary: Document, secondary: Document) -> [BinDiffMatch] {
        let pFeats = primary.allProcedures.map { feature(doc: primary, proc: $0) }
        let sFeats = secondary.allProcedures.map { feature(doc: secondary, proc: $0) }

        // 候选对打分（同名强加分；规模大时按块数剪枝）
        var pairs: [(pi: Int, si: Int, sim: Double)] = []
        // 大规模时按名字与块数分桶生成候选，避免 O(P×S) 全配对
        let large = pFeats.count * sFeats.count > 400_000
        var sByName: [String: [Int]] = [:]
        var sByBlocks: [Int: [Int]] = [:]
        if large {
            for (si, s) in sFeats.enumerated() {
                if isMeaningfulName(s.name) { sByName[s.name, default: []].append(si) }
                sByBlocks[s.blockCount, default: []].append(si)
            }
        }
        for (pi, p) in pFeats.enumerated() {
            let candidates: [Int]
            if large {
                var set = Set<Int>()
                if isMeaningfulName(p.name) { set.formUnion(sByName[p.name] ?? []) }
                // 块数相近的桶（±50% 或 ±2，取宽者）
                let lo = max(0, min(p.blockCount - 2, p.blockCount / 2))
                let hi = max(p.blockCount + 2, p.blockCount * 2)
                if hi - lo <= 512 {
                    for b in lo...hi { set.formUnion(sByBlocks[b] ?? []) }
                } else {
                    for (b, idxs) in sByBlocks where b >= lo && b <= hi { set.formUnion(idxs) }
                }
                candidates = Array(set)
            } else {
                candidates = Array(sFeats.indices)
            }
            for si in candidates {
                let s = sFeats[si]
                if large, !(isMeaningfulName(p.name) && p.name == s.name) {
                    if ratio(p.blockCount, s.blockCount) < 0.4
                        || ratio(p.instrCount, s.instrCount) < 0.4 { continue }
                }
                let sim = similarity(p, s)
                if sim >= 0.35 { pairs.append((pi, si, sim)) }
            }
        }
        pairs.sort { $0.sim > $1.sim }
        var pTaken = Set<Int>()
        var sTaken = Set<Int>()
        var matched: [(Int, Int, Double)] = []
        for pair in pairs where !pTaken.contains(pair.pi) && !sTaken.contains(pair.si) {
            pTaken.insert(pair.pi)
            sTaken.insert(pair.si)
            matched.append((pair.pi, pair.si, pair.sim))
        }

        var out: [BinDiffMatch] = []
        for (pi, si, sim) in matched {
            let p = pFeats[pi], s = sFeats[si]
            out.append(BinDiffMatch(
                id: "m-\(p.proc.entry)-\(s.proc.entry)",
                primary: p.proc.entry, secondary: s.proc.entry,
                primaryName: p.name, secondaryName: s.name,
                similarity: sim,
                status: sim >= 0.9 ? "matched" : "changed"))
        }
        for (pi, p) in pFeats.enumerated() where !pTaken.contains(pi) {
            out.append(BinDiffMatch(
                id: "up-\(p.proc.entry)", primary: p.proc.entry, secondary: nil,
                primaryName: p.name, secondaryName: "", similarity: 0,
                status: "unmatchedPrimary"))
        }
        for (si, s) in sFeats.enumerated() where !sTaken.contains(si) {
            out.append(BinDiffMatch(
                id: "us-\(s.proc.entry)", primary: nil, secondary: s.proc.entry,
                primaryName: "", secondaryName: s.name, similarity: 0,
                status: "unmatchedSecondary"))
        }
        let rank = ["matched": 0, "changed": 1, "unmatchedPrimary": 2, "unmatchedSecondary": 3]
        out.sort {
            let ra = rank[$0.status] ?? 9, rb = rank[$1.status] ?? 9
            if ra != rb { return ra < rb }
            if $0.similarity != $1.similarity { return $0.similarity > $1.similarity }
            return ($0.primary ?? $0.secondary ?? 0) < ($1.primary ?? $1.secondary ?? 0)
        }
        return out
    }

    /// 把 secondary 中已命名符号/注释/签名/局部变量名迁移到 primary 对应地址，返回迁移条数。
    public static func portSymbols(from secondary: Document, matches: [BinDiffMatch], into primary: Document) -> Int {
        var count = 0
        for m in matches {
            guard let pAddr = m.primary, let sAddr = m.secondary else { continue }
            guard let sSeg = secondary.segment(containing: sAddr),
                  let pSeg = primary.segment(containing: pAddr) else { continue }
            // 标签：secondary 有真实名字且 primary 缺失或为自动名时迁移
            if let sName = sSeg.labels[sAddr], isMeaningfulName(sName) {
                let pName = pSeg.labels[pAddr]
                if pName == nil || !isMeaningfulName(pName ?? "") {
                    primary.setLabel(at: pAddr, name: sName, recordUndo: false)
                    if let dem = sSeg.demangledLabels[sAddr] {
                        pSeg.demangledLabels[pAddr] = dem
                    }
                    count += 1
                }
            }
            // 注释
            let sPre = sSeg.prefixComments[sAddr]
            let sIn = sSeg.inlineComments[sAddr]
            if (sPre != nil || sIn != nil),
               pSeg.prefixComments[pAddr] == nil, pSeg.inlineComments[pAddr] == nil {
                primary.setComment(at: pAddr, prefix: sPre, inline: sIn, recordUndo: false)
                count += 1
            }
            // 过程签名与局部变量名（按 displacement 对齐）
            if let sProc = sSeg.procedures[sAddr], var pProc = pSeg.procedures[pAddr] {
                var changed = false
                if pProc.signature == nil, let sig = sProc.signature {
                    pProc.signature = sig
                    changed = true
                }
                if isMeaningfulName(sProc.name), !isMeaningfulName(pProc.name) {
                    pProc.name = sProc.name
                    changed = true
                }
                for sLocal in sProc.locals where isMeaningfulName(sLocal.name) {
                    if let idx = pProc.locals.firstIndex(where: { $0.displacement == sLocal.displacement }),
                       !isMeaningfulName(pProc.locals[idx].name) {
                        pProc.locals[idx].name = sLocal.name
                        pProc.locals[idx].typeName = sLocal.typeName
                        changed = true
                    }
                }
                if changed {
                    pSeg.procedures[pAddr] = pProc
                    count += 1
                }
            }
        }
        if count > 0 { primary.dirty = true }
        return count
    }

    // MARK: - 特征与相似度

    private static func isMeaningfulName(_ n: String) -> Bool {
        if n.isEmpty { return false }
        for prefix in ["sub_", "proc_", "func_", "loc_", "unk_", "str_", "off_"] where n.hasPrefix(prefix) {
            return false
        }
        return true
    }

    private static func ratio(_ a: Int, _ b: Int) -> Double {
        if a == 0 && b == 0 { return 1 }
        if a == 0 || b == 0 { return 0 }
        return Double(min(a, b)) / Double(max(a, b))
    }

    private static func jaccard<T: Hashable>(_ a: Set<T>, _ b: Set<T>) -> Double? {
        if a.isEmpty && b.isEmpty { return nil }
        let inter = a.intersection(b).count
        let union = a.union(b).count
        return union == 0 ? nil : Double(inter) / Double(union)
    }

    private static func feature(doc: Document, proc: Procedure) -> BDFeature {
        let seg = doc.segment(containing: proc.entry)
        var instrs: [DecodedInstruction] = []
        if let seg {
            if proc.blocks.isEmpty {
                let end = proc.end != 0 ? proc.end : proc.entry &+ 0x1000
                instrs = seg.instructions.values
                    .filter { $0.address >= proc.entry && $0.address < end }
                    .sorted { $0.address < $1.address }
            } else {
                for block in proc.blocks {
                    var a = block.start
                    var guardCount = 0
                    while a < block.end, guardCount < 100_000 {
                        guardCount += 1
                        guard let ins = seg.instructions[a] else { break }
                        instrs.append(ins)
                        a = ins.nextAddress
                    }
                }
                instrs.sort { $0.address < $1.address }
            }
        }
        let mnems = instrs.map { $0.mnemonic.lowercased() }
        var bigrams = Set<String>()
        if mnems.count >= 2 {
            for i in 0..<(mnems.count - 1) { bigrams.insert(mnems[i] + " " + mnems[i + 1]) }
        }
        var counts: [String: Int] = [:]
        for m in mnems { counts[m, default: 0] += 1 }

        var callees = Set<String>()
        var strings = Set<String>()
        var constants = Set<UInt64>()
        for ins in instrs {
            if ins.branchKind == .call, let t = ins.branchTarget {
                callees.insert(doc.label(at: t) ?? "call@\(t - doc.baseAddress)")
            }
            for ref in ins.memRefs {
                if let s = doc.readCString(at: ref), s.count >= 3,
                   s.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value < 0x7F }) {
                    strings.insert(s)
                } else if let l = doc.label(at: ref), isMeaningfulName(l) {
                    strings.insert("label:" + l)
                }
            }
            // 操作数中的大常量（过滤小立即数噪声）
            for tok in ins.operandsText.split(whereSeparator: { !$0.isHexDigit && $0 != "x" && $0 != "X" }) {
                let t = String(tok)
                if t.hasPrefix("0x") || t.hasPrefix("0X"),
                   let v = UInt64(t.dropFirst(2), radix: 16), v > 0x1000, v < 0x1_0000_0000 {
                    constants.insert(v)
                }
            }
        }
        let edges = proc.blocks.reduce(0) { $0 + $1.successors.count }
        let degrees = proc.blocks.map { $0.successors.count + $0.predecessors.count }.sorted()
        let name = doc.displayLabel(at: proc.entry) ?? proc.name
        return BDFeature(proc: proc, name: name,
                         blockCount: max(proc.blocks.count, instrs.isEmpty ? 0 : 1),
                         edgeCount: edges, instrCount: instrs.count,
                         bigrams: bigrams, mnemonics: counts,
                         callees: callees, strings: strings,
                         constants: constants, degreeSeq: degrees)
    }

    private static func similarity(_ p: BDFeature, _ s: BDFeature) -> Double {
        var weighted: [(Double, Double)] = [] // (值, 权重)
        if let j = jaccard(p.bigrams, s.bigrams) { weighted.append((j, 3.0)) }
        // 助记符直方图余弦
        let keys = Set(p.mnemonics.keys).union(s.mnemonics.keys)
        if !keys.isEmpty {
            var dot = 0.0, np = 0.0, ns = 0.0
            for k in keys {
                let a = Double(p.mnemonics[k] ?? 0), b = Double(s.mnemonics[k] ?? 0)
                dot += a * b; np += a * a; ns += b * b
            }
            if np > 0, ns > 0 { weighted.append((dot / (np.squareRoot() * ns.squareRoot()), 2.0)) }
        }
        if let j = jaccard(p.callees, s.callees) { weighted.append((j, 2.0)) }
        if let j = jaccard(p.strings, s.strings) { weighted.append((j, 2.0)) }
        if let j = jaccard(p.constants, s.constants) { weighted.append((j, 1.0)) }
        weighted.append((ratio(p.blockCount, s.blockCount), 1.5))
        weighted.append((ratio(p.edgeCount, s.edgeCount), 1.0))
        weighted.append((ratio(p.instrCount, s.instrCount), 1.5))
        // 度序列相似
        if !p.degreeSeq.isEmpty || !s.degreeSeq.isEmpty {
            let n = max(p.degreeSeq.count, s.degreeSeq.count)
            var same = 0
            for i in 0..<min(p.degreeSeq.count, s.degreeSeq.count) where p.degreeSeq[i] == s.degreeSeq[i] {
                same += 1
            }
            weighted.append((n == 0 ? 1 : Double(same) / Double(n), 1.0))
        }
        let totalW = weighted.reduce(0) { $0 + $1.1 }
        var sim = totalW > 0 ? weighted.reduce(0) { $0 + $1.0 * $1.1 } / totalW : 0
        // 名字信号
        if isMeaningfulName(p.name), p.name == s.name {
            sim = min(1.0, sim + 0.25)
            if p.instrCount > 0, s.instrCount > 0 { sim = max(sim, 0.6) }
        }
        // 两边都无指令（桩/导入）时仅靠名字
        if p.instrCount == 0, s.instrCount == 0 {
            sim = (isMeaningfulName(p.name) && p.name == s.name) ? 1.0 : 0
        }
        return min(1.0, max(0.0, sim))
    }
}

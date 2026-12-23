import SwiftUI
import AppKit
import CoreText

// Sugiyama 分层布局简化实现：
// 1) BFS/最长路径分层（回边不参与层级提升，避免环无限增长）
// 2) 层内按前驱重心排序一轮（减少交叉）
// 3) 坐标分配：层内等距排列并整体居中
// 边：条件真=绿、条件假=红、无条件=蓝、回边=橙色曲线

struct CFGUnit: Identifiable {
    var id: String
    var blocks: [BasicBlock]
    var layer: Int = 0
    var order: Int = 0
    var x: CGFloat = 0
    var y: CGFloat = 0
    var width: CGFloat = 300
    var height: CGFloat = 120
    var isGroup: Bool { blocks.count > 1 }
    var primaryAddress: Address { blocks.first?.start ?? 0 }
}

struct CFGEdge: Identifiable {
    var id: String
    var fromUnit: String
    var toUnit: String
    var fromBlock: Address
    var toBlock: Address
    var color: Color
    var isBackEdge: Bool
}

struct CFGView: View {
    @EnvironmentObject var state: AppState
    @State private var scale: CGFloat = 1.0
    @State private var offset: CGSize = .zero
    @State private var dragStartOffset: CGSize = .zero
    @State private var selectedBlocks: Set<Address> = []
    @State private var multiSelectMode: Bool = false
    @State private var groups: [[Address]] = []
    @State private var customTitles: [Address: String] = [:]
    @State private var customColors: [Address: UInt32] = [:]
    @State private var layoutProcedure: Address = BAD_ADDRESS
    @State private var units: [CFGUnit] = []
    @State private var edges: [CFGEdge] = []
    @State private var canvasSize: CGSize = CGSize(width: 800, height: 600)
    @GestureState private var magnifyBy: CGFloat = 1.0

    private let nodeWidth: CGFloat = 320
    private let hGap: CGFloat = 60
    private let vGap: CGFloat = 70
    private let lineHeight: CGFloat = 15
    private let maxLinesPerNode = 14

    var body: some View {
        VStack(spacing: 0) {
            toolbar
            Divider()
            if state.doc == nil {
                emptyText("未打开文件")
            } else if state.currentProcedure == nil {
                emptyText("当前地址不在任何过程中（按 P 创建过程后查看 CFG）")
            } else if units.isEmpty {
                emptyText("当前过程没有基本块数据")
            } else {
                canvas
            }
        }
        .onAppear { relayoutIfNeeded(force: true) }
        .onChange(of: state.docVersion) { _ in relayoutIfNeeded(force: true) }
        .onChange(of: state.currentAddress) { _ in relayoutIfNeeded() }
        .onChange(of: state.cfgExportToken) { _ in
            if let request = state.cfgExportRequest {
                if request == "pdf" { exportPDF() }
                if request == "svg" { exportSVG() }
                state.cfgExportRequest = nil
            }
        }
    }

    private func emptyText(_ text: String) -> some View {
        VStack {
            Spacer()
            Text(text).foregroundColor(.secondary)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var toolbar: some View {
        HStack(spacing: 8) {
            if let proc = state.currentProcedure {
                Text(proc.name)
                    .font(state.monoFontSmall.bold())
                    .lineLimit(1)
                Text("\(proc.blocks.count) 块").fixedSize()
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
            Spacer()
            Menu("分组") {
                Toggle("多选", isOn: $multiSelectMode)
                .toggleStyle(.checkbox)
                .font(.caption)
            Button("分组") { groupSelected() }
                .disabled(selectedBlocks.count < 2)
            Button("取消分组") { ungroupSelected() }
                .disabled(groups.isEmpty)
            }.fixedSize()
            Divider().frame(height: 16)
            Button {
                scale = max(0.1, scale / 1.2)
            } label: { Image(systemName: "minus.magnifyingglass") }
            Text("\(Int(scale * 100))%")
                .font(.caption.monospaced())
                .frame(width: 44)
            Button {
                scale = min(4, scale * 1.2)
            } label: { Image(systemName: "plus.magnifyingglass") }
            Button {
                scale = 1
                offset = .zero
            } label: { Image(systemName: "arrow.counterclockwise") }
            .help("重置视图")
            Divider().frame(height: 16)
            Menu("导出") {
                Button("导出 PDF") { exportPDF() }
                Button("导出 SVG") { exportSVG() }
            }.fixedSize()
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 5)
    }

    private var canvas: some View {
        GeometryReader { geo in
            ZStack {
                Color.primary.opacity(0.018)
                ZStack {
                    // 边
                    ForEach(edges) { edge in
                        edgePath(edge)
                            .stroke(edge.color, lineWidth: edge.isBackEdge ? 2 : 1.6)
                        arrowHead(edge)
                            .fill(edge.color)
                    }
                    // 节点
                    ForEach(units) { unit in
                        nodeView(unit)
                            .frame(width: unit.width, height: unit.height)
                            .position(x: unit.x + unit.width / 2,
                                      y: unit.y + unit.height / 2)
                    }
                }
                .frame(width: canvasSize.width, height: canvasSize.height)
                .scaleEffect(scale * magnifyBy)
                .offset(x: offset.width, y: offset.height)
                .frame(width: geo.size.width, height: geo.size.height)
            }
            .clipped()
            .gesture(
                DragGesture()
                    .onChanged { value in
                        offset = CGSize(width: dragStartOffset.width + value.translation.width,
                                        height: dragStartOffset.height + value.translation.height)
                    }
                    .onEnded { _ in dragStartOffset = offset }
            )
            .gesture(
                MagnificationGesture()
                    .updating($magnifyBy) { value, state, _ in state = value }
                    .onEnded { value in
                        scale = min(4, max(0.1, scale * value))
                    }
            )
        }
    }

    // MARK: 节点

    private func nodeView(_ unit: CFGUnit) -> some View {
        let containsCurrent = unit.blocks.contains {
            state.currentAddress >= $0.start && state.currentAddress < $0.end
        }
        let isSelected = unit.blocks.contains { selectedBlocks.contains($0.start) }
        let fill: Color
        if let argb = customColors[unit.primaryAddress] {
            fill = Color(argb: argb).opacity(0.45)
        } else if containsCurrent {
            fill = Color.accentColor.opacity(0.22)
        } else if unit.isGroup {
            fill = Color.orange.opacity(0.16)
        } else {
            fill = Color(nsColor: .controlBackgroundColor).opacity(0.96)
        }
        return VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 4) {
                Text(nodeTitle(unit))
                    .font(state.monoFontSmall.bold())
                    .lineLimit(1)
                Spacer()
                if unit.isGroup {
                    Text("组 · \(unit.blocks.count) 块")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                }
            }
            Divider()
            ForEach(nodeLines(unit), id: \.self) { line in
                Text(line)
                    .font(.system(size: 10.5, design: .monospaced))
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
            Spacer(minLength: 0)
        }
        .padding(7)
        .frame(width: unit.width, height: unit.height, alignment: .topLeading)
        .background(RoundedRectangle(cornerRadius: 7).fill(fill))
        .overlay(
            RoundedRectangle(cornerRadius: 7)
                .stroke(isSelected ? Color.orange : (containsCurrent ? Color.accentColor : Color.secondary.opacity(0.5)),
                        lineWidth: isSelected || containsCurrent ? 2.2 : 1)
        )
        .contentShape(Rectangle())
        .onTapGesture(count: 2) {
            state.viewMode = .assembly
            state.navigate(to: unit.primaryAddress)
        }
        .onTapGesture(count: 1) {
            if multiSelectMode {
                for block in unit.blocks {
                    if selectedBlocks.contains(block.start) {
                        selectedBlocks.remove(block.start)
                    } else {
                        selectedBlocks.insert(block.start)
                    }
                }
            } else {
                selectedBlocks = Set(unit.blocks.map { $0.start })
                state.navigate(to: unit.primaryAddress)
            }
        }
        .contextMenu {
            Button("转到块首") { state.navigate(to: unit.primaryAddress) }
            Button("在汇编视图打开") {
                state.viewMode = .assembly
                state.navigate(to: unit.primaryAddress)
            }
            Divider()
            Button("自定义标题/颜色…") {
                state.cfgNodeAddress = unit.primaryAddress
                // 标题/颜色经 AppState 弹窗编辑，回调写回本地状态见 Dialogs 的通知
                NotificationCenter.default.post(
                    name: Notification.Name("hoper.cfgNodeEdit"),
                    object: nil,
                    userInfo: ["address": unit.primaryAddress,
                               "title": customTitles[unit.primaryAddress] ?? ""])
                state.sheet = .cfgNodeEdit
            }
            Menu("节点颜色") {
                Button("红色") { customColors[unit.primaryAddress] = 0xFFFF3B30 }
                Button("橙色") { customColors[unit.primaryAddress] = 0xFFFF9500 }
                Button("黄色") { customColors[unit.primaryAddress] = 0xFFFFCC00 }
                Button("绿色") { customColors[unit.primaryAddress] = 0xFF34C759 }
                Button("蓝色") { customColors[unit.primaryAddress] = 0xFF007AFF }
                Button("紫色") { customColors[unit.primaryAddress] = 0xFFAF52DE }
                Button("清除颜色") { customColors[unit.primaryAddress] = nil }
            }
            if unit.isGroup {
                Button("取消该分组") {
                    groups.removeAll { Set($0) == Set(unit.blocks.map { $0.start }) }
                    relayoutIfNeeded(force: true)
                }
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: Notification.Name("hoper.cfgNodeEdited"))) { note in
            guard let address = note.userInfo?["address"] as? Address else { return }
            if let title = note.userInfo?["title"] as? String {
                customTitles[address] = title.isEmpty ? nil : title
            }
            if let argb = note.userInfo?["color"] as? UInt32 {
                customColors[address] = argb == 0 ? nil : argb
            }
            relayoutIfNeeded(force: true)
        }
    }

    private func nodeTitle(_ unit: CFGUnit) -> String {
        if let custom = customTitles[unit.primaryAddress], !custom.isEmpty {
            return custom
        }
        if unit.isGroup {
            return "分组 @ \(hexAddr(unit.primaryAddress))"
        }
        if let label = state.doc?.displayLabel(at: unit.primaryAddress) {
            return "\(label)  \(hexAddr(unit.primaryAddress))"
        }
        if let proc = state.currentProcedure, proc.entry == unit.primaryAddress {
            return "\(proc.name)  \(hexAddr(unit.primaryAddress))"
        }
        return hexAddr(unit.primaryAddress)
    }

    private func nodeLines(_ unit: CFGUnit, full: Bool = false) -> [String] {
        guard let doc = state.doc else { return [] }
        let limit = full ? 1_000_000 : maxLinesPerNode
        var lines: [String] = []
        var truncated = false
        for block in unit.blocks {
            if unit.isGroup {
                if lines.count >= limit { truncated = true; break }
                lines.append("— \(hexAddr(block.start)) —")
            }
            var address = block.start
            var guardCount = 0
            while address < block.end {
                if lines.count >= limit || guardCount >= limit {
                    truncated = true
                    break
                }
                guardCount += 1
                if let ins = doc.instruction(at: address) {
                    lines.append("\(hexAddrPadded(address, width: 8))  \(ins.text)")
                    address = ins.nextAddress
                } else {
                    lines.append("\(hexAddrPadded(address, width: 8))  …")
                    break
                }
            }
            if truncated { break }
        }
        if truncated {
            lines.append(full ? "… [已截断：超过导出上限 \(limit) 行，剩余指令未全部显示]" : "…")
        }
        return lines
    }

    /// 为 PDF/SVG 导出生成无截断的完整布局（修复 SUB-GUI-01 / SUB-GUI-02）
    private func fullExportLayout() -> (units: [CFGUnit], edges: [CFGEdge], size: CGSize) {
        var exportUnits = units
        var layerGroups: [Int: [Int]] = [:]
        for i in exportUnits.indices {
            let lineCount = max(1, nodeLines(exportUnits[i], full: true).count)
            exportUnits[i].height = 38 + CGFloat(lineCount) * lineHeight + 14
            layerGroups[exportUnits[i].layer, default: []].append(i)
        }
        var y: CGFloat = 50
        var maxW: CGFloat = 800
        for layer in layerGroups.keys.sorted() {
            let indices = layerGroups[layer] ?? []
            var layerH: CGFloat = 0
            var x: CGFloat = 40
            for idx in indices {
                exportUnits[idx].x = x
                exportUnits[idx].y = y
                layerH = max(layerH, exportUnits[idx].height)
                x += exportUnits[idx].width + hGap
            }
            maxW = max(maxW, x + 40)
            y += layerH + vGap
        }
        return (exportUnits, edges, CGSize(width: maxW, height: max(600, y + 40)))
    }

    // MARK: 边几何

    private func unitByID(_ id: String) -> CFGUnit? {
        units.first { $0.id == id }
    }

    private func edgePoints(_ edge: CFGEdge) -> (start: CGPoint, end: CGPoint, control: CGPoint)? {
        guard let from = unitByID(edge.fromUnit), let to = unitByID(edge.toUnit) else { return nil }
        let start = CGPoint(x: from.x + from.width / 2, y: from.y + from.height)
        let end = CGPoint(x: to.x + to.width / 2, y: to.y)
        if edge.isBackEdge {
            let sideX = max(from.x + from.width, to.x + to.width) + 46
            return (CGPoint(x: from.x + from.width, y: from.y + from.height / 2),
                    CGPoint(x: to.x + to.width, y: to.y + to.height / 2),
                    CGPoint(x: sideX, y: (from.y + to.y) / 2))
        }
        let control = CGPoint(x: (start.x + end.x) / 2, y: (start.y + end.y) / 2)
        return (start, end, control)
    }

    private func edgePath(_ edge: CFGEdge) -> Path {
        var path = Path()
        guard let points = edgePoints(edge) else { return path }
        path.move(to: points.start)
        if edge.isBackEdge {
            path.addCurve(to: points.end,
                          control1: CGPoint(x: points.control.x, y: points.start.y),
                          control2: CGPoint(x: points.control.x, y: points.end.y))
        } else {
            // 正交折线：下行 → 横移 → 下行
            let midY = (points.start.y + points.end.y) / 2
            path.addLine(to: CGPoint(x: points.start.x, y: midY))
            path.addLine(to: CGPoint(x: points.end.x, y: midY))
            path.addLine(to: points.end)
        }
        return path
    }

    private func arrowHead(_ edge: CFGEdge) -> Path {
        var path = Path()
        guard let points = edgePoints(edge) else { return path }
        let tip = points.end
        if edge.isBackEdge {
            path.move(to: tip)
            path.addLine(to: CGPoint(x: tip.x + 9, y: tip.y - 5))
            path.addLine(to: CGPoint(x: tip.x + 9, y: tip.y + 5))
        } else {
            path.move(to: tip)
            path.addLine(to: CGPoint(x: tip.x - 5, y: tip.y - 9))
            path.addLine(to: CGPoint(x: tip.x + 5, y: tip.y - 9))
        }
        path.closeSubpath()
        return path
    }

    // MARK: 分组

    private func groupSelected() {
        guard selectedBlocks.count >= 2 else { return }
        // 从旧分组中移除这些块，再组成新组
        groups = groups.map { $0.filter { !selectedBlocks.contains($0) } }
            .filter { $0.count > 1 }
        groups.append(Array(selectedBlocks).sorted())
        selectedBlocks = []
        relayoutIfNeeded(force: true)
        state.log("CFG 节点已分组")
    }

    private func ungroupSelected() {
        if selectedBlocks.isEmpty {
            groups = []
        } else {
            groups.removeAll { group in group.contains { selectedBlocks.contains($0) } }
        }
        selectedBlocks = []
        relayoutIfNeeded(force: true)
    }

    // MARK: 布局

    private func relayoutIfNeeded(force: Bool = false) {
        guard let proc = state.currentProcedure else {
            units = []
            edges = []
            layoutProcedure = BAD_ADDRESS
            return
        }
        if !force && layoutProcedure == proc.entry && !units.isEmpty { return }
        layoutProcedure = proc.entry
        computeLayout(proc: proc)
    }

    private func computeLayout(proc: Procedure) {
        let blocks = proc.blocks.sorted { $0.start < $1.start }
        guard !blocks.isEmpty else {
            units = []
            edges = []
            return
        }
        let blockByStart: [Address: BasicBlock] = Dictionary(
            uniqueKeysWithValues: blocks.map { ($0.start, $0) })

        // 单元划分（分组块合并为一个单元）
        var unitOfBlock: [Address: String] = [:]
        var rawUnits: [CFGUnit] = []
        var grouped = Set<Address>()
        for (index, group) in groups.enumerated() {
            let members = group.compactMap { blockByStart[$0] }.sorted { $0.start < $1.start }
            guard members.count > 1 else { continue }
            let id = "group-\(index)-\(members[0].start)"
            for member in members {
                unitOfBlock[member.start] = id
                grouped.insert(member.start)
            }
            rawUnits.append(CFGUnit(id: id, blocks: members))
        }
        for block in blocks where !grouped.contains(block.start) {
            let id = "block-\(block.start)"
            unitOfBlock[block.start] = id
            rawUnits.append(CFGUnit(id: id, blocks: [block]))
        }

        // 分层：最长路径松弛（回边通过层数上限截断）
        var layerOfBlock: [Address: Int] = [:]
        for block in blocks { layerOfBlock[block.start] = 0 }
        let maxLayer = blocks.count + 1
        var changed = true
        var iterations = 0
        while changed && iterations < blocks.count + 2 {
            changed = false
            iterations += 1
            for block in blocks {
                let layer = layerOfBlock[block.start] ?? 0
                for succ in block.successors where blockByStart[succ] != nil {
                    // 回边（指向地址更小的块且已访问）不提升层级
                    if succ <= block.start && (layerOfBlock[succ] ?? 0) <= layer {
                        continue
                    }
                    let desired = min(layer + 1, maxLayer)
                    if (layerOfBlock[succ] ?? 0) < desired {
                        layerOfBlock[succ] = desired
                        changed = true
                    }
                }
            }
        }
        // 入口块固定第 0 层
        if blockByStart[proc.entry] != nil { layerOfBlock[proc.entry] = 0 }

        for i in rawUnits.indices {
            rawUnits[i].layer = rawUnits[i].blocks.map { layerOfBlock[$0.start] ?? 0 }.min() ?? 0
            rawUnits[i].width = nodeWidth
            let lines = nodeLines(rawUnits[i]).count
            rawUnits[i].height = CGFloat(34 + max(1, lines) * Int(lineHeight) + 8)
        }

        // 层内排序：先按地址，再按前驱重心一轮
        var byLayer: [Int: [Int]] = [:]
        for (i, unit) in rawUnits.enumerated() {
            byLayer[unit.layer, default: []].append(i)
        }
        for layer in byLayer.keys.sorted() {
            var indices = byLayer[layer] ?? []
            indices.sort { rawUnits[$0].primaryAddress < rawUnits[$1].primaryAddress }
            if layer > 0 {
                func barycenter(_ unitIndex: Int) -> Double {
                    let preds = rawUnits[unitIndex].blocks.flatMap { $0.predecessors }
                    let orders = preds.compactMap { pred -> Double? in
                        guard let predUnitID = unitOfBlock[pred],
                              let predUnit = rawUnits.first(where: { $0.id == predUnitID })
                        else { return nil }
                        return Double(predUnit.order)
                    }
                    if orders.isEmpty { return Double(rawUnits[unitIndex].order) }
                    return orders.reduce(0, +) / Double(orders.count)
                }
                indices.sort { barycenter($0) < barycenter($1) }
            }
            for (order, unitIndex) in indices.enumerated() {
                rawUnits[unitIndex].order = order
            }
            byLayer[layer] = indices
        }

        // 坐标分配：每层水平居中，层高取该层最大节点高
        let maxCount = byLayer.values.map { $0.count }.max() ?? 1
        let totalWidth = CGFloat(maxCount) * nodeWidth + CGFloat(max(0, maxCount - 1)) * hGap + 120
        var y: CGFloat = 40
        for layer in byLayer.keys.sorted() {
            let indices = byLayer[layer] ?? []
            let layerWidth = CGFloat(indices.count) * nodeWidth
                + CGFloat(max(0, indices.count - 1)) * hGap
            var x = (totalWidth - layerWidth) / 2
            var layerHeight: CGFloat = 0
            for unitIndex in indices {
                rawUnits[unitIndex].x = x
                rawUnits[unitIndex].y = y
                layerHeight = max(layerHeight, rawUnits[unitIndex].height)
                x += nodeWidth + hGap
            }
            y += layerHeight + vGap
        }
        canvasSize = CGSize(width: max(800, totalWidth), height: max(600, y + 40))
        units = rawUnits

        // 边构建与着色
        var builtEdges: [CFGEdge] = []
        let unitByIDMap: [String: CFGUnit] = Dictionary(uniqueKeysWithValues: rawUnits.map { ($0.id, $0) })
        for block in blocks {
            guard let fromID = unitOfBlock[block.start] else { continue }
            let lastInstruction = lastInstruction(of: block)
            for succ in block.successors {
                guard let toID = unitOfBlock[succ], toID != fromID else { continue }
                let color: Color
                if let ins = lastInstruction, ins.branchKind == .conditional {
                    color = (ins.branchTarget == succ) ? .green : .red
                } else {
                    color = .blue
                }
                let fromLayer = unitByIDMap[fromID]?.layer ?? 0
                let toLayer = unitByIDMap[toID]?.layer ?? 0
                let isBack = toLayer <= fromLayer
                builtEdges.append(CFGEdge(
                    id: "edge-\(block.start)-\(succ)",
                    fromUnit: fromID, toUnit: toID,
                    fromBlock: block.start, toBlock: succ,
                    color: isBack ? .orange : color,
                    isBackEdge: isBack))
            }
        }
        edges = builtEdges
    }

    private func lastInstruction(of block: BasicBlock) -> DecodedInstruction? {
        guard let doc = state.doc else { return nil }
        var address = block.start
        var last: DecodedInstruction? = nil
        var guardCount = 0
        while address < block.end && guardCount < 1000 {
            guardCount += 1
            guard let ins = doc.instruction(at: address) else { break }
            last = ins
            address = ins.nextAddress
        }
        return last
    }

    // MARK: 导出

    private func exportSVG() {
        guard let proc = state.currentProcedure else { return }
        let panel = NSSavePanel()
        panel.title = "导出 CFG 为 SVG"
        panel.nameFieldStringValue = "\(proc.name).svg"
        guard panel.runModal() == .OK, let url = panel.url else { return }

        func esc(_ s: String) -> String {
            s.replacingOccurrences(of: "&", with: "&amp;")
                .replacingOccurrences(of: "<", with: "&lt;")
                .replacingOccurrences(of: ">", with: "&gt;")
                .replacingOccurrences(of: "\"", with: "&quot;")
        }
        func svgColor(_ color: Color) -> String {
            if color == .green { return "#34c759" }
            if color == .red { return "#ff3b30" }
            if color == .orange { return "#ff9500" }
            return "#007aff"
        }

        let layout = fullExportLayout()
        let expUnits = layout.units
        let expSize = layout.size
        let unitMap = Dictionary(uniqueKeysWithValues: expUnits.map { ($0.id, $0) })
        func expEdgePoints(_ edge: CFGEdge) -> (start: CGPoint, end: CGPoint, control: CGPoint)? {
            guard let from = unitMap[edge.fromUnit], let to = unitMap[edge.toUnit] else { return nil }
            let start = CGPoint(x: from.x + from.width / 2, y: from.y + from.height)
            let end = CGPoint(x: to.x + to.width / 2, y: to.y)
            if edge.isBackEdge {
                let sideX = max(from.x + from.width, to.x + to.width) + 46
                return (CGPoint(x: from.x + from.width, y: from.y + from.height / 2),
                        CGPoint(x: to.x + to.width, y: to.y + to.height / 2),
                        CGPoint(x: sideX, y: (from.y + to.y) / 2))
            }
            return (start, end, CGPoint(x: (start.x + end.x) / 2, y: (start.y + end.y) / 2))
        }

        var svg = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        svg += "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"\(Int(expSize.width))\" height=\"\(Int(expSize.height))\" viewBox=\"0 0 \(Int(expSize.width)) \(Int(expSize.height))\">\n"
        svg += "<rect width=\"100%\" height=\"100%\" fill=\"white\"/>\n"
        svg += "<text x=\"16\" y=\"24\" font-family=\"monospace\" font-size=\"15\" font-weight=\"bold\" fill=\"#000000\">\(esc(proc.name))</text>\n"
        for edge in layout.edges {
            guard let points = expEdgePoints(edge) else { continue }
            let stroke = svgColor(edge.color)
            if edge.isBackEdge {
                svg += "<path d=\"M \(points.start.x) \(points.start.y) C \(points.control.x) \(points.start.y), \(points.control.x) \(points.end.y), \(points.end.x) \(points.end.y)\" fill=\"none\" stroke=\"\(stroke)\" stroke-width=\"1.6\"/>\n"
            } else {
                let midY = (points.start.y + points.end.y) / 2
                svg += "<path d=\"M \(points.start.x) \(points.start.y) L \(points.start.x) \(midY) L \(points.end.x) \(midY) L \(points.end.x) \(points.end.y)\" fill=\"none\" stroke=\"\(stroke)\" stroke-width=\"1.6\"/>\n"
            }
            svg += "<circle cx=\"\(points.end.x)\" cy=\"\(points.end.y)\" r=\"3\" fill=\"\(stroke)\"/>\n"
        }
        for unit in expUnits {
            svg += "<rect x=\"\(unit.x)\" y=\"\(unit.y)\" width=\"\(unit.width)\" height=\"\(unit.height)\" rx=\"7\" fill=\"#f5f5f7\" stroke=\"#8e8e93\"/>\n"
            svg += "<text x=\"\(unit.x + 8)\" y=\"\(unit.y + 18)\" font-family=\"monospace\" font-size=\"12\" font-weight=\"bold\" fill=\"#000000\">\(esc(nodeTitle(unit)))</text>\n"
            for (i, line) in nodeLines(unit, full: true).enumerated() {
                svg += "<text x=\"\(unit.x + 8)\" y=\"\(unit.y + 38 + CGFloat(i) * lineHeight)\" font-family=\"monospace\" font-size=\"10.5\" fill=\"#111111\">\(esc(line))</text>\n"
            }
        }
        svg += "</svg>\n"
        do {
            try svg.write(to: url, atomically: true, encoding: .utf8)
            state.log("CFG 已导出 SVG：\(url.path)")
        } catch {
            state.log("导出 SVG 失败：\(error.localizedDescription)")
        }
    }

    private func exportPDF() {
        guard let proc = state.currentProcedure else { return }
        let panel = NSSavePanel()
        panel.title = "导出 CFG 为 PDF"
        panel.nameFieldStringValue = "\(proc.name).pdf"
        guard panel.runModal() == .OK, let url = panel.url else { return }

        let layout = fullExportLayout()
        let expUnits = layout.units
        let expSize = layout.size
        let unitMap = Dictionary(uniqueKeysWithValues: expUnits.map { ($0.id, $0) })
        func expEdgePoints(_ edge: CFGEdge) -> (start: CGPoint, end: CGPoint, control: CGPoint)? {
            guard let from = unitMap[edge.fromUnit], let to = unitMap[edge.toUnit] else { return nil }
            let start = CGPoint(x: from.x + from.width / 2, y: from.y + from.height)
            let end = CGPoint(x: to.x + to.width / 2, y: to.y)
            if edge.isBackEdge {
                let sideX = max(from.x + from.width, to.x + to.width) + 46
                return (CGPoint(x: from.x + from.width, y: from.y + from.height / 2),
                        CGPoint(x: to.x + to.width, y: to.y + to.height / 2),
                        CGPoint(x: sideX, y: (from.y + to.y) / 2))
            }
            return (start, end, CGPoint(x: (start.x + end.x) / 2, y: (start.y + end.y) / 2))
        }

        let data = NSMutableData()
        guard let consumer = CGDataConsumer(data: data as CFMutableData) else {
            state.log("导出 PDF 失败：无法创建数据消费者")
            return
        }
        var mediaBox = CGRect(origin: .zero, size: expSize)
        guard let context = CGContext(consumer: consumer, mediaBox: &mediaBox, nil) else {
            state.log("导出 PDF 失败：无法创建 PDF 上下文")
            return
        }
        context.beginPDFPage(nil)
        // 翻转坐标系为左上原点
        context.translateBy(x: 0, y: expSize.height)
        context.scaleBy(x: 1, y: -1)
        context.setFillColor(CGColor(red: 1, green: 1, blue: 1, alpha: 1))
        context.fill(CGRect(origin: .zero, size: expSize))

        func nsColor(_ color: Color) -> NSColor {
            if color == .green { return .systemGreen }
            if color == .red { return .systemRed }
            if color == .orange { return .systemOrange }
            return .systemBlue
        }
        // CoreText 直接绘制到 CGContext（不依赖 NSGraphicsContext.current，确保 PDF 包含真实可提取文本，修复 SUB-GUI-01）
        func drawPDFText(_ text: String, at point: CGPoint, font: CTFont) {
            context.saveGState()
            context.translateBy(x: point.x, y: point.y)
            context.scaleBy(x: 1, y: -1)
            context.textMatrix = .identity
            context.textPosition = .zero
            let attrs: [NSAttributedString.Key: Any] = [
                .font: font,
                .foregroundColor: CGColor(red: 0, green: 0, blue: 0, alpha: 1),
            ]
            let ctLine = CTLineCreateWithAttributedString(NSAttributedString(string: text, attributes: attrs))
            CTLineDraw(ctLine, context)
            context.restoreGState()
        }

        let headerFont = CTFontCreateWithName("Menlo-Bold" as CFString, 15, nil)
        let titleFont = CTFontCreateWithName("Menlo-Bold" as CFString, 12, nil)
        let bodyFont = CTFontCreateWithName("Menlo-Regular" as CFString, 10.5, nil)
        drawPDFText(proc.name, at: CGPoint(x: 16, y: 24), font: headerFont)

        // 边
        for edge in layout.edges {
            guard let points = expEdgePoints(edge) else { continue }
            context.setStrokeColor(nsColor(edge.color).cgColor)
            context.setLineWidth(1.6)
            context.beginPath()
            context.move(to: points.start)
            if edge.isBackEdge {
                context.addCurve(to: points.end,
                                 control1: CGPoint(x: points.control.x, y: points.start.y),
                                 control2: CGPoint(x: points.control.x, y: points.end.y))
            } else {
                let midY = (points.start.y + points.end.y) / 2
                context.addLine(to: CGPoint(x: points.start.x, y: midY))
                context.addLine(to: CGPoint(x: points.end.x, y: midY))
                context.addLine(to: points.end)
            }
            context.strokePath()
            context.setFillColor(nsColor(edge.color).cgColor)
            context.fillEllipse(in: CGRect(x: points.end.x - 3, y: points.end.y - 3, width: 6, height: 6))
        }
        // 节点与完整指令文本
        for unit in expUnits {
            let rect = CGRect(x: unit.x, y: unit.y, width: unit.width, height: unit.height)
            let path = CGPath(roundedRect: rect, cornerWidth: 7, cornerHeight: 7, transform: nil)
            context.setFillColor(CGColor(red: 0.96, green: 0.96, blue: 0.97, alpha: 1))
            context.addPath(path)
            context.fillPath()
            context.setStrokeColor(CGColor(red: 0.55, green: 0.55, blue: 0.58, alpha: 1))
            context.setLineWidth(1)
            context.addPath(path)
            context.strokePath()

            drawPDFText(nodeTitle(unit), at: CGPoint(x: unit.x + 8, y: unit.y + 18), font: titleFont)
            for (i, line) in nodeLines(unit, full: true).enumerated() {
                drawPDFText(line,
                            at: CGPoint(x: unit.x + 8, y: unit.y + 38 + CGFloat(i) * lineHeight),
                            font: bodyFont)
            }
        }
        context.endPDFPage()
        context.closePDF()
        do {
            try (data as Data).write(to: url)
            state.log("CFG 已导出 PDF：\(url.path)")
        } catch {
            state.log("导出 PDF 失败：\(error.localizedDescription)")
        }
    }
}

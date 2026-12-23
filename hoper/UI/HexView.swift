import SwiftUI

struct HexView: View {
    @EnvironmentObject var state: AppState
    @State private var windowStart: Address = 0
    @State private var windowSegmentID: Int = -1
    private let visibleRows = 256
    @State private var activeColumns = 16

    var body: some View {
        VStack(spacing: 0) {
            toolbar
            Divider()
            if let doc = state.doc, let seg = currentSegment(doc: doc) {
                GeometryReader { geo in
                    let columns = effectiveColumns(width: geo.size.width)
                    ScrollView([.vertical, .horizontal]) {
                        LazyVStack(alignment: .leading, spacing: 0) {
                            headerRow(columns: columns)
                            ForEach(rowAddresses(seg: seg, columns: columns), id: \.self) { rowStart in
                                hexRow(doc: doc, seg: seg, rowStart: rowStart, columns: columns)
                            }
                        }
                        .frame(width: 520 + CGFloat(columns) * (hexWidth + asciiWidth), alignment: .leading)
                        .lineLimit(1)
                        .padding(8)
                    }
                    .id(windowStart)
                    .onChange(of: columns, initial: true) {
                        if activeColumns != columns {
                            activeColumns = columns
                            syncWindow()
                        }
                    }
                }
            } else {
                VStack {
                    Spacer()
                    Text(state.doc == nil ? "未打开文件" : "当前地址不在任何段内")
                        .foregroundColor(.secondary)
                    Spacer()
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .onAppear { syncWindow() }
        .onChange(of: state.scrollToken) { _ in syncWindow() }
        .onChange(of: state.currentAddress) { _ in
            // 光标移出窗口时跟随
            if let doc = state.doc, let seg = doc.segment(containing: state.currentAddress) {
                let windowEnd = windowStart &+ Address(visibleRows * activeColumns)
                if seg.id != windowSegmentID
                    || state.currentAddress < windowStart
                    || state.currentAddress >= windowEnd {
                    syncWindow()
                }
            }
        }
    }

    private var toolbar: some View {
        HStack(spacing: 10) {
            if let seg = state.currentSegment {
                Text(seg.name).font(state.monoFontSmall).lineLimit(1)
                    .help("\(hexAddr(seg.start)) – \(hexAddr(seg.end))  \(seg.permissions)")
            }
            Spacer()
            Text("列数")
                .font(.caption)
                .foregroundColor(.secondary)
            Picker("", selection: $state.hexColumns) {
                Text("自适应").tag(0)
                Text("8").tag(8)
                Text("16").tag(16)
                Text("32").tag(32)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .frame(width: 174)
            Button("上一页") { pageWindow(delta: -1) }
            Button("下一页") { pageWindow(delta: 1) }
            Button { syncWindow() } label: { Image(systemName: "scope") }.help("回到当前地址")
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 5)
    }

    private func currentSegment(doc: Document) -> Segment? {
        doc.segment(containing: state.currentAddress) ?? doc.segments.first
    }

    private var hexWidth: CGFloat { max(24, CGFloat(state.fontSize) * 1.7) }
    private var asciiWidth: CGFloat { max(9, CGFloat(state.fontSize) * 0.66) }

    private func effectiveColumns(width: CGFloat) -> Int {
        if state.hexColumns != 0 { return state.hexColumns }
        // 地址列约 130， 每字节 hex 约 26 + ASCII 约 9
        let available = max(200, width - 170)
        let perByte = hexWidth + asciiWidth
        let count = Int(available / perByte)
        if count >= 32 { return 32 }
        if count >= 16 { return 16 }
        return 8
    }

    private func syncWindow() {
        guard let doc = state.doc, let seg = currentSegment(doc: doc) else { return }
        windowSegmentID = seg.id
        let columns = activeColumns
        let focus = seg.contains(state.currentAddress) ? state.currentAddress : seg.start
        let rowStart = focus - ((focus - seg.start) % Address(columns))
        windowStart = rowStart
    }

    private func pageWindow(delta: Int) {
        guard let doc = state.doc, let seg = currentSegment(doc: doc) else { return }
        let columns = activeColumns
        let step = Address(visibleRows * columns)
        if delta > 0 {
            if windowStart < seg.end && seg.end - windowStart > step { windowStart += step }
        } else {
            windowStart = windowStart > seg.start &+ step ? windowStart &- step : seg.start
        }
        windowSegmentID = seg.id
    }

    private func rowAddresses(seg: Segment, columns: Int) -> [Address] {
        var result: [Address] = []
        var address = max(seg.start, windowStart)
        // 对齐
        if address > seg.start {
            let delta = address - seg.start
            address = seg.start &+ (delta / Address(columns)) * Address(columns)
        }
        while address < seg.end && result.count < visibleRows {
            result.append(address)
            address &+= Address(columns)
        }
        return result
    }

    private func headerRow(columns: Int) -> some View {
        HStack(spacing: 0) {
            Text("地址")
                .frame(width: 124, alignment: .leading)
            ForEach(0..<columns, id: \.self) { i in
                Text(String(format: "%02x", i))
                    .frame(width: hexWidth)
                    .foregroundColor(.secondary)
            }
            Text("  ASCII")
                .foregroundColor(.secondary)
            Spacer()
        }
        .font(state.monoFontSmall)
        .foregroundColor(.secondary)
        .padding(.bottom, 4)
    }

    private func hexRow(doc: Document, seg: Segment, rowStart: Address, columns: Int) -> some View {
        let object = state.objectRange(at: state.currentAddress)
        return HStack(spacing: 0) {
            Text(hexAddrPadded(rowStart, width: doc.is64Bit ? 12 : 8))
                .font(state.monoFontSmall)
                .foregroundColor(.secondary)
                .frame(width: 124, alignment: .leading)
                .contentShape(Rectangle())
                .onTapGesture { state.setCurrent(rowStart) }
            ForEach(0..<columns, id: \.self) { i in
                byteCell(doc: doc, seg: seg, address: rowStart &+ Address(i), object: object)
            }
            Text("  ")
            ForEach(0..<columns, id: \.self) { i in
                asciiCell(doc: doc, seg: seg, address: rowStart &+ Address(i), object: object)
            }
            // 行尾语义标注
            if let label = doc.displayLabel(at: rowStart) {
                Text("  ; \(label)")
                    .font(state.monoFontSmall)
                    .foregroundColor(.purple)
            } else if let ins = doc.instruction(at: rowStart) {
                Text("  ; \(ins.text)")
                    .font(state.monoFontSmall)
                    .foregroundColor(.secondary)
            }
            Spacer(minLength: 20)
        }
        .padding(.vertical, 1)
    }

    private func cellBackground(address: Address,
                                object: (start: Address, length: Int)?) -> Color {
        if address == state.currentAddress {
            return Color.purple.opacity(0.45)
        }
        if let object, address >= object.start,
           address < object.start &+ Address(object.length) {
            return Color.purple.opacity(0.18)
        }
        return Color.clear
    }

    private func byteCell(doc: Document, seg: Segment, address: Address,
                          object: (start: Address, length: Int)?) -> some View {
        Group {
            if let byte = seg.byte(at: address), let offset = seg.offset(of: address) {
                let patched = seg.byteFlags[offset] & ByteFlags.patched != 0
                let type = seg.byteTypes[offset]
                Text(String(format: "%02x", byte))
                    .font(state.monoFont)
                    .foregroundColor(patched ? .red : byteTypeTextColor(type))
                    .frame(width: hexWidth)
                    .background(cellBackground(address: address, object: object))
                    .contentShape(Rectangle())
                    .onTapGesture(count: 2) {
                        state.setCurrent(address)
                        state.hexEditAddress = address
                        state.sheet = .hexEdit
                    }
                    .onTapGesture(count: 1) {
                        state.setCurrent(address)
                    }
                    .contextMenu { byteContextMenu(address: address) }
                    .help("\(hexAddr(address)) · \(type.displayName)\(patched ? " · 已补丁" : "")，双击编辑")
            } else {
                Text("  ")
                    .font(state.monoFont)
                    .frame(width: hexWidth)
            }
        }
    }

    private func asciiCell(doc: Document, seg: Segment, address: Address,
                           object: (start: Address, length: Int)?) -> some View {
        Group {
            if let byte = seg.byte(at: address) {
                let printable = byte >= 0x20 && byte < 0x7F
                Text(printable ? String(UnicodeScalar(byte)) : ".")
                    .font(state.monoFont)
                    .foregroundColor(printable ? .green : .secondary.opacity(0.5))
                    .frame(width: asciiWidth)
                    .background(cellBackground(address: address, object: object))
                    .contentShape(Rectangle())
                    .onTapGesture(count: 2) {
                        state.setCurrent(address)
                        state.hexEditAddress = address
                        state.sheet = .hexEdit
                    }
                    .onTapGesture(count: 1) {
                        state.setCurrent(address)
                    }
                    .contextMenu { byteContextMenu(address: address) }
            } else {
                Text(" ")
                    .font(state.monoFont)
                    .frame(width: asciiWidth)
            }
        }
    }

    private func byteTypeTextColor(_ type: ByteType) -> Color {
        switch type {
        case .code, .procedure: return .blue
        case .ascii, .unicode: return .green
        case .int8, .int16, .int32, .int64, .structure: return .purple
        case .align: return .orange
        default: return .primary
        }
    }

    @ViewBuilder
    private func byteContextMenu(address: Address) -> some View {
        Button("编辑字节…") {
            state.setCurrent(address)
            state.hexEditAddress = address
            state.sheet = .hexEdit
        }
        Button("转到汇编视图") {
            state.viewMode = .assembly
            state.navigate(to: address)
        }
        Divider()
        Button("标记为数据  D") { state.setCurrent(address); state.markData() }
        Button("标记为 ASCII 字符串  A") { state.setCurrent(address); state.markString(unicode: false) }
        Button("标记为代码  C") { state.setCurrent(address); state.markCode() }
        Button("创建过程  P") { state.setCurrent(address); state.markProcedure() }
        Button("取消定义  U") { state.setCurrent(address); state.markUndefined() }
        Divider()
        Button("复制地址") { copyToPasteboard(hexAddr(address)) }
        if let byte = state.doc?.byte(at: address) {
            Button("复制字节值") { copyToPasteboard(String(format: "0x%02x", byte)) }
        }
    }
}

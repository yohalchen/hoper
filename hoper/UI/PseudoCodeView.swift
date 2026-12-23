import SwiftUI

struct PseudoCodeView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.colorScheme) private var scheme
    @State private var lines: [PseudoLine] = []
    @State private var loadedProcedure: Address = BAD_ADDRESS
    @State private var loadedVersion: Int = -1
    @State private var loadedOptionsKey: String = ""

    var body: some View {
        VStack(spacing: 0) {
            toolbar
            Divider()
            if state.doc == nil {
                emptyText("未打开文件")
            } else if state.currentProcedure == nil {
                emptyText("当前地址不在任何过程中（按 P 创建过程后查看伪代码）")
            } else if lines.isEmpty {
                emptyText("反编译无输出")
            } else {
                ScrollViewReader { proxy in
                    ScrollView([.vertical, .horizontal]) {
                        LazyVStack(alignment: .leading, spacing: 0) {
                            ForEach(lines) { line in
                                lineView(line)
                                    .id(line.id)
                            }
                        }
                        .padding(8)
                    }
                    .onChange(of: state.scrollToken) { _ in
                        if let target = lines.first(where: { $0.address == state.currentAddress }) {
                            withAnimation(.easeInOut(duration: 0.15)) {
                                proxy.scrollTo(target.id, anchor: .leading)
                            }
                        }
                    }
                }
            }
        }
        .onAppear { reloadIfNeeded(force: true) }
        .onChange(of: state.docVersion) { _ in reloadIfNeeded(force: true) }
        .onChange(of: state.currentAddress) { _ in reloadIfNeeded() }
        .onChange(of: optionsKey) { _ in reloadIfNeeded(force: true) }
    }

    private var optionsKey: String {
        let o = state.decompilerOptions
        return "\(o.removeDeadCode)-\(o.showAddresses)-\(o.hideARCCalls)-\(o.showCasts)"
    }

    private var toolbar: some View {
        HStack(spacing: 12) {
            if let proc = state.currentProcedure {
                Text(proc.name)
                    .font(state.monoFontSmall.bold())
                    .lineLimit(1)
                if let signature = proc.signature, !signature.isEmpty {
                    Text(signature)
                        .font(.caption.monospaced())
                        .foregroundColor(.secondary)
                        .lineLimit(1)
                }
            }
            Spacer()
            Menu("显示选项") {
                Toggle("消除死代码", isOn: binding(\.removeDeadCode))
            Toggle("显示地址", isOn: binding(\.showAddresses))
            Toggle("隐藏 ARC 调用", isOn: binding(\.hideARCCalls))
            Toggle("显示类型转换", isOn: binding(\.showCasts))
            }.fixedSize()
            Divider().frame(height: 16)
            Button("重命名变量  N") {
                state.renameVariableOld = ""
                state.sheet = .renameVariable
            }
            Button("复制全部") {
                copyToPasteboard(lines.map {
                    String(repeating: "    ", count: max(0, $0.indent)) + $0.text
                }.joined(separator: "\n"))
                state.log("伪代码已复制到剪贴板（\(lines.count) 行）")
            }
            .disabled(lines.isEmpty)
        }
        .toggleStyle(.checkbox)
        .font(.caption)
        .padding(.horizontal, 8)
        .padding(.vertical, 5)
    }

    private func binding(_ keyPath: WritableKeyPath<DecompilerOptions, Bool>) -> Binding<Bool> {
        Binding(
            get: { state.decompilerOptions[keyPath: keyPath] },
            set: { state.decompilerOptions[keyPath: keyPath] = $0 }
        )
    }

    private func emptyText(_ text: String) -> some View {
        VStack {
            Spacer()
            Text(text).foregroundColor(.secondary)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func lineView(_ line: PseudoLine) -> some View {
        let isCurrent = line.address != nil && line.address == state.currentAddress
        return HStack(spacing: 8) {
            if state.decompilerOptions.showAddresses {
                Text(line.address.map { hexAddrPadded($0, width: 10) } ?? String(repeating: " ", count: 10))
                    .font(state.monoFontSmall)
                    .foregroundColor(.secondary)
            }
            Text(String(repeating: "    ", count: max(0, line.indent)) + line.text)
                .font(state.monoFont)
                .foregroundColor(lineColor(line))
            Spacer(minLength: 20)
        }
        .padding(.horizontal, 6)
        .padding(.vertical, 1)
        .background(isCurrent ? Color.purple.opacity(0.30) : Color.clear)
        .contentShape(Rectangle())
        .onTapGesture(count: 2) {
            doubleClick(line)
        }
        .onTapGesture(count: 1) {
            if let address = line.address {
                state.setCurrent(address)
            }
        }
        .contextMenu {
            if let address = line.address {
                Button("转到汇编 \(hexAddr(address))") {
                    state.viewMode = .assembly
                    state.navigate(to: address)
                }
                Button("复制地址") { copyToPasteboard(hexAddr(address)) }
            }
            Button("重命名变量…  N") {
                state.renameVariableOld = firstIdentifier(in: line.text) ?? ""
                state.sheet = .renameVariable
            }
            Button("复制本行") { copyToPasteboard(line.text) }
        }
    }

    private func lineColor(_ line: PseudoLine) -> Color {
        let text = line.text.trimmingCharacters(in: .whitespaces)
        if text.hasPrefix("//") { return .green }
        if text.hasPrefix("if") || text.hasPrefix("else") || text.hasPrefix("while")
            || text.hasPrefix("for") || text.hasPrefix("return") || text.hasPrefix("switch")
            || text.hasPrefix("case") || text.hasPrefix("goto") {
            return scheme == .dark ? Color(red: 0.8, green: 0.66, blue: 1) : .indigo
        }
        return .primary
    }

    private func doubleClick(_ line: PseudoLine) {
        // 双击函数名/符号跳转：扫描行内标识符，命中标签即跳转
        guard let doc = state.doc else { return }
        for identifier in identifiers(in: line.text) {
            if let address = doc.address(forLabel: identifier)
                ?? doc.address(forLabel: "_" + identifier) {
                state.navigate(to: address)
                return
            }
        }
        if let address = line.address {
            state.viewMode = .assembly
            state.navigate(to: address)
        }
    }

    private func identifiers(in text: String) -> [String] {
        var result: [String] = []
        var current = ""
        for ch in text {
            if ch.isLetter || ch.isNumber || ch == "_" || ch == "$" {
                current.append(ch)
            } else {
                if current.count >= 2 { result.append(current) }
                current = ""
            }
        }
        if current.count >= 2 { result.append(current) }
        return result
    }

    private func firstIdentifier(in text: String) -> String? {
        identifiers(in: text).first
    }

    private func reloadIfNeeded(force: Bool = false) {
        guard let doc = state.doc, let proc = state.currentProcedure else {
            lines = []
            loadedProcedure = BAD_ADDRESS
            return
        }
        if !force && loadedProcedure == proc.entry
            && loadedVersion == state.docVersion
            && loadedOptionsKey == optionsKey {
            return
        }
        loadedProcedure = proc.entry
        loadedVersion = state.docVersion
        loadedOptionsKey = optionsKey
        lines = Decompiler.decompile(doc: doc, procedure: proc, options: state.decompilerOptions)
    }
}

import SwiftUI
import AppKit

struct MainWindowView: View {
    @EnvironmentObject var state: AppState

    @Environment(\.colorScheme) var scheme

    var body: some View {
        GeometryReader { geo in
            VStack(spacing: 0) {
                if state.isAnalyzing {
                    analysisPlaceholder
                } else if state.doc == nil {
                    LaunchWorkspace()
                } else {
                    toolbar
                    navigationBar
                        .padding(.horizontal, 10)
                        .padding(.bottom, 6)
                    HStack(spacing: 10) {
                        if state.showSidebar {
                            SidebarView()
                                .frame(width: min(306, max(248, geo.size.width * 0.2)))
                                .surface()
                        }
                        centerView
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                            .surface(editor: true)
                        if state.showInspector {
                            InspectorsView()
                                .frame(width: min(340, max(268, geo.size.width * 0.205)))
                                .surface()
                        }
                    }.padding(.horizontal, 10)
                }
                if state.showDrawer {
                    drawer
                        .frame(height: min(210, geo.size.height * 0.22))
                        .surface(editor: true)
                        .padding(.horizontal, 10).padding(.top, 8)
                        .padding(.bottom, state.doc == nil ? 10 : 0)
                }
                if state.doc != nil { statusBar.frame(height: 30) }
            }
        }
        .background(WorkspaceBackdrop())
        .tint(scheme == .dark ? Color(red: 0.89, green: 0.78, blue: 1) : Color(red: 0.42, green: 0.16, blue: 0.72))
        .sheet(item: $state.sheet) { kind in
            DialogsView(kind: kind)
                .environmentObject(state)
        }
        .onAppear { state.installKeyMonitorIfNeeded() }
        .navigationTitle(windowTitle)
    }

    private var windowTitle: String {
        guard let doc = state.doc else { return "hoper" }
        return "hoper — \(doc.name)\(doc.dirty ? " •" : "")"
    }

    // MARK: 工具栏

    private var toolbar: some View {
        HStack(spacing: 5) {
            Button { state.openFilePanel() } label: { Image(systemName: "folder") }
                .help("打开文件 ⌘O")
            Button {
                state.goBack()
            } label: { Image(systemName: "chevron.left") }
            .disabled(!state.canGoBack)
            .help("导航后退（Esc）")
            Button {
                state.goForward()
            } label: { Image(systemName: "chevron.right") }
            .disabled(!state.canGoForward)
            .help("导航前进")

            Divider().frame(height: 18)

            markButton("D", help: "标记为数据（int8→16→32→64 循环）") { state.markData() }
            markButton("A", help: "标记为 ASCII 字符串（⇧A 为 Unicode）") { state.markString(unicode: false) }
            markButton("C", help: "标记为代码") { state.markCode() }
            markButton("P", help: "创建过程") { state.markProcedure() }
            markButton("U", help: "取消定义") { state.markUndefined() }

            Divider().frame(height: 18)

            HStack(spacing: 3) {
                ForEach(ViewMode.allCases) { mode in
                    Button { state.viewMode = mode } label: {
                        Text(mode.title).font(.system(size: 12, weight: .semibold)).fixedSize()
                    }
                    .buttonStyle(ToolStyle(selected: state.viewMode == mode))
                    .help(mode.shortTitle + " · Tab 切换视图")
                }
            }

            Divider().frame(height: 18)

            Button {
                state.sheet = .debugger
            } label: {
                Label(state.debugger.isRunning ? "调试中" : "运行/调试",
                      systemImage: state.debugger.isRunning ? "pause.circle" : "play.circle")
            }
            .help("打开调试器")

            Button {
                state.sheet = .find
            } label: {
                Label("搜索", systemImage: "magnifyingglass")
            }
            .help("查找（⌘F）")

            Button {
                state.sheet = .palette
            } label: {
                Image(systemName: "command")
            }
            .help("命令面板（⇧⌘P）")

            Spacer()

            if let doc = state.doc {
                Text("\(doc.name) · \(doc.arch.displayName) · \(hexAddr(state.currentAddress))")
                    .font(.caption.monospaced())
                    .foregroundColor(.secondary)
                    .lineLimit(1)
            }

            Button {
                state.showSidebar.toggle()
            } label: { Image(systemName: "sidebar.left") }
            .help("显示/隐藏侧栏")
            Button {
                state.showInspector.toggle()
            } label: { Image(systemName: "sidebar.right") }
            .help("显示/隐藏检查器")
            Button {
                state.showDrawer.toggle()
            } label: { Image(systemName: "rectangle.bottomthird.inset.filled") }
            .help("显示/隐藏底部抽屉")
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .buttonStyle(ToolStyle())
    }

    private func markButton(_ title: String, help: String, action: @escaping () -> Void) -> some View {
        Button(title, action: action)
            .font(.system(size: 12, weight: .bold, design: .monospaced))
            .buttonStyle(ToolStyle())
            .help(help)
            .disabled(state.doc == nil)
    }

    // MARK: 导航彩条

    private var navigationBar: some View {
        VStack(spacing: 2) {
            GeometryReader { geo in
                Canvas { context, size in
                    drawNavigationBar(context: context, size: size)
                }
                .frame(width: geo.size.width, height: 12)
                .clipShape(Capsule())
                .contentShape(Rectangle())
                .gesture(
                    DragGesture(minimumDistance: 0)
                        .onEnded { value in
                            if let address = address(atBarX: value.location.x, width: geo.size.width) {
                                state.navigate(to: address)
                            }
                        }
                )
                .help("导航彩条：蓝=代码 黄=过程 绿=字符串 紫=数据 橙=对齐 灰=未定义；点击跳转")
            }
            .frame(height: 12)
            HStack(spacing: 12) {
                legendItem(.blue, "代码")
                legendItem(.yellow, "过程")
                legendItem(.green, "字符串")
                legendItem(.purple, "数据")
                legendItem(.orange, "对齐")
                legendItem(.gray, "未定义")
                Spacer()
                if let doc = state.doc, let seg = state.currentSegment {
                    Text("\(seg.name) · \(hexAddr(state.currentAddress))")
                        .font(.caption2.monospaced())
                        .foregroundColor(.secondary)
                    Text("共 \(doc.segments.count) 段")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                }
            }
            .padding(.horizontal, 10)
        }
        .padding(.vertical, 4)
    }

    private func legendItem(_ color: Color, _ title: String) -> some View {
        HStack(spacing: 3) {
            Circle().fill(color).frame(width: 7, height: 7)
            Text(title).font(.caption2).foregroundColor(.secondary)
        }
    }

    /// 全文件按段长度比例映射；每像素列取该区间主导字节类型着色
    private func drawNavigationBar(context: GraphicsContext, size: CGSize) {
        guard let doc = state.doc, !doc.segments.isEmpty else {
            context.fill(Path(CGRect(origin: .zero, size: size)),
                         with: .color(Color.secondary.opacity(0.15)))
            return
        }
        let segments = doc.segments.sorted { $0.start < $1.start }
        let total = segments.reduce(UInt64(0)) { $0 + max(1, $1.length) }
        guard total > 0 else { return }
        var x: CGFloat = 0
        for seg in segments {
            let segWidth = max(2, size.width * CGFloat(seg.length) / CGFloat(total))
            let columns = max(1, Int(segWidth))
            let bytesPerColumn = max(1, seg.bytes.count / columns)
            for column in 0..<columns {
                let start = column * bytesPerColumn
                if start >= seg.byteTypes.count { break }
                // 采样主导类型：取区间内首个非 next 类型，优先代码/过程
                var dominant: ByteType = .undefined
                let end = min(seg.byteTypes.count, start + bytesPerColumn)
                var i = start
                while i < end {
                    let t = seg.byteTypes[i]
                    if t == .procedure { dominant = .procedure; break }
                    if t == .code { dominant = .code }
                    else if (t == .ascii || t == .unicode) && dominant != .code { dominant = t }
                    else if dominant == .undefined && t != .next { dominant = t }
                    i += max(1, bytesPerColumn / 16)
                }
                let rect = CGRect(x: x + CGFloat(column), y: 3, width: 1, height: size.height - 6)
                context.fill(Path(rect), with: .color(byteTypeColor(dominant).opacity(0.85)))
            }
            // 段分隔线
            context.fill(Path(CGRect(x: x, y: 0, width: 1, height: size.height)),
                         with: .color(Color.primary.opacity(0.35)))
            x += segWidth
        }
        // 当前地址红箭头
        if let markerX = barX(for: state.currentAddress, width: size.width) {
            var arrow = Path()
            arrow.move(to: CGPoint(x: markerX, y: size.height))
            arrow.addLine(to: CGPoint(x: markerX - 5, y: size.height - 8))
            arrow.addLine(to: CGPoint(x: markerX + 5, y: size.height - 8))
            arrow.closeSubpath()
            context.fill(arrow, with: .color(.red))
            context.fill(Path(CGRect(x: markerX - 0.5, y: 0, width: 1, height: size.height)),
                         with: .color(.red))
        }
        // 断点标记
        for bp in state.breakpoints {
            if let bpX = barX(for: bp, width: size.width) {
                context.fill(Path(ellipseIn: CGRect(x: bpX - 2.5, y: 1, width: 5, height: 5)),
                             with: .color(.red))
            }
        }
    }

    private func barX(for address: Address, width: CGFloat) -> CGFloat? {
        guard let doc = state.doc else { return nil }
        let segments = doc.segments.sorted { $0.start < $1.start }
        let total = segments.reduce(UInt64(0)) { $0 + max(1, $1.length) }
        guard total > 0 else { return nil }
        var x: CGFloat = 0
        for seg in segments {
            let segWidth = max(2, width * CGFloat(seg.length) / CGFloat(total))
            if seg.contains(address) {
                let fraction = seg.length > 0
                    ? CGFloat(address - seg.start) / CGFloat(seg.length) : 0
                return x + segWidth * fraction
            }
            x += segWidth
        }
        return nil
    }

    private func address(atBarX x: CGFloat, width: CGFloat) -> Address? {
        guard let doc = state.doc else { return nil }
        let segments = doc.segments.sorted { $0.start < $1.start }
        let total = segments.reduce(UInt64(0)) { $0 + max(1, $1.length) }
        guard total > 0 else { return nil }
        var cursor: CGFloat = 0
        for seg in segments {
            let segWidth = max(2, width * CGFloat(seg.length) / CGFloat(total))
            if x >= cursor && x < cursor + segWidth {
                let fraction = segWidth > 0 ? (x - cursor) / segWidth : 0
                let offset = UInt64(Double(seg.length) * Double(min(1, max(0, fraction))))
                return seg.start &+ min(offset, seg.length > 0 ? seg.length - 1 : 0)
            }
            cursor += segWidth
        }
        return segments.last.map { $0.end > 0 ? $0.end - 1 : $0.start }
    }

    // MARK: 中心视图

    @ViewBuilder
    private var centerView: some View {
        switch state.viewMode {
        case .assembly: AssemblyView()
        case .cfg: CFGView()
        case .pseudo: PseudoCodeView()
        case .hex: HexView()
        }
    }

    private var analysisPlaceholder: some View {
        VStack(spacing: 14) {
            Spacer()
            ProgressView(value: state.analysisProgress ?? 0)
                .frame(width: 380)
            Text(state.analysisStage.isEmpty ? "分析中…" : state.analysisStage)
                .font(.headline)
            Text("\(Int((state.analysisProgress ?? 0) * 100))%")
                .font(.caption.monospaced())
                .foregroundColor(.secondary)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    // MARK: 底部抽屉

    private var drawer: some View {
        VStack(spacing: 0) {
            HStack {
                ForEach(DrawerTab.allCases) { tab in
                    Button(tab.title) { state.drawerTab = tab }
                        .buttonStyle(ToolStyle(selected: state.drawerTab == tab))
                }
                Spacer()
                if state.drawerTab == .log {
                    Button("清空日志") { state.logLines = [] }
                        .font(.caption)
                    Button("复制日志") { copyToPasteboard(state.logLines.joined(separator: "\n")) }
                        .font(.caption)
                }
                if state.drawerTab == .problems, let doc = state.doc {
                    Text("\(doc.problems.count) 个问题")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    Button("打开问题窗口") { state.sheet = .problems }
                        .font(.caption)
                }
                Button { state.showDrawer = false } label: { Image(systemName: "xmark") }
                    .buttonStyle(.plain).help("收起控制台")
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            Divider()
            switch state.drawerTab {
            case .log:
                logList(state.logLines, emptyText: "暂无日志")
            case .python:
                PythonConsoleView()
            case .debugger:
                DebuggerConsoleView(debugger: state.debugger)
            case .problems:
                if let doc = state.doc {
                    logList(doc.problems, emptyText: "未发现问题")
                } else {
                    logList([], emptyText: "未打开文件")
                }
            }
        }
    }

    private func logList(_ lines: [String], emptyText: String) -> some View {
        Group {
            if lines.isEmpty {
                VStack {
                    Spacer()
                    Text(emptyText).foregroundColor(.secondary)
                    Spacer()
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 1) {
                            ForEach(Array(lines.enumerated()), id: \.offset) { index, line in
                                Text(line)
                                    .font(state.monoFontSmall)
                                    .textSelection(.enabled)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .id(index)
                            }
                        }
                        .padding(8)
                    }
                    .onChange(of: lines.count) { count in
                        if count > 0 {
                            proxy.scrollTo(count - 1, anchor: .bottom)
                        }
                    }
                    .onAppear {
                        if !lines.isEmpty {
                            proxy.scrollTo(lines.count - 1, anchor: .bottom)
                        }
                    }
                }
            }
        }
    }

    private var statusBar: some View {
        HStack(spacing: 12) {
            Button { state.showDrawer.toggle() } label: { Image(systemName: "terminal") }
                .buttonStyle(.plain).help("显示或收起控制台")
            Text(state.statusMessage)
                .font(.caption)
                .lineLimit(1)
            Spacer()
            if let doc = state.doc {
                Text("\(doc.allProcedures.count) 个过程 · \(doc.allLabels.count) 个标签 · \(doc.allStrings.count) 个字符串 · 补丁 \(doc.patchedByteCount) 字节\(doc.dirty ? " · 未保存" : "")")
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
            Text(state.viewMode.title)
                .font(.caption.bold())
                .foregroundColor(.secondary)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 4)
    }
}

// MARK: - Python 控制台

struct PythonConsoleView: View {
    @EnvironmentObject var state: AppState
    @State private var input: String = ""

    var body: some View {
        VStack(spacing: 0) {
            if state.pythonLines.isEmpty {
                VStack {
                    Spacer()
                    Text("在下方输入 Python 代码并回车运行（多行脚本请用「脚本」菜单的脚本编辑器）")
                        .foregroundColor(.secondary)
                        .font(.caption)
                    Spacer()
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 1) {
                            ForEach(Array(state.pythonLines.enumerated()), id: \.offset) { index, line in
                                Text(line)
                                    .font(state.monoFontSmall)
                                    .textSelection(.enabled)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .id(index)
                            }
                        }
                        .padding(8)
                    }
                    .onChange(of: state.pythonLines.count) { count in
                        if count > 0 { proxy.scrollTo(count - 1, anchor: .bottom) }
                    }
                }
            }
            Divider()
            HStack(spacing: 6) {
                Text(">>>")
                    .font(state.monoFontSmall.bold())
                    .foregroundColor(.secondary)
                TextField("Python 代码，如 print(hex(doc.entryPoint))", text: $input)
                    .textFieldStyle(.plain)
                    .font(state.monoFontSmall)
                    .onSubmit { runInput() }
                Button("运行") { runInput() }
                    .font(.caption)
                Button("脚本编辑器…") { state.sheet = .scriptEditor }
                    .font(.caption)
                Button("清空") { state.pythonLines = [] }
                    .font(.caption)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
        }
    }

    private func runInput() {
        let code = input.trimmingCharacters(in: .whitespaces)
        guard !code.isEmpty else { return }
        state.pythonLines.append(">>> \(code)")
        input = ""
        state.runScript(code)
    }
}

// MARK: - 调试控制台（抽屉版）

struct DebuggerConsoleView: View {
    @EnvironmentObject var state: AppState
    @ObservedObject var debugger: DebuggerSession
    @State private var input: String = ""

    private let knownCommands = ["continue", "step", "next", "finish", "interrupt",
                                 "register read", "thread list", "bt", "memory read",
                                 "breakpoint list", "process status"]

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Circle()
                    .fill(debugger.isRunning ? Color.green : Color.gray)
                    .frame(width: 8, height: 8)
                Text(debugger.isRunning ? "调试会话运行中" : "调试会话未启动")
                    .font(.caption)
                if let pc = debugger.currentPC {
                    Text("PC \(hexAddr(pc))")
                        .font(.caption.monospaced())
                }
                if debugger.slide != 0 {
                    Text("slide \(hexAddr(debugger.slide))")
                        .font(.caption.monospaced())
                        .foregroundColor(.secondary)
                }
                Spacer()
                Button("继续 F5") { debugger.continueExecution() }
                    .disabled(!debugger.isRunning)
                Button("单步进入 F7") { debugger.stepInto() }
                    .disabled(!debugger.isRunning)
                Button("单步越过 F8") { debugger.stepOver() }
                    .disabled(!debugger.isRunning)
                Button("打开调试器…") { state.sheet = .debugger }
            }
            .font(.caption)
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            Divider()
            if debugger.consoleLines.isEmpty {
                VStack {
                    Spacer()
                    Text("暂无调试输出")
                        .foregroundColor(.secondary)
                        .font(.caption)
                    Spacer()
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 1) {
                            ForEach(Array(debugger.consoleLines.enumerated()), id: \.offset) { index, line in
                                Text(line)
                                    .font(state.monoFontSmall)
                                    .textSelection(.enabled)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .id(index)
                            }
                        }
                        .padding(8)
                    }
                    .onChange(of: debugger.consoleLines.count) { count in
                        if count > 0 { proxy.scrollTo(count - 1, anchor: .bottom) }
                    }
                }
            }
            if !completionSuggestions.isEmpty {
                HStack(spacing: 6) {
                    Text("补全：")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                    ForEach(completionSuggestions, id: \.self) { suggestion in
                        Button(suggestion) { input = suggestion }
                            .font(.caption2.monospaced())
                            .buttonStyle(.bordered)
                    }
                    Spacer()
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 3)
            }
            Divider()
            HStack(spacing: 6) {
                Text("(lldb)")
                    .font(state.monoFontSmall.bold())
                    .foregroundColor(.secondary)
                TextField("调试命令", text: $input)
                    .textFieldStyle(.plain)
                    .font(state.monoFontSmall)
                    .onSubmit { runInput() }
                Button("执行") { runInput() }
                    .font(.caption)
                    .disabled(!debugger.isRunning)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
        }
    }

    private var completionSuggestions: [String] {
        let text = input.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty else { return [] }
        return knownCommands.filter { $0.hasPrefix(text) && $0 != text }.prefix(6).map { $0 }
    }

    private func runInput() {
        let command = input.trimmingCharacters(in: .whitespaces)
        guard !command.isEmpty else { return }
        input = ""
        debugger.executeCommand(command)
    }
}

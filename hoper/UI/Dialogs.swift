import SwiftUI
import AppKit

// MARK: - 弹窗分发

struct DialogsView: View {
    @EnvironmentObject var state: AppState
    var kind: SheetKind

    var body: some View {
        switch kind {
        case .slicePicker: SlicePickerView()
        case .loadOptions: LoadOptionsView()
        case .gotoAddress: GotoView()
        case .find: FindView()
        case .palette: CommandPaletteView()
        case .segments: SegmentsView()
        case .rebase: RebaseView()
        case .typeEditor: TypeEditorView()
        case .signature: SignatureView()
        case .locals: LocalsView()
        case .makeArray: MakeArrayView()
        case .callGraph: CallGraphView()
        case .problems: ProblemsView()
        case .preferences: PreferencesSheetView()
        case .scriptEditor: ScriptEditorView()
        case .debugger: DebuggerView(debugger: state.debugger)
        case .binDiff: BinDiffView()
        case .patchList: PatchListView()
        case .produceExecutable: ProduceExecutableView()
        case .about: AboutView()
        case .rename: RenameView()
        case .comment: CommentDialogView()
        case .xrefs: XRefsDialogView()
        case .assemble: AssembleView()
        case .switchHint: SwitchHintView()
        case .renameVariable: RenameVariableView()
        case .hexEdit: HexEditView()
        case .cfgNodeEdit: CFGNodeEditView()
        case .importsExports: ImportsExportsView()
        }
    }
}

// MARK: - 通用组件与表达式解析

struct SheetHeader: View {
    @EnvironmentObject var state: AppState
    var title: String
    var body: some View {
        HStack {
            Text(title).font(.headline)
            Spacer()
            Button("关闭") { state.sheet = nil }
                .keyboardShortcut(.cancelAction)
        }
    }
}

/// 解析地址表达式：0x1000 / _main / _main+0x24 / _main-16 / +0x24（相对过程入口）
func evalAddressExpression(_ text: String, doc: Document, current: Address) -> Address? {
    let trimmed = text.trimmingCharacters(in: .whitespaces)
    guard !trimmed.isEmpty else { return nil }
    // 找最后一个不在开头位置的 + / - 作为运算符
    var splitIndex: String.Index? = nil
    var isPlus = true
    var idx = trimmed.index(after: trimmed.startIndex)
    while idx < trimmed.endIndex {
        let ch = trimmed[idx]
        if ch == "+" || ch == "-" {
            splitIndex = idx
            isPlus = ch == "+"
        }
        idx = trimmed.index(after: idx)
    }
    func baseValue(_ part: String) -> Address? {
        let p = part.trimmingCharacters(in: .whitespaces)
        if p.isEmpty {
            // "+0x24" 相对当前过程入口
            return doc.procedure(containing: current)?.entry ?? current
        }
        if let number = parseNumber(p) { return number }
        if let address = doc.address(forLabel: p) { return address }
        if let address = doc.address(forLabel: "_" + p) { return address }
        return nil
    }
    if let split = splitIndex {
        let left = String(trimmed[..<split])
        let right = String(trimmed[trimmed.index(after: split)...])
        guard let base = baseValue(left), let offset = parseNumber(right) else { return nil }
        return isPlus ? base &+ offset : base &- offset
    }
    return baseValue(trimmed)
}

// MARK: - FAT / AR / dyld 切片选择

struct SlicePickerView: View {
    @EnvironmentObject var state: AppState

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "选择要加载的内容")
            Text("\(state.pendingFileURL?.lastPathComponent ?? "") · 识别为 \(state.pendingDetect)")
                .foregroundColor(.secondary)
                .font(.caption)

            if state.pendingSlices.count > 1 {
                Text("FAT 通用二进制切片").font(.subheadline.bold())
                List(state.pendingSlices) { slice in
                    HStack {
                        Text(slice.arch.displayName).bold()
                        Spacer()
                        Text("偏移 \(hexAddr(slice.offset)) · 大小 \(slice.size) · 对齐 2^\(slice.align)")
                            .font(.caption.monospaced())
                            .foregroundColor(.secondary)
                        Button("加载") {
                            var options = LoadOptions()
                            options.sliceIndex = slice.index
                            state.sheet = nil
                            state.loadPending(options: options)
                        }
                    }
                }
                .frame(height: 180)
            }

            if state.pendingMembers.count > 1 {
                Text("AR 静态库成员").font(.subheadline.bold())
                List(state.pendingMembers) { member in
                    HStack {
                        Text(member.name).font(state.monoFontSmall)
                        Spacer()
                        Text("偏移 \(hexAddr(member.offset)) · 大小 \(member.size)")
                            .font(.caption.monospaced())
                            .foregroundColor(.secondary)
                        Button("加载") {
                            var options = LoadOptions()
                            options.memberIndex = member.index
                            state.sheet = nil
                            state.loadPending(options: options)
                        }
                    }
                }
                .frame(height: 220)
            }

            if !state.pendingImages.isEmpty {
                Text("dyld 共享缓存镜像（\(state.pendingImages.count)）").font(.subheadline.bold())
                List(Array(state.pendingImages.enumerated()), id: \.offset) { imageIndex, image in
                    HStack {
                        Text(image)
                            .font(state.monoFontSmall)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Spacer()
                        Button("加载") {
                            var options = LoadOptions()
                            options.forceLoader = "DYLD"
                            options.memberIndex = imageIndex
                            state.sheet = nil
                            state.loadPending(options: options, nameOverride: image)
                        }
                    }
                }
                .frame(height: 260)
            }

            HStack {
                Button("以高级选项加载…") { state.sheet = .loadOptions }
                Spacer()
                Button("取消") { state.sheet = nil }
            }
        }
        .padding(16)
        .frame(width: 640)
    }
}

// MARK: - 加载选项（RAW 等）

struct LoadOptionsView: View {
    @EnvironmentObject var state: AppState
    @State private var arch: Architecture = .aarch64
    @State private var forceLoader: String = ""
    @State private var rawBaseText: String = "0x100000000"
    @State private var rawEntryText: String = "0"
    @State private var rawOffsetText: String = "0"
    @State private var rawLengthText: String = "0"
    @State private var rawContainsCode: Bool = true
    @State private var sliceIndexText: String = ""
    @State private var memberIndexText: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "加载选项")
            Text("\(state.pendingFileURL?.lastPathComponent ?? "") · 识别为 \(state.pendingDetect)")
                .foregroundColor(.secondary)
                .font(.caption)

            Form {
                Picker("架构", selection: $arch) {
                    ForEach(Architecture.allCases, id: \.rawValue) { item in
                        Text(item.displayName).tag(item)
                    }
                }
                Picker("强制加载器", selection: $forceLoader) {
                    Text("自动").tag("")
                    Text("Mach-O").tag("Mach-O")
                    Text("ELF").tag("ELF")
                    Text("PE").tag("PE")
                    Text("FAT").tag("FAT")
                    Text("AR").tag("AR")
                    Text("RAW").tag("RAW")
                    Text("DYLD").tag("DYLD")
                }
                TextField("RAW 基址", text: $rawBaseText)
                TextField("RAW 入口（0 = 基址）", text: $rawEntryText)
                TextField("RAW 文件偏移", text: $rawOffsetText)
                TextField("RAW 长度（0 = 全部）", text: $rawLengthText)
                Toggle("RAW 内容包含代码", isOn: $rawContainsCode)
                TextField("FAT 切片索引（留空自动）", text: $sliceIndexText)
                TextField("AR 成员索引（留空自动）", text: $memberIndexText)
            }
            .frame(height: 300)

            HStack {
                Spacer()
                Button("取消") { state.sheet = nil }
                Button("加载") {
                    var options = LoadOptions()
                    options.archPreference = arch
                    options.forceLoader = forceLoader.isEmpty ? nil : forceLoader
                    options.rawBase = parseNumber(rawBaseText) ?? 0x100000000
                    options.rawEntry = parseNumber(rawEntryText) ?? 0
                    options.rawOffset = parseNumber(rawOffsetText) ?? 0
                    options.rawLength = parseNumber(rawLengthText) ?? 0
                    options.rawContainsCode = rawContainsCode
                    options.sliceIndex = Int(sliceIndexText)
                    options.memberIndex = Int(memberIndexText)
                    state.sheet = nil
                    state.loadPending(options: options)
                }
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(16)
        .frame(width: 520)
    }
}

// MARK: - Goto

struct GotoView: View {
    @EnvironmentObject var state: AppState
    @State private var text: String = ""
    @State private var error: String = ""
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "转到地址 / 符号")
            TextField("地址、符号或表达式，如 0x100000f50、_main、_main+0x24、+0x24", text: $text)
                .textFieldStyle(.roundedBorder)
                .font(state.monoFont)
                .focused($focused)
                .onSubmit { go() }
            if !error.isEmpty {
                Text(error).foregroundColor(.red).font(.caption)
            }
            if let doc = state.doc {
                Text("匹配的符号").font(.subheadline.bold())
                List(Array(candidateLabels(doc: doc).prefix(100).enumerated()), id: \.offset) { _, item in
                    HStack {
                        Text(item.name).font(state.monoFontSmall)
                        Spacer()
                        Text(hexAddr(item.address))
                            .font(.caption.monospaced())
                            .foregroundColor(.secondary)
                    }
                    .contentShape(Rectangle())
                    .onTapGesture(count: 2) {
                        state.sheet = nil
                        state.navigate(to: item.address)
                    }
                    .onTapGesture(count: 1) {
                        text = item.name
                    }
                }
                .frame(height: 220)
            }
            HStack {
                Spacer()
                Button("取消") { state.sheet = nil }
                Button("转到") { go() }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(16)
        .frame(width: 560)
        .onAppear { focused = true }
    }

    private func candidateLabels(doc: Document) -> [(address: Address, name: String)] {
        let query = text.trimmingCharacters(in: .whitespaces)
        let labels = doc.allLabels
        if query.isEmpty { return Array(labels.prefix(100)) }
        if state.fuzzySearch {
            let matched = Set(FuzzySearch.matches(query: query, candidates: labels.map { $0.name }))
            return labels.filter { matched.contains($0.name) }
        }
        return labels.filter { $0.name.lowercased().contains(query.lowercased()) }
    }

    private func go() {
        guard let doc = state.doc else {
            error = "没有打开的文档"
            return
        }
        if let address = evalAddressExpression(text, doc: doc, current: state.currentAddress) {
            state.sheet = nil
            state.navigate(to: address)
        } else {
            error = "无法解析：\(text)"
        }
    }
}

// MARK: - Find（String / Hex 字节 / Hex 正则 / 立即数）

struct FindView: View {
    @EnvironmentObject var state: AppState
    @State private var mode: String = "string"
    @State private var query: String = ""
    @State private var utf16: Bool = false
    @State private var results: [Address] = []
    @State private var status: String = ""
    @State private var searching: Bool = false
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "查找")
            Picker("", selection: $mode) {
                Text("字符串").tag("string")
                Text("Hex 字节").tag("hex")
                Text("Hex 正则").tag("regex")
                Text("立即数").tag("immediate")
            }
            .pickerStyle(.segmented)
            .labelsHidden()

            TextField(placeholder, text: $query)
                .textFieldStyle(.roundedBorder)
                .font(state.monoFont)
                .focused($focused)
                .onSubmit { runSearch() }

            HStack {
                if mode == "string" {
                    Toggle("同时搜索 UTF-16LE", isOn: $utf16)
                        .toggleStyle(.checkbox)
                        .font(.caption)
                }
                if mode == "regex" {
                    Text("nibble 语法：.. 任意字节，[168ab] 集合，(48|66)?(30|31)c0 分组/或")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                }
                if mode == "hex" {
                    Text("如 48 8b ?? 05，?? 为通配")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                }
                Spacer()
                if searching { ProgressView().controlSize(.small) }
                Button("搜索") { runSearch() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(searching || query.isEmpty)
            }

            if !status.isEmpty {
                Text(status).font(.caption).foregroundColor(.secondary)
            }

            List(Array(results.enumerated()), id: \.offset) { _, address in
                HStack {
                    Text(hexAddr(address)).font(state.monoFontSmall)
                    Text(state.doc?.displayLabel(at: address) ?? "")
                        .foregroundColor(.purple)
                        .font(.caption)
                    Text(contextText(address))
                        .font(.caption)
                        .foregroundColor(.secondary)
                        .lineLimit(1)
                    Spacer()
                    Text(state.doc?.segment(containing: address)?.name ?? "")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                }
                .contentShape(Rectangle())
                .onTapGesture(count: 2) {
                    state.sheet = nil
                    state.navigate(to: address)
                }
                .onTapGesture(count: 1) {
                    state.setCurrent(address)
                }
            }
            .frame(height: 280)

            HStack {
                Button("上一个") { jumpResult(delta: -1) }
                    .disabled(results.isEmpty)
                Button("下一个") { jumpResult(delta: 1) }
                    .disabled(results.isEmpty)
                Spacer()
                Button("关闭") { state.sheet = nil }
            }
        }
        .padding(16)
        .frame(width: 640)
        .onAppear { focused = true }
    }

    private var placeholder: String {
        switch mode {
        case "string": return "要搜索的字符串"
        case "hex": return "Hex 字节序列，如 48 8b ?? 05"
        case "regex": return "十六进制正则，如 (48|66)?(30|31)c0"
        default: return "立即数值，如 0xdeadbeef 或 12345"
        }
    }

    private func contextText(_ address: Address) -> String {
        guard let doc = state.doc else { return "" }
        if let ins = doc.instruction(at: address) { return ins.text }
        if let cstr = doc.readCString(at: address) { return "\"\(cstr)\"" }
        return ""
    }

    private func jumpResult(delta: Int) {
        guard !results.isEmpty else { return }
        var index = state.searchIndex + delta
        if index < 0 { index = results.count - 1 }
        if index >= results.count { index = 0 }
        state.searchIndex = index
        state.navigate(to: results[index])
        status = "第 \(index + 1) / \(results.count) 个结果"
    }

    private func runSearch() {
        guard let doc = state.doc else {
            status = "没有打开的文档"
            return
        }
        let queryText = query
        let searchMode = mode
        let includeUTF16 = utf16
        searching = true
        status = "搜索中…"
        DispatchQueue.global(qos: .userInitiated).async {
            var found: [Address] = []
            var message = ""
            switch searchMode {
            case "string":
                found = FindView.scanBytes(doc: doc, pattern: Array(queryText.utf8).map { Optional($0) })
                if includeUTF16 {
                    var utf16Pattern: [UInt8?] = []
                    for byte in Array(queryText.utf8) {
                        utf16Pattern.append(byte)
                        utf16Pattern.append(0)
                    }
                    found += FindView.scanBytes(doc: doc, pattern: utf16Pattern)
                    found = Array(Set(found)).sorted()
                }
            case "hex":
                if let pattern = FindView.parseHexPattern(queryText) {
                    found = FindView.scanBytes(doc: doc, pattern: pattern)
                } else {
                    message = "Hex 模式解析失败"
                }
            case "regex":
                do {
                    found = try HexRegex.search(pattern: queryText, in: doc, limit: 5000)
                } catch {
                    message = "Hex 正则错误：\(error.localizedDescription)"
                }
            default: // immediate
                if let value = parseNumber(queryText) {
                    found = FindView.scanImmediate(doc: doc, value: value)
                } else {
                    message = "立即数解析失败"
                }
            }
            if found.count > 5000 {
                found = Array(found.prefix(5000))
                message = "结果过多，仅显示前 5000 个"
            }
            let finalFound = found
            let finalMessage = message
            DispatchQueue.main.async {
                searching = false
                results = finalFound
                state.searchResults = finalFound
                state.searchIndex = finalFound.isEmpty ? -1 : 0
                status = finalMessage.isEmpty ? "找到 \(finalFound.count) 个结果（双击跳转）" : finalMessage
                state.log("查找「\(queryText)」：\(finalFound.count) 个结果")
            }
        }
    }

    static func scanBytes(doc: Document, pattern: [UInt8?]) -> [Address] {
        guard !pattern.isEmpty else { return [] }
        var found: [Address] = []
        for seg in doc.segments {
            guard seg.bytes.count >= pattern.count else { continue }
            let limit = seg.bytes.count - pattern.count
            var i = 0
            while i <= limit {
                var matched = true
                for j in 0..<pattern.count {
                    if let expected = pattern[j], seg.bytes[i + j] != expected {
                        matched = false
                        break
                    }
                }
                if matched {
                    found.append(seg.start &+ Address(i))
                    if found.count >= 5000 { return found }
                }
                i += 1
            }
        }
        return found
    }

    static func parseHexPattern(_ text: String) -> [UInt8?]? {
        let cleaned = text.replacingOccurrences(of: " ", with: "")
            .replacingOccurrences(of: ",", with: "")
        guard cleaned.count % 2 == 0, !cleaned.isEmpty else { return nil }
        var pattern: [UInt8?] = []
        var index = cleaned.startIndex
        while index < cleaned.endIndex {
            let next = cleaned.index(index, offsetBy: 2)
            let pair = String(cleaned[index..<next])
            if pair == "??" {
                pattern.append(nil)
            } else if let byte = UInt8(pair, radix: 16) {
                pattern.append(byte)
            } else {
                return nil
            }
            index = next
        }
        return pattern
    }

    static func scanImmediate(doc: Document, value: UInt64) -> [Address] {
        var found = Set<Address>()
        for size in [4, 8] {
            var le: [UInt8?] = []
            var be: [UInt8?] = []
            for i in 0..<size {
                le.append(UInt8((value >> (8 * i)) & 0xFF))
                be.append(UInt8((value >> (8 * (size - 1 - i))) & 0xFF))
            }
            // 4 字节模式要求高 4 字节为零才有意义
            if size == 4 && value > 0xFFFF_FFFF { continue }
            for address in scanBytes(doc: doc, pattern: le) { found.insert(address) }
            for address in scanBytes(doc: doc, pattern: be) { found.insert(address) }
        }
        return found.sorted()
    }
}

// MARK: - Command Palette

struct CommandPaletteView: View {
    @EnvironmentObject var state: AppState
    @State private var query: String = ""
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "命令面板")
            TextField("模糊搜索命令…", text: $query)
                .textFieldStyle(.roundedBorder)
                .font(state.monoFont)
                .focused($focused)
                .onSubmit {
                    if let first = filteredCommands.first {
                        run(first)
                    }
                }
            List(filteredCommands) { command in
                HStack {
                    Text(command.title)
                    Spacer()
                    Text(state.shortcutLabel(for: command))
                        .font(.caption.monospaced())
                        .foregroundColor(.secondary)
                }
                .contentShape(Rectangle())
                .onTapGesture { run(command) }
            }
            .frame(height: 380)
        }
        .padding(16)
        .frame(width: 560)
        .onAppear { focused = true }
    }

    private var filteredCommands: [HoperCommand] {
        let q = query.trimmingCharacters(in: .whitespaces)
        if q.isEmpty { return AppState.allCommands }
        if state.fuzzySearch {
            let matched = Set(FuzzySearch.matches(query: q,
                                                  candidates: AppState.allCommands.map { $0.title }))
            return AppState.allCommands.filter { matched.contains($0.title) }
        }
        return AppState.allCommands.filter { $0.title.lowercased().contains(q.lowercased()) }
    }

    private func run(_ command: HoperCommand) {
        state.sheet = nil
        // 等弹窗关闭后再执行（命令可能打开另一个弹窗）
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.12) {
            state.executeCommand(command.id)
        }
    }
}

// MARK: - 段/节管理

struct SegmentsView: View {
    @EnvironmentObject var state: AppState
    @State private var selectedID: Int? = nil
    @State private var editName: String = ""
    @State private var editPermissions: String = "r-x"
    @State private var editStartText: String = ""
    @State private var newName: String = "__new"
    @State private var newStartText: String = "0x200000000"
    @State private var newLengthText: String = "0x1000"
    @State private var newPermissions: String = "rw-"
    @State private var status: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "段 / 节管理")
            if let doc = state.doc {
                List(doc.segments.sorted { $0.start < $1.start }) { seg in
                    HStack {
                        Text(seg.name).bold().font(state.monoFontSmall)
                        Spacer()
                        Text("\(hexAddr(seg.start)) – \(hexAddr(seg.end))")
                            .font(.caption.monospaced())
                        Text(seg.permissions).font(.caption.monospaced())
                        Text("\(seg.length) 字节 · \(seg.sections.count) 节")
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                    .contentShape(Rectangle())
                    .background(selectedID == seg.id ? Color.accentColor.opacity(0.18) : Color.clear)
                    .onTapGesture {
                        selectedID = seg.id
                        editName = seg.name
                        editPermissions = seg.permissions
                        editStartText = hexAddr(seg.start)
                    }
                    .onTapGesture(count: 2) {
                        state.sheet = nil
                        state.navigate(to: seg.start)
                    }
                }
                .frame(height: 170)

                if let seg = selectedSegment(doc: doc) {
                    Text("节（\(seg.name)）").font(.subheadline.bold())
                    if seg.sections.isEmpty {
                        Text("无节信息").font(.caption).foregroundColor(.secondary)
                    } else {
                        List(seg.sections) { sec in
                            HStack {
                                Text("\(sec.segmentName)/\(sec.name)").font(state.monoFontSmall)
                                Spacer()
                                Text("\(hexAddr(sec.start)) – \(hexAddr(sec.end)) · 文件偏移 \(hexAddr(sec.fileOffset))")
                                    .font(.caption.monospaced())
                                    .foregroundColor(.secondary)
                            }
                            .contentShape(Rectangle())
                            .onTapGesture(count: 2) {
                                state.sheet = nil
                                state.navigate(to: sec.start)
                            }
                        }
                        .frame(height: 110)
                    }

                    GroupBox("编辑所选段") {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text("名称").frame(width: 70, alignment: .leading)
                                TextField("段名", text: $editName).textFieldStyle(.roundedBorder)
                                Text("权限").frame(width: 40)
                                TextField("r-x", text: $editPermissions)
                                    .textFieldStyle(.roundedBorder)
                                    .frame(width: 70)
                            }
                            HStack {
                                Text("起始地址").frame(width: 70, alignment: .leading)
                                TextField("0x…", text: $editStartText).textFieldStyle(.roundedBorder)
                                Text("（修改将平移段内全部标签/过程/指令）")
                                    .font(.caption2)
                                    .foregroundColor(.secondary)
                            }
                            HStack {
                                Button("应用编辑") { applyEdit(doc: doc, seg: seg) }
                                Button("删除此段", role: .destructive) {
                                    doc.segments.removeAll { $0.id == seg.id }
                                    doc.dirty = true
                                    selectedID = nil
                                    status = "段 \(seg.name) 已删除"
                                    state.bumpDoc()
                                }
                                Spacer()
                            }
                        }
                        .padding(6)
                    }
                }

                GroupBox("新建段") {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text("名称").frame(width: 70, alignment: .leading)
                            TextField("段名", text: $newName).textFieldStyle(.roundedBorder)
                            Text("权限").frame(width: 40)
                            TextField("rw-", text: $newPermissions)
                                .textFieldStyle(.roundedBorder)
                                .frame(width: 70)
                        }
                        HStack {
                            Text("起始地址").frame(width: 70, alignment: .leading)
                            TextField("0x…", text: $newStartText).textFieldStyle(.roundedBorder)
                            Text("长度").frame(width: 40)
                            TextField("0x1000", text: $newLengthText)
                                .textFieldStyle(.roundedBorder)
                                .frame(width: 110)
                        }
                        Button("创建段（零填充）") { createSegment(doc: doc) }
                    }
                    .padding(6)
                }

                if !status.isEmpty {
                    Text(status).font(.caption).foregroundColor(.secondary)
                }
                HStack {
                    Button("重定位基址（Rebase）…") { state.sheet = .rebase }
                    Spacer()
                    Button("关闭") { state.sheet = nil }
                }
            } else {
                Text("没有打开的文档").foregroundColor(.secondary)
            }
        }
        .padding(16)
        .frame(width: 680)
    }

    private func selectedSegment(doc: Document) -> Segment? {
        if let selectedID, let seg = doc.segments.first(where: { $0.id == selectedID }) {
            return seg
        }
        return state.currentSegment ?? doc.segments.first
    }

    private func applyEdit(doc: Document, seg: Segment) {
        seg.name = editName.isEmpty ? seg.name : editName
        if editPermissions.count == 3 { seg.permissions = editPermissions }
        if let newStart = parseNumber(editStartText), newStart != seg.start {
            shiftSegment(doc: doc, seg: seg, to: newStart)
            status = "段已平移到 \(hexAddr(newStart))（段内交叉引用已清除，可重新分析重建）"
        } else {
            status = "段编辑已应用"
        }
        doc.dirty = true
        state.bumpDoc()
    }

    private func shiftSegment(doc: Document, seg: Segment, to newStart: Address) {
        let delta = Int64(bitPattern: newStart) &- Int64(bitPattern: seg.start)
        func shift(_ a: Address) -> Address { Address(bitPattern: Int64(bitPattern: a) &+ delta) }
        let oldRange = seg.start..<seg.end
        seg.start = newStart
        seg.sections = seg.sections.map { var s = $0; s.start = shift(s.start); return s }
        seg.labels = Dictionary(uniqueKeysWithValues: seg.labels.map { (shift($0.key), $0.value) })
        seg.demangledLabels = Dictionary(uniqueKeysWithValues: seg.demangledLabels.map { (shift($0.key), $0.value) })
        seg.prefixComments = Dictionary(uniqueKeysWithValues: seg.prefixComments.map { (shift($0.key), $0.value) })
        seg.inlineComments = Dictionary(uniqueKeysWithValues: seg.inlineComments.map { (shift($0.key), $0.value) })
        seg.arrays = Dictionary(uniqueKeysWithValues: seg.arrays.map { (shift($0.key), $0.value) })
        seg.structsAt = Dictionary(uniqueKeysWithValues: seg.structsAt.map { (shift($0.key), $0.value) })
        seg.stringsIndex = seg.stringsIndex.map(shift)
        seg.procedures = Dictionary(uniqueKeysWithValues: seg.procedures.map { key, value in
            var proc = value
            proc.entry = shift(value.entry)
            if proc.end != 0 { proc.end = shift(value.end) }
            proc.blocks = value.blocks.map {
                BasicBlock(start: shift($0.start), end: shift($0.end),
                           successors: $0.successors.map(shift),
                           predecessors: $0.predecessors.map(shift))
            }
            proc.localLabels = Dictionary(uniqueKeysWithValues: value.localLabels.map { (shift($0.key), $0.value) })
            return (shift(key), proc)
        })
        seg.instructions = Dictionary(uniqueKeysWithValues: seg.instructions.map { key, value in
            var ins = value
            ins.address = shift(value.address)
            ins.branchTarget = value.branchTarget.map(shift)
            ins.memRefs = value.memRefs.map(shift)
            return (shift(key), ins)
        })
        seg.xrefsTo = [:]
        seg.xrefsFrom = [:]
        // 文档级字典中落在旧范围内的键一并平移
        doc.bookmarks = Dictionary(uniqueKeysWithValues: doc.bookmarks.map {
            (oldRange.contains($0.key) ? shift($0.key) : $0.key, $0.value)
        })
        doc.colors = Dictionary(uniqueKeysWithValues: doc.colors.map {
            (oldRange.contains($0.key) ? shift($0.key) : $0.key, $0.value)
        })
        doc.tagsByAddress = Dictionary(uniqueKeysWithValues: doc.tagsByAddress.map {
            (oldRange.contains($0.key) ? shift($0.key) : $0.key, $0.value)
        })
        if oldRange.contains(state.currentAddress) {
            state.currentAddress = shift(state.currentAddress)
        }
    }

    private func createSegment(doc: Document) {
        guard let start = parseNumber(newStartText),
              let length = parseNumber(newLengthText), length > 0, length <= 0x4000_0000 else {
            status = "起始地址/长度无效"
            return
        }
        if doc.segments.contains(where: { start < $0.end && $0.start < start &+ length }) {
            status = "与现有段地址重叠，未创建"
            return
        }
        let nextID = (doc.segments.map { $0.id }.max() ?? -1) + 1
        let seg = Segment(id: nextID,
                          name: newName.isEmpty ? "__new" : newName,
                          start: start, length: length, fileOffset: 0,
                          permissions: newPermissions.count == 3 ? newPermissions : "rw-",
                          bytes: [UInt8](repeating: 0, count: Int(length)))
        doc.segments.append(seg)
        doc.dirty = true
        selectedID = seg.id
        status = "段 \(seg.name) 已创建 @ \(hexAddr(start))（\(length) 字节）"
        state.log(status)
        state.bumpDoc()
    }
}

// MARK: - Rebase

struct RebaseView: View {
    @EnvironmentObject var state: AppState
    @State private var newBaseText: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "重定位基址 Rebase")
            if let doc = state.doc {
                infoLine("当前基址", hexAddr(doc.baseAddress))
                infoLine("入口点", hexAddr(doc.entryPoint))
                infoLine("当前地址", hexAddr(state.currentAddress))
                HStack {
                    Text("新基址")
                    TextField("0x…", text: $newBaseText)
                        .textFieldStyle(.roundedBorder)
                        .font(state.monoFont)
                }
                Text("将平移全部段、标签、过程与指令地址；交叉引用将被清除，建议之后重新分析。")
                    .font(.caption)
                    .foregroundColor(.secondary)
                HStack {
                    Spacer()
                    Button("取消") { state.sheet = nil }
                    Button("执行 Rebase") {
                        guard let newBase = parseNumber(newBaseText) else { return }
                        let delta = Int64(bitPattern: newBase) &- Int64(bitPattern: doc.baseAddress)
                        doc.rebase(to: newBase)
                        state.currentAddress = Address(bitPattern: Int64(bitPattern: state.currentAddress) &+ delta)
                        state.navigationStack = state.navigationStack.map {
                            Address(bitPattern: Int64(bitPattern: $0) &+ delta)
                        }
                        state.breakpoints = Set(state.breakpoints.map {
                            Address(bitPattern: Int64(bitPattern: $0) &+ delta)
                        })
                        state.log("已 Rebase 到 \(hexAddr(newBase))")
                        state.bumpDoc()
                        state.sheet = nil
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(parseNumber(newBaseText) == nil)
                }
            } else {
                Text("没有打开的文档").foregroundColor(.secondary)
            }
        }
        .padding(16)
        .frame(width: 480)
        .onAppear {
            if let doc = state.doc { newBaseText = hexAddr(doc.baseAddress) }
        }
    }

    private func infoLine(_ label: String, _ value: String) -> some View {
        HStack {
            Text(label).foregroundColor(.secondary).frame(width: 80, alignment: .leading)
            Text(value).font(state.monoFont)
        }
    }
}

// MARK: - 类型编辑器 + C 头文件解析

struct TypeEditorView: View {
    @EnvironmentObject var state: AppState
    @State private var selectedName: String = ""
    @State private var editName: String = ""
    @State private var editKind: String = "struct"
    @State private var editSizeText: String = "0"
    @State private var editUnderlying: String = ""
    @State private var fieldsText: String = ""
    @State private var enumText: String = ""
    @State private var headerText: String = ""
    @State private var status: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "类型编辑器")
            if let doc = state.doc {
                HStack(alignment: .top, spacing: 12) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("类型库（\(doc.typeLibrary.count)）").font(.subheadline.bold())
                        List(doc.typeLibrary.values.sorted { $0.name < $1.name }) { def in
                            HStack {
                                Text(def.name).font(state.monoFontSmall)
                                Spacer()
                                Text("\(def.kind) · \(def.size) 字节")
                                    .font(.caption2)
                                    .foregroundColor(.secondary)
                            }
                            .contentShape(Rectangle())
                            .background(selectedName == def.name
                                        ? Color.accentColor.opacity(0.18) : Color.clear)
                            .onTapGesture { loadType(def) }
                        }
                        .frame(width: 230, height: 300)
                        HStack {
                            Button("新建") {
                                selectedName = ""
                                editName = "MyStruct"
                                editKind = "struct"
                                editSizeText = "16"
                                editUnderlying = ""
                                fieldsText = "int64_t field0 0 8\nint64_t field1 8 8"
                                enumText = ""
                            }
                            Button("删除") {
                                if !selectedName.isEmpty {
                                    doc.typeLibrary[selectedName] = nil
                                    doc.dirty = true
                                    status = "类型 \(selectedName) 已删除"
                                    selectedName = ""
                                    state.bumpDoc()
                                }
                            }
                            .disabled(selectedName.isEmpty)
                        }
                        .font(.caption)
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text("名称").frame(width: 60, alignment: .leading)
                            TextField("类型名", text: $editName).textFieldStyle(.roundedBorder)
                            Picker("", selection: $editKind) {
                                Text("struct").tag("struct")
                                Text("union").tag("union")
                                Text("enum").tag("enum")
                                Text("typedef").tag("typedef")
                            }
                            .labelsHidden()
                            .frame(width: 110)
                        }
                        HStack {
                            Text("大小").frame(width: 60, alignment: .leading)
                            TextField("字节数", text: $editSizeText)
                                .textFieldStyle(.roundedBorder)
                                .frame(width: 90)
                            Text("底层类型").foregroundColor(.secondary)
                            TextField("typedef 用", text: $editUnderlying)
                                .textFieldStyle(.roundedBorder)
                        }
                        Text("字段（每行：类型 名称 偏移 大小）").font(.caption).foregroundColor(.secondary)
                        TextEditor(text: $fieldsText)
                            .font(state.monoFontSmall)
                            .frame(height: 90)
                            .border(Color.secondary.opacity(0.3))
                        Text("枚举值（每行：名称 = 值）").font(.caption).foregroundColor(.secondary)
                        TextEditor(text: $enumText)
                            .font(state.monoFontSmall)
                            .frame(height: 60)
                            .border(Color.secondary.opacity(0.3))
                        HStack {
                            Button("保存类型") { saveType(doc: doc) }
                            Button("应用到当前地址 \(hexAddr(state.currentAddress))") {
                                applyToCurrent(doc: doc)
                            }
                            .disabled(editName.isEmpty)
                        }
                        .font(.caption)
                    }
                }

                GroupBox("粘贴 C 头文件解析") {
                    VStack(alignment: .leading, spacing: 6) {
                        TextEditor(text: $headerText)
                            .font(state.monoFontSmall)
                            .frame(height: 90)
                            .border(Color.secondary.opacity(0.3))
                        HStack {
                            Button("解析并加入类型库") {
                                let parsed = CHeaderParser.parse(headerText)
                                for def in parsed {
                                    doc.typeLibrary[def.name] = def
                                }
                                doc.dirty = true
                                status = "解析得到 \(parsed.count) 个类型：\(parsed.map { $0.name }.joined(separator: ", "))"
                                state.log(status)
                                state.bumpDoc()
                            }
                            .disabled(headerText.isEmpty)
                            Spacer()
                            Text("支持 struct/union/enum/typedef 常见写法")
                                .font(.caption2)
                                .foregroundColor(.secondary)
                        }
                        .font(.caption)
                    }
                    .padding(6)
                }
                if !status.isEmpty {
                    Text(status).font(.caption).foregroundColor(.secondary)
                }
            } else {
                Text("没有打开的文档").foregroundColor(.secondary)
            }
        }
        .padding(16)
        .frame(width: 760)
    }

    private func loadType(_ def: TypeDef) {
        selectedName = def.name
        editName = def.name
        editKind = def.kind
        editSizeText = "\(def.size)"
        editUnderlying = def.underlying
        fieldsText = def.fields.map { "\($0.typeName) \($0.name) \($0.offset) \($0.size)" }
            .joined(separator: "\n")
        enumText = def.enumCases.map { "\($0.name) = \($0.value)" }.joined(separator: "\n")
    }

    private func saveType(doc: Document) {
        let name = editName.trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty else {
            status = "类型名不能为空"
            return
        }
        var def = TypeDef(name: name, kind: editKind)
        def.size = Int(editSizeText) ?? 0
        def.underlying = editUnderlying
        def.fields = fieldsText.split(separator: "\n").compactMap { line in
            let parts = line.split(separator: " ").map { String($0) }
            guard parts.count >= 2 else { return nil }
            return TypeField(name: parts[1], typeName: parts[0],
                             offset: parts.count > 2 ? (Int(parts[2]) ?? 0) : 0,
                             size: parts.count > 3 ? (Int(parts[3]) ?? 8) : 8)
        }
        def.enumCases = enumText.split(separator: "\n").compactMap { line in
            let parts = line.split(separator: "=").map {
                $0.trimmingCharacters(in: .whitespaces)
            }
            guard parts.count == 2, let value = Int64(parts[1]) else { return nil }
            return (name: parts[0], value: value)
        }
        if def.size == 0, let last = def.fields.max(by: { $0.offset + $0.size < $1.offset + $1.size }) {
            def.size = last.offset + last.size
            editSizeText = "\(def.size)"
        }
        if !selectedName.isEmpty && selectedName != name {
            doc.typeLibrary[selectedName] = nil
        }
        doc.typeLibrary[name] = def
        doc.dirty = true
        selectedName = name
        status = "类型 \(name) 已保存（\(def.fields.count) 字段，\(def.size) 字节）"
        state.bumpDoc()
    }

    private func applyToCurrent(doc: Document) {
        saveType(doc: doc)
        guard let def = doc.typeLibrary[editName],
              let seg = doc.segment(containing: state.currentAddress) else { return }
        seg.structsAt[state.currentAddress] = def.name
        if def.size > 0 {
            doc.setByteTypes(at: state.currentAddress,
                             types: [ByteType](repeating: .structure, count: def.size))
        }
        doc.dirty = true
        status = "类型 \(def.name) 已应用到 \(hexAddr(state.currentAddress))"
        state.log(status)
        state.bumpDoc()
    }
}

// MARK: - 方法签名编辑

struct SignatureView: View {
    @EnvironmentObject var state: AppState
    @State private var signature: String = ""
    @State private var returnType: String = "void"
    @State private var parameters: String = "void"

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "编辑方法签名")
            if let proc = state.currentProcedure {
                Text("\(proc.name) @ \(hexAddr(proc.entry))")
                    .font(state.monoFontSmall)
                    .foregroundColor(.secondary)
                HStack {
                    Text("返回类型").frame(width: 80, alignment: .leading)
                    TextField("如 int64_t / void / id", text: $returnType)
                        .textFieldStyle(.roundedBorder)
                }
                HStack {
                    Text("参数").frame(width: 80, alignment: .leading)
                    TextField("如 int64_t arg0, const char *arg1", text: $parameters)
                        .textFieldStyle(.roundedBorder)
                }
                Button("由返回类型/参数生成签名") {
                    signature = "\(returnType) \(proc.name)(\(parameters))"
                }
                .font(.caption)
                Text("完整签名").font(.caption).foregroundColor(.secondary)
                TextEditor(text: $signature)
                    .font(state.monoFont)
                    .frame(height: 70)
                    .border(Color.secondary.opacity(0.3))
                HStack {
                    Button("清除签名") {
                        signature = ""
                        save(proc: proc)
                    }
                    Spacer()
                    Button("取消") { state.sheet = nil }
                    Button("保存") { save(proc: proc) }
                        .keyboardShortcut(.defaultAction)
                }
            } else {
                Text("当前地址不在任何过程中").foregroundColor(.secondary)
            }
        }
        .padding(16)
        .frame(width: 560)
        .onAppear {
            if let proc = state.currentProcedure {
                signature = proc.signature ?? "void \(proc.name)(void)"
            }
        }
    }

    private func save(proc: Procedure) {
        guard let doc = state.doc, let seg = doc.segment(containing: proc.entry) else { return }
        var updated = proc
        updated.signature = signature.isEmpty ? nil : signature
        seg.procedures[proc.entry] = updated
        doc.dirty = true
        state.log("签名已更新：\(proc.name)")
        state.bumpDoc()
        state.sheet = nil
    }
}

// MARK: - 局部变量编辑

struct LocalsView: View {
    @EnvironmentObject var state: AppState
    @State private var rows: [LocalRow] = []

    struct LocalRow: Identifiable {
        var id = UUID()
        var name: String
        var displacement: String
        var typeName: String
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "编辑局部变量")
            if let proc = state.currentProcedure {
                Text("\(proc.name) @ \(hexAddr(proc.entry)) · 栈大小 \(proc.stackSize)")
                    .font(state.monoFontSmall)
                    .foregroundColor(.secondary)
                HStack {
                    Text("名称").frame(width: 180, alignment: .leading)
                    Text("位移").frame(width: 90, alignment: .leading)
                    Text("类型").frame(width: 160, alignment: .leading)
                    Spacer()
                }
                .font(.caption)
                .foregroundColor(.secondary)
                List {
                    ForEach($rows) { $row in
                        HStack {
                            TextField("名称", text: $row.name)
                                .textFieldStyle(.roundedBorder)
                                .frame(width: 180)
                            TextField("-16", text: $row.displacement)
                                .textFieldStyle(.roundedBorder)
                                .frame(width: 90)
                            TextField("int64_t", text: $row.typeName)
                                .textFieldStyle(.roundedBorder)
                                .frame(width: 160)
                            Button {
                                rows.removeAll { $0.id == row.id }
                            } label: {
                                Image(systemName: "minus.circle")
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
                .frame(height: 240)
                HStack {
                    Button("添加变量") {
                        rows.append(LocalRow(name: "var_\(rows.count)",
                                             displacement: "-\((rows.count + 1) * 8)",
                                             typeName: "int64_t"))
                    }
                    Spacer()
                    Button("取消") { state.sheet = nil }
                    Button("保存") { save(proc: proc) }
                        .keyboardShortcut(.defaultAction)
                }
            } else {
                Text("当前地址不在任何过程中").foregroundColor(.secondary)
            }
        }
        .padding(16)
        .frame(width: 560)
        .onAppear {
            if let proc = state.currentProcedure {
                rows = proc.locals.map {
                    LocalRow(name: $0.name, displacement: "\($0.displacement)", typeName: $0.typeName)
                }
            }
        }
    }

    private func save(proc: Procedure) {
        guard let doc = state.doc, let seg = doc.segment(containing: proc.entry) else { return }
        var updated = proc
        updated.locals = rows.compactMap { row in
            let name = row.name.trimmingCharacters(in: .whitespaces)
            guard !name.isEmpty else { return nil }
            return LocalVariable(name: name,
                                 displacement: Int(row.displacement) ?? 0,
                                 typeName: row.typeName.isEmpty ? "int64_t" : row.typeName)
        }
        seg.procedures[proc.entry] = updated
        doc.dirty = true
        state.log("局部变量已更新：\(proc.name)（\(updated.locals.count) 个）")
        state.bumpDoc()
        state.sheet = nil
    }
}

// MARK: - Make Array

struct MakeArrayView: View {
    @EnvironmentObject var state: AppState
    @State private var elementType: ByteType = .int64
    @State private var countText: String = "16"

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "创建数组 Make Array")
            Text("起始地址 \(hexAddr(state.currentAddress))")
                .font(state.monoFontSmall)
                .foregroundColor(.secondary)
            HStack {
                Text("元素类型").frame(width: 90, alignment: .leading)
                Picker("", selection: $elementType) {
                    Text("int8 (db)").tag(ByteType.int8)
                    Text("int16 (dw)").tag(ByteType.int16)
                    Text("int32 (dd)").tag(ByteType.int32)
                    Text("int64 (dq)").tag(ByteType.int64)
                    Text("ASCII").tag(ByteType.ascii)
                    Text("Unicode").tag(ByteType.unicode)
                    Text("结构体").tag(ByteType.structure)
                }
                .labelsHidden()
            }
            HStack {
                Text("元素数量").frame(width: 90, alignment: .leading)
                TextField("数量", text: $countText)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 120)
                Stepper("", value: countBinding, in: 1...100000)
                    .labelsHidden()
            }
            if let count = Int(countText), let size = elementType.objectLength {
                Text("总大小 \(count * size) 字节，结束地址 \(hexAddr(state.currentAddress &+ Address(count * size)))")
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
            HStack {
                Spacer()
                Button("取消") { state.sheet = nil }
                Button("创建") {
                    guard let doc = state.doc, let count = Int(countText), count > 0 else { return }
                    Analyzer.makeArray(doc: doc, at: state.currentAddress,
                                       elementType: elementType, count: count)
                    state.log("数组已创建 @ \(hexAddr(state.currentAddress))：\(elementType.displayName) × \(count)")
                    state.bumpDoc()
                    state.sheet = nil
                }
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(16)
        .frame(width: 460)
    }

    private var countBinding: Binding<Int> {
        Binding(get: { Int(countText) ?? 1 }, set: { countText = "\($0)" })
    }
}

// MARK: - Call Graph

struct CallGraphView: View {
    @EnvironmentObject var state: AppState
    @State private var depth: Int = 3
    @State private var callers: [(Address, String, Int)] = []
    @State private var callees: [(Address, String, Int)] = []

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "调用图 Call Graph")
            if let proc = state.currentProcedure {
                HStack {
                    Text("\(proc.name) @ \(hexAddr(proc.entry))")
                        .font(state.monoFontSmall)
                    Spacer()
                    Text("深度 \(depth)").font(.caption)
                    Stepper("", value: $depth, in: 1...10)
                        .labelsHidden()
                        .onChange(of: depth) { _ in reload() }
                }
                HStack(alignment: .top, spacing: 12) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("调用者 Callers（\(callers.count)）").font(.subheadline.bold())
                        graphList(callers)
                    }
                    VStack(alignment: .leading, spacing: 6) {
                        Text("被调用者 Callees（\(callees.count)）").font(.subheadline.bold())
                        graphList(callees)
                    }
                }
            } else {
                Text("当前地址不在任何过程中").foregroundColor(.secondary)
            }
        }
        .padding(16)
        .frame(width: 760)
        .onAppear { reload() }
    }

    private func graphList(_ items: [(Address, String, Int)]) -> some View {
        List(Array(items.enumerated()), id: \.offset) { _, item in
            HStack(spacing: 4) {
                Text(String(repeating: "  ", count: max(0, item.2)))
                Text(item.1).font(state.monoFontSmall).lineLimit(1)
                Spacer()
                Text(hexAddr(item.0))
                    .font(.caption2.monospaced())
                    .foregroundColor(.secondary)
            }
            .contentShape(Rectangle())
            .onTapGesture(count: 2) {
                state.sheet = nil
                state.navigate(to: item.0)
            }
            .onTapGesture(count: 1) {
                state.setCurrent(item.0)
            }
        }
        .frame(width: 360, height: 340)
    }

    private func reload() {
        guard let doc = state.doc, let proc = state.currentProcedure else { return }
        let graph = Analyzer.callGraph(doc: doc, root: proc.entry, depth: depth)
        callers = graph.callers
        callees = graph.callees
    }
}

// MARK: - Problems

struct ProblemsView: View {
    @EnvironmentObject var state: AppState

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "问题列表 Problems")
            if let doc = state.doc {
                Text("静态分析发现 \(doc.problems.count) 个问题（未解析跳转、加密段告警等）")
                    .font(.caption)
                    .foregroundColor(.secondary)
                if doc.problems.isEmpty {
                    Text("未发现问题")
                        .foregroundColor(.secondary)
                        .frame(maxWidth: .infinity, minHeight: 200)
                } else {
                    List(Array(doc.problems.enumerated()), id: \.offset) { _, problem in
                        HStack(alignment: .top, spacing: 6) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundColor(.orange)
                                .font(.caption)
                            Text(problem)
                                .font(state.monoFontSmall)
                                .textSelection(.enabled)
                        }
                        .contentShape(Rectangle())
                        .onTapGesture(count: 2) {
                            if let address = extractAddress(problem) {
                                state.sheet = nil
                                state.navigate(to: address)
                            }
                        }
                    }
                    .frame(height: 340)
                }
                HStack {
                    Button("复制全部") { copyToPasteboard(doc.problems.joined(separator: "\n")) }
                    Button("重新分析") {
                        state.sheet = nil
                        state.analyzeInBackground()
                    }
                    Spacer()
                    Button("关闭") { state.sheet = nil }
                }
            } else {
                Text("没有打开的文档").foregroundColor(.secondary)
            }
        }
        .padding(16)
        .frame(width: 640)
    }

    private func extractAddress(_ text: String) -> Address? {
        // 从问题文本中提取第一个 0x… 地址
        guard let range = text.range(of: "0x") else { return nil }
        var hex = ""
        var index = text.index(range.upperBound, offsetBy: 0)
        while index < text.endIndex && text[index].isHexDigit {
            hex.append(text[index])
            index = text.index(after: index)
        }
        return UInt64(hex, radix: 16)
    }
}

// MARK: - 偏好设置（Settings 场景与弹窗共用）

struct PreferencesSheetView: View {
    @EnvironmentObject var state: AppState
    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("偏好设置").font(.headline)
                Spacer()
                Button("关闭") { state.sheet = nil }
                    .keyboardShortcut(.cancelAction)
            }
            .padding([.top, .horizontal], 16)
            PreferencesContentView()
        }
        .frame(width: 680, height: 560)
    }
}

struct PreferencesContentView: View {
    @EnvironmentObject var state: AppState
    @State private var plugins: [PluginInfo] = []

    var body: some View {
        TabView {
            generalTab
                .tabItem { Label("基本", systemImage: "gearshape") }
            analysisTab
                .tabItem { Label("分析", systemImage: "magnifyingglass") }
            shortcutsTab
                .tabItem { Label("快捷键", systemImage: "keyboard") }
            pluginsTab
                .tabItem { Label("插件", systemImage: "puzzlepiece.extension") }
            HoperAboutContent()
                .tabItem { Label("关于", systemImage: "info.circle") }
        }
        .padding(12)
        .onAppear { plugins = PluginHost.scan() }
    }

    private var generalTab: some View {
        Form {
            HStack {
                Text("官方网站")
                Spacer()
                Link("yohal.cn/hoper", destination: URL(string: "https://yohal.cn/hoper")!)
            }
            Divider()
            Toggle("主题跟随系统", isOn: $state.themeFollowSystem)
            Toggle("深色主题", isOn: $state.themeDark)
                .disabled(state.themeFollowSystem)
            HStack {
                Text("字体大小 \(Int(state.fontSize))")
                Slider(value: $state.fontSize, in: 9...20, step: 1)
            }
            Toggle("Intel 语法使用 AT&T 形式", isOn: $state.attSyntax)
            Toggle("汇编视图显示编码字节", isOn: $state.showEncodingBytes)
            Picker("Hex 视图列数", selection: $state.hexColumns) {
                Text("自适应").tag(0)
                Text("8 列").tag(8)
                Text("16 列").tag(16)
                Text("32 列").tag(32)
            }
            Toggle("模糊搜索（侧栏/命令面板/Goto）", isOn: $state.fuzzySearch)
            Divider()
            Text("反编译默认选项")
                .font(.subheadline.bold())
            Toggle("消除死代码", isOn: decompilerBinding(\.removeDeadCode))
            Toggle("显示地址", isOn: decompilerBinding(\.showAddresses))
            Toggle("隐藏 ARC 调用", isOn: decompilerBinding(\.hideARCCalls))
            Toggle("显示类型转换", isOn: decompilerBinding(\.showCasts))
        }
        .padding()
    }

    private var analysisTab: some View {
        Form {
            Toggle("解析 Objective-C 元数据", isOn: analysisBinding(\.parseObjectiveC))
            Toggle("解析 Swift 元数据", isOn: analysisBinding(\.parseSwift))
            Toggle("解析异常处理信息", isOn: analysisBinding(\.parseExceptions))
            Toggle("仅分析过程（跳过数据扫描）", isOn: analysisBinding(\.onlyProcedures))
            Toggle("分支总是终止过程", isOn: analysisBinding(\.branchAlwaysStopsProcedures))
            Divider()
            Button("以当前选项重新分析") {
                state.sheet = nil
                state.analyzeInBackground()
            }
            .disabled(state.doc == nil)
            Text("分析选项在下次打开文件或重新分析时生效")
                .font(.caption)
                .foregroundColor(.secondary)
        }
        .padding()
    }

    private var shortcutsTab: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("自定义快捷键：填写描述符后回车，如 d、cmd+shift+p、alt+a、f5；留空恢复默认。改键后原默认键失效。")
                .font(.caption)
                .foregroundColor(.secondary)
            List(AppState.allCommands) { command in
                HStack {
                    Text(command.title)
                    Spacer()
                    Text("默认 \(command.shortcutLabel.isEmpty ? "—" : command.shortcutLabel)")
                        .font(.caption)
                        .foregroundColor(.secondary)
                        .frame(width: 110, alignment: .trailing)
                    TextField("自定义", text: shortcutBinding(command))
                        .textFieldStyle(.roundedBorder)
                        .font(.caption.monospaced())
                        .frame(width: 150)
                }
            }
            HStack {
                Button("恢复全部默认快捷键") {
                    state.customShortcuts = [:]
                    state.log("快捷键已恢复默认")
                }
                Spacer()
                Text("已自定义 \(state.customShortcuts.count) 个")
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
        }
        .padding()
    }

    private var pluginsTab: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("插件目录：\(PluginHost.pluginDirectory.path)")
                    .font(.caption.monospaced())
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer()
                Button("在访达中打开") {
                    NSWorkspace.shared.open(PluginHost.pluginDirectory)
                }
                Button("重新扫描") { plugins = PluginHost.scan() }
            }
            .font(.caption)
            if plugins.isEmpty {
                Text("未发现插件。将插件放入上述目录后重新扫描。")
                    .foregroundColor(.secondary)
                    .frame(maxWidth: .infinity, minHeight: 160)
            } else {
                List(plugins) { plugin in
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(plugin.name).bold()
                            Text(plugin.path)
                                .font(.caption2.monospaced())
                                .foregroundColor(.secondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                        Spacer()
                        Text(plugin.kind).font(.caption)
                        Text(plugin.version)
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                }
            }
        }
        .padding()
    }

    private func decompilerBinding(_ keyPath: WritableKeyPath<DecompilerOptions, Bool>) -> Binding<Bool> {
        Binding(get: { state.decompilerOptions[keyPath: keyPath] },
                set: { state.decompilerOptions[keyPath: keyPath] = $0 })
    }

    private func analysisBinding(_ keyPath: WritableKeyPath<AnalysisOptions, Bool>) -> Binding<Bool> {
        Binding(get: { state.analysisOptions[keyPath: keyPath] },
                set: { state.analysisOptions[keyPath: keyPath] = $0 })
    }

    private func shortcutBinding(_ command: HoperCommand) -> Binding<String> {
        Binding(
            get: { state.customShortcuts[command.id] ?? "" },
            set: { state.setCustomShortcut($0, for: command.id) }
        )
    }
}

// MARK: - 脚本编辑器

struct ScriptEditorView: View {
    @EnvironmentObject var state: AppState
    @State private var scriptName: String = "untitled.py"
    @State private var code: String = "# hoper Python 脚本\n# 可用对象：doc（当前文档）\nprint(doc.name)\n"
    @State private var savedScripts: [String] = []
    @State private var status: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "Python 脚本编辑器")
            HStack(alignment: .top, spacing: 12) {
                VStack(alignment: .leading, spacing: 6) {
                    Text("已保存脚本").font(.subheadline.bold())
                    List(savedScripts, id: \.self) { name in
                        Text(name)
                            .font(state.monoFontSmall)
                            .contentShape(Rectangle())
                            .onTapGesture(count: 2) { loadScript(name) }
                            .onTapGesture(count: 1) { scriptName = name }
                            .contextMenu {
                                Button("载入") { loadScript(name) }
                                Button("删除", role: .destructive) {
                                    try? FileManager.default.removeItem(
                                        at: scriptsDirectory().appendingPathComponent(name))
                                    refreshSaved()
                                }
                            }
                    }
                    .frame(width: 200, height: 300)
                    Text("目录：~/Library/Application Support/hoper/Scripts")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                }
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        TextField("脚本文件名", text: $scriptName)
                            .textFieldStyle(.roundedBorder)
                        Button("保存脚本") { saveScript() }
                        Button("运行") {
                            state.runScript(code)
                            status = "脚本已在后台运行，输出见下方与底部日志"
                        }
                        .keyboardShortcut(.defaultAction)
                    }
                    TextEditor(text: $code)
                        .font(state.monoFont)
                        .frame(height: 300)
                        .border(Color.secondary.opacity(0.3))
                }
            }
            Text("输出").font(.subheadline.bold())
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 1) {
                    ForEach(Array(state.pythonLines.suffix(80).enumerated()), id: \.offset) { _, line in
                        Text(line)
                            .font(state.monoFontSmall)
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                .padding(6)
            }
            .frame(height: 120)
            .border(Color.secondary.opacity(0.3))
            if !status.isEmpty {
                Text(status).font(.caption).foregroundColor(.secondary)
            }
        }
        .padding(16)
        .frame(width: 820)
        .onAppear { refreshSaved() }
    }

    private func refreshSaved() {
        let files = (try? FileManager.default.contentsOfDirectory(
            atPath: scriptsDirectory().path)) ?? []
        savedScripts = files.filter { $0.hasSuffix(".py") }.sorted()
    }

    private func saveScript() {
        var name = scriptName.trimmingCharacters(in: .whitespaces)
        if name.isEmpty { name = "untitled.py" }
        if !name.hasSuffix(".py") { name += ".py" }
        scriptName = name
        do {
            try code.write(to: scriptsDirectory().appendingPathComponent(name),
                           atomically: true, encoding: .utf8)
            status = "脚本已保存：\(name)"
            refreshSaved()
        } catch {
            status = "保存失败：\(error.localizedDescription)"
        }
    }

    private func loadScript(_ name: String) {
        scriptName = name
        if let text = try? String(contentsOf: scriptsDirectory().appendingPathComponent(name),
                                  encoding: .utf8) {
            code = text
            status = "已载入 \(name)"
        }
    }
}

// MARK: - 调试器窗口

struct DebuggerView: View {
    @EnvironmentObject var state: AppState
    @ObservedObject var debugger: DebuggerSession
    @State private var launchPath: String = ""
    @State private var launchArgs: String = ""
    @State private var disableASLR: Bool = true
    @State private var stopAtEntry: Bool = true
    @State private var attachPID: String = ""
    @State private var remoteURL: String = "connect://127.0.0.1:1234"
    @State private var remotePlugin: String = ""
    @State private var plugins: [PluginInfo] = []
    @State private var selectedRegister: String = ""
    @State private var registerValueText: String = ""
    @State private var memoryAddressText: String = ""
    @State private var memoryBytes: [UInt8] = []
    @State private var memoryBase: Address = 0
    @State private var consoleInput: String = ""

    private let knownCommands = ["continue", "step", "next", "finish", "interrupt",
                                 "register read", "thread list", "bt", "memory read",
                                 "breakpoint list", "process status"]

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            SheetHeader(title: "调试器")
            HStack(spacing: 10) {
                Circle().fill(debugger.isRunning ? Color.green : Color.gray)
                    .frame(width: 9, height: 9)
                Text(debugger.isRunning ? "运行中" : "未启动").bold()
                if let pc = debugger.currentPC {
                    Text("PC \(hexAddr(pc))").font(.caption.monospaced())
                    Button("在汇编视图定位 PC") {
                        state.viewMode = .assembly
                        state.navigate(to: pc &- debugger.slide)
                        state.sheet = nil
                    }
                    .font(.caption)
                }
                if debugger.slide != 0 {
                    Text("ASLR slide \(hexAddr(debugger.slide))")
                        .font(.caption.monospaced())
                        .foregroundColor(.secondary)
                }
                Spacer()
                Button("继续 F5") { debugger.continueExecution() }
                Button("单步进入 F7") { debugger.stepInto() }
                Button("单步越过 F8") { debugger.stepOver() }
                Button("单步跳出") { debugger.stepOut() }
                Button("中断") { debugger.interrupt() }
                Button("停止", role: .destructive) { debugger.stop() }
            }
            .disabled(!debugger.isRunning)

            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    launchSection
                    registersSection
                    threadsSection
                    memorySection
                    breakpointsSection
                    consoleSection
                }
                .padding(.trailing, 4)
            }
        }
        .padding(16)
        .frame(width: 860, height: 720)
        .onAppear {
            if launchPath.isEmpty {
                launchPath = state.doc?.executablePath ?? ""
            }
            plugins = PluginHost.scan()
            if memoryAddressText.isEmpty {
                memoryAddressText = hexAddr(debugger.currentPC ?? state.currentAddress)
            }
        }
    }

    private var launchSection: some View {
        GroupBox("启动 / 附加 / 远程") {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text("可执行文件").frame(width: 90, alignment: .leading)
                    TextField("路径", text: $launchPath).textFieldStyle(.roundedBorder)
                    Button("选择…") {
                        let panel = NSOpenPanel()
                        panel.canChooseFiles = true
                        panel.canChooseDirectories = false
                        if panel.runModal() == .OK, let url = panel.url {
                            launchPath = url.path
                        }
                    }
                }
                HStack {
                    Text("参数").frame(width: 90, alignment: .leading)
                    TextField("以空格分隔", text: $launchArgs).textFieldStyle(.roundedBorder)
                    Toggle("禁用 ASLR", isOn: $disableASLR)
                    Toggle("入口处停止", isOn: $stopAtEntry)
                    Button("Launch 启动") {
                        let args = launchArgs.split(separator: " ").map { String($0) }
                        debugger.launch(path: launchPath, args: args,
                                        disableASLR: disableASLR, stopAtEntry: stopAtEntry)
                        for bp in state.breakpoints {
                            debugger.setBreakpoint(address: bp)
                        }
                        state.log("调试器启动：\(launchPath)")
                    }
                    .disabled(launchPath.isEmpty)
                }
                .toggleStyle(.checkbox)
                .font(.caption)
                HStack {
                    Text("附加 PID").frame(width: 90, alignment: .leading)
                    TextField("进程 ID", text: $attachPID)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 130)
                    Button("Attach 附加") {
                        if let pid = Int32(attachPID) {
                            debugger.attach(pid: pid,
                                            executable: state.doc?.executablePath ?? launchPath)
                            state.log("调试器附加 PID \(pid)")
                        }
                    }
                    .disabled(Int32(attachPID) == nil)
                    Spacer()
                }
                HStack {
                    Text("远程连接").frame(width: 90, alignment: .leading)
                    TextField("connect://host:port", text: $remoteURL)
                        .textFieldStyle(.roundedBorder)
                    Picker("", selection: $remotePlugin) {
                        Text("默认插件").tag("")
                        ForEach(plugins) { plugin in
                            Text("\(plugin.name)（\(plugin.kind)）").tag(plugin.name)
                        }
                    }
                    .labelsHidden()
                    .frame(width: 200)
                    Button("连接远程") {
                        debugger.connectRemote(url: remoteURL, plugin: remotePlugin)
                        state.log("调试器远程连接：\(remoteURL)")
                    }
                }
            }
            .padding(6)
        }
    }

    private var registersSection: some View {
        GroupBox("寄存器（双击选中后修改）") {
            VStack(alignment: .leading, spacing: 6) {
                if debugger.registers.isEmpty {
                    Text("无寄存器数据（启动调试后显示）")
                        .font(.caption)
                        .foregroundColor(.secondary)
                } else {
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 190), alignment: .leading)],
                              alignment: .leading, spacing: 4) {
                        ForEach(Array(debugger.registers.enumerated()), id: \.offset) { _, register in
                            HStack(spacing: 6) {
                                Text(register.name)
                                    .font(state.monoFontSmall.bold())
                                    .frame(width: 64, alignment: .leading)
                                Text(hexAddr(register.value))
                                    .font(state.monoFontSmall)
                            }
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(selectedRegister == register.name
                                        ? Color.accentColor.opacity(0.2) : Color.clear)
                            .contentShape(Rectangle())
                            .onTapGesture(count: 2) {
                                selectedRegister = register.name
                                registerValueText = hexAddr(register.value)
                            }
                            .onTapGesture(count: 1) {
                                selectedRegister = register.name
                                registerValueText = hexAddr(register.value)
                            }
                        }
                    }
                }
                HStack {
                    Text("寄存器").font(.caption)
                    TextField("名称", text: $selectedRegister)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 120)
                    Text("新值").font(.caption)
                    TextField("0x…", text: $registerValueText)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 200)
                    Button("写入") {
                        if let value = parseNumber(registerValueText), !selectedRegister.isEmpty {
                            debugger.setRegister(name: selectedRegister, value: value)
                            state.log("寄存器 \(selectedRegister) = \(hexAddr(value))")
                        }
                    }
                    .disabled(!debugger.isRunning || selectedRegister.isEmpty)
                }
                .font(.caption)
            }
            .padding(6)
        }
    }

    private var threadsSection: some View {
        HStack(alignment: .top, spacing: 12) {
            GroupBox("线程") {
                if debugger.threads.isEmpty {
                    Text("无线程数据").font(.caption).foregroundColor(.secondary)
                        .frame(maxWidth: .infinity, minHeight: 70)
                } else {
                    List(Array(debugger.threads.enumerated()), id: \.offset) { _, thread in
                        Text(thread).font(state.monoFontSmall)
                    }
                    .frame(height: 110)
                }
            }
            GroupBox("调用栈") {
                if debugger.callstack.isEmpty {
                    Text("无调用栈数据").font(.caption).foregroundColor(.secondary)
                        .frame(maxWidth: .infinity, minHeight: 70)
                } else {
                    List(Array(debugger.callstack.enumerated()), id: \.offset) { _, frame in
                        Text(frame).font(state.monoFontSmall)
                    }
                    .frame(height: 110)
                }
            }
        }
    }

    private var memorySection: some View {
        GroupBox("内存") {
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text("地址").font(.caption)
                    TextField("0x…", text: $memoryAddressText)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 220)
                    Button("读取 256 字节") {
                        if let address = parseNumber(memoryAddressText) {
                            memoryBase = address
                            memoryBytes = debugger.readMemory(address: address, length: 256)
                        }
                    }
                    .disabled(!debugger.isRunning)
                    Spacer()
                }
                .font(.caption)
                if memoryBytes.isEmpty {
                    Text("未读取内存").font(.caption).foregroundColor(.secondary)
                } else {
                    Text(memoryDump)
                        .font(state.monoFontSmall)
                        .textSelection(.enabled)
                }
            }
            .padding(6)
        }
    }

    private var memoryDump: String {
        var lines: [String] = []
        var offset = 0
        while offset < memoryBytes.count {
            let chunk = Array(memoryBytes[offset..<min(memoryBytes.count, offset + 16)])
            let hex = chunk.map { String(format: "%02x", $0) }.joined(separator: " ")
            let ascii = chunk.map { ($0 >= 0x20 && $0 < 0x7F) ? String(UnicodeScalar($0)) : "." }.joined()
            lines.append("\(hexAddrPadded(memoryBase &+ Address(offset), width: 12))  \(hex)  |\(ascii)|")
            offset += 16
        }
        return lines.joined(separator: "\n")
    }

    private var breakpointsSection: some View {
        GroupBox("断点（\(state.breakpoints.count)）") {
            VStack(alignment: .leading, spacing: 6) {
                if state.breakpoints.isEmpty {
                    Text("无断点。在汇编视图点击断点槽或按下方按钮添加。")
                        .font(.caption)
                        .foregroundColor(.secondary)
                } else {
                    ForEach(state.breakpoints.sorted(), id: \.self) { address in
                        HStack {
                            Circle().fill(Color.red).frame(width: 8, height: 8)
                            Text(hexAddr(address)).font(state.monoFontSmall)
                            Text(state.doc?.displayLabel(at: address) ?? "")
                                .foregroundColor(.purple)
                                .font(.caption)
                            Spacer()
                            Button("定位") {
                                state.navigate(to: address)
                                state.sheet = nil
                            }
                            Button("移除") { state.toggleBreakpoint(at: address) }
                        }
                        .font(.caption)
                    }
                }
                Button("在当前地址 \(hexAddr(state.currentAddress)) 添加/移除断点") {
                    state.toggleBreakpoint(at: state.currentAddress)
                }
                .font(.caption)
            }
            .padding(6)
        }
    }

    private var consoleSection: some View {
        GroupBox("调试控制台") {
            VStack(alignment: .leading, spacing: 6) {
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
                        .padding(6)
                    }
                    .frame(height: 150)
                    .border(Color.secondary.opacity(0.3))
                    .onChange(of: debugger.consoleLines.count) { count in
                        if count > 0 { proxy.scrollTo(count - 1, anchor: .bottom) }
                    }
                }
                if !completionSuggestions.isEmpty {
                    HStack(spacing: 6) {
                        Text("补全：").font(.caption2).foregroundColor(.secondary)
                        ForEach(completionSuggestions, id: \.self) { suggestion in
                            Button(suggestion) { consoleInput = suggestion }
                                .font(.caption2.monospaced())
                                .buttonStyle(.bordered)
                        }
                        Spacer()
                    }
                }
                HStack(spacing: 6) {
                    Text("(lldb)").font(state.monoFontSmall.bold()).foregroundColor(.secondary)
                    TextField("调试命令", text: $consoleInput)
                        .textFieldStyle(.roundedBorder)
                        .font(state.monoFontSmall)
                        .onSubmit { runConsole() }
                    Button("执行") { runConsole() }
                        .disabled(!debugger.isRunning)
                }
            }
            .padding(6)
        }
    }

    private var completionSuggestions: [String] {
        let text = consoleInput.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty else { return [] }
        return knownCommands.filter { $0.hasPrefix(text) && $0 != text }.prefix(6).map { $0 }
    }

    private func runConsole() {
        let command = consoleInput.trimmingCharacters(in: .whitespaces)
        guard !command.isEmpty else { return }
        consoleInput = ""
        debugger.executeCommand(command)
    }
}

// MARK: - BinDiff

struct BinDiffView: View {
    @EnvironmentObject var state: AppState
    @State private var secondaryDoc: Document? = nil
    @State private var secondaryName: String = ""
    @State private var matches: [BinDiffMatch] = []
    @State private var status: String = "选择第二个文件后点击对比"
    @State private var busy: Bool = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "二进制对比 BinDiff")
            HStack {
                Text("主文件：\(state.doc?.name ?? "未打开")")
                    .font(state.monoFontSmall)
                Spacer()
                Text("第二文件：\(secondaryName.isEmpty ? "未选择" : secondaryName)")
                    .font(state.monoFontSmall)
                Button("选择第二文件…") { pickSecondary() }
                Button("开始对比") { runCompare() }
                    .disabled(secondaryDoc == nil || state.doc == nil || busy)
                    .keyboardShortcut(.defaultAction)
                if busy { ProgressView().controlSize(.small) }
            }
            Text(status).font(.caption).foregroundColor(.secondary)

            HStack {
                Text("主函数").bold().frame(width: 230, alignment: .leading)
                Text("第二函数").bold().frame(width: 230, alignment: .leading)
                Text("相似度").bold().frame(width: 80, alignment: .leading)
                Text("状态").bold()
                Spacer()
            }
            .font(.caption)
            List(matches) { match in
                HStack {
                    VStack(alignment: .leading, spacing: 1) {
                        Text(match.primaryName).font(state.monoFontSmall).lineLimit(1)
                        Text(match.primary.map { hexAddr($0) } ?? "—")
                            .font(.caption2.monospaced())
                            .foregroundColor(.secondary)
                    }
                    .frame(width: 230, alignment: .leading)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(match.secondaryName).font(state.monoFontSmall).lineLimit(1)
                        Text(match.secondary.map { hexAddr($0) } ?? "—")
                            .font(.caption2.monospaced())
                            .foregroundColor(.secondary)
                    }
                    .frame(width: 230, alignment: .leading)
                    Text(String(format: "%.1f%%", match.similarity * 100))
                        .font(.caption.monospaced())
                        .frame(width: 80, alignment: .leading)
                    Text(match.status)
                        .font(.caption)
                        .foregroundColor(statusColor(match.status))
                    Spacer()
                }
                .contentShape(Rectangle())
                .onTapGesture(count: 2) {
                    if let address = match.primary {
                        state.sheet = nil
                        state.navigate(to: address)
                    }
                }
            }
            .frame(height: 360)

            HStack {
                Button("Port Symbols（迁移符号到主文件）") { portSymbols() }
                    .disabled(matches.isEmpty || secondaryDoc == nil || state.doc == nil)
                Spacer()
                Text("共 \(matches.count) 对")
                    .font(.caption)
                    .foregroundColor(.secondary)
                Button("关闭") { state.sheet = nil }
            }
        }
        .padding(16)
        .frame(width: 820)
    }

    private func statusColor(_ status: String) -> Color {
        let lower = status.lowercased()
        if lower.contains("match") && !lower.contains("unmatch") { return .green }
        if lower.contains("change") { return .orange }
        return .secondary
    }

    private func pickSecondary() {
        let panel = NSOpenPanel()
        panel.title = "选择第二个文件"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        guard let data = try? Data(contentsOf: url) else {
            status = "读取文件失败：\(url.path)"
            return
        }
        busy = true
        status = "加载并分析第二文件…"
        let analysis = state.analysisOptions
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                var options = LoadOptions()
                let slices = Loader.fatSlices(data: data)
                if slices.count > 1 {
                    // 优先与主文件同架构的切片
                    options.sliceIndex = slices.first?.index
                }
                let loaded = try Loader.load(data: data, name: url.lastPathComponent, options: options)
                Analyzer.analyze(doc: loaded, options: analysis) { _, _ in }
                DispatchQueue.main.async {
                    secondaryDoc = loaded
                    secondaryName = url.lastPathComponent
                    busy = false
                    status = "第二文件已加载：\(loaded.allProcedures.count) 个过程，点击开始对比"
                }
            } catch {
                DispatchQueue.main.async {
                    busy = false
                    status = "加载第二文件失败：\(error.localizedDescription)"
                }
            }
        }
    }

    private func runCompare() {
        guard let primary = state.doc, let secondary = secondaryDoc else { return }
        busy = true
        status = "对比中…"
        DispatchQueue.global(qos: .userInitiated).async {
            let result = BinDiff.compare(primary: primary, secondary: secondary)
            DispatchQueue.main.async {
                matches = result.sorted { $0.similarity > $1.similarity }
                busy = false
                status = "对比完成：\(result.count) 对（双击行跳转到主文件函数）"
                state.log("BinDiff 对比完成：\(result.count) 对")
            }
        }
    }

    private func portSymbols() {
        guard let primary = state.doc, let secondary = secondaryDoc else { return }
        let count = BinDiff.portSymbols(from: secondary, matches: matches, into: primary)
        status = "已迁移 \(count) 个符号到主文件"
        state.log("BinDiff Port Symbols：迁移 \(count) 个符号")
        state.bumpDoc()
    }
}

// MARK: - 补丁列表

struct PatchListView: View {
    @EnvironmentObject var state: AppState
    @State private var refreshToken: Int = 0

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "补丁列表 Patch Diff")
            if let doc = state.doc {
                let diff = Patcher.patchDiff(doc: doc)
                Text("共 \(diff.count) 个补丁字节（双击跳转）")
                    .font(.caption)
                    .foregroundColor(.secondary)
                if diff.isEmpty {
                    Text("暂无补丁")
                        .foregroundColor(.secondary)
                        .frame(maxWidth: .infinity, minHeight: 180)
                } else {
                    List(Array(diff.enumerated()), id: \.offset) { _, item in
                        HStack {
                            Text(hexAddr(item.address)).font(state.monoFontSmall)
                            Text(doc.displayLabel(at: item.address) ?? "")
                                .foregroundColor(.purple)
                                .font(.caption)
                            Spacer()
                            Text(String(format: "%02x → %02x", item.old, item.new))
                                .font(.caption.monospaced())
                                .foregroundColor(.red)
                            Button("还原") {
                                doc.writeBytes(at: item.address, [item.old])
                                state.invalidateInstructions(overlapping: item.address, length: 1)
                                refreshToken &+= 1
                                state.bumpDoc()
                            }
                            .font(.caption)
                        }
                        .contentShape(Rectangle())
                        .onTapGesture(count: 2) {
                            state.sheet = nil
                            state.navigate(to: item.address)
                        }
                    }
                    .frame(height: 320)
                }
                HStack {
                    Button("还原全部补丁", role: .destructive) {
                        for item in diff {
                            doc.writeBytes(at: item.address, [item.old], recordUndo: false)
                        }
                        refreshToken &+= 1
                        state.log("全部补丁已还原（\(diff.count) 字节）")
                        state.bumpDoc()
                    }
                    .disabled(diff.isEmpty)
                    Button("产生新可执行文件…") { state.sheet = .produceExecutable }
                    Spacer()
                    Button("关闭") { state.sheet = nil }
                }
            } else {
                Text("没有打开的文档").foregroundColor(.secondary)
            }
        }
        .padding(16)
        .frame(width: 600)
        .id(refreshToken)
    }
}

// MARK: - 产生新可执行文件

struct ProduceExecutableView: View {
    @EnvironmentObject var state: AppState
    @State private var removeSignature: Bool = true
    @State private var status: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "产生新可执行文件")
            if let doc = state.doc {
                Text("将 \(doc.patchedByteCount) 个补丁字节写回原始文件副本，未映射区域（文件头、调试信息等）保持不变。")
                    .font(.caption)
                    .foregroundColor(.secondary)
                Toggle("移除代码签名（LC_CODE_SIGNATURE）", isOn: $removeSignature)
                    .toggleStyle(.checkbox)
                Text("Apple Silicon 上运行前通常需要 Ad-Hoc 重签名（codesign -f -s -）。")
                    .font(.caption2)
                    .foregroundColor(.secondary)
                if let path = state.lastProducedPath {
                    Text("上次产生：\(path)")
                        .font(.caption.monospaced())
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                if !status.isEmpty {
                    Text(status).font(.caption).foregroundColor(.secondary)
                }
                HStack {
                    Button("Ad-Hoc 重签名上次文件") { codesignLast() }
                        .disabled(state.lastProducedPath == nil)
                    Spacer()
                    Button("取消") { state.sheet = nil }
                    Button("选择位置并产生…") { produce() }
                        .keyboardShortcut(.defaultAction)
                }
            } else {
                Text("没有打开的文档").foregroundColor(.secondary)
            }
        }
        .padding(16)
        .frame(width: 560)
    }

    private func produce() {
        guard let doc = state.doc else { return }
        let panel = NSSavePanel()
        panel.title = "产生新可执行文件"
        panel.nameFieldStringValue = doc.name + "-patched"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        state.produceExecutable(to: url, removeSignature: removeSignature)
        status = "已产生：\(url.path)"
    }

    private func codesignLast() {
        guard let path = state.lastProducedPath else { return }
        status = "重签名中…"
        DispatchQueue.global(qos: .userInitiated).async {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
            process.arguments = ["-f", "-s", "-", path]
            let pipe = Pipe()
            process.standardOutput = pipe
            process.standardError = pipe
            var message = ""
            do {
                try process.run()
                process.waitUntilExit()
                let output = String(data: pipe.fileHandleForReading.readDataToEndOfFile(),
                                    encoding: .utf8) ?? ""
                message = process.terminationStatus == 0
                    ? "Ad-Hoc 重签名成功：\(path)"
                    : "重签名失败（\(process.terminationStatus)）：\(output)"
            } catch {
                message = "重签名失败：\(error.localizedDescription)"
            }
            DispatchQueue.main.async {
                status = message
                state.log(message)
            }
        }
    }
}

// MARK: - 关于

struct HoperAboutContent: View {
    private var version: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "—"
    }
    private var build: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "—"
    }
    private var bundleID: String {
        Bundle.main.bundleIdentifier ?? "—"
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(spacing: 14) {
                    Image(nsImage: NSApp.applicationIconImage)
                        .resizable()
                        .scaledToFit()
                        .frame(width: 64, height: 64)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 5) {
                        Text("关于 Hoper")
                            .font(.title2.weight(.semibold))
                        Text("版本 \(version) (\(build))")
                            .font(.callout.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    Spacer(minLength: 0)
                }
                Text("原生 macOS 二进制查看与静态分析工具。分析结果仅供参考，需独立验证。")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                VStack(alignment: .leading, spacing: 8) {
                    Text("应用信息")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    VStack(spacing: 0) {
                        infoRow("开发者", "YOHAL CHEN")
                        Divider()
                        infoRow("Bundle ID", bundleID, monospaced: true)
                        Divider()
                        infoRow("系统要求", "macOS 14+")
                        Divider()
                        infoRow("开源协议", "MIT")
                    }
                    .padding(.horizontal, 14)
                    .background(Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 10))
                    .overlay {
                        RoundedRectangle(cornerRadius: 10)
                            .strokeBorder(Color.primary.opacity(0.10), lineWidth: 1)
                    }
                }

                VStack(alignment: .leading, spacing: 10) {
                    Text("链接与支持")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                    HStack(spacing: 10) {
                        aboutLink("官网", icon: "globe", url: "https://yohal.cn/hoper")
                        aboutLink("联系邮箱", icon: "envelope", url: "mailto:7796050@gmail.com")
                        aboutLink("GitHub", icon: "chevron.left.forwardslash.chevron.right", url: "https://github.com/yohalchen/hoper")
                        aboutLink("MIT 协议", icon: "doc.text", url: "https://github.com/yohalchen/hoper/blob/main/LICENSE")
                    }
                    Text("yohal.cn/hoper   ·   7796050@gmail.com")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
            }
            .frame(maxWidth: 520, alignment: .leading)
            .padding(.horizontal, 24)
            .padding(.vertical, 22)
            .frame(maxWidth: .infinity, alignment: .center)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
    }

    private func infoRow(_ label: String, _ value: String, monospaced: Bool = false) -> some View {
        HStack(spacing: 16) {
            Text(label)
                .foregroundStyle(.secondary)
            Spacer(minLength: 8)
            Text(value)
                .font(monospaced ? .system(.body, design: .monospaced) : .body)
                .textSelection(.enabled)
        }
        .font(.callout)
        .padding(.vertical, 10)
        .accessibilityElement(children: .combine)
    }

    private func aboutLink(_ title: String, icon: String, url: String) -> some View {
        Link(destination: URL(string: url)!) {
            Label(title, systemImage: icon)
                .font(.callout)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 3)
        }
        .buttonStyle(.bordered)
        .help(url)
    }
}

struct AboutView: View {
    @EnvironmentObject var state: AppState

    var body: some View {
        VStack(spacing: 0) {
            HoperAboutContent()
            Divider()
            HStack {
                Spacer()
                Button("关闭") { state.sheet = nil }
                    .keyboardShortcut(.defaultAction)
            }
            .padding(12)
        }
        .frame(width: 540, height: 480)
    }
}

// MARK: - 重命名

struct RenameView: View {
    @EnvironmentObject var state: AppState
    @State private var name: String = ""
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "重命名")
            Text("地址 \(hexAddr(state.renameAddress))")
                .font(state.monoFontSmall)
                .foregroundColor(.secondary)
            TextField("新名称（留空清除标签）", text: $name)
                .textFieldStyle(.roundedBorder)
                .font(state.monoFont)
                .focused($focused)
                .onSubmit { save() }
            HStack {
                Spacer()
                Button("取消") { state.sheet = nil }
                Button("保存") { save() }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(16)
        .frame(width: 440)
        .onAppear {
            name = state.doc?.label(at: state.renameAddress) ?? ""
            focused = true
        }
    }

    private func save() {
        guard let doc = state.doc else { return }
        let trimmed = name.trimmingCharacters(in: .whitespaces)
        doc.setLabel(at: state.renameAddress, name: trimmed.isEmpty ? nil : trimmed)
        state.log("重命名 \(hexAddr(state.renameAddress)) → \(trimmed.isEmpty ? "（清除）" : trimmed)")
        state.bumpDoc()
        state.sheet = nil
    }
}

// MARK: - 注释弹窗

struct CommentDialogView: View {
    @EnvironmentObject var state: AppState
    @State private var prefix: String = ""
    @State private var inline: String = ""
    @FocusState private var focusField: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: state.commentFocusPrefix ? "编辑前置注释" : "编辑内联注释")
            Text("地址 \(hexAddr(state.currentAddress))")
                .font(state.monoFontSmall)
                .foregroundColor(.secondary)
            Text("前置注释（显示在指令上方，可多行）")
                .font(.caption).foregroundColor(.secondary)
            TextEditor(text: $prefix)
                .font(state.monoFont)
                .frame(height: 80)
                .border(Color.secondary.opacity(0.3))
                .focused($focusField, equals: "prefix")
            Text("内联注释（显示在行尾）")
                .font(.caption).foregroundColor(.secondary)
            TextField("内联注释", text: $inline)
                .textFieldStyle(.roundedBorder)
                .font(state.monoFont)
                .focused($focusField, equals: "inline")
                .onSubmit { save() }
            HStack {
                Button("清除注释") {
                    prefix = ""
                    inline = ""
                    save()
                }
                Spacer()
                Button("取消") { state.sheet = nil }
                Button("保存") { save() }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(16)
        .frame(width: 520)
        .onAppear {
            if let seg = state.doc?.segment(containing: state.currentAddress) {
                prefix = seg.prefixComments[state.currentAddress] ?? ""
                inline = seg.inlineComments[state.currentAddress] ?? ""
            }
            focusField = state.commentFocusPrefix ? "prefix" : "inline"
        }
    }

    private func save() {
        guard let doc = state.doc else { return }
        doc.setComment(at: state.currentAddress,
                       prefix: prefix.isEmpty ? nil : prefix,
                       inline: inline.isEmpty ? nil : inline)
        state.log("注释已保存 @ \(hexAddr(state.currentAddress))")
        state.bumpDoc()
        state.sheet = nil
    }
}

// MARK: - XREF 弹窗

struct XRefsDialogView: View {
    @EnvironmentObject var state: AppState
    @State private var targetText: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "交叉引用 XREF")
            if let doc = state.doc {
                Text("\(hexAddr(state.currentAddress)) \(doc.displayLabel(at: state.currentAddress) ?? "")")
                    .font(state.monoFontSmall)
                    .foregroundColor(.secondary)
                HStack(alignment: .top, spacing: 12) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("被引用 To（\(doc.xrefs(to: state.currentAddress).count)）")
                            .font(.subheadline.bold())
                        xrefList(doc.xrefs(to: state.currentAddress), directionTo: true, doc: doc)
                    }
                    VStack(alignment: .leading, spacing: 6) {
                        Text("引用 From（\(doc.xrefs(from: state.currentAddress).count)）")
                            .font(.subheadline.bold())
                        xrefList(doc.xrefs(from: state.currentAddress), directionTo: false, doc: doc)
                    }
                }
                HStack {
                    TextField("手动添加引用目标（地址/标签）", text: $targetText)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit { addManual(doc: doc) }
                    Button("添加") { addManual(doc: doc) }
                }
            } else {
                Text("没有打开的文档").foregroundColor(.secondary)
            }
        }
        .padding(16)
        .frame(width: 700)
    }

    private func xrefList(_ xrefs: [XRef], directionTo: Bool, doc: Document) -> some View {
        List(Array(xrefs.enumerated()), id: \.offset) { _, xref in
            let other = directionTo ? xref.from : xref.to
            HStack {
                VStack(alignment: .leading, spacing: 1) {
                    Text(hexAddr(other)).font(state.monoFontSmall)
                    Text(doc.displayLabel(at: other) ?? doc.instruction(at: other)?.text ?? "")
                        .font(.caption)
                        .foregroundColor(.secondary)
                        .lineLimit(1)
                }
                Spacer()
                Text(xref.kind + (xref.manual ? "·手动" : ""))
                    .font(.caption2)
                    .foregroundColor(.secondary)
                Button {
                    doc.removeXRef(xref)
                    doc.dirty = true
                    state.bumpDoc()
                } label: {
                    Image(systemName: "minus.circle")
                }
                .buttonStyle(.plain)
            }
            .contentShape(Rectangle())
            .onTapGesture(count: 2) {
                state.sheet = nil
                state.navigate(to: other)
            }
        }
        .frame(width: 330, height: 300)
    }

    private func addManual(doc: Document) {
        guard let target = evalAddressExpression(targetText, doc: doc, current: state.currentAddress)
        else {
            state.log("无法解析引用目标：\(targetText)")
            return
        }
        doc.addXRef(XRef(from: state.currentAddress, to: target, kind: "manual", manual: true))
        doc.dirty = true
        targetText = ""
        state.bumpDoc()
    }
}

// MARK: - 原位汇编

struct AssembleView: View {
    @EnvironmentObject var state: AppState
    @State private var text: String = ""
    @State private var preview: String = ""
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "原位汇编 Assemble")
            if let doc = state.doc {
                Text("\(hexAddr(state.currentAddress)) · \(doc.arch.displayName)\(doc.isThumb(at: state.currentAddress) ? " · Thumb" : "")")
                    .font(state.monoFontSmall)
                    .foregroundColor(.secondary)
                if let ins = state.currentInstruction {
                    Text("当前指令：\(ins.text)（\(ins.length) 字节）")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
                TextField("汇编指令，如 nop / ret / mov x0, #1", text: $text)
                    .textFieldStyle(.roundedBorder)
                    .font(state.monoFont)
                    .focused($focused)
                    .onSubmit { apply() }
                    .onChange(of: text) { _ in updatePreview() }
                Text(preview.isEmpty ? "输入指令查看编码预览" : preview)
                    .font(state.monoFontSmall)
                    .foregroundColor(preview.hasPrefix("编码") ? .green : .secondary)
                HStack {
                    Button("NOP") {
                        state.nopCurrent()
                        state.sheet = nil
                    }
                    Button("反转条件跳转") {
                        state.invertBranchCurrent()
                        state.sheet = nil
                    }
                    Spacer()
                    Button("取消") { state.sheet = nil }
                    Button("汇编并写入") { apply() }
                        .keyboardShortcut(.defaultAction)
                        .disabled(text.isEmpty)
                }
            } else {
                Text("没有打开的文档").foregroundColor(.secondary)
            }
        }
        .padding(16)
        .frame(width: 520)
        .onAppear {
            text = state.currentInstruction?.text ?? ""
            updatePreview()
            focused = true
        }
    }

    private func updatePreview() {
        guard let doc = state.doc, !text.isEmpty else {
            preview = ""
            return
        }
        var symbols: [String: Address] = [:]
        for item in doc.allLabels { symbols[item.name] = item.address }
        if let bytes = CPU.assemble(text, at: state.currentAddress, arch: doc.arch,
                                    thumb: doc.isThumb(at: state.currentAddress),
                                    symbols: symbols), !bytes.isEmpty {
            preview = "编码（\(bytes.count) 字节）：" + bytes.map { String(format: "%02x", $0) }.joined(separator: " ")
        } else {
            preview = "无法汇编此指令"
        }
    }

    private func apply() {
        if state.applyAssemble(text: text) {
            state.sheet = nil
        } else {
            preview = "汇编失败，请检查语法"
        }
    }
}

// MARK: - Switch Hint

struct SwitchHintView: View {
    @EnvironmentObject var state: AppState
    @State private var tableText: String = ""
    @State private var countText: String = "8"
    @State private var entrySize: Int = 4

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "Switch/Case 提示")
            Text("间接跳转指令 @ \(hexAddr(state.currentAddress))\(state.currentInstruction.map { "：\($0.text)" } ?? "")")
                .font(state.monoFontSmall)
                .foregroundColor(.secondary)
            HStack {
                Text("跳转表地址").frame(width: 100, alignment: .leading)
                TextField("0x… 或标签", text: $tableText)
                    .textFieldStyle(.roundedBorder)
                    .font(state.monoFont)
            }
            HStack {
                Text("表项数量").frame(width: 100, alignment: .leading)
                TextField("数量", text: $countText)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 100)
                Text("表项大小").foregroundColor(.secondary)
                Picker("", selection: $entrySize) {
                    Text("1 字节").tag(1)
                    Text("2 字节").tag(2)
                    Text("4 字节").tag(4)
                    Text("8 字节").tag(8)
                }
                .labelsHidden()
                .frame(width: 110)
            }
            Text("分析器将按跳转表展开 case 分支并重建 CFG 边。")
                .font(.caption)
                .foregroundColor(.secondary)
            HStack {
                Spacer()
                Button("取消") { state.sheet = nil }
                Button("应用提示") {
                    guard let doc = state.doc,
                          let table = evalAddressExpression(tableText, doc: doc, current: state.currentAddress),
                          let count = Int(countText), count > 0 else { return }
                    Analyzer.applySwitchHint(doc: doc, at: state.currentAddress,
                                             tableAddress: table, count: count,
                                             entrySize: entrySize)
                    state.log("Switch 提示已应用 @ \(hexAddr(state.currentAddress))：表 \(hexAddr(table)) × \(count)")
                    state.bumpDoc()
                    state.sheet = nil
                }
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(16)
        .frame(width: 520)
        .onAppear {
            if let ins = state.currentInstruction, let ref = ins.memRefs.first {
                tableText = hexAddr(ref)
            }
        }
    }
}

// MARK: - 重命名变量（伪代码 N）

struct RenameVariableView: View {
    @EnvironmentObject var state: AppState
    @State private var oldName: String = ""
    @State private var newName: String = ""
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "重命名变量")
            if let proc = state.currentProcedure {
                Text("过程 \(proc.name)")
                    .font(state.monoFontSmall)
                    .foregroundColor(.secondary)
                if !proc.locals.isEmpty {
                    Text("局部变量：\(proc.locals.map { $0.name }.joined(separator: ", "))")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
                if !proc.registerOverrides.isEmpty {
                    Text("已有寄存器重命名：\(proc.registerOverrides.map { "\($0.key)→\($0.value)" }.sorted().joined(separator: ", "))")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
                HStack {
                    Text("原名").frame(width: 60, alignment: .leading)
                    TextField("变量名或寄存器名，如 x0 / var_8", text: $oldName)
                        .textFieldStyle(.roundedBorder)
                        .font(state.monoFont)
                }
                HStack {
                    Text("新名").frame(width: 60, alignment: .leading)
                    TextField("新名称", text: $newName)
                        .textFieldStyle(.roundedBorder)
                        .font(state.monoFont)
                        .focused($focused)
                        .onSubmit { save(proc: proc) }
                }
                Text("若原名是局部变量则改局部变量名，否则记为寄存器重命名（registerOverrides），随后重新反编译。")
                    .font(.caption2)
                    .foregroundColor(.secondary)
                HStack {
                    Spacer()
                    Button("取消") { state.sheet = nil }
                    Button("重命名") { save(proc: proc) }
                        .keyboardShortcut(.defaultAction)
                        .disabled(oldName.isEmpty || newName.isEmpty)
                }
            } else {
                Text("当前地址不在任何过程中").foregroundColor(.secondary)
            }
        }
        .padding(16)
        .frame(width: 480)
        .onAppear {
            oldName = state.renameVariableOld
            focused = true
        }
    }

    private func save(proc: Procedure) {
        guard let doc = state.doc, let seg = doc.segment(containing: proc.entry) else { return }
        var updated = proc
        let old = oldName.trimmingCharacters(in: .whitespaces)
        let new = newName.trimmingCharacters(in: .whitespaces)
        if let index = updated.locals.firstIndex(where: { $0.name == old }) {
            updated.locals[index].name = new
        } else {
            updated.registerOverrides[old] = new
        }
        seg.procedures[proc.entry] = updated
        doc.dirty = true
        state.log("变量重命名：\(old) → \(new)（\(proc.name)）")
        state.bumpDoc() // 触发伪代码重新反编译
        state.sheet = nil
    }
}

// MARK: - Hex 字节编辑

struct HexEditView: View {
    @EnvironmentObject var state: AppState
    @State private var input: String = ""
    @State private var mode: String = "hex"
    @State private var markAsCodeAfter: Bool = false
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "编辑字节")
            if let doc = state.doc {
                let address = state.hexEditAddress
                let current = doc.byte(at: address) ?? 0
                Text("\(hexAddr(address)) · 当前值 \(String(format: "0x%02x", current))\(current >= 0x20 && current < 0x7F ? "（'\(String(UnicodeScalar(current)))'）" : "") · \(doc.byteType(at: address).displayName)")
                    .font(state.monoFontSmall)
                    .foregroundColor(.secondary)
                Picker("", selection: $mode) {
                    Text("Hex 字节（可多字节，如 1f 20 03 d5）").tag("hex")
                    Text("ASCII 文本").tag("ascii")
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                TextField(mode == "hex" ? "如 ff 或 1f2003d5" : "要写入的文本", text: $input)
                    .textFieldStyle(.roundedBorder)
                    .font(state.monoFont)
                    .focused($focused)
                    .onSubmit { apply() }
                Toggle("写入后标记为代码并重新解码", isOn: $markAsCodeAfter)
                    .toggleStyle(.checkbox)
                    .font(.caption)
                Text("写入走可撤销事务（⌘Z 还原），重叠指令将被失效。")
                    .font(.caption2)
                    .foregroundColor(.secondary)
                HStack {
                    Spacer()
                    Button("取消") { state.sheet = nil }
                    Button("写入") { apply() }
                        .keyboardShortcut(.defaultAction)
                        .disabled(input.isEmpty)
                }
            } else {
                Text("没有打开的文档").foregroundColor(.secondary)
            }
        }
        .padding(16)
        .frame(width: 500)
        .onAppear {
            if let byte = state.doc?.byte(at: state.hexEditAddress) {
                input = String(format: "%02x", byte)
            }
            focused = true
        }
    }

    private func apply() {
        guard let doc = state.doc else { return }
        let address = state.hexEditAddress
        let bytes: [UInt8]
        if mode == "ascii" {
            bytes = Array(input.utf8)
        } else {
            let cleaned = input.replacingOccurrences(of: " ", with: "")
                .replacingOccurrences(of: "0x", with: "")
            guard cleaned.count % 2 == 0, !cleaned.isEmpty else {
                state.log("Hex 输入无效：\(input)")
                return
            }
            var parsed: [UInt8] = []
            var index = cleaned.startIndex
            while index < cleaned.endIndex {
                let next = cleaned.index(index, offsetBy: 2)
                guard let byte = UInt8(cleaned[index..<next], radix: 16) else {
                    state.log("Hex 输入无效：\(input)")
                    return
                }
                parsed.append(byte)
                index = next
            }
            bytes = parsed
        }
        guard !bytes.isEmpty else { return }
        doc.writeBytes(at: address, bytes)
        state.invalidateInstructions(overlapping: address, length: bytes.count)
        if markAsCodeAfter {
            Analyzer.markAsCode(doc: doc, at: address)
        }
        state.log("字节已写入 @ \(hexAddr(address))：\(bytes.map { String(format: "%02x", $0) }.joined(separator: " "))")
        state.bumpDoc()
        state.sheet = nil
    }
}

// MARK: - CFG 节点标题/颜色编辑

struct CFGNodeEditView: View {
    @EnvironmentObject var state: AppState
    @State private var title: String = ""
    @State private var selectedColor: UInt32? = nil
    @State private var colorTouched: Bool = false

    private let palette: [(UInt32, String)] = [
        (0xFFFF3B30, "红"), (0xFFFF9500, "橙"), (0xFFFFCC00, "黄"),
        (0xFF34C759, "绿"), (0xFF007AFF, "蓝"), (0xFFAF52DE, "紫"),
    ]

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "CFG 节点标题 / 颜色")
            Text("基本块 @ \(hexAddr(state.cfgNodeAddress))")
                .font(state.monoFontSmall)
                .foregroundColor(.secondary)
            TextField("自定义标题（留空恢复默认）", text: $title)
                .textFieldStyle(.roundedBorder)
            HStack(spacing: 8) {
                Text("颜色").font(.caption).foregroundColor(.secondary)
                ForEach(Array(palette.enumerated()), id: \.offset) { _, item in
                    Button {
                        selectedColor = item.0
                        colorTouched = true
                    } label: {
                        Circle()
                            .fill(Color(argb: item.0))
                            .frame(width: 20, height: 20)
                            .overlay(Circle().stroke(
                                selectedColor == item.0 ? Color.primary : Color.clear,
                                lineWidth: 2))
                    }
                    .buttonStyle(.plain)
                    .help(item.1)
                }
                Button("清除颜色") {
                    selectedColor = 0
                    colorTouched = true
                }
                .font(.caption)
            }
            HStack {
                Spacer()
                Button("取消") { state.sheet = nil }
                Button("应用") {
                    var info: [String: Any] = [
                        "address": state.cfgNodeAddress,
                        "title": title,
                    ]
                    if colorTouched, let color = selectedColor {
                        info["color"] = color
                    }
                    NotificationCenter.default.post(
                        name: Notification.Name("hoper.cfgNodeEdited"),
                        object: nil, userInfo: info)
                    state.sheet = nil
                }
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(16)
        .frame(width: 440)
    }
}

// MARK: - 导入/导出符号窗口

struct ImportsExportsView: View {
    @EnvironmentObject var state: AppState
    @State private var tab: String = "imports"
    @State private var query: String = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            SheetHeader(title: "导入 / 导出符号")
            Picker("", selection: $tab) {
                Text("导入（\(state.doc?.imports.count ?? 0)）").tag("imports")
                Text("导出（\(state.doc?.exports.count ?? 0)）").tag("exports")
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            TextField("搜索符号", text: $query)
                .textFieldStyle(.roundedBorder)
            List(filteredSymbols) { symbol in
                HStack {
                    VStack(alignment: .leading, spacing: 1) {
                        Text(symbol.displayName).font(state.monoFontSmall).lineLimit(1)
                        if symbol.demangled != nil {
                            Text(symbol.name)
                                .font(.caption2.monospaced())
                                .foregroundColor(.secondary)
                                .lineLimit(1)
                        }
                    }
                    Spacer()
                    Text(symbol.kind).font(.caption).foregroundColor(.secondary)
                    Text(symbol.library ?? "").font(.caption).foregroundColor(.secondary)
                    Text(symbol.address != 0 ? hexAddr(symbol.address) : "—")
                        .font(.caption.monospaced())
                }
                .contentShape(Rectangle())
                .onTapGesture(count: 2) {
                    if symbol.address != 0 {
                        state.sheet = nil
                        state.navigate(to: symbol.address)
                    }
                }
            }
            .frame(height: 380)
            HStack {
                Text("双击跳转到 stub / 实现地址")
                    .font(.caption2)
                    .foregroundColor(.secondary)
                Spacer()
                Button("关闭") { state.sheet = nil }
            }
        }
        .padding(16)
        .frame(width: 720)
    }

    private var filteredSymbols: [SymbolInfo] {
        guard let doc = state.doc else { return [] }
        let symbols = tab == "imports" ? doc.imports : doc.exports
        let q = query.trimmingCharacters(in: .whitespaces).lowercased()
        let filtered = q.isEmpty ? symbols : symbols.filter {
            $0.displayName.lowercased().contains(q)
                || $0.name.lowercased().contains(q)
                || ($0.library ?? "").lowercased().contains(q)
        }
        return filtered.sorted { $0.displayName < $1.displayName }
    }
}

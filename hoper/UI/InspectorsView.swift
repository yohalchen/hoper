import SwiftUI
import AppKit

struct InspectorsView: View {
    @EnvironmentObject var state: AppState

    // Comment 检查器本地状态
    @State private var commentPrefix: String = ""
    @State private var commentInline: String = ""
    @State private var commentLoadedAddress: Address = BAD_ADDRESS
    // Tags
    @State private var newTag: String = ""
    @State private var tagApplyToProcedure: Bool = false
    // XREF 手动添加
    @State private var xrefTargetText: String = ""
    // Graphics
    @State private var graphicsFormat: String = "8bpp"
    @State private var graphicsWidth: Int = 128
    @State private var graphicsStride: Int = 0 // 0 = 自动

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                if state.doc == nil {
                    Text("未打开文件")
                        .foregroundColor(.secondary)
                        .padding()
                } else {
                    addressSection
                    fileSection
                    encodingSection
                    operandFormatSection
                    dataInspectorSection
                    commentSection
                    tagsColorsSection
                    xrefSection
                    procedureSection
                    cfgMinimapSection
                    decompilerOptionsSection
                    graphicsSection
                    navigationHistorySection
                }
            }
            .padding(8)
        }
        .onAppear { syncCommentFields() }
        .onChange(of: state.currentAddress) { _ in syncCommentFields() }
        .onChange(of: state.docVersion) { _ in
            if commentLoadedAddress != state.currentAddress { syncCommentFields() }
        }
    }

    // MARK: 通用

    @ViewBuilder
    private func section<Content: View>(_ title: String,
                                        @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title)
                .font(.system(size: 12, weight: .bold))
                .foregroundStyle(.primary)
                .padding(.bottom, 4)
            content()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(8)
        .background(RoundedRectangle(cornerRadius: 11)
            .fill(Color.primary.opacity(0.055)))
    }

    private func infoRow(_ label: String, _ value: String) -> some View {
        HStack(alignment: .top, spacing: 6) {
            Text(label)
                .font(.caption)
                .foregroundColor(.secondary)
                .frame(width: 72, alignment: .leading)
            Text(value)
                .font(state.monoFontSmall)
                .textSelection(.enabled)
            Spacer()
        }
    }

    // MARK: 1 Address

    private var addressSection: some View {
        section("地址 Address") {
            if let doc = state.doc {
                infoRow("当前地址", hexAddr(state.currentAddress))
                infoRow("标签", doc.label(at: state.currentAddress) ?? "—")
                infoRow("Demangled", doc.displayLabel(at: state.currentAddress) ?? "—")
                if let proc = state.currentProcedure {
                    infoRow("所属过程", proc.name)
                    infoRow("过程内偏移", "+\(state.currentAddress &- proc.entry)（\(hexAddr(state.currentAddress &- proc.entry))）")
                } else {
                    infoRow("所属过程", "—")
                }
                infoRow("字节类型", doc.byteType(at: state.currentAddress).displayName)
                if let object = state.objectRange(at: state.currentAddress) {
                    infoRow("语义对象", "\(hexAddr(object.start)) · \(object.length) 字节")
                }
                HStack {
                    Button("复制地址") { copyToPasteboard(hexAddr(state.currentAddress)) }
                    Button(state.breakpoints.contains(state.currentAddress) ? "移除断点" : "设置断点") {
                        state.toggleBreakpoint(at: state.currentAddress)
                    }
                    Button(doc.bookmarks[state.currentAddress] != nil ? "移除书签" : "添加书签") {
                        state.toggleBookmark(at: state.currentAddress)
                    }
                }
                .font(.caption)
            }
        }
    }

    // MARK: 2 File

    private var fileSection: some View {
        section("文件 File") {
            if let doc = state.doc {
                infoRow("文件名", doc.name)
                infoRow("加载器", doc.loaderName.isEmpty ? "—" : doc.loaderName)
                infoRow("架构", doc.arch.displayName)
                infoRow("字节序", doc.endianness == .little ? "小端 Little" : "大端 Big")
                infoRow("入口点", hexAddr(doc.entryPoint))
                infoRow("基址", hexAddr(doc.baseAddress))
                infoRow("加密", doc.isEncrypted ? "是" : "否")
                infoRow("补丁字节", "\(doc.patchedByteCount)")
                if let seg = state.currentSegment {
                    infoRow("段 Segment", "\(seg.name)（\(seg.permissions)）")
                    infoRow("段范围", "\(hexAddr(seg.start)) – \(hexAddr(seg.end))")
                    let fileOffset = seg.fileOffset &+ (state.currentAddress &- seg.start)
                    infoRow("文件偏移", "\(fileOffset)（\(hexAddr(fileOffset))）")
                    if let sec = seg.section(containing: state.currentAddress) {
                        infoRow("节 Section", "\(sec.segmentName)/\(sec.name)")
                        infoRow("节范围", "\(hexAddr(sec.start)) – \(hexAddr(sec.end))")
                    } else {
                        infoRow("节 Section", "—")
                    }
                }
                if !doc.libraries.isEmpty {
                    infoRow("依赖库", doc.libraries.joined(separator: "\n"))
                }
                if let path = doc.executablePath {
                    infoRow("路径", path)
                }
            }
        }
    }

    // MARK: 3 Encoding

    private var encodingSection: some View {
        section("指令编码 Encoding") {
            if let doc = state.doc {
                let length = state.currentInstruction?.length ?? 16
                let bytes = doc.bytes(at: state.currentAddress, count: max(1, length))
                infoRow("原始字节", bytes.map { String(format: "%02x", $0) }.joined(separator: " "))
                if let ins = state.currentInstruction {
                    infoRow("指令", ins.text)
                    infoRow("长度", "\(ins.length) 字节")
                    infoRow("分支类型", ins.branchKind.rawValue)
                    if let target = ins.branchTarget {
                        infoRow("分支目标", hexAddr(target)
                                + (doc.displayLabel(at: target).map { "（\($0)）" } ?? ""))
                    }
                    if !ins.memRefs.isEmpty {
                        infoRow("内存引用", ins.memRefs.map { hexAddr($0) }.joined(separator: ", "))
                    }
                    if !ins.readsRegs.isEmpty {
                        infoRow("读寄存器", ins.readsRegs.joined(separator: ", "))
                    }
                    if !ins.writesRegs.isEmpty {
                        infoRow("写寄存器", ins.writesRegs.joined(separator: ", "))
                    }
                } else {
                    let preview = CPU.decode(bytes: doc.bytes(at: state.currentAddress, count: 16),
                                             at: state.currentAddress, arch: doc.arch,
                                             thumb: doc.isThumb(at: state.currentAddress),
                                             attSyntax: state.attSyntax)
                    infoRow("试解码", preview?.text ?? "无法解码")
                }
                if doc.arch == .arm || doc.arch == .armThumb {
                    HStack {
                        Text("模式")
                            .font(.caption)
                            .foregroundColor(.secondary)
                        Picker("", selection: thumbBinding) {
                            Text("ARM").tag(false)
                            Text("Thumb").tag(true)
                        }
                        .pickerStyle(.segmented)
                        .labelsHidden()
                    }
                    Text("切换模式后按 C 重新标记为代码以按新模式解码")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                }
                if doc.arch == .x86_64 || doc.arch == .i386 {
                    Toggle("AT&T 语法", isOn: $state.attSyntax)
                        .toggleStyle(.checkbox)
                        .font(.caption)
                }
            }
        }
    }

    private var thumbBinding: Binding<Bool> {
        Binding(
            get: { state.doc?.isThumb(at: state.currentAddress) ?? false },
            set: { newValue in
                state.doc?.setThumb(at: state.currentAddress, newValue)
                state.log("\(hexAddr(state.currentAddress)) 模式切换为 \(newValue ? "Thumb" : "ARM")")
                state.bumpDoc()
            }
        )
    }

    // MARK: 4 Operand Format

    private var operandFormatSection: some View {
        section("操作数格式 Operand Format") {
            if let doc = state.doc, let ins = state.currentInstruction {
                let operands = splitOperands(ins.operandsText)
                if operands.isEmpty {
                    Text("当前指令无操作数")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
                ForEach(Array(operands.enumerated()), id: \.offset) { index, operand in
                    VStack(alignment: .leading, spacing: 3) {
                        Text("操作数 \(index)：\(operand)")
                            .font(state.monoFontSmall)
                            .lineLimit(1)
                        Picker("", selection: operandKindBinding(doc: doc, ins: ins, index: index)) {
                            ForEach(OperandFormatKind.allCases, id: \.rawValue) { kind in
                                Text(kind.displayName).tag(kind)
                            }
                        }
                        .labelsHidden()
                        HStack(spacing: 10) {
                            Toggle("取负", isOn: operandFlagBinding(doc: doc, ins: ins, index: index, flag: .negate))
                            Toggle("前导零", isOn: operandFlagBinding(doc: doc, ins: ins, index: index, flag: .leadingZeroes))
                            Toggle("有符号", isOn: operandFlagBinding(doc: doc, ins: ins, index: index, flag: .signed))
                        }
                        .toggleStyle(.checkbox)
                        .font(.caption)
                        let spec = doc.operandFormats["\(ins.address):\(index)"]
                        if spec?.kind == .structured || spec?.kind == .enum {
                            HStack {
                                Text("类型名")
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                                TextField("如 MyStruct", text: operandTypeBinding(doc: doc, ins: ins, index: index))
                                    .textFieldStyle(.roundedBorder)
                                    .font(.caption)
                            }
                        }
                        if spec?.kind == .addressDiff {
                            HStack {
                                Text("相对地址")
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                                TextField("0x…", text: operandRelativeBinding(doc: doc, ins: ins, index: index))
                                    .textFieldStyle(.roundedBorder)
                                    .font(.caption)
                            }
                        }
                    }
                    .padding(.vertical, 2)
                }
            } else {
                Text("当前地址不是指令")
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
        }
    }

    private enum OperandFlag { case negate, leadingZeroes, signed }

    private func operandSpec(doc: Document, ins: DecodedInstruction, index: Int) -> OperandFormatSpec {
        doc.operandFormats["\(ins.address):\(index)"] ?? OperandFormatSpec()
    }

    private func setOperandSpec(doc: Document, ins: DecodedInstruction,
                                index: Int, spec: OperandFormatSpec) {
        doc.operandFormats["\(ins.address):\(index)"] = spec
        doc.dirty = true
        state.bumpDoc()
    }

    private func operandKindBinding(doc: Document, ins: DecodedInstruction,
                                    index: Int) -> Binding<OperandFormatKind> {
        Binding(
            get: { operandSpec(doc: doc, ins: ins, index: index).kind },
            set: { kind in
                var spec = operandSpec(doc: doc, ins: ins, index: index)
                spec.kind = kind
                setOperandSpec(doc: doc, ins: ins, index: index, spec: spec)
            }
        )
    }

    private func operandFlagBinding(doc: Document, ins: DecodedInstruction,
                                    index: Int, flag: OperandFlag) -> Binding<Bool> {
        Binding(
            get: {
                let spec = operandSpec(doc: doc, ins: ins, index: index)
                switch flag {
                case .negate: return spec.negate
                case .leadingZeroes: return spec.leadingZeroes
                case .signed: return spec.signed
                }
            },
            set: { value in
                var spec = operandSpec(doc: doc, ins: ins, index: index)
                switch flag {
                case .negate: spec.negate = value
                case .leadingZeroes: spec.leadingZeroes = value
                case .signed: spec.signed = value
                }
                setOperandSpec(doc: doc, ins: ins, index: index, spec: spec)
            }
        )
    }

    private func operandTypeBinding(doc: Document, ins: DecodedInstruction,
                                    index: Int) -> Binding<String> {
        Binding(
            get: { operandSpec(doc: doc, ins: ins, index: index).typeName ?? "" },
            set: { value in
                var spec = operandSpec(doc: doc, ins: ins, index: index)
                spec.typeName = value.isEmpty ? nil : value
                // 文本输入不立即 bump，避免重建打断输入；失焦/回车后由 docVersion 刷新
                doc.operandFormats["\(ins.address):\(index)"] = spec
                doc.dirty = true
            }
        )
    }

    private func operandRelativeBinding(doc: Document, ins: DecodedInstruction,
                                        index: Int) -> Binding<String> {
        Binding(
            get: {
                operandSpec(doc: doc, ins: ins, index: index).relativeTo.map { hexAddr($0) } ?? ""
            },
            set: { value in
                var spec = operandSpec(doc: doc, ins: ins, index: index)
                spec.relativeTo = parseNumber(value)
                doc.operandFormats["\(ins.address):\(index)"] = spec
                doc.dirty = true
            }
        )
    }

    private func splitOperands(_ text: String) -> [String] {
        if text.trimmingCharacters(in: .whitespaces).isEmpty { return [] }
        var parts: [String] = []
        var depth = 0
        var current = ""
        for ch in text {
            if ch == "[" || ch == "(" { depth += 1 }
            if ch == "]" || ch == ")" { depth -= 1 }
            if ch == "," && depth == 0 {
                parts.append(current.trimmingCharacters(in: .whitespaces))
                current = ""
            } else {
                current.append(ch)
            }
        }
        let last = current.trimmingCharacters(in: .whitespaces)
        if !last.isEmpty { parts.append(last) }
        return parts
    }

    // MARK: 5 Data Inspector

    private var dataInspectorSection: some View {
        section("数据检查器 Data Inspector") {
            if let doc = state.doc {
                let address = state.currentAddress
                ForEach(Array(dataRows(doc: doc, address: address).enumerated()), id: \.offset) { _, row in
                    HStack(spacing: 6) {
                        Text(row.0)
                            .font(.caption)
                            .foregroundColor(.secondary)
                            .frame(width: 72, alignment: .leading)
                        Text(row.1)
                            .font(state.monoFontSmall)
                            .textSelection(.enabled)
                            .lineLimit(2)
                        Spacer()
                        Button {
                            copyToPasteboard(row.1)
                        } label: {
                            Image(systemName: "doc.on.doc")
                                .font(.caption2)
                        }
                        .buttonStyle(.plain)
                        .help("复制")
                    }
                }
            }
        }
    }

    private func dataRows(doc: Document, address: Address) -> [(String, String)] {
        var rows: [(String, String)] = []
        func uint(_ size: Int, bigEndian: Bool) -> UInt64? {
            let bytes = doc.bytes(at: address, count: size)
            guard bytes.count == size else { return nil }
            var value: UInt64 = 0
            if bigEndian {
                for b in bytes { value = (value << 8) | UInt64(b) }
            } else {
                for b in bytes.reversed() { value = (value << 8) | UInt64(b) }
            }
            return value
        }
        for size in [1, 2, 4, 8] {
            if let le = uint(size, bigEndian: false) {
                let signed: Int64
                switch size {
                case 1: signed = Int64(Int8(bitPattern: UInt8(le)))
                case 2: signed = Int64(Int16(bitPattern: UInt16(le)))
                case 4: signed = Int64(Int32(bitPattern: UInt32(le)))
                default: signed = Int64(bitPattern: le)
                }
                rows.append(("int\(size * 8) LE", "\(signed)"))
                rows.append(("uint\(size * 8) LE", "\(le)（\(hexAddr(le))）"))
            }
            if size > 1, let be = uint(size, bigEndian: true) {
                rows.append(("uint\(size * 8) BE", "\(be)（\(hexAddr(be))）"))
            }
        }
        if let bits = uint(4, bigEndian: false) {
            rows.append(("float LE", "\(Float(bitPattern: UInt32(bits)))"))
        }
        if let bits = uint(4, bigEndian: true) {
            rows.append(("float BE", "\(Float(bitPattern: UInt32(bits)))"))
        }
        if let bits = uint(8, bigEndian: false) {
            rows.append(("double LE", "\(Double(bitPattern: bits))"))
        }
        if let bits = uint(8, bigEndian: true) {
            rows.append(("double BE", "\(Double(bitPattern: bits))"))
        }
        if let cstr = doc.readCString(at: address) {
            rows.append(("ASCII/UTF-8", cstr))
        }
        let utf16Bytes = doc.bytes(at: address, count: 64)
        if utf16Bytes.count >= 2 {
            var end = utf16Bytes.count
            var i = 0
            while i + 1 < utf16Bytes.count {
                if utf16Bytes[i] == 0 && utf16Bytes[i + 1] == 0 { end = i; break }
                i += 2
            }
            if end >= 2, let text = String(data: Data(utf16Bytes.prefix(end)),
                                            encoding: .utf16LittleEndian),
               !text.isEmpty {
                rows.append(("UTF-16 LE", text))
            }
            if end >= 2, let text = String(data: Data(utf16Bytes.prefix(end)),
                                            encoding: .utf16BigEndian),
               !text.isEmpty {
                rows.append(("UTF-16 BE", text))
            }
        }
        if let ptr = doc.readPointer(at: address) {
            var text = hexAddr(ptr)
            if let label = doc.displayLabel(at: ptr) { text += "（\(label)）" }
            rows.append(("指针", text))
        }
        return rows
    }

    // MARK: 6 Comment

    private var commentSection: some View {
        section("注释 Comment") {
            Text("前置注释（; 上方）")
                .font(.caption)
                .foregroundColor(.secondary)
            TextEditor(text: $commentPrefix)
                .font(state.monoFontSmall)
                .frame(height: 44)
                .border(Color.secondary.opacity(0.3))
            Text("内联注释（行尾）")
                .font(.caption)
                .foregroundColor(.secondary)
            TextField("内联注释", text: $commentInline)
                .textFieldStyle(.roundedBorder)
                .font(state.monoFontSmall)
                .onSubmit { saveComment() }
            HStack {
                Button("保存注释") { saveComment() }
                Button("清除") {
                    commentPrefix = ""
                    commentInline = ""
                    saveComment()
                }
            }
            .font(.caption)
        }
    }

    private func syncCommentFields() {
        guard let doc = state.doc, let seg = doc.segment(containing: state.currentAddress) else {
            commentPrefix = ""
            commentInline = ""
            commentLoadedAddress = state.currentAddress
            return
        }
        commentPrefix = seg.prefixComments[state.currentAddress] ?? ""
        commentInline = seg.inlineComments[state.currentAddress] ?? ""
        commentLoadedAddress = state.currentAddress
    }

    private func saveComment() {
        guard let doc = state.doc else { return }
        doc.setComment(at: state.currentAddress,
                       prefix: commentPrefix.isEmpty ? nil : commentPrefix,
                       inline: commentInline.isEmpty ? nil : commentInline)
        state.log("注释已保存 @ \(hexAddr(state.currentAddress))")
        state.bumpDoc()
    }

    // MARK: 7 Tags & Colors

    private var tagsColorsSection: some View {
        section("标签与颜色 Tags & Colors") {
            if let doc = state.doc {
                let tags = currentTags(doc: doc)
                if tags.isEmpty {
                    Text("当前地址无 Tag")
                        .font(.caption)
                        .foregroundColor(.secondary)
                } else {
                    ForEach(tags, id: \.self) { tag in
                        HStack {
                            Text(tag)
                                .font(.caption)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Capsule().fill(Color.accentColor.opacity(0.18)))
                            Button {
                                removeTag(tag, doc: doc)
                            } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .font(.caption)
                            }
                            .buttonStyle(.plain)
                            Spacer()
                        }
                    }
                }
                HStack {
                    TextField("新 Tag", text: $newTag)
                        .textFieldStyle(.roundedBorder)
                        .font(.caption)
                        .onSubmit { addTag(doc: doc) }
                    Button("添加") { addTag(doc: doc) }
                        .font(.caption)
                }
                Toggle("同时应用到所属过程", isOn: $tagApplyToProcedure)
                    .toggleStyle(.checkbox)
                    .font(.caption)
                HStack(spacing: 6) {
                    Text("背景色")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    ForEach(Array(colorPalette.enumerated()), id: \.offset) { _, item in
                        Button {
                            doc.colors[state.currentAddress] = item.0
                            doc.dirty = true
                            state.bumpDoc()
                        } label: {
                            Circle().fill(Color(argb: item.0)).frame(width: 16, height: 16)
                        }
                        .buttonStyle(.plain)
                        .help(item.1)
                    }
                    Button("清除") {
                        doc.colors[state.currentAddress] = nil
                        doc.dirty = true
                        state.bumpDoc()
                    }
                    .font(.caption)
                }
            }
        }
    }

    private var colorPalette: [(UInt32, String)] {
        [(0xFFFF3B30, "红"), (0xFFFF9500, "橙"), (0xFFFFCC00, "黄"),
         (0xFF34C759, "绿"), (0xFF007AFF, "蓝"), (0xFFAF52DE, "紫"),
         (0xFF8E8E93, "灰")]
    }

    private func currentTags(doc: Document) -> [String] {
        var tags = doc.tagsByAddress[state.currentAddress] ?? []
        if let proc = state.currentProcedure {
            for tag in proc.tags where !tags.contains(tag) { tags.append(tag) }
        }
        return tags
    }

    private func addTag(doc: Document) {
        let tag = newTag.trimmingCharacters(in: .whitespaces)
        guard !tag.isEmpty else { return }
        var tags = doc.tagsByAddress[state.currentAddress] ?? []
        if !tags.contains(tag) { tags.append(tag) }
        doc.tagsByAddress[state.currentAddress] = tags
        if tagApplyToProcedure, let proc = state.currentProcedure,
           let seg = doc.segment(containing: proc.entry) {
            var updated = proc
            if !updated.tags.contains(tag) { updated.tags.append(tag) }
            seg.procedures[proc.entry] = updated
        }
        doc.dirty = true
        newTag = ""
        state.log("Tag「\(tag)」已添加 @ \(hexAddr(state.currentAddress))")
        state.bumpDoc()
    }

    private func removeTag(_ tag: String, doc: Document) {
        doc.tagsByAddress[state.currentAddress]?.removeAll { $0 == tag }
        if let proc = state.currentProcedure,
           let seg = doc.segment(containing: proc.entry) {
            var updated = proc
            updated.tags.removeAll { $0 == tag }
            seg.procedures[proc.entry] = updated
        }
        doc.dirty = true
        state.bumpDoc()
    }

    // MARK: 8 XREF

    private var xrefSection: some View {
        section("交叉引用 References") {
            if let doc = state.doc {
                Text("被引用（To）· \(doc.xrefs(to: state.currentAddress).count)")
                    .font(.caption.bold())
                xrefList(doc.xrefs(to: state.currentAddress), directionTo: true, doc: doc)
                Text("引用（From）· \(doc.xrefs(from: state.currentAddress).count)")
                    .font(.caption.bold())
                xrefList(doc.xrefs(from: state.currentAddress), directionTo: false, doc: doc)
                HStack {
                    TextField("手动引用目标（地址/标签）", text: $xrefTargetText)
                        .textFieldStyle(.roundedBorder)
                        .font(.caption)
                        .onSubmit { addManualXRef(doc: doc) }
                    Button("添加") { addManualXRef(doc: doc) }
                        .font(.caption)
                }
            }
        }
    }

    @ViewBuilder
    private func xrefList(_ xrefs: [XRef], directionTo: Bool, doc: Document) -> some View {
        if xrefs.isEmpty {
            Text("无")
                .font(.caption)
                .foregroundColor(.secondary)
        } else {
            ForEach(Array(xrefs.prefix(50).enumerated()), id: \.offset) { _, xref in
                let other = directionTo ? xref.from : xref.to
                HStack(spacing: 4) {
                    Text(hexAddr(other))
                        .font(state.monoFontSmall)
                    Text(doc.displayLabel(at: other) ?? "")
                        .font(.caption)
                        .foregroundColor(.purple)
                        .lineLimit(1)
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
                            .font(.caption)
                    }
                    .buttonStyle(.plain)
                    .help("删除此引用")
                }
                .contentShape(Rectangle())
                .onTapGesture(count: 2) { state.navigate(to: other) }
                .onTapGesture(count: 1) { state.setCurrent(other) }
            }
            if xrefs.count > 50 {
                Text("仅显示前 50 条，共 \(xrefs.count) 条")
                    .font(.caption2)
                    .foregroundColor(.secondary)
            }
        }
    }

    private func addManualXRef(doc: Document) {
        let text = xrefTargetText.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty else { return }
        let target = parseNumber(text) ?? doc.address(forLabel: text)
        guard let target else {
            state.log("无法解析引用目标：\(text)")
            return
        }
        doc.addXRef(XRef(from: state.currentAddress, to: target, kind: "manual", manual: true))
        doc.dirty = true
        xrefTargetText = ""
        state.log("手动引用已添加：\(hexAddr(state.currentAddress)) → \(hexAddr(target))")
        state.bumpDoc()
    }

    // MARK: 9 Procedure

    private var procedureSection: some View {
        section("过程 Procedure") {
            if let proc = state.currentProcedure {
                infoRow("名称", proc.name)
                infoRow("入口", hexAddr(proc.entry))
                infoRow("结束", proc.end > 0 ? hexAddr(proc.end) : "未知")
                infoRow("栈大小", "\(proc.stackSize)")
                if let signature = proc.signature, !signature.isEmpty {
                    infoRow("签名", signature)
                }
                if !proc.registerOverrides.isEmpty {
                    infoRow("寄存器重命名",
                            proc.registerOverrides.map { "\($0.key)→\($0.value)" }.sorted().joined(separator: ", "))
                }
                Text("基本块 · \(proc.blocks.count)")
                    .font(.caption.bold())
                ForEach(proc.blocks.prefix(60)) { block in
                    let isCurrentBlock = state.currentAddress >= block.start
                        && state.currentAddress < block.end
                    HStack(spacing: 4) {
                        Text(hexAddr(block.start))
                            .font(state.monoFontSmall)
                            .font(isCurrentBlock ? state.monoFontSmall.bold() : state.monoFontSmall)
                        Text("→ \(block.successors.map { hexAddr($0) }.joined(separator: ", "))")
                            .font(.caption2)
                            .foregroundColor(.secondary)
                            .lineLimit(1)
                        Spacer()
                    }
                    .background(isCurrentBlock ? Color.accentColor.opacity(0.18) : Color.clear)
                    .contentShape(Rectangle())
                    .onTapGesture { state.navigate(to: block.start) }
                }
                if proc.blocks.count > 60 {
                    Text("仅显示前 60 个基本块")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                }
                if let block = proc.blocks.first(where: {
                    state.currentAddress >= $0.start && state.currentAddress < $0.end
                }) {
                    infoRow("当前块前驱", block.predecessors.map { hexAddr($0) }.joined(separator: ", "))
                    infoRow("当前块后继", block.successors.map { hexAddr($0) }.joined(separator: ", "))
                }
                if !proc.locals.isEmpty {
                    Text("局部变量 · \(proc.locals.count)")
                        .font(.caption.bold())
                    ForEach(proc.locals) { local in
                        infoRow(local.name, "\(local.typeName) @ \(local.displacement >= 0 ? "+" : "")\(local.displacement)")
                    }
                }
                HStack {
                    Button("签名…") { state.sheet = .signature }
                    Button("局部变量…") { state.sheet = .locals }
                    Button("调用图…") { state.sheet = .callGraph }
                }
                .font(.caption)
                Button("Switch/Case 提示…") { state.sheet = .switchHint }
                    .font(.caption)
                Text("在间接跳转指令上使用 Switch 提示可展开跳转表")
                    .font(.caption2)
                    .foregroundColor(.secondary)
            } else {
                Text("当前地址不在任何过程中")
                    .font(.caption)
                    .foregroundColor(.secondary)
                Button("在此创建过程  P") { state.markProcedure() }
                    .font(.caption)
            }
        }
    }

    // MARK: 10 CFG Minimap

    private var cfgMinimapSection: some View {
        section("CFG 缩略图 Minimap") {
            if let proc = state.currentProcedure, !proc.blocks.isEmpty {
                if proc.blocks.count > 300 {
                    Text("基本块过多（\(proc.blocks.count)），缩略图已省略")
                        .font(.caption)
                        .foregroundColor(.secondary)
                } else {
                    minimap(proc: proc)
                }
                Button("打开 CFG 视图") { state.viewMode = .cfg }
                    .font(.caption)
            } else {
                Text("无过程 CFG")
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
        }
    }

    private func minimap(proc: Procedure) -> some View {
        let positions = minimapPositions(proc: proc)
        let maxLayer = positions.values.map { $0.1 }.max() ?? 0
        let maxOrder = positions.values.map { $0.0 }.max() ?? 0
        let height = CGFloat(maxLayer + 1) * 16 + 8
        return GeometryReader { geo in
            let cellW = max(10, (geo.size.width - 8) / CGFloat(maxOrder + 1))
            ZStack(alignment: .topLeading) {
                ForEach(proc.blocks) { block in
                    if let pos = positions[block.start] {
                        let isCurrent = state.currentAddress >= block.start
                            && state.currentAddress < block.end
                        RoundedRectangle(cornerRadius: 2)
                            .fill(isCurrent ? Color.accentColor : Color.secondary.opacity(0.45))
                            .frame(width: max(8, cellW - 3), height: 11)
                            .offset(x: 4 + CGFloat(pos.0) * cellW,
                                    y: 4 + CGFloat(pos.1) * 16)
                            .onTapGesture { state.navigate(to: block.start) }
                            .help(hexAddr(block.start))
                    }
                }
            }
            .frame(width: geo.size.width, height: height, alignment: .topLeading)
        }
        .frame(height: height)
    }

    /// 返回 blockStart -> (order, layer)
    private func minimapPositions(proc: Procedure) -> [Address: (Int, Int)] {
        let blocks = proc.blocks.sorted { $0.start < $1.start }
        let starts = Set(blocks.map { $0.start })
        var layer: [Address: Int] = [:]
        for block in blocks { layer[block.start] = 0 }
        var changed = true
        var iterations = 0
        while changed && iterations < blocks.count + 2 {
            changed = false
            iterations += 1
            for block in blocks {
                let current = layer[block.start] ?? 0
                for succ in block.successors where starts.contains(succ) {
                    if succ <= block.start && (layer[succ] ?? 0) <= current { continue }
                    if (layer[succ] ?? 0) < current + 1 {
                        layer[succ] = current + 1
                        changed = true
                    }
                }
            }
        }
        var counters: [Int: Int] = [:]
        var result: [Address: (Int, Int)] = [:]
        for block in blocks {
            let l = layer[block.start] ?? 0
            let order = counters[l] ?? 0
            counters[l] = order + 1
            result[block.start] = (order, l)
        }
        return result
    }

    // MARK: 11 Decompiler Options

    private var decompilerOptionsSection: some View {
        section("反编译选项 Decompiler") {
            if state.viewMode != .pseudo {
                Text("切换到伪代码视图后在此调整反编译选项")
                    .font(.caption)
                    .foregroundColor(.secondary)
                Button("切换到伪代码视图") { state.viewMode = .pseudo }
                    .font(.caption)
            }
            Toggle("消除死代码", isOn: decompilerBinding(\.removeDeadCode))
            Toggle("显示地址", isOn: decompilerBinding(\.showAddresses))
            Toggle("隐藏 ARC 调用", isOn: decompilerBinding(\.hideARCCalls))
            Toggle("显示类型转换", isOn: decompilerBinding(\.showCasts))
        }
        .toggleStyle(.checkbox)
        .font(.caption)
    }

    private func decompilerBinding(_ keyPath: WritableKeyPath<DecompilerOptions, Bool>) -> Binding<Bool> {
        Binding(
            get: { state.decompilerOptions[keyPath: keyPath] },
            set: { state.decompilerOptions[keyPath: keyPath] = $0 }
        )
    }

    // MARK: 12 Graphics

    private var graphicsSection: some View {
        section("图形预览 Graphics") {
            HStack {
                Picker("", selection: $graphicsFormat) {
                    Text("1bpp").tag("1bpp")
                    Text("8bpp 灰度").tag("8bpp")
                    Text("RGB565").tag("rgb565")
                    Text("RGB888").tag("rgb888")
                    Text("RGBA8888").tag("rgba8888")
                }
                .labelsHidden()
            }
            HStack {
                Text("宽度 \(graphicsWidth)")
                    .font(.caption)
                Stepper("", value: $graphicsWidth, in: 8...1024, step: 8)
                    .labelsHidden()
            }
            HStack {
                Text("步长 \(graphicsStride == 0 ? "自动" : "\(graphicsStride)")")
                    .font(.caption)
                Stepper("", value: $graphicsStride, in: 0...8192, step: 8)
                    .labelsHidden()
            }
            if let image = graphicsImage() {
                Image(nsImage: image)
                    .resizable()
                    .interpolation(.none)
                    .aspectRatio(contentMode: .fit)
                    .frame(maxWidth: .infinity)
                    .border(Color.secondary.opacity(0.4))
                Text("自 \(hexAddr(state.currentAddress)) 起按 \(graphicsFormat) 渲染")
                    .font(.caption2)
                    .foregroundColor(.secondary)
            } else {
                Text("当前地址数据不足，无法渲染")
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
        }
    }

    private func graphicsImage() -> NSImage? {
        guard let doc = state.doc, let seg = doc.segment(containing: state.currentAddress),
              let offset = seg.offset(of: state.currentAddress) else { return nil }
        let width = max(1, graphicsWidth)
        let bytesPerPixel: Int
        switch graphicsFormat {
        case "1bpp": bytesPerPixel = 0
        case "8bpp": bytesPerPixel = 1
        case "rgb565": bytesPerPixel = 2
        case "rgb888": bytesPerPixel = 3
        default: bytesPerPixel = 4
        }
        let rowBytes = graphicsFormat == "1bpp" ? (width + 7) / 8 : width * bytesPerPixel
        let stride = graphicsStride > 0 ? graphicsStride : rowBytes
        guard stride >= rowBytes else { return nil }
        let available = seg.bytes.count - offset
        let maxRows = min(256, available / stride)
        guard maxRows > 0 else { return nil }
        let height = maxRows

        var pixels = [UInt8](repeating: 255, count: width * height * 4)
        for y in 0..<height {
            let rowOffset = offset + y * stride
            for x in 0..<width {
                let dst = (y * width + x) * 4
                switch graphicsFormat {
                case "1bpp":
                    let byte = seg.bytes[rowOffset + x / 8]
                    let bit = (byte >> (7 - (x % 8))) & 1
                    let value: UInt8 = bit == 1 ? 255 : 0
                    pixels[dst] = value; pixels[dst + 1] = value; pixels[dst + 2] = value
                case "8bpp":
                    let value = seg.bytes[rowOffset + x]
                    pixels[dst] = value; pixels[dst + 1] = value; pixels[dst + 2] = value
                case "rgb565":
                    let lo = UInt16(seg.bytes[rowOffset + x * 2])
                    let hi = UInt16(seg.bytes[rowOffset + x * 2 + 1])
                    let raw = doc.endianness == .little ? (hi << 8 | lo) : (lo << 8 | hi)
                    pixels[dst] = UInt8(((raw >> 11) & 0x1F) << 3)
                    pixels[dst + 1] = UInt8(((raw >> 5) & 0x3F) << 2)
                    pixels[dst + 2] = UInt8((raw & 0x1F) << 3)
                case "rgb888":
                    pixels[dst] = seg.bytes[rowOffset + x * 3]
                    pixels[dst + 1] = seg.bytes[rowOffset + x * 3 + 1]
                    pixels[dst + 2] = seg.bytes[rowOffset + x * 3 + 2]
                default: // rgba8888
                    pixels[dst] = seg.bytes[rowOffset + x * 4]
                    pixels[dst + 1] = seg.bytes[rowOffset + x * 4 + 1]
                    pixels[dst + 2] = seg.bytes[rowOffset + x * 4 + 2]
                    pixels[dst + 3] = seg.bytes[rowOffset + x * 4 + 3]
                }
            }
        }
        guard let provider = CGDataProvider(data: Data(pixels) as CFData),
              let cgImage = CGImage(width: width, height: height,
                                    bitsPerComponent: 8, bitsPerPixel: 32,
                                    bytesPerRow: width * 4,
                                    space: CGColorSpaceCreateDeviceRGB(),
                                    bitmapInfo: CGBitmapInfo(rawValue: CGImageAlphaInfo.premultipliedLast.rawValue),
                                    provider: provider, decode: nil,
                                    shouldInterpolate: false, intent: .defaultIntent)
        else { return nil }
        return NSImage(cgImage: cgImage, size: NSSize(width: width, height: height))
    }

    // MARK: 13 Navigation History

    private var navigationHistorySection: some View {
        section("导航历史 Navigation History") {
            HStack {
                Button("后退") { state.goBack() }
                    .disabled(!state.canGoBack)
                Button("前进") { state.goForward() }
                    .disabled(!state.canGoForward)
                Spacer()
                Text("\(state.navigationStack.count) 条")
                    .font(.caption2)
                    .foregroundColor(.secondary)
            }
            .font(.caption)
            if state.navigationStack.isEmpty {
                Text("暂无导航历史")
                    .font(.caption)
                    .foregroundColor(.secondary)
            } else {
                ForEach(Array(state.navigationStack.enumerated().reversed()), id: \.offset) { index, address in
                    HStack(spacing: 4) {
                        Image(systemName: index == state.navigationIndex
                              ? "arrow.right.circle.fill" : "circle")
                            .font(.caption2)
                            .foregroundColor(index == state.navigationIndex ? .accentColor : .secondary)
                        Text(hexAddr(address))
                            .font(state.monoFontSmall)
                        Text(state.doc?.displayLabel(at: address) ?? "")
                            .font(.caption)
                            .foregroundColor(.purple)
                            .lineLimit(1)
                        Spacer()
                    }
                    .background(index == state.navigationIndex
                                ? Color.accentColor.opacity(0.15) : Color.clear)
                    .contentShape(Rectangle())
                    .onTapGesture {
                        state.navigationIndex = index
                        state.currentAddress = address
                        state.scrollToken &+= 1
                        state.updateHighlightedWord()
                    }
                }
            }
            if let doc = state.doc, !doc.bookmarks.isEmpty {
                Text("书签 · \(doc.bookmarks.count)")
                    .font(.caption.bold())
                ForEach(doc.bookmarks.keys.sorted(), id: \.self) { address in
                    HStack(spacing: 4) {
                        Image(systemName: "bookmark.fill")
                            .font(.caption2)
                            .foregroundColor(.blue)
                        Text(hexAddr(address))
                            .font(state.monoFontSmall)
                        Text(doc.bookmarks[address] ?? "")
                            .font(.caption)
                            .lineLimit(1)
                        Spacer()
                    }
                    .contentShape(Rectangle())
                    .onTapGesture { state.navigate(to: address) }
                }
            }
        }
    }
}

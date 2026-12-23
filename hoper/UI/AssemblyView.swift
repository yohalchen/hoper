import SwiftUI

// MARK: - 行模型

struct AsmRow: Identifiable {
    enum Kind { case segment, label, prefixComment, instruction, data }
    var id: String
    var address: Address
    var kind: Kind
    var text: String = ""
    var instruction: DecodedInstruction? = nil
    var byteType: ByteType = .undefined
    var length: Int = 0
}

struct AssemblyView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.colorScheme) private var scheme
    private var numberInk: Color { scheme == .dark ? .cyan : Color(red: 0, green: 0.36, blue: 0.49) }
    private var symbolInk: Color { scheme == .dark ? Color(red: 0.80, green: 0.66, blue: 1) : .indigo }
    @State private var rows: [AsmRow] = []
    @State private var labelNames: Set<String> = []
    @State private var registerNames: Set<String> = []
    @State private var searchSet: Set<Address> = []
    @State private var builtVersion: Int = -1
    @State private var builtAtt: Bool = false

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider()
            if state.doc == nil {
                emptyState
            } else if rows.isEmpty {
                Spacer()
                ProgressView("构建汇编列表…")
                Spacer()
            } else {
                ScrollViewReader { proxy in
                    ScrollView([.vertical, .horizontal]) {
                        LazyVStack(alignment: .leading, spacing: 0) {
                            ForEach(rows) { row in
                                rowView(row)
                                    .id(row.id)
                            }
                        }
                        .frame(width: 1500, alignment: .leading)
                        .padding(.vertical, 4)
                    }
                    .onChange(of: state.scrollToken) { _ in
                        scrollToCurrent(proxy)
                    }
                    .onAppear {
                        DispatchQueue.main.async { scrollToCurrent(proxy) }
                    }
                }
            }
        }
        .onAppear { rebuildIfNeeded() }
        .onChange(of: state.docVersion) { _ in rebuildIfNeeded(force: true) }
        .onChange(of: state.attSyntax) { _ in rebuildIfNeeded(force: true) }
        .onChange(of: state.searchResults) { results in searchSet = Set(results) }
    }

    private var byteWidth: CGFloat {
        state.doc?.arch == .aarch64 ? max(100, CGFloat(state.fontSize) * 8) : 158
    }

    private var headerBar: some View {
        HStack(spacing: 0) {
            Image(systemName: "circle.fill").help("断点").frame(width: 18).font(.caption2)
            Image(systemName: "bookmark").help("书签").frame(width: 18).font(.caption2)
            Image(systemName: "arrow.turn.down.right").help("跳转").frame(width: 30).font(.caption2)
            Text("地址").frame(width: 116, alignment: .leading).font(.caption2)
            if state.showEncodingBytes {
                Text("编码字节").frame(width: byteWidth, alignment: .leading).font(.caption2)
            }
            Text("指令 / 数据").font(.caption2)
            Spacer()
            if let doc = state.doc {
                Text("\(doc.arch.displayName)\(state.attSyntax && (doc.arch == .x86_64 || doc.arch == .i386) ? " · AT&T" : "") · \(rows.count) 行")
                    .font(.caption2)
                    .foregroundColor(.secondary)
            }
        }
        .foregroundColor(.secondary)
        .padding(.horizontal, 6)
        .padding(.vertical, 8)
        .background(.primary.opacity(0.055))
    }

    private var emptyState: some View {
        VStack(spacing: 12) {
            Spacer()
            Image(systemName: "doc.text.magnifyingglass")
                .font(.system(size: 44))
                .foregroundColor(.secondary)
            Text("打开一个可执行文件开始逆向分析")
                .font(.headline)
            Text("支持 Mach-O / FAT / ELF / PE / AR / RAW / dyld 共享缓存")
                .foregroundColor(.secondary)
            HStack {
                Button("打开文件…") { state.openFilePanel() }
                    .keyboardShortcut("o", modifiers: .command)
                Button("演示：/bin/ls") {
                    state.openFile(url: URL(fileURLWithPath: "/bin/ls"))
                }
            }
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    // MARK: 行渲染

    @ViewBuilder
    private func rowView(_ row: AsmRow) -> some View {
        switch row.kind {
        case .segment:
            HStack {
                Text(row.text)
                    .font(state.monoFontSmall.bold())
                Spacer()
            }
            .padding(.horizontal, 6)
            .padding(.vertical, 4)
            .background(Color.secondary.opacity(0.15))
        case .label:
            HStack(spacing: 0) {
                slotSpacer
                Text(hexAddrPadded(row.address, width: addressWidth))
                    .font(state.monoFontSmall)
                    .foregroundColor(.secondary)
                    .frame(width: 116, alignment: .leading)
                if state.showEncodingBytes { Color.clear.frame(width: byteWidth, height: 1) }
                Text(row.text + ":")
                    .font(state.monoFont.bold())
                    .foregroundColor(numberInk)
                if let doc = state.doc {
                    let count = doc.xrefs(to: row.address).count
                    if count > 0 {
                        Text("  ; \(count) 处引用")
                            .font(state.monoFontSmall)
                            .foregroundColor(.green)
                    }
                }
                Spacer()
            }
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(rowBackground(row))
            .contentShape(Rectangle())
            .onTapGesture { state.setCurrent(row.address) }
            .contextMenu { rowContextMenu(row) }
        case .prefixComment:
            HStack(spacing: 0) {
                slotSpacer
                Text(hexAddrPadded(row.address, width: addressWidth))
                    .font(state.monoFontSmall)
                    .foregroundColor(.secondary)
                    .frame(width: 116, alignment: .leading)
                if state.showEncodingBytes { Color.clear.frame(width: byteWidth, height: 1) }
                Text("; " + row.text)
                    .font(state.monoFont)
                    .foregroundColor(.green)
                Spacer()
            }
            .padding(.horizontal, 6)
            .padding(.vertical, 1)
            .background(rowBackground(row))
            .contentShape(Rectangle())
            .onTapGesture { state.setCurrent(row.address) }
            .contextMenu { rowContextMenu(row) }
        case .instruction, .data:
            instructionRow(row)
        }
    }

    private var slotSpacer: some View {
        Color.clear.frame(width: 66, height: 1)
    }

    private var addressWidth: Int {
        (state.doc?.is64Bit ?? true) ? 12 : 8
    }

    private func instructionRow(_ row: AsmRow) -> some View {
        let isCurrent = row.address == state.currentAddress
            || (row.address < state.currentAddress
                && state.currentAddress < row.address &+ Address(max(1, row.length)))
        let currentTarget = state.currentInstruction?.branchTarget
        let isJumpTarget = currentTarget != nil && currentTarget == row.address && !isCurrent
        return HStack(spacing: 0) {
            // 断点槽
            Button {
                state.toggleBreakpoint(at: row.address)
            } label: {
                if state.breakpoints.contains(row.address) {
                    Circle().fill(Color.red).frame(width: 10, height: 10)
                } else {
                    Circle().stroke(Color.secondary.opacity(0.35), lineWidth: 1)
                        .frame(width: 10, height: 10)
                }
            }
            .buttonStyle(.plain)
            .frame(width: 18)
            .help("切换断点")
            // 书签槽
            Button {
                state.toggleBookmark(at: row.address)
            } label: {
                Image(systemName: state.doc?.bookmarks[row.address] != nil
                      ? "bookmark.fill" : "bookmark")
                    .font(.caption2)
                    .foregroundColor(state.doc?.bookmarks[row.address] != nil ? .blue : .secondary.opacity(0.4))
            }
            .buttonStyle(.plain)
            .frame(width: 18)
            .help("切换书签")
            // 跳转箭头指示
            jumpIndicator(row, isJumpTarget: isJumpTarget)
                .frame(width: 30)
            // 地址
            Text(hexAddrPadded(row.address, width: addressWidth))
                .font(state.monoFontSmall)
                .foregroundColor(isCurrent ? .primary : .secondary)
                .frame(width: 116, alignment: .leading)
            // 编码字节
            if state.showEncodingBytes {
                Text(encodingText(row))
                    .font(state.monoFontSmall)
                    .foregroundColor(isPatched(row) ? .red : .secondary)
                    .lineLimit(1)
                    .frame(width: byteWidth, alignment: .leading)
            }
            // 内容
            contentText(row)
                .font(state.monoFont)
                .lineLimit(1)
            // 内联注释
            if let comment = state.doc?.segment(containing: row.address)?.inlineComments[row.address],
               !comment.isEmpty {
                Text("  ; " + comment)
                    .font(state.monoFont)
                    .foregroundColor(.green)
                    .lineLimit(1)
            }
            Spacer(minLength: 20)
        }
        .padding(.horizontal, 6)
        .padding(.vertical, 1)
        .background(rowBackground(row))
        .overlay(alignment: .leading) {
            if isJumpTarget {
                Rectangle().fill(Color.blue).frame(width: 3)
            }
        }
        .contentShape(Rectangle())
        .onTapGesture(count: 2) {
            state.setCurrent(row.address)
            if !state.followReference() {
                // 双击数据行：若是指针已在 followReference 处理；否则无动作
            }
        }
        .onTapGesture(count: 1) {
            state.setCurrent(row.address)
        }
        .contextMenu { rowContextMenu(row) }
    }

    @ViewBuilder
    private func jumpIndicator(_ row: AsmRow, isJumpTarget: Bool) -> some View {
        if let ins = row.instruction, let target = ins.branchTarget {
            let forward = target > row.address
            HStack(spacing: 0) {
                Image(systemName: forward ? "arrow.down" : "arrow.up")
                    .font(.caption2.bold())
                    .foregroundColor(forward ? .blue : .red)
                if ins.branchKind == .conditional {
                    Text("?").font(.caption2).foregroundColor(.orange)
                }
            }
            .help("跳转到 \(hexAddr(target))\(state.doc?.displayLabel(at: target).map { "（\($0)）" } ?? "")")
        } else if isJumpTarget {
            Image(systemName: "arrow.left")
                .font(.caption2.bold())
                .foregroundColor(numberInk)
        } else {
            Color.clear.frame(height: 1)
        }
    }

    private func rowBackground(_ row: AsmRow) -> Color {
        if row.address == state.currentAddress
            || (row.length > 0 && row.address < state.currentAddress
                && state.currentAddress < row.address &+ Address(row.length)) {
            return Color.purple.opacity(0.30)
        }
        if let argb = state.doc?.colors[row.address] {
            return Color(argb: argb).opacity(0.35)
        }
        if searchSet.contains(row.address) {
            return Color.orange.opacity(0.18)
        }
        if let word = state.highlightedWord, word.count >= 2,
           row.text.contains(word) || (row.instruction?.text.contains(word) ?? false) {
            return Color.yellow.opacity(0.14)
        }
        return Color.clear
    }

    private func encodingText(_ row: AsmRow) -> String {
        guard let doc = state.doc else { return "" }
        let count = min(max(1, row.length), 16)
        let bytes = doc.bytes(at: row.address, count: count)
        var text = bytes.map { String(format: "%02x", $0) }.joined(separator: " ")
        if row.length > 16 { text += " …" }
        return text
    }

    private func isPatched(_ row: AsmRow) -> Bool {
        guard let doc = state.doc, let seg = doc.segment(containing: row.address),
              let offset = seg.offset(of: row.address) else { return false }
        let end = min(seg.byteFlags.count, offset + max(1, row.length))
        for i in offset..<end where seg.byteFlags[i] & ByteFlags.patched != 0 {
            return true
        }
        return false
    }

    /// 助记符 + 操作数着色（符号紫、寄存器橙、数字青、当前词加粗下划线）
    private func contentText(_ row: AsmRow) -> Text {
        if let ins = row.instruction {
            var result = Text(ins.mnemonic)
                .foregroundColor(ins.branchKind == .none ? .primary : symbolInk)
                .bold()
            let operands = formattedOperands(ins)
            if !operands.isEmpty {
                result = result + Text("  ")
                result = result + coloredOperands(operands)
            }
            return result
        }
        // 数据行
        var result = Text(row.byteType.displayName)
            .foregroundColor(symbolInk)
        result = result + Text("  " + row.text)
        return result
    }

    private func coloredOperands(_ text: String) -> Text {
        var result = Text("")
        var index = text.startIndex
        while index < text.endIndex {
            let ch = text[index]
            if ch.isLetter || ch == "_" || ch == "$" || ch == "." {
                var end = index
                while end < text.endIndex {
                    let c = text[end]
                    if c.isLetter || c.isNumber || c == "_" || c == "$" || c == "." {
                        end = text.index(after: end)
                    } else { break }
                }
                let word = String(text[index..<end])
                var piece = Text(word)
                if word == state.highlightedWord {
                    piece = piece.bold().underline().foregroundColor(.primary)
                } else if labelNames.contains(word) {
                    piece = piece.foregroundColor(symbolInk)
                } else if registerNames.contains(word.lowercased()) {
                    piece = piece.foregroundColor(scheme == .dark ? .orange : Color(red: 0.66, green: 0.26, blue: 0))
                }
                result = result + piece
                index = end
            } else if ch.isNumber || (ch == "#" && text.index(after: index) < text.endIndex) {
                var end = index
                while end < text.endIndex {
                    let c = text[end]
                    if c.isNumber || c.isLetter || c == "#" || c == "x" || c == "X" {
                        end = text.index(after: end)
                    } else { break }
                }
                let word = String(text[index..<end])
                result = result + Text(word).foregroundColor(.teal)
                index = end
            } else {
                result = result + Text(String(ch)).foregroundColor(.secondary)
                index = text.index(after: index)
            }
        }
        return result
    }

    @ViewBuilder
    private func rowContextMenu(_ row: AsmRow) -> some View {
        Button("转到此处") { state.navigate(to: row.address) }
        if let target = row.instruction?.branchTarget {
            Button("跟随跳转到 \(hexAddr(target))") { state.navigate(to: target) }
        }
        Divider()
        Button("标记为数据  D") { state.setCurrent(row.address); state.markData() }
        Button("标记为 ASCII 字符串  A") { state.setCurrent(row.address); state.markString(unicode: false) }
        Button("标记为代码  C") { state.setCurrent(row.address); state.markCode() }
        Button("创建过程  P") { state.setCurrent(row.address); state.markProcedure() }
        Button("取消定义  U") { state.setCurrent(row.address); state.markUndefined() }
        Divider()
        Button("重命名…  N") {
            state.renameAddress = row.address
            state.sheet = .rename
        }
        Button("编辑注释…  ;") {
            state.setCurrent(row.address)
            state.commentFocusPrefix = false
            state.sheet = .comment
        }
        Button("查看交叉引用…  X") {
            state.setCurrent(row.address)
            state.sheet = .xrefs
        }
        Button(state.breakpoints.contains(row.address) ? "移除断点" : "设置断点") {
            state.toggleBreakpoint(at: row.address)
        }
        Button(state.doc?.bookmarks[row.address] != nil ? "移除书签" : "添加书签") {
            state.toggleBookmark(at: row.address)
        }
        Divider()
        Button("原位汇编…  ⌥A") { state.setCurrent(row.address); state.sheet = .assemble }
        Button("NOP  ⌥N") { state.setCurrent(row.address); state.nopCurrent() }
        Button("反转条件跳转") { state.setCurrent(row.address); state.invertBranchCurrent() }
        Button("创建数组…") { state.setCurrent(row.address); state.sheet = .makeArray }
        Divider()
        Button("复制地址") { copyToPasteboard(hexAddr(row.address)) }
        Button("复制本行") {
            copyToPasteboard("\(hexAddr(row.address))  \(row.instruction?.text ?? row.text)")
        }
    }

    private func scrollToCurrent(_ proxy: ScrollViewProxy) {
        guard !rows.isEmpty else { return }
        // 找地址 <= currentAddress 的最后一行（指令/数据/标签）
        var targetID: String? = nil
        for row in rows {
            if row.kind == .segment { continue }
            if row.address <= state.currentAddress {
                targetID = row.id
            } else {
                break
            }
        }
        if let targetID {
            withAnimation(.easeInOut(duration: 0.15)) {
                proxy.scrollTo(targetID, anchor: .leading)
            }
        }
    }

    // MARK: 操作数格式化（Operand Format 检查器的显示层实现）

    private func formattedOperands(_ ins: DecodedInstruction) -> String {
        guard let doc = state.doc else { return ins.operandsText }
        // AT&T：构建行模型时已按偏好重解码，这里直接用 ins 文本
        let parts = splitOperands(ins.operandsText)
        var changed = false
        var output: [String] = []
        for (i, part) in parts.enumerated() {
            if let spec = doc.operandFormats["\(ins.address):\(i)"],
               spec.kind != .default || spec.negate || spec.leadingZeroes || spec.signed {
                output.append(applyFormat(spec, to: part, doc: doc, instruction: ins))
                changed = true
            } else {
                output.append(part)
            }
        }
        return changed ? output.joined(separator: ", ") : ins.operandsText
    }

    private func splitOperands(_ text: String) -> [String] {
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
        if !last.isEmpty || parts.isEmpty { parts.append(last) }
        return parts
    }

    private func applyFormat(_ spec: OperandFormatSpec, to part: String,
                             doc: Document, instruction: DecodedInstruction) -> String {
        // 找第一个数字 token（0x… 或十进制，可带负号/# 前缀）
        let chars = Array(part)
        var start: Int? = nil
        var end = 0
        var i = 0
        while i < chars.count {
            let c = chars[i]
            if c.isNumber || (c == "-" && i + 1 < chars.count && chars[i + 1].isNumber) {
                start = i
                var j = i
                if chars[j] == "-" { j += 1 }
                while j < chars.count && (chars[j].isNumber || chars[j].isLetter) { j += 1 }
                end = j
                break
            }
            i += 1
        }
        guard let s = start else { return part }
        let token = String(chars[s..<end])
        let negative = token.hasPrefix("-")
        let magnitudeText = negative ? String(token.dropFirst()) : token
        guard let magnitude = parseNumber(magnitudeText) else { return part }
        var value = magnitude
        if negative { value = 0 &- magnitude }
        if spec.negate { value = 0 &- value }

        let formatted: String
        switch spec.kind {
        case .default, .hexadecimal:
            var hex = String(value, radix: 16)
            if spec.leadingZeroes {
                hex = String(repeating: "0", count: max(0, 16 - hex.count)) + hex
            }
            formatted = "0x" + hex
        case .decimal:
            formatted = spec.signed ? String(Int64(bitPattern: value)) : String(value)
        case .octal:
            formatted = "0o" + String(value, radix: 8)
        case .binary:
            formatted = "0b" + String(value, radix: 2)
        case .character:
            if value >= 0x20 && value < 0x7F, let scalar = UnicodeScalar(UInt32(value)) {
                formatted = "'\(Character(scalar))'"
            } else {
                formatted = "0x" + String(value, radix: 16)
            }
        case .float:
            if value <= 0xFFFF_FFFF {
                formatted = String(Float(bitPattern: UInt32(value)))
            } else {
                formatted = String(Double(bitPattern: value))
            }
        case .address:
            formatted = doc.displayLabel(at: value) ?? hexAddr(value)
        case .offset:
            let signed = Int64(bitPattern: value)
            formatted = signed >= 0 ? "+0x" + String(signed, radix: 16)
                                   : "-0x" + String(-signed, radix: 16)
        case .stackVariable:
            let displacement = Int(Int64(bitPattern: value))
            if let proc = doc.procedure(containing: instruction.address),
               let local = proc.locals.first(where: { $0.displacement == displacement }) {
                formatted = local.name
            } else {
                formatted = "var_\(displacement >= 0 ? "" : "m")\(abs(displacement))"
            }
        case .structured, .enum:
            if let typeName = spec.typeName, let def = doc.typeLibrary[typeName] {
                if def.kind == "enum",
                   let found = def.enumCases.first(where: { $0.value == Int64(bitPattern: value) }) {
                    formatted = found.name
                } else {
                    formatted = "(\(typeName))0x" + String(value, radix: 16)
                }
            } else {
                formatted = "0x" + String(value, radix: 16)
            }
        case .addressDiff:
            let base = spec.relativeTo ?? instruction.address
            let diff = Int64(bitPattern: value) &- Int64(bitPattern: base)
            formatted = diff >= 0 ? "+\(diff)" : "\(diff)"
        }
        var result = part
        let startIndex = result.index(result.startIndex, offsetBy: s)
        let endIndex = result.index(result.startIndex, offsetBy: end)
        result.replaceSubrange(startIndex..<endIndex, with: formatted)
        return result
    }

    // MARK: 行模型构建（docVersion / AT&T 变化时重建并缓存）

    private func rebuildIfNeeded(force: Bool = false) {
        guard let doc = state.doc else {
            rows = []
            return
        }
        if !force && builtVersion == state.docVersion && builtAtt == state.attSyntax
            && !rows.isEmpty {
            return
        }
        builtVersion = state.docVersion
        builtAtt = state.attSyntax
        labelNames = Set(doc.allLabels.map { $0.name })
        var regs = Set<String>()
        for list in CPU.registerClasses(arch: doc.arch).values {
            for reg in list { regs.insert(reg.lowercased()) }
        }
        registerNames = regs
        rows = buildRows(doc: doc)
        searchSet = Set(state.searchResults)
    }

    private func buildRows(doc: Document) -> [AsmRow] {
        var result: [AsmRow] = []
        result.reserveCapacity(4096)
        let rowLimit = 250_000
        for seg in doc.segments.sorted(by: { $0.start < $1.start }) {
            result.append(AsmRow(
                id: "seg-\(seg.id)-\(seg.start)",
                address: seg.start, kind: .segment,
                text: "段 \(seg.name)  \(hexAddr(seg.start)) – \(hexAddr(seg.end))  \(seg.permissions)  \(seg.length) 字节"))
            var offset = 0
            while offset < seg.bytes.count {
                if result.count >= rowLimit {
                    result.append(AsmRow(id: "truncated-\(seg.id)",
                                         address: seg.start &+ Address(offset),
                                         kind: .data, text: "（行数过多，已截断显示）"))
                    return result
                }
                let address = seg.start &+ Address(offset)
                if let label = seg.demangledLabels[address] ?? seg.labels[address] {
                    result.append(AsmRow(id: "l\(address)", address: address,
                                         kind: .label, text: label))
                }
                if let prefix = seg.prefixComments[address], !prefix.isEmpty {
                    for (lineIndex, line) in prefix.split(separator: "\n").enumerated() {
                        result.append(AsmRow(id: "pc\(address)-\(lineIndex)", address: address,
                                             kind: .prefixComment, text: String(line)))
                    }
                }
                if var ins = seg.instructions[address] {
                    // AT&T 偏好：显示层重解码操作数
                    if state.attSyntax && (doc.arch == .x86_64 || doc.arch == .i386) {
                        let bytes = seg.bytes(at: address, count: max(15, ins.length))
                        if let redecoded = CPU.decode(bytes: bytes, at: address, arch: doc.arch,
                                                      thumb: false, attSyntax: true) {
                            ins = redecoded
                        }
                    }
                    result.append(AsmRow(id: "a\(address)", address: address,
                                         kind: .instruction, text: ins.text,
                                         instruction: ins, byteType: .code,
                                         length: max(1, ins.length)))
                    offset += max(1, ins.length)
                    continue
                }
                let type = seg.byteTypes[offset]
                switch type {
                case .ascii, .unicode:
                    let length = stringLength(seg: seg, offset: offset, unicode: type == .unicode)
                    let value = type == .ascii
                        ? (doc.readCString(at: address) ?? "")
                        : readUTF16(seg: seg, offset: offset, length: length)
                    result.append(AsmRow(id: "a\(address)", address: address, kind: .data,
                                         text: "\"\(value)\"", byteType: type, length: length))
                    offset += max(1, length)
                case .int8, .int16, .int32, .int64:
                    let length = type.objectLength ?? 1
                    let value = doc.readUInt(at: address, size: length) ?? 0
                    var text = hexAddr(value)
                    if let label = doc.displayLabel(at: value) {
                        text += "  (\(label))"
                    } else if let cstr = doc.readCString(at: value), cstr.count >= 2 {
                        text += "  \"\(cstr)\""
                    }
                    if let meta = seg.arrays[address] {
                        text += "  ; 数组 \(meta.elementType.displayName) × \(meta.count)"
                    }
                    if let structName = seg.structsAt[address] {
                        text += "  ; \(structName)"
                    }
                    result.append(AsmRow(id: "a\(address)", address: address, kind: .data,
                                         text: text, byteType: type, length: length))
                    offset += length
                default:
                    // 未定义/对齐/结构体/无指令的代码：按同类型分组（≤16 字节），
                    // 遇到标签/指令/注释起点提前断开
                    var length = 0
                    while length < 16 && offset + length < seg.bytes.count {
                        let nextAddress = address &+ Address(length)
                        if length > 0 {
                            if seg.instructions[nextAddress] != nil { break }
                            if seg.labels[nextAddress] != nil { break }
                            if seg.prefixComments[nextAddress] != nil { break }
                            if seg.byteTypes[offset + length] != type
                                && seg.byteTypes[offset + length] != .next { break }
                        }
                        length += 1
                    }
                    let bytes = seg.bytes(at: address, count: length)
                    let hex = bytes.map { String(format: "%02x", $0) }.joined(separator: " ")
                    let ascii = bytes.map { ($0 >= 0x20 && $0 < 0x7F) ? String(UnicodeScalar($0)) : "." }
                        .joined()
                    result.append(AsmRow(id: "a\(address)", address: address, kind: .data,
                                         text: "\(hex)  |\(ascii)|",
                                         byteType: type, length: max(1, length)))
                    offset += max(1, length)
                }
            }
        }
        return result
    }

    private func stringLength(seg: Segment, offset: Int, unicode: Bool) -> Int {
        if unicode {
            var i = offset
            while i + 1 < seg.bytes.count && i - offset < 16384 {
                if seg.bytes[i] == 0 && seg.bytes[i + 1] == 0 { return i - offset + 2 }
                i += 2
            }
            return max(2, i - offset)
        }
        var i = offset
        while i < seg.bytes.count && i - offset < 8192 {
            if seg.bytes[i] == 0 { return i - offset + 1 }
            i += 1
        }
        return max(1, i - offset)
    }

    private func readUTF16(seg: Segment, offset: Int, length: Int) -> String {
        let end = min(seg.bytes.count, offset + length)
        guard end > offset else { return "" }
        let data = Data(seg.bytes[offset..<end])
        return String(data: data, encoding: .utf16LittleEndian) ?? ""
    }
}

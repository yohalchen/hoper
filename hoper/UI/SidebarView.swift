import SwiftUI

struct SidebarRowItem: Identifiable {
    var id: String
    var title: String
    var subtitle: String
    var address: Address
    var tags: [String]
}

struct SidebarView: View {
    @EnvironmentObject var state: AppState
    @State private var query: String = ""
    @State private var tagFilter: String = "" // 空 = 全部
    @State private var cachedItems: [SidebarRowItem] = []
    @State private var cachedKey: String = ""

    var body: some View {
        VStack(spacing: 6) {
            HStack(spacing: 1) {
                ForEach(SidebarTab.allCases) { tab in
                    Button { state.sidebarTab = tab } label: {
                        Text(tab.title).font(.system(size: 11, weight: .semibold)).fixedSize()
                    }.buttonStyle(ToolStyle(selected: state.sidebarTab == tab))

                }
            }


            HStack(spacing: 4) {
                Image(systemName: "magnifyingglass")
                    .foregroundColor(.secondary)
                TextField(state.fuzzySearch ? "模糊搜索" : "搜索", text: $query)
                    .textFieldStyle(.plain)
                if !query.isEmpty {
                    Button {
                        query = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(8)
            .background(.primary.opacity(0.075), in: RoundedRectangle(cornerRadius: 9))

            HStack(spacing: 4) {
                Text("筛选")
                    .font(.caption)
                    .foregroundColor(.secondary)
                Picker("", selection: $tagFilter) {
                    Text("全部").tag("")
                    ForEach(allTags, id: \.self) { tag in
                        Text(tag).tag(tag)
                    }
                }
                .labelsHidden()
                Spacer()
                Text("\(filteredItems.count)")
                    .font(.caption)
                    .foregroundColor(.secondary)
            }

            if state.doc == nil {
                Spacer()
                Text("未打开文件")
                    .foregroundColor(.secondary)
                Spacer()
            } else if filteredItems.isEmpty {
                Spacer()
                Text("无匹配项")
                    .foregroundColor(.secondary)
                Spacer()
            } else {
                List(filteredItems.prefix(3000)) { item in
                    rowView(item).listRowBackground(Color.clear).listRowInsets(EdgeInsets(top: 4, leading: 3, bottom: 4, trailing: 3))
                }
                .listStyle(.plain)
                .scrollContentBackground(.hidden)
                if filteredItems.count > 3000 {
                    Text("仅显示前 3000 项，请缩小搜索范围")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
            }
        }
        .padding(8)
        .onAppear { rebuildIfNeeded() }
        .onChange(of: state.docVersion) { _ in rebuildIfNeeded() }
        .onChange(of: state.sidebarTab) { _ in rebuildIfNeeded() }
    }

    private func rowView(_ item: SidebarRowItem) -> some View {
        HStack(spacing: 6) {
            VStack(alignment: .leading, spacing: 1) {
                Text(item.title)
                    .font(state.monoFontSmall)
                    .lineLimit(1)
                    .truncationMode(.middle)
                if !item.subtitle.isEmpty {
                    Text(item.subtitle)
                        .font(.caption2)
                        .foregroundColor(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
            }
            Spacer()
            if state.doc?.bookmarks[item.address] != nil {
                Image(systemName: "bookmark.fill")
                    .foregroundColor(.blue)
                    .font(.caption)
            }
            if state.breakpoints.contains(item.address) {
                Circle().fill(Color.red).frame(width: 8, height: 8)
            }
            Text(hexAddr(item.address))
                .font(.caption2.monospaced())
                .foregroundColor(.secondary)
        }
        .contentShape(Rectangle())
        .background(item.address == state.currentAddress
                    ? Color.purple.opacity(0.38) : Color.clear)
        .onTapGesture(count: 2) {
            state.navigate(to: item.address)
        }
        .onTapGesture(count: 1) {
            state.navigate(to: item.address)
        }
        .contextMenu {
            Button("转到") { state.navigate(to: item.address) }
            Button("在汇编视图打开") {
                state.viewMode = .assembly
                state.navigate(to: item.address)
            }
            Button("在 CFG 视图打开") {
                state.viewMode = .cfg
                state.navigate(to: item.address)
            }
            Button("在伪代码视图打开") {
                state.viewMode = .pseudo
                state.navigate(to: item.address)
            }
            Divider()
            Button("重命名…") {
                state.renameAddress = item.address
                state.sheet = .rename
            }
            Button("复制名称") { copyToPasteboard(item.title) }
            Button("复制地址") { copyToPasteboard(hexAddr(item.address)) }
            Button(state.breakpoints.contains(item.address) ? "移除断点" : "设置断点") {
                state.toggleBreakpoint(at: item.address)
            }
            Button(state.doc?.bookmarks[item.address] != nil ? "移除书签" : "添加书签") {
                state.toggleBookmark(at: item.address)
            }
        }
    }

    private var allTags: [String] {
        guard let doc = state.doc else { return [] }
        var set = Set<String>()
        for tags in doc.tagsByAddress.values { set.formUnion(tags) }
        for proc in doc.allProcedures { set.formUnion(proc.tags) }
        return set.sorted()
    }

    private var filteredItems: [SidebarRowItem] {
        var items = cachedItems
        if !tagFilter.isEmpty {
            items = items.filter { $0.tags.contains(tagFilter) }
        }
        let q = query.trimmingCharacters(in: .whitespaces)
        if q.isEmpty { return items }
        if state.fuzzySearch {
            let names = items.map { $0.title }
            let matched = Set(FuzzySearch.matches(query: q, candidates: names))
            // 保留原顺序；同名项全部保留
            return items.filter { matched.contains($0.title) }
        }
        let lower = q.lowercased()
        return items.filter {
            $0.title.lowercased().contains(lower)
                || $0.subtitle.lowercased().contains(lower)
                || hexAddr($0.address).contains(lower)
        }
    }

    private func rebuildIfNeeded() {
        let key = "\(state.docVersion)-\(state.sidebarTab.rawValue)-\(state.doc?.name ?? "")"
        guard key != cachedKey else { return }
        cachedKey = key
        cachedItems = buildItems()
    }

    private func buildItems() -> [SidebarRowItem] {
        guard let doc = state.doc else { return [] }
        func tags(at address: Address) -> [String] {
            var result = doc.tagsByAddress[address] ?? []
            if let proc = doc.procedure(containing: address), proc.entry == address {
                result += proc.tags
            }
            return result
        }
        switch state.sidebarTab {
        case .labels:
            return doc.allLabels.map { item in
                SidebarRowItem(id: "label-\(item.address)",
                               title: item.name,
                               subtitle: doc.segment(containing: item.address)?.name ?? "",
                               address: item.address,
                               tags: tags(at: item.address))
            }
        case .procedures:
            return doc.allProcedures.map { proc in
                let size = proc.end > proc.entry ? Int(proc.end - proc.entry) : 0
                return SidebarRowItem(
                    id: "proc-\(proc.entry)",
                    title: proc.name,
                    subtitle: "\(proc.blocks.count) 个基本块" + (size > 0 ? " · \(size) 字节" : ""),
                    address: proc.entry,
                    tags: tags(at: proc.entry))
            }
        case .strings:
            return doc.allStrings.map { item in
                SidebarRowItem(id: "str-\(item.address)",
                               title: item.value,
                               subtitle: doc.segment(containing: item.address)?.name ?? "",
                               address: item.address,
                               tags: tags(at: item.address))
            }
        case .imports:
            return doc.imports.map { sym in
                SidebarRowItem(id: "imp-\(sym.id)",
                               title: sym.displayName,
                               subtitle: [sym.kind, sym.library ?? ""].filter { !$0.isEmpty }.joined(separator: " · "),
                               address: sym.address,
                               tags: tags(at: sym.address))
            }
        case .exports:
            return doc.exports.map { sym in
                SidebarRowItem(id: "exp-\(sym.id)",
                               title: sym.displayName,
                               subtitle: [sym.kind, sym.library ?? ""].filter { !$0.isEmpty }.joined(separator: " · "),
                               address: sym.address,
                               tags: tags(at: sym.address))
            }
        }
    }
}

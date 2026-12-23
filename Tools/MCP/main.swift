import Foundation

// hoper-mcp：STDIO JSON-RPC 2.0 MCP Server。
// 文档来源：启动参数 --file <binary或.hop> 或环境变量 HOPER_FILE；
// set_current_document 可切换路径并加载分析。标注修改写回 .hop
// （当前文档是 .hop 时）或仅保存在内存。
// stdout 只输出 JSON-RPC 消息，日志一律走 stderr。

func mcpLog(_ message: String) {
    FileHandle.standardError.write(Data(("[hoper-mcp] \(message)\n").utf8))
}

// MARK: - 文档状态

final class MCPDocumentStore {
    var currentPath: String?
    var doc: Document?
    var knownPaths: [String] = []

    func load(path: String) throws {
        let url = URL(fileURLWithPath: path)
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw HoperError.message("文件不存在：\(path)")
        }
        let loaded: Document
        if url.pathExtension.lowercased() == "hop" {
            loaded = try HopDatabase.load(from: url)
            // 指令表未持久化，分析重建（保留标签/注释等标注）。
            Analyzer.analyze(doc: loaded, options: AnalysisOptions()) { _, _ in }
        } else {
            let data = try Data(contentsOf: url)
            loaded = try Loader.load(data: data, name: url.lastPathComponent,
                                     options: LoadOptions())
            loaded.executablePath = url.path
            Analyzer.analyze(doc: loaded, options: AnalysisOptions()) { _, _ in }
        }
        doc = loaded
        currentPath = url.path
        if !knownPaths.contains(url.path) {
            knownPaths.append(url.path)
        }
    }

    func requireDoc() throws -> Document {
        if let doc { return doc }
        if let path = currentPath {
            try load(path: path)
            if let doc { return doc }
        }
        throw HoperError.message("没有打开的文档：请用 --file/HOPER_FILE 启动，或先调用 set_current_document")
    }

    /// 标注修改后写回 .hop（当前是 .hop 时）。
    func persistIfNeeded() {
        guard let doc, let currentPath,
              URL(fileURLWithPath: currentPath).pathExtension.lowercased() == "hop" else { return }
        do {
            try HopDatabase.save(doc: doc, to: URL(fileURLWithPath: currentPath))
        } catch {
            mcpLog("写回 .hop 失败：\(error.localizedDescription)")
        }
    }
}

let mcpStore = MCPDocumentStore()

// MARK: - 参数解析工具

func mcpHex(_ address: Address) -> String { hexAddr(address) }

func mcpResolveAddress(_ value: Any?, doc: Document) -> Address? {
    if let number = value as? NSNumber {
        return number.uint64Value
    }
    if let text = value as? String {
        let trimmed = text.trimmingCharacters(in: .whitespaces)
        if trimmed.hasPrefix("0x") || trimmed.hasPrefix("0X") {
            return UInt64(trimmed.dropFirst(2), radix: 16)
        }
        if let decimal = UInt64(trimmed) {
            return decimal
        }
        if let byLabel = doc.address(forLabel: trimmed) {
            return byLabel
        }
        if let proc = doc.allProcedures.first(where: { $0.name == trimmed }) {
            return proc.entry
        }
        if let symbol = (doc.imports + doc.exports).first(where: {
            $0.name == trimmed || $0.demangled == trimmed
        }) {
            return symbol.address
        }
    }
    return nil
}

func mcpIntArg(_ args: [String: Any], _ key: String, default defaultValue: Int) -> Int {
    (args[key] as? NSNumber)?.intValue ?? defaultValue
}

func mcpPage<T>(_ items: [T], args: [String: Any]) -> [T] {
    let limit = min(max(mcpIntArg(args, "limit", default: 100), 0), 1000)
    let offset = max(mcpIntArg(args, "offset", default: 0), 0)
    guard offset < items.count else { return [] }
    return Array(items[offset..<min(items.count, offset + limit)])
}

func mcpDocumentInfo(doc: Document, path: String?) -> [String: Any] {
    var info: [String: Any] = [
        "name": doc.name,
        "arch": doc.arch.rawValue,
        "archDisplayName": doc.arch.displayName,
        "endianness": doc.endianness.rawValue,
        "entryPoint": mcpHex(doc.entryPoint),
        "baseAddress": mcpHex(doc.baseAddress),
        "loader": doc.loaderName,
        "segmentCount": doc.segments.count,
        "symbolCount": doc.segments.reduce(0) { $0 + $1.labels.count },
        "procedureCount": doc.allProcedures.count,
        "stringCount": doc.allStrings.count,
        "importCount": doc.imports.count,
        "exportCount": doc.exports.count,
        "objcClassCount": doc.objcClasses.count,
        "libraries": doc.libraries,
        "problems": doc.problems,
        "patchedByteCount": doc.patchedByteCount,
    ]
    if let path { info["path"] = path }
    if let executablePath = doc.executablePath { info["executablePath"] = executablePath }
    return info
}

func mcpSymbolObject(name: String, address: Address, kind: String,
                     demangled: String? = nil, library: String? = nil) -> [String: Any] {
    var obj: [String: Any] = ["name": name, "address": mcpHex(address), "kind": kind]
    if let demangled { obj["demangled"] = demangled }
    if let library { obj["library"] = library }
    return obj
}

// MARK: - 工具实现（22 个）

func mcpCallTool(name: String, args: [String: Any]) throws -> Any {
    switch name {
    case "list_documents":
        return mcpStore.knownPaths.map { path -> [String: Any] in
            var obj: [String: Any] = [
                "path": path,
                "name": URL(fileURLWithPath: path).lastPathComponent,
                "current": path == mcpStore.currentPath,
            ]
            if path == mcpStore.currentPath, let doc = mcpStore.doc {
                obj["documentName"] = doc.name
                obj["arch"] = doc.arch.rawValue
            }
            return obj
        }

    case "get_current_document":
        guard let doc = mcpStore.doc else {
            return ["current": NSNull()] as [String: Any]
        }
        return mcpDocumentInfo(doc: doc, path: mcpStore.currentPath)

    case "set_current_document":
        guard let path = (args["path"] as? String) ?? (args["file"] as? String) else {
            throw HoperError.message("set_current_document 需要 path 参数")
        }
        try mcpStore.load(path: path)
        let doc = try mcpStore.requireDoc()
        return mcpDocumentInfo(doc: doc, path: mcpStore.currentPath)

    case "get_document_info":
        let doc = try mcpStore.requireDoc()
        return mcpDocumentInfo(doc: doc, path: mcpStore.currentPath)

    case "rebase_document":
        let doc = try mcpStore.requireDoc()
        guard let newBase = mcpResolveAddress(args["new_base"] ?? args["address"] ?? args["base"],
                                              doc: doc) else {
            throw HoperError.message("rebase_document 需要 new_base 参数（数字或 0x..）")
        }
        doc.rebase(to: newBase)
        mcpStore.persistIfNeeded()
        return mcpDocumentInfo(doc: doc, path: mcpStore.currentPath)

    case "list_segments":
        let doc = try mcpStore.requireDoc()
        return doc.segments.map { seg -> [String: Any] in
            ["id": seg.id, "name": seg.name, "start": mcpHex(seg.start),
             "end": mcpHex(seg.end), "length": NSNumber(value: seg.length),
             "fileOffset": NSNumber(value: seg.fileOffset),
             "permissions": seg.permissions, "sectionCount": seg.sections.count,
             "procedureCount": seg.procedures.count]
        }

    case "list_sections":
        let doc = try mcpStore.requireDoc()
        let segmentFilter = args["segment"] as? String
        var sections: [[String: Any]] = []
        for seg in doc.segments {
            if let segmentFilter, seg.name != segmentFilter { continue }
            for section in seg.sections {
                sections.append([
                    "name": section.name, "segment": section.segmentName,
                    "start": mcpHex(section.start), "end": mcpHex(section.end),
                    "length": NSNumber(value: section.length),
                    "fileOffset": NSNumber(value: section.fileOffset),
                    "flags": NSNumber(value: section.flags),
                ])
            }
        }
        return sections

    case "list_symbols":
        let doc = try mcpStore.requireDoc()
        let filter = (args["filter"] as? String)?.lowercased()
        let tag = args["tag"] as? String
        var symbols: [[String: Any]] = []
        for (address, label) in doc.allLabels {
            if let filter, !label.lowercased().contains(filter) { continue }
            if let tag, !(doc.tagsByAddress[address]?.contains(tag) ?? false) { continue }
            let kind = doc.procedure(containing: address)?.entry == address
                ? "function" : "label"
            symbols.append(mcpSymbolObject(name: label, address: address, kind: kind))
        }
        return ["total": symbols.count, "symbols": mcpPage(symbols, args: args)]

    case "list_strings":
        let doc = try mcpStore.requireDoc()
        let filter = (args["filter"] as? String)?.lowercased()
        var strings: [[String: Any]] = []
        for (address, value) in doc.allStrings {
            if let filter, !value.lowercased().contains(filter) { continue }
            strings.append(["address": mcpHex(address), "value": value])
        }
        return ["total": strings.count, "strings": mcpPage(strings, args: args)]

    case "list_imports":
        let doc = try mcpStore.requireDoc()
        return doc.imports.map {
            mcpSymbolObject(name: $0.name, address: $0.address, kind: $0.kind,
                            demangled: $0.demangled, library: $0.library)
        }

    case "list_exports":
        let doc = try mcpStore.requireDoc()
        return doc.exports.map {
            mcpSymbolObject(name: $0.name, address: $0.address, kind: $0.kind,
                            demangled: $0.demangled, library: $0.library)
        }

    case "get_address_info":
        let doc = try mcpStore.requireDoc()
        guard let address = mcpResolveAddress(args["addr_or_name"] ?? args["address"] ?? args["addr"],
                                              doc: doc) else {
            throw HoperError.message("get_address_info 需要 addr_or_name 参数")
        }
        var info: [String: Any] = ["address": mcpHex(address)]
        if let seg = doc.segment(containing: address) {
            info["segment"] = seg.name
            info["section"] = seg.section(containing: address)?.name ?? NSNull()
            info["label"] = doc.displayLabel(at: address) ?? NSNull()
            info["byteType"] = doc.byteType(at: address).displayName
            info["prefixComment"] = seg.prefixComments[address] ?? NSNull()
            info["inlineComment"] = seg.inlineComments[address] ?? NSNull()
            info["tags"] = doc.tagsByAddress[address] ?? []
            info["bookmark"] = doc.bookmarks[address] ?? NSNull()
            if let color = doc.colors[address] {
                info["color"] = String(format: "0x%08x", color)
            }
            if let proc = doc.procedure(containing: address) {
                info["procedure"] = ["name": proc.name, "entry": mcpHex(proc.entry),
                                     "end": mcpHex(proc.end)]
            }
            if let ins = doc.instruction(at: address) {
                info["instruction"] = ["text": ins.text, "length": ins.length,
                                       "mnemonic": ins.mnemonic]
            }
            if let string = doc.readCString(at: address),
               seg.stringsIndex.contains(address) {
                info["string"] = string
            }
            info["xrefsToCount"] = doc.xrefs(to: address).count
            info["xrefsFromCount"] = doc.xrefs(from: address).count
        } else {
            info["segment"] = NSNull()
        }
        return info

    case "disassemble_range":
        let doc = try mcpStore.requireDoc()
        guard let start = mcpResolveAddress(args["addr"] ?? args["address"] ?? args["addr_or_name"],
                                            doc: doc) else {
            throw HoperError.message("disassemble_range 需要 addr 参数")
        }
        let count = min(max(mcpIntArg(args, "count", default: 32), 1), 1000)
        var lines: [[String: Any]] = []
        var address = start
        var produced = 0
        while produced < count {
            if let ins = doc.instruction(at: address) {
                lines.append(["address": mcpHex(address), "text": ins.text,
                              "length": ins.length,
                              "label": doc.displayLabel(at: address) ?? NSNull()])
                address = ins.nextAddress
            } else {
                let bytes = doc.bytes(at: address, count: 16)
                if bytes.isEmpty { break }
                if let ins = CPU.decode(bytes: bytes, at: address, arch: doc.arch,
                                        thumb: doc.isThumb(at: address), attSyntax: false) {
                    lines.append(["address": mcpHex(address), "text": ins.text,
                                  "length": ins.length,
                                  "label": doc.displayLabel(at: address) ?? NSNull()])
                    address = ins.nextAddress
                } else {
                    lines.append(["address": mcpHex(address),
                                  "text": String(format: "db 0x%02x", bytes[0]),
                                  "length": 1,
                                  "label": doc.displayLabel(at: address) ?? NSNull()])
                    address &+= 1
                }
            }
            produced += 1
        }
        return ["start": mcpHex(start), "instructions": lines]

    case "decompile_procedure":
        let doc = try mcpStore.requireDoc()
        guard let address = mcpResolveAddress(args["addr_or_name"] ?? args["address"] ?? args["addr"],
                                              doc: doc),
              let proc = doc.procedure(containing: address) else {
            throw HoperError.message("decompile_procedure 找不到对应过程")
        }
        let lines = Decompiler.decompile(doc: doc, procedure: proc,
                                         options: DecompilerOptions())
        let text = lines
            .map { String(repeating: "    ", count: max(0, $0.indent)) + $0.text }
            .joined(separator: "\n")
        return ["procedure": proc.name, "entry": mcpHex(proc.entry),
                "end": mcpHex(proc.end), "pseudocode": text]

    case "get_procedure_cfg":
        let doc = try mcpStore.requireDoc()
        guard let address = mcpResolveAddress(args["addr_or_name"] ?? args["address"] ?? args["addr"],
                                              doc: doc),
              let proc = doc.procedure(containing: address) else {
            throw HoperError.message("get_procedure_cfg 找不到对应过程")
        }
        return [
            "procedure": proc.name, "entry": mcpHex(proc.entry), "end": mcpHex(proc.end),
            "blocks": proc.blocks.map { block -> [String: Any] in
                ["start": mcpHex(block.start), "end": mcpHex(block.end),
                 "successors": block.successors.map { mcpHex($0) },
                 "predecessors": block.predecessors.map { mcpHex($0) }]
            },
            "locals": proc.locals.map { local -> [String: Any] in
                ["name": local.name, "displacement": local.displacement,
                 "typeName": local.typeName]
            },
        ] as [String: Any]

    case "get_xrefs":
        let doc = try mcpStore.requireDoc()
        guard let address = mcpResolveAddress(args["addr_or_name"] ?? args["address"] ?? args["addr"],
                                              doc: doc) else {
            throw HoperError.message("get_xrefs 需要 addr_or_name 参数")
        }
        func xrefObject(_ x: XRef) -> [String: Any] {
            ["from": mcpHex(x.from), "to": mcpHex(x.to), "kind": x.kind,
             "manual": x.manual,
             "fromLabel": doc.displayLabel(at: x.from) ?? NSNull(),
             "toLabel": doc.displayLabel(at: x.to) ?? NSNull()]
        }
        return ["address": mcpHex(address),
                "xrefsTo": doc.xrefs(to: address).map(xrefObject),
                "xrefsFrom": doc.xrefs(from: address).map(xrefObject)]

    case "get_call_graph":
        let doc = try mcpStore.requireDoc()
        guard let address = mcpResolveAddress(args["addr_or_name"] ?? args["address"] ?? args["addr"],
                                              doc: doc) else {
            throw HoperError.message("get_call_graph 需要 addr_or_name 参数")
        }
        let depth = min(max(mcpIntArg(args, "depth", default: 2), 1), 10)
        let graph = Analyzer.callGraph(doc: doc, root: address, depth: depth)
        func nodeObject(_ node: (Address, String, Int)) -> [String: Any] {
            ["address": mcpHex(node.0), "name": node.1, "depth": node.2]
        }
        return ["root": mcpHex(address), "depth": depth,
                "callers": graph.callers.map(nodeObject),
                "callees": graph.callees.map(nodeObject)]

    case "search_hex_regex":
        let doc = try mcpStore.requireDoc()
        guard let pattern = args["pattern"] as? String else {
            throw HoperError.message("search_hex_regex 需要 pattern 参数")
        }
        let limit = min(max(mcpIntArg(args, "limit", default: 100), 1), 10000)
        let hits = try HexRegex.search(pattern: pattern, in: doc, limit: limit)
        return ["pattern": pattern, "count": hits.count,
                "addresses": hits.map { mcpHex($0) }]

    case "generate_objc_header":
        let doc = try mcpStore.requireDoc()
        let header = Analyzer.generateObjCHeader(doc: doc,
                                                 classFilter: args["class_filter"] as? String)
        return ["header": header]

    case "rename_symbol":
        let doc = try mcpStore.requireDoc()
        guard let address = mcpResolveAddress(args["addr"] ?? args["address"] ?? args["addr_or_name"],
                                              doc: doc),
              let newName = args["name"] as? String else {
            throw HoperError.message("rename_symbol 需要 addr 与 name 参数")
        }
        doc.setLabel(at: address, name: newName, recordUndo: false)
        doc.dirty = true
        mcpStore.persistIfNeeded()
        return ["address": mcpHex(address), "name": newName, "ok": true]

    case "set_comment":
        let doc = try mcpStore.requireDoc()
        guard let address = mcpResolveAddress(args["addr"] ?? args["address"] ?? args["addr_or_name"],
                                              doc: doc),
              let text = args["text"] as? String else {
            throw HoperError.message("set_comment 需要 addr 与 text 参数")
        }
        let inline = (args["inline"] as? Bool) ?? false
        let seg = doc.segment(containing: address)
        if inline {
            doc.setComment(at: address, prefix: seg?.prefixComments[address],
                           inline: text.isEmpty ? nil : text, recordUndo: false)
        } else {
            doc.setComment(at: address, prefix: text.isEmpty ? nil : text,
                           inline: seg?.inlineComments[address], recordUndo: false)
        }
        doc.dirty = true
        mcpStore.persistIfNeeded()
        return ["address": mcpHex(address), "comment": text, "inline": inline, "ok": true]

    case "manage_tags":
        let doc = try mcpStore.requireDoc()
        guard let address = mcpResolveAddress(args["addr"] ?? args["address"] ?? args["addr_or_name"],
                                              doc: doc) else {
            throw HoperError.message("manage_tags 需要 addr 参数")
        }
        let action = (args["action"] as? String) ?? "list"
        let tagName = args["tag_name"] as? String ?? args["tag"] as? String
        switch action {
        case "add":
            guard let tagName else { throw HoperError.message("manage_tags add 需要 tag_name") }
            if !(doc.tagsByAddress[address]?.contains(tagName) ?? false) {
                doc.tagsByAddress[address, default: []].append(tagName)
            }
        case "remove":
            guard let tagName else { throw HoperError.message("manage_tags remove 需要 tag_name") }
            doc.tagsByAddress[address]?.removeAll { $0 == tagName }
            if doc.tagsByAddress[address]?.isEmpty == true {
                doc.tagsByAddress[address] = nil
            }
        case "list":
            break
        default:
            throw HoperError.message("manage_tags 未知 action：\(action)（add/remove/list）")
        }
        if action != "list" {
            doc.dirty = true
            mcpStore.persistIfNeeded()
        }
        return ["address": mcpHex(address), "tags": doc.tagsByAddress[address] ?? []]

    default:
        throw HoperError.message("未知工具：\(name)")
    }
}

// MARK: - tools/list 定义

func mcpToolDefinitions() -> [[String: Any]] {
    func tool(_ name: String, _ description: String,
              properties: [String: Any] = [:], required: [String] = []) -> [String: Any] {
        ["name": name, "description": description,
         "inputSchema": ["type": "object", "properties": properties,
                         "required": required]]
    }
    let addrOrName: [String: Any] = [
        "type": ["string", "number"],
        "description": "地址（数字或 0x.. 字符串）或符号名",
    ]
    let addr: [String: Any] = [
        "type": ["string", "number"],
        "description": "地址（数字或 0x.. 字符串）",
    ]
    let stringProp: [String: Any] = ["type": "string"]
    let intProp: [String: Any] = ["type": "integer"]
    return [
        tool("list_documents", "列出已知文档"),
        tool("get_current_document", "获取当前文档信息"),
        tool("set_current_document", "切换并加载文档（二进制或 .hop）",
             properties: ["path": stringProp], required: ["path"]),
        tool("get_document_info", "获取当前文档详细信息"),
        tool("rebase_document", "把文档 Rebase 到新基址",
             properties: ["new_base": addr], required: ["new_base"]),
        tool("list_segments", "列出所有段"),
        tool("list_sections", "列出所有节（可按 segment 过滤）",
             properties: ["segment": stringProp]),
        tool("list_symbols", "列出符号（filter/tag 过滤，limit/offset 分页）",
             properties: ["filter": stringProp, "tag": stringProp,
                          "limit": intProp, "offset": intProp]),
        tool("list_strings", "列出字符串（filter 过滤，limit/offset 分页）",
             properties: ["filter": stringProp, "limit": intProp, "offset": intProp]),
        tool("list_imports", "列出导入符号"),
        tool("list_exports", "列出导出符号"),
        tool("get_address_info", "查询地址的段/节/标签/类型/注释/过程/指令信息",
             properties: ["addr_or_name": addrOrName], required: ["addr_or_name"]),
        tool("disassemble_range", "从地址反汇编 count 条指令",
             properties: ["addr": addr, "count": intProp], required: ["addr"]),
        tool("decompile_procedure", "反编译过程为伪代码",
             properties: ["addr_or_name": addrOrName], required: ["addr_or_name"]),
        tool("get_procedure_cfg", "获取过程控制流图（基本块与后继/前驱）",
             properties: ["addr_or_name": addrOrName], required: ["addr_or_name"]),
        tool("get_xrefs", "查询地址的交叉引用（to/from）",
             properties: ["addr_or_name": addrOrName], required: ["addr_or_name"]),
        tool("get_call_graph", "获取过程调用图（callers/callees，depth 层）",
             properties: ["addr_or_name": addrOrName, "depth": intProp],
             required: ["addr_or_name"]),
        tool("search_hex_regex", "十六进制正则搜索（如 (48|66)?(30|31)c0）",
             properties: ["pattern": stringProp, "limit": intProp],
             required: ["pattern"]),
        tool("generate_objc_header", "生成 Objective-C 头文件（可按 class_filter 过滤）",
             properties: ["class_filter": stringProp]),
        tool("rename_symbol", "重命名符号/标签",
             properties: ["addr": addr, "name": stringProp], required: ["addr", "name"]),
        tool("set_comment", "设置注释（inline=true 为行内注释）",
             properties: ["addr": addr, "text": stringProp,
                          "inline": ["type": "boolean"]],
             required: ["addr", "text"]),
        tool("manage_tags", "管理地址标签（action: add/remove/list）",
             properties: ["addr": addr, "action": stringProp, "tag_name": stringProp],
             required: ["addr", "action"]),
    ]
}

// MARK: - JSON-RPC 主循环

func mcpSend(_ object: [String: Any]) {
    guard let data = try? JSONSerialization.data(withJSONObject: object, options: []),
          var text = String(data: data, encoding: .utf8) else {
        mcpLog("响应序列化失败")
        return
    }
    text += "\n"
    FileHandle.standardOutput.write(Data(text.utf8))
}

func mcpSendResult(id: Any, result: Any) {
    mcpSend(["jsonrpc": "2.0", "id": id, "result": result])
}

func mcpSendError(id: Any, code: Int, message: String) {
    mcpSend(["jsonrpc": "2.0", "id": id,
             "error": ["code": code, "message": message]])
}

func mcpHandle(request: [String: Any]) {
    let method = request["method"] as? String ?? ""
    let params = request["params"] as? [String: Any] ?? [:]
    let hasID = request["id"] != nil && !(request["id"] is NSNull)
    let id: Any = request["id"] ?? NSNull()

    switch method {
    case "initialize":
        let requestedVersion = params["protocolVersion"] as? String
        mcpSendResult(id: id, result: [
            "protocolVersion": requestedVersion ?? "2024-11-05",
            "capabilities": ["tools": ["listChanged": false]],
            "serverInfo": ["name": "hoper-mcp", "version": "1.0.0"],
        ] as [String: Any])
    case "notifications/initialized", "notifications/cancelled":
        break // 通知无响应
    case "ping":
        if hasID { mcpSendResult(id: id, result: [String: Any]()) }
    case "tools/list":
        mcpSendResult(id: id, result: ["tools": mcpToolDefinitions()])
    case "tools/call":
        guard let toolName = params["name"] as? String else {
            mcpSendError(id: id, code: -32602, message: "tools/call 缺少 name")
            return
        }
        let arguments = params["arguments"] as? [String: Any] ?? [:]
        do {
            let value = try mcpCallTool(name: toolName, args: arguments)
            let text: String
            if let data = try? JSONSerialization.data(
                withJSONObject: value, options: [.prettyPrinted, .sortedKeys]),
               let jsonText = String(data: data, encoding: .utf8) {
                text = jsonText
            } else {
                text = "\(value)"
            }
            mcpSendResult(id: id, result: [
                "content": [["type": "text", "text": text]],
                "isError": false,
            ] as [String: Any])
        } catch {
            mcpSendResult(id: id, result: [
                "content": [["type": "text",
                             "text": "错误：\(error.localizedDescription)"]],
                "isError": true,
            ] as [String: Any])
        }
    default:
        if hasID {
            mcpSendError(id: id, code: -32601, message: "未知方法：\(method)")
        }
    }
}

// 启动参数：--file <path> / --help / --version
var mcpInitialFile: String? = ProcessInfo.processInfo.environment["HOPER_FILE"]
let mcpArgs = Array(CommandLine.arguments.dropFirst())
var mcpArgIndex = 0
while mcpArgIndex < mcpArgs.count {
    let arg = mcpArgs[mcpArgIndex]
    if arg == "--file", mcpArgIndex + 1 < mcpArgs.count {
        mcpArgIndex += 1
        mcpInitialFile = mcpArgs[mcpArgIndex]
    } else if arg.hasPrefix("--file=") {
        mcpInitialFile = String(arg.dropFirst("--file=".count))
    } else if arg == "--help" || arg == "-h" {
        print("hoper-mcp 1.0.0 - hoper MCP Server（STDIO JSON-RPC 2.0）")
        print("用法: hoper-mcp [--file <binary或.hop>]  （或环境变量 HOPER_FILE）")
        exit(0)
    } else if arg == "--version" {
        print("hoper-mcp 1.0.0")
        exit(0)
    } else {
        mcpLog("忽略未知启动参数：\(arg)")
    }
    mcpArgIndex += 1
}

if let initialFile = mcpInitialFile, !initialFile.isEmpty {
    do {
        try mcpStore.load(path: initialFile)
        mcpLog("已加载文档：\(initialFile)")
    } catch {
        // 加载失败不退出：客户端仍可 set_current_document 切换。
        mcpStore.currentPath = initialFile
        if !mcpStore.knownPaths.contains(initialFile) {
            mcpStore.knownPaths.append(initialFile)
        }
        mcpLog("初始文档加载失败（可稍后 set_current_document）：\(error.localizedDescription)")
    }
}

while let line = readLine() {
    let trimmed = line.trimmingCharacters(in: .whitespaces)
    if trimmed.isEmpty { continue }
    guard let data = trimmed.data(using: .utf8),
          let object = try? JSONSerialization.jsonObject(with: data) else {
        mcpSendError(id: NSNull(), code: -32700, message: "JSON 解析失败")
        continue
    }
    if let request = object as? [String: Any] {
        mcpHandle(request: request)
    } else if let batch = object as? [[String: Any]] {
        for request in batch {
            mcpHandle(request: request)
        }
    } else {
        mcpSendError(id: NSNull(), code: -32600, message: "无效的 JSON-RPC 请求")
    }
}

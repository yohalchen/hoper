import Foundation

// --self-test：在 App init 阶段同步跑完并 exit，不进入窗口流程。
// 结果写入 ~/Library/Application Support/hoper/self-test.log，同时打印到标准输出。

public enum SelfTest {
    public static func handleLaunchArgumentsIfNeeded() {
        let args = ProcessInfo.processInfo.arguments
        guard args.contains("--self-test") else { return }
        let ok = run()
        exit(ok ? 0 : 1)
    }

    @discardableResult
    public static func run() -> Bool {
        var lines: [String] = []
        var passed = 0
        var failed = 0

        func check(_ name: String, _ condition: Bool, _ detail: String = "") {
            if condition {
                passed += 1
                lines.append("PASS \(name)\(detail.isEmpty ? "" : " — \(detail)")")
            } else {
                failed += 1
                lines.append("FAIL \(name)\(detail.isEmpty ? "" : " — \(detail)")")
            }
        }

        lines.append("hoper 自测开始 \(Date())")

        // 1. ARM64 解码：ret = c0 03 5f d6
        let retBytes: [UInt8] = [0xC0, 0x03, 0x5F, 0xD6]
        let arm64 = CPU.decode(bytes: retBytes, at: 0x100000000, arch: .aarch64)
        check("ARM64 解码 ret", arm64?.mnemonic.lowercased() == "ret",
              arm64.map { "\($0.mnemonic) \($0.operandsText)" } ?? "解码返回 nil")

        // ARM64: add x0, x0, #1 = 00 04 00 91
        let addBytes: [UInt8] = [0x00, 0x04, 0x00, 0x91]
        let add = CPU.decode(bytes: addBytes, at: 0x100000004, arch: .aarch64)
        check("ARM64 解码 add", add?.mnemonic.lowercased() == "add",
              add.map { $0.text } ?? "解码返回 nil")

        // 2. x86_64 解码：push rbp; mov rbp, rsp; pop rbp; ret
        let x86Bytes: [UInt8] = [0x55, 0x48, 0x89, 0xE5, 0x5D, 0xC3]
        let push = CPU.decode(bytes: x86Bytes, at: 0x1000, arch: .x86_64)
        check("x86_64 解码 push", push?.mnemonic.lowercased() == "push",
              push.map { $0.text } ?? "解码返回 nil")
        let mov = CPU.decode(bytes: Array(x86Bytes.dropFirst()), at: 0x1001, arch: .x86_64)
        check("x86_64 解码 mov", mov?.mnemonic.lowercased().hasPrefix("mov") == true,
              mov.map { $0.text } ?? "解码返回 nil")
        let att = CPU.decode(bytes: Array(x86Bytes.dropFirst()), at: 0x1001,
                             arch: .x86_64, thumb: false, attSyntax: true)
        check("x86_64 AT&T 语法解码", att != nil, att.map { $0.text } ?? "解码返回 nil")

        // 3. NOP 与汇编器往返
        let nop = CPU.nopBytes(arch: .aarch64, thumb: false)
        let nopDecoded = CPU.decode(bytes: nop, at: 0x1000, arch: .aarch64)
        check("ARM64 NOP 往返", nopDecoded?.mnemonic.lowercased() == "nop",
              nop.map { String(format: "%02x", $0) }.joined(separator: " "))

        let assembled = CPU.assemble("ret", at: 0x1000, arch: .aarch64, thumb: false, symbols: [:])
        let assembledDecoded = assembled.flatMap { CPU.decode(bytes: $0, at: 0x1000, arch: .aarch64) }
        check("汇编器往返 ret（ARM64）", assembledDecoded?.mnemonic.lowercased() == "ret",
              assembled.map { $0.map { String(format: "%02x", $0) }.joined(separator: " ") } ?? "汇编返回 nil")

        let assembledX86 = CPU.assemble("nop", at: 0x1000, arch: .x86_64, thumb: false, symbols: [:])
        let assembledX86Decoded = assembledX86.flatMap { CPU.decode(bytes: $0, at: 0x1000, arch: .x86_64) }
        check("汇编器往返 nop（x86_64）", assembledX86Decoded?.mnemonic.lowercased() == "nop",
              assembledX86.map { $0.map { String(format: "%02x", $0) }.joined(separator: " ") } ?? "汇编返回 nil")

        // 寄存器类别
        let regClasses = CPU.registerClasses(arch: .aarch64)
        check("寄存器类别非空", !regClasses.isEmpty, "\(regClasses.count) 类")

        // 4. RAW 加载 + 分析 + 反编译
        var rawDoc: Document? = nil
        do {
            // 合成 ARM64 函数：add x0,x0,#1; ret，后跟字符串
            var payload: [UInt8] = [0x00, 0x04, 0x00, 0x91, 0xC0, 0x03, 0x5F, 0xD6]
            payload += Array("hello hoper".utf8) + [0]
            var options = LoadOptions()
            options.forceLoader = "RAW"
            options.archPreference = .aarch64
            options.rawBase = 0x100000000
            options.rawEntry = 0x100000000
            options.rawContainsCode = true
            let doc = try Loader.load(data: Data(payload), name: "selftest-raw", options: options)
            rawDoc = doc
            check("RAW 加载", !doc.segments.isEmpty,
                  "arch=\(doc.arch.rawValue) segments=\(doc.segments.count)")

            Analyzer.analyze(doc: doc, options: AnalysisOptions()) { _, _ in }
            check("RAW 分析产生指令", doc.instruction(at: 0x100000000) != nil,
                  doc.instruction(at: 0x100000000)?.text ?? "入口无指令")

            if doc.procedure(containing: 0x100000000) == nil {
                Analyzer.createProcedure(doc: doc, at: 0x100000000)
            }
            if let proc = doc.procedure(containing: 0x100000000) {
                let pseudo = Decompiler.decompile(doc: doc, procedure: proc, options: DecompilerOptions())
                check("反编译输出非空", !pseudo.isEmpty, "\(pseudo.count) 行")
            } else {
                check("反编译输出非空", false, "未创建过程")
            }
        } catch {
            check("RAW 加载+分析+反编译", false, error.localizedDescription)
        }

        // 5. 十六进制正则（nibble 语法：48 8b .. 匹配 48 8b xx）
        do {
            let doc = Document(name: "regex-test", arch: .x86_64)
            let bytes: [UInt8] = [0x90, 0x48, 0x8B, 0x05, 0xC3, 0x48, 0x8B, 0xEC, 0xC3]
            let seg = Segment(id: 0, name: "__text", start: 0x1000,
                              length: UInt64(bytes.count), fileOffset: 0,
                              permissions: "r-x", bytes: bytes)
            doc.segments = [seg]
            let hits = try HexRegex.search(pattern: "488b..", in: doc, limit: 100)
            check("HexRegex 搜索 488b..", hits.count == 2,
                  hits.map { hexAddr($0) }.joined(separator: ","))
            let alt = try HexRegex.search(pattern: "(48|66)?(30|31)c0", in: doc, limit: 100)
            check("HexRegex 分组/或语法可解析", true, "命中 \(alt.count) 处")
        } catch {
            check("HexRegex 搜索", false, error.localizedDescription)
        }

        // 6. .hop 往返
        if let doc = rawDoc {
            do {
                doc.setLabel(at: 0x100000000, name: "_selftest_main", recordUndo: false)
                let url = appSupportDirectory().appendingPathComponent("self-test-roundtrip.hop")
                try HopDatabase.save(doc: doc, to: url)
                let loaded = try HopDatabase.load(from: url)
                check(".hop 往返", loaded.name == doc.name
                        && loaded.label(at: 0x100000000) == "_selftest_main",
                      "name=\(loaded.name) label=\(loaded.label(at: 0x100000000) ?? "nil")")
                try? FileManager.default.removeItem(at: url)
            } catch {
                check(".hop 往返", false, error.localizedDescription)
            }

            // 7. Patcher 产生文件 + 补丁差异
            do {
                doc.writeBytes(at: 0x100000000, [0x1F, 0x20, 0x03, 0xD5], recordUndo: false) // nop
                let diff = Patcher.patchDiff(doc: doc)
                check("补丁差异非空", !diff.isEmpty, "\(diff.count) 字节")
                let produced = try Patcher.produceExecutable(doc: doc, removeSignature: true)
                check("产生新可执行文件", !produced.isEmpty, "\(produced.count) 字节")
            } catch {
                check("Patcher", false, error.localizedDescription)
            }
        } else {
            check(".hop 往返", false, "RAW 文档缺失，跳过")
            check("Patcher", false, "RAW 文档缺失，跳过")
        }

        // 8. 模糊搜索
        let fuzzy = FuzzySearch.matches(query: "mn", candidates: ["_main", "_malloc", "printf"])
        check("模糊搜索", fuzzy.contains("_main"), fuzzy.joined(separator: ","))

        // 9. 补充架构解码：ARM32 / Thumb / PowerPC
        let arm32Ret = CPU.decode(bytes: [0x1E, 0xFF, 0x2F, 0xE1], at: 0x1000, arch: .arm, thumb: false)
        check("ARM32 解码 bx lr", arm32Ret?.mnemonic.lowercased().hasPrefix("bx") == true,
              arm32Ret.map { $0.text } ?? "nil")
        let thumbRet = CPU.decode(bytes: [0x70, 0x47], at: 0x1000, arch: .armThumb, thumb: true)
        check("Thumb 解码 bx lr", thumbRet?.mnemonic.lowercased().hasPrefix("bx") == true,
              thumbRet.map { $0.text } ?? "nil")
        let ppcBlr = CPU.decode(bytes: [0x4E, 0x80, 0x00, 0x20], at: 0x1000, arch: .powerPC)
        check("PowerPC 解码 blr", ppcBlr?.mnemonic.lowercased() == "blr",
              ppcBlr.map { $0.text } ?? "nil")

        // 10. Undo / Redo 与 Rebase 一致性
        if let doc = rawDoc {
            let oldBase = doc.baseAddress
            doc.setLabel(at: oldBase, name: "_before_undo", recordUndo: true)
            doc.setLabel(at: oldBase, name: "_after_undo", recordUndo: true)
            _ = doc.performUndo()
            let afterUndo = doc.label(at: oldBase)
            _ = doc.performRedo()
            let afterRedo = doc.label(at: oldBase)
            check("Undo/Redo 状态一致", afterUndo == "_before_undo" && afterRedo == "_after_undo",
                  "undo=\(afterUndo ?? "nil") redo=\(afterRedo ?? "nil")")
            doc.rebase(to: oldBase &+ 0x10000)
            check("Rebase 地址同步", doc.baseAddress == (oldBase &+ 0x10000)
                    && doc.label(at: oldBase &+ 0x10000) == "_after_undo",
                  "newBase=\(hexAddr(doc.baseAddress))")
        }

        // 11. 畸形输入安全性（越界 AR 长度不崩溃）
        do {
            var badAR = Data("!<arch>\n".utf8)
            badAR.append(Data("bad.o           0           0     0     100644  9999999999`\n".utf8))
            let members = Loader.arMembers(data: badAR)
            check("畸形 AR 防溢出", members.count <= 1, "members=\(members.count)")
        }

        // 12. 真实系统 Mach-O (/bin/ls) 加载与分析
        if FileManager.default.isReadableFile(atPath: "/bin/ls"),
           let lsData = try? Data(contentsOf: URL(fileURLWithPath: "/bin/ls")) {
            do {
                let lsDoc = try Loader.load(data: lsData, name: "ls", options: LoadOptions())
                Analyzer.analyze(doc: lsDoc, options: AnalysisOptions()) { _, _ in }
                check("真实 Mach-O (/bin/ls) 加载与分析",
                      !lsDoc.segments.isEmpty && !lsDoc.allProcedures.isEmpty,
                      "segs=\(lsDoc.segments.count) procs=\(lsDoc.allProcedures.count) strs=\(lsDoc.allStrings.count)")
            } catch {
                check("真实 Mach-O (/bin/ls) 加载与分析", false, error.localizedDescription)
            }
        }

        lines.append("自测结束：通过 \(passed)，失败 \(failed)")
        let text = lines.joined(separator: "\n") + "\n"
        print(text)
        let logURL = appSupportDirectory().appendingPathComponent("self-test.log")
        try? text.write(to: logURL, atomically: true, encoding: .utf8)
        return failed == 0
    }
}

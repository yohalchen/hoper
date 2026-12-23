import Foundation

// hoper-cli：openhopper 风格命令行工具。
// 无头批处理：加载 + 分析 + Python 脚本 + 打印摘要；
// 只有 -e/-d 无批处理参数时拉起 GUI（open -a hoper --args --open <path>）。
// 退出码：0 成功，1 运行失败，2 用法错误。

let cliVersion = "1.0.0"

struct CLIOptions {
    var executable: String?
    var database: String?
    var pythonCommands: [String] = []
    var pythonScripts: [String] = []
    var autoAnalysis: Bool? = nil      // -a / -A
    var parseObjC: Bool? = nil         // -o / -O
    var parseSwift: Bool? = nil        // -f / -F
    var parseExceptions: Bool? = nil   // -z / -Z
    var onlyProcedures = false         // -W
    var branchStopsProcedures = false  // -B
    var jumpAddress: Address? = nil    // -j
    var rebaseAddress: Address? = nil  // -r
    var loaders: [String] = []         // -l 可多次
    var plugin: String? = nil          // -P
    var cpu: String? = nil             // -c
    var variant: String? = nil         // -v
    var checkboxes: [String] = []      // -C
    var loaderAddresses: [String] = [] // -X
    var radios: [String] = []          // -R
    var loaderStrings: [String] = []   // -s
    var archPreference: Architecture? = nil
    var rawBase: UInt64? = nil         // -b
    var rawEntry: UInt64? = nil        // -p
    var rawOffset: UInt64? = nil       // -S
    var rawLength: UInt64? = nil       // -L
    var rawContainsCode: Bool? = nil   // -E
    var showHelp = false
    var showVersion = false

    var hasBatchIntent: Bool {
        !pythonCommands.isEmpty || !pythonScripts.isEmpty
            || autoAnalysis != nil || parseObjC != nil || parseSwift != nil
            || parseExceptions != nil || onlyProcedures || branchStopsProcedures
            || jumpAddress != nil || rebaseAddress != nil
            || (executable != nil && database != nil) // -e + -d：分析后存数据库
    }
}

func cliPrintError(_ message: String) {
    FileHandle.standardError.write(Data(("hoper-cli: \(message)\n").utf8))
}

func cliUsage() -> String {
    """
    hoper-cli \(cliVersion) - hoper 逆向工程 IDE 命令行工具

    用法: hoper-cli [选项]
      只有 -e/-d 时拉起 GUI；带批处理参数时无头运行并打印摘要。

    动作:
      -e, --executable <file>    要打开的可执行文件
      -d, --database <hop_file>  打开 .hop 数据库；与 -e 同用时为保存目标
      -y, --python-command <CMD> 执行一段 Python 命令（可多次）
      -Y, --python <script.py>   执行 Python 脚本文件（可多次）

    分析开关:
      -a / -A                    自动分析 开/关（无头模式默认开）
      -o / -O                    Objective-C 解析 开/关
      -f / -F                    Swift 解析 开/关
      -z / -Z                    异常表解析 开/关
      -W                         只分析过程（only-procedures）
      -B                         分支总是终止过程（branch-stops-procs）
      -j <ADDR>                  跳转/定位地址（摘要中打印该地址信息）
      -r <ADDR>                  Rebase 到新基址

    链式加载器:
      -l, --loader <LOADER>      指定加载器，可多次串联（如 -l FAT -l Mach-O）
      -P, --plugin <name>        加载器插件
      -c, --cpu <cpu>            CPU 类型
      -v, --variant <variant>    CPU 变体
      -C, --checkbox <id=value>  加载器选项（复选）
      -X, --address <id=addr>    加载器选项（地址）
      -R, --radio <id=value>     加载器选项（单选）
      -s, --string <id=value>    加载器选项（字符串）

    CPU 快捷参数:
      --intel-64  --intel-32  --armv6  --armv7  --armv7s  --armv7m
      --aarch64   --ppc

    RAW 加载参数:
      -b, --base-address <ADDR>  基址
      -p, --entrypoint <ADDR>    入口点
      -S, --file-offset <N>      文件偏移
      -L, --file-length <N>      文件长度
      -E, --contains-code [bool] 包含代码（默认 true）

    其他:
      --help                     显示本帮助
      --version                  显示版本
    """
}

func parseAddress(_ text: String) -> Address? {
    let trimmed = text.trimmingCharacters(in: .whitespaces)
    if trimmed.hasPrefix("0x") || trimmed.hasPrefix("0X") {
        return UInt64(trimmed.dropFirst(2), radix: 16)
    }
    return UInt64(trimmed, radix: 10)
}

func archForCPUName(_ name: String) -> Architecture? {
    switch name.lowercased() {
    case "intel-64", "x86_64", "x64", "amd64": return .x86_64
    case "intel-32", "i386", "x86": return .i386
    case "armv6", "armv7", "armv7s", "arm": return .arm
    case "armv7m", "thumb": return .armThumb
    case "aarch64", "arm64": return .aarch64
    case "ppc", "powerpc": return .powerPC
    default: return nil
    }
}

/// 返回 nil 表示用法错误（已打印原因）。
func parseArguments(_ args: [String]) -> CLIOptions? {
    var options = CLIOptions()
    var i = 0

    // 取下一个参数作为值；支持 --opt=value 与 -eFILE 附着形式在调用处处理。
    func nextValue(for flag: String) -> String? {
        guard i + 1 < args.count else {
            cliPrintError("选项 \(flag) 缺少参数")
            return nil
        }
        i += 1
        return args[i]
    }

    while i < args.count {
        var arg = args[i]
        var inlineValue: String? = nil
        if arg.hasPrefix("--"), let eq = arg.firstIndex(of: "=") {
            inlineValue = String(arg[arg.index(after: eq)...])
            arg = String(arg[arg.startIndex..<eq])
        }
        func value(for flag: String) -> String? {
            if let inlineValue { return inlineValue }
            // 短选项附着形式：-e/path/to/file
            if arg.count > 2, arg.hasPrefix("-"), !arg.hasPrefix("--") {
                return String(arg.dropFirst(2))
            }
            return nextValue(for: flag)
        }
        // 短选项附着时 arg 形如 -eFILE，归一化为 -e
        let flag: String
        if arg.hasPrefix("-"), !arg.hasPrefix("--"), arg.count > 2,
           "ed yYjlPr c v C X R s b p S L".replacingOccurrences(of: " ", with: "")
               .contains(arg.dropFirst().prefix(1)) {
            flag = String(arg.prefix(2))
        } else {
            flag = arg
        }

        switch flag {
        case "--help", "-h":
            options.showHelp = true
        case "--version":
            options.showVersion = true
        case "-e", "--executable":
            guard let v = value(for: flag) else { return nil }
            options.executable = v
        case "-d", "--database":
            guard let v = value(for: flag) else { return nil }
            options.database = v
        case "-y", "--python-command":
            guard let v = value(for: flag) else { return nil }
            options.pythonCommands.append(v)
        case "-Y", "--python":
            guard let v = value(for: flag) else { return nil }
            options.pythonScripts.append(v)
        case "-a": options.autoAnalysis = true
        case "-A": options.autoAnalysis = false
        case "-o": options.parseObjC = true
        case "-O": options.parseObjC = false
        case "-f": options.parseSwift = true
        case "-F": options.parseSwift = false
        case "-z": options.parseExceptions = true
        case "-Z": options.parseExceptions = false
        case "-W": options.onlyProcedures = true
        case "-B": options.branchStopsProcedures = true
        case "-j":
            guard let v = value(for: flag), let addr = parseAddress(v) else {
                cliPrintError("-j 需要有效地址")
                return nil
            }
            options.jumpAddress = addr
        case "-r":
            guard let v = value(for: flag), let addr = parseAddress(v) else {
                cliPrintError("-r 需要有效地址")
                return nil
            }
            options.rebaseAddress = addr
        case "-l", "--loader":
            guard let v = value(for: flag) else { return nil }
            options.loaders.append(v)
        case "-P", "--plugin":
            guard let v = value(for: flag) else { return nil }
            options.plugin = v
        case "-c", "--cpu":
            guard let v = value(for: flag) else { return nil }
            options.cpu = v
            if let arch = archForCPUName(v) { options.archPreference = arch }
        case "-v", "--variant":
            guard let v = value(for: flag) else { return nil }
            options.variant = v
        case "-C", "--checkbox":
            guard let v = value(for: flag) else { return nil }
            options.checkboxes.append(v)
        case "-X", "--address":
            guard let v = value(for: flag) else { return nil }
            options.loaderAddresses.append(v)
        case "-R", "--radio":
            guard let v = value(for: flag) else { return nil }
            options.radios.append(v)
        case "-s", "--string":
            guard let v = value(for: flag) else { return nil }
            options.loaderStrings.append(v)
        case "--intel-64": options.archPreference = .x86_64
        case "--intel-32": options.archPreference = .i386
        case "--armv6", "--armv7", "--armv7s": options.archPreference = .arm
        case "--armv7m": options.archPreference = .armThumb
        case "--aarch64": options.archPreference = .aarch64
        case "--ppc": options.archPreference = .powerPC
        case "-b", "--base-address":
            guard let v = value(for: flag), let addr = parseAddress(v) else {
                cliPrintError("-b 需要有效地址")
                return nil
            }
            options.rawBase = addr
        case "-p", "--entrypoint":
            guard let v = value(for: flag), let addr = parseAddress(v) else {
                cliPrintError("-p 需要有效地址")
                return nil
            }
            options.rawEntry = addr
        case "-S", "--file-offset":
            guard let v = value(for: flag), let n = parseAddress(v) else {
                cliPrintError("-S 需要有效数字")
                return nil
            }
            options.rawOffset = n
        case "-L", "--file-length":
            guard let v = value(for: flag), let n = parseAddress(v) else {
                cliPrintError("-L 需要有效数字")
                return nil
            }
            options.rawLength = n
        case "-E", "--contains-code":
            if let inlineValue {
                options.rawContainsCode = ["true", "1", "yes"].contains(inlineValue.lowercased())
            } else if i + 1 < args.count,
                      ["true", "false", "1", "0", "yes", "no"].contains(args[i + 1].lowercased()) {
                i += 1
                options.rawContainsCode = ["true", "1", "yes"].contains(args[i].lowercased())
            } else {
                options.rawContainsCode = true
            }
        default:
            if flag.hasPrefix("-"), flag.count > 2, !flag.hasPrefix("--"),
               flag.dropFirst().allSatisfy({ "aAoOfFzZWB".contains($0) }) {
                // 布尔短选项组合，如 -aoz
                for ch in flag.dropFirst() {
                    switch ch {
                    case "a": options.autoAnalysis = true
                    case "A": options.autoAnalysis = false
                    case "o": options.parseObjC = true
                    case "O": options.parseObjC = false
                    case "f": options.parseSwift = true
                    case "F": options.parseSwift = false
                    case "z": options.parseExceptions = true
                    case "Z": options.parseExceptions = false
                    case "W": options.onlyProcedures = true
                    case "B": options.branchStopsProcedures = true
                    default: break
                    }
                }
            } else {
                cliPrintError("未知选项：\(arg)")
                return nil
            }
        }
        i += 1
    }
    return options
}

func launchGUI(path: String) -> Int32 {
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/open")
    process.arguments = ["-a", "hoper", "--args", "--open", path]
    do {
        try process.run()
    } catch {
        cliPrintError("拉起 GUI 失败：\(error.localizedDescription)")
        return 1
    }
    process.waitUntilExit()
    if process.terminationStatus != 0 {
        cliPrintError("open -a hoper 失败（退出码 \(process.terminationStatus)），hoper.app 是否已安装？")
        return 1
    }
    return 0
}

func printSummary(doc: Document, options: CLIOptions) {
    print("文档: \(doc.name)")
    print("架构: \(doc.arch.displayName)  端序: \(doc.endianness.rawValue)  加载器: \(doc.loaderName.isEmpty ? "-" : doc.loaderName)")
    print("入口: \(hexAddr(doc.entryPoint))  基址: \(hexAddr(doc.baseAddress))")
    if let path = doc.executablePath { print("可执行文件: \(path)") }
    if !doc.libraries.isEmpty {
        print("依赖库 (\(doc.libraries.count)): \(doc.libraries.joined(separator: ", "))")
    }
    print("段 (\(doc.segments.count)):")
    for seg in doc.segments {
        print("  \(seg.name)  \(hexAddr(seg.start))-\(hexAddr(seg.end))  \(seg.permissions)  段数 \(seg.sections.count)  过程 \(seg.procedures.count)")
        for section in seg.sections {
            print("    \(section.name)  \(hexAddr(section.start))  长度 \(section.length)")
        }
    }
    let symbolCount = doc.segments.reduce(0) { $0 + $1.labels.count }
    print("符号: \(symbolCount)  过程: \(doc.allProcedures.count)  字符串: \(doc.allStrings.count)")
    print("导入: \(doc.imports.count)  导出: \(doc.exports.count)  ObjC 类: \(doc.objcClasses.count)  Swift 类型: \(doc.swiftTypeNames.count)")
    print("已修改字节: \(doc.patchedByteCount)")
    if !doc.problems.isEmpty {
        print("问题 (\(doc.problems.count)):")
        for problem in doc.problems.prefix(20) {
            print("  - \(problem)")
        }
    }
    if let jump = options.jumpAddress {
        print("定位 \(hexAddr(jump)):")
        if let seg = doc.segment(containing: jump) {
            print("  段: \(seg.name)  节: \(seg.section(containing: jump)?.name ?? "-")")
            print("  标签: \(doc.displayLabel(at: jump) ?? "-")")
            print("  字节类型: \(doc.byteType(at: jump).displayName)")
            if let proc = doc.procedure(containing: jump) {
                print("  过程: \(proc.name) @ \(hexAddr(proc.entry))")
            }
            if let ins = doc.instruction(at: jump) {
                print("  指令: \(ins.text)")
            }
            if let comment = seg.prefixComments[jump] ?? seg.inlineComments[jump] {
                print("  注释: \(comment)")
            }
        } else {
            print("  不在任何段内")
        }
    }
}

func runHeadless(options: CLIOptions) -> Int32 {
    let doc: Document
    do {
        if let executable = options.executable {
            let url = URL(fileURLWithPath: executable)
            guard FileManager.default.fileExists(atPath: url.path) else {
                cliPrintError("文件不存在：\(executable)")
                return 1
            }
            let data = try Data(contentsOf: url)
            var loadOptions = LoadOptions()
            loadOptions.archPreference = options.archPreference
            // 链式加载器：LoadOptions 只有一个 forceLoader，取最后一个
            // 非容器加载器；完整链记录在摘要输出中（简化项）。
            if let lastLoader = options.loaders.last {
                loadOptions.forceLoader = lastLoader
            } else if let plugin = options.plugin {
                loadOptions.forceLoader = plugin
            }
            if let rawBase = options.rawBase { loadOptions.rawBase = rawBase }
            if let rawEntry = options.rawEntry { loadOptions.rawEntry = rawEntry }
            if let rawOffset = options.rawOffset { loadOptions.rawOffset = rawOffset }
            if let rawLength = options.rawLength { loadOptions.rawLength = rawLength }
            if let contains = options.rawContainsCode { loadOptions.rawContainsCode = contains }
            doc = try Loader.load(data: data, name: url.lastPathComponent, options: loadOptions)
            doc.executablePath = url.path
        } else if let database = options.database {
            doc = try HopDatabase.load(from: URL(fileURLWithPath: database))
        } else {
            cliPrintError("缺少 -e 可执行文件或 -d 数据库")
            return 2
        }
    } catch {
        cliPrintError("加载失败：\(error.localizedDescription)")
        return 1
    }

    if !options.loaders.isEmpty {
        print("加载器链: \(options.loaders.joined(separator: " -> "))")
    }
    let loaderOptionPairs = options.checkboxes + options.loaderAddresses
        + options.radios + options.loaderStrings
    if !loaderOptionPairs.isEmpty {
        // LoadOptions 无通用键值通道，选项仅记录展示（简化项）。
        print("加载器选项（记录）: \(loaderOptionPairs.joined(separator: ", "))")
    }
    if let variant = options.variant { print("CPU 变体: \(variant)") }

    if let rebase = options.rebaseAddress {
        doc.rebase(to: rebase)
        print("已 Rebase 到 \(hexAddr(rebase))")
    }

    // 无头模式默认分析，-A 关闭；.hop 文档指令表未持久化，也靠分析重建。
    if options.autoAnalysis ?? true {
        var analysis = AnalysisOptions()
        if let v = options.parseObjC { analysis.parseObjectiveC = v }
        if let v = options.parseSwift { analysis.parseSwift = v }
        if let v = options.parseExceptions { analysis.parseExceptions = v }
        analysis.onlyProcedures = options.onlyProcedures
        analysis.branchAlwaysStopsProcedures = options.branchStopsProcedures
        Analyzer.analyze(doc: doc, options: analysis) { fraction, message in
            if fraction >= 1.0 {
                print("分析完成：\(message)")
            }
        }
    }

    for command in options.pythonCommands {
        PythonScripting.run(script: command, doc: doc) { line in print(line) }
    }
    for scriptPath in options.pythonScripts {
        do {
            let source = try String(contentsOfFile: scriptPath, encoding: .utf8)
            PythonScripting.run(script: source, doc: doc) { line in print(line) }
        } catch {
            cliPrintError("读取 Python 脚本失败 \(scriptPath)：\(error.localizedDescription)")
            return 1
        }
    }

    printSummary(doc: doc, options: options)

    // -e 与 -d 同用：把分析/脚本结果存为 .hop 数据库。
    if options.executable != nil, let database = options.database {
        do {
            try HopDatabase.save(doc: doc, to: URL(fileURLWithPath: database))
            print("数据库已保存：\(database)")
        } catch {
            cliPrintError("保存数据库失败：\(error.localizedDescription)")
            return 1
        }
    }
    return 0
}

// MARK: - 入口

let cliArgs = Array(CommandLine.arguments.dropFirst())
guard let cliOptions = parseArguments(cliArgs) else {
    FileHandle.standardError.write(Data((cliUsage() + "\n").utf8))
    exit(2)
}
if cliOptions.showHelp {
    print(cliUsage())
    exit(0)
}
if cliOptions.showVersion {
    print("hoper-cli \(cliVersion)")
    exit(0)
}
if cliOptions.executable == nil && cliOptions.database == nil {
    cliPrintError("缺少 -e 可执行文件或 -d 数据库")
    FileHandle.standardError.write(Data((cliUsage() + "\n").utf8))
    exit(2)
}
if !cliOptions.hasBatchIntent, let path = cliOptions.executable ?? cliOptions.database {
    // 只有 -e/-d：拉起 GUI。
    exit(launchGUI(path: path))
}
exit(runHeadless(options: cliOptions))

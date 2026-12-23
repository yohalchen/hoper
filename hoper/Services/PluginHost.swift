import Foundation

// 插件宿主：扫描 PlugIns 目录下的 .loader / .cpu / .tool 包
// （目录 bundle 或单个文件），读 manifest.json / Info.plist 得
// name/kind/version。对目录 bundle 用 Foundation 的 Bundle.load()
// 做合理加载尝试，失败只记录日志、不崩溃。
//
// 简化项：真正的 C-ABI v1 入口 hoper_plugin_init 调用与 CPU/Loader
// 注册表接入不在本层做（需 dlopen + 沙箱子进程隔离，见规格 12.3）；
// 本层只负责发现、元数据解析与 bundle 加载尝试。

public struct PluginInfo: Identifiable {
    public var id: String
    public var name: String
    public var kind: String // loader / cpu / tool
    public var path: String
    public var version: String

    public init(id: String, name: String, kind: String, path: String, version: String) {
        self.id = id
        self.name = name
        self.kind = kind
        self.path = path
        self.version = version
    }
}

public enum PluginHost {

    /// ~/Library/Application Support/hoper/PlugIns
    public static var pluginDirectory: URL {
        let support = FileManager.default.urls(for: .applicationSupportDirectory,
                                               in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("Library/Application Support", isDirectory: true)
        return support
            .appendingPathComponent("hoper", isDirectory: true)
            .appendingPathComponent("PlugIns", isDirectory: true)
    }

    private static let pluginExtensions: Set<String> = ["loader", "cpu", "tool"]

    public static func scan() -> [PluginInfo] {
        let fm = FileManager.default
        let dir = pluginDirectory
        if !fm.fileExists(atPath: dir.path) {
            try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        }
        guard let entries = try? fm.contentsOfDirectory(
            at: dir, includingPropertiesForKeys: [.isDirectoryKey], options: [.skipsHiddenFiles])
        else {
            return []
        }

        var plugins: [PluginInfo] = []
        for entry in entries {
            let ext = entry.pathExtension.lowercased()
            guard pluginExtensions.contains(ext) else { continue }
            let isDirectory = (try? entry.resourceValues(forKeys: [.isDirectoryKey]))?
                .isDirectory ?? false
            let meta = readMetadata(at: entry, isDirectory: isDirectory)
            let fallbackName = entry.deletingPathExtension().lastPathComponent
            let info = PluginInfo(
                id: entry.path,
                name: meta.name ?? fallbackName,
                kind: meta.kind ?? ext,
                path: entry.path,
                version: meta.version ?? "0.0.0")
            plugins.append(info)
            // 安全策略：scan() 仅做只读元数据发现，绝不自动在主进程 dlopen 未知第三方插件。
            // 需显式调用 loadBundle(at:) 经用户授权后再加载。
        }
        return plugins.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    /// 显式加载已授权的目录型插件 bundle（不自动在 scan 中执行）。
    @discardableResult
    public static func loadBundle(at url: URL) -> Bool {
        guard let bundle = Bundle(url: url) else {
            NSLog("[hoper] 插件不是有效 bundle，跳过加载：%@", url.path)
            return false
        }
        if bundle.isLoaded { return true }
        guard bundle.executableURL != nil else {
            NSLog("[hoper] 插件无可执行文件，仅登记元数据：%@", url.path)
            return false
        }
        let loaded = bundle.load()
        if !loaded {
            NSLog("[hoper] 插件加载失败（已忽略，不影响运行）：%@", url.path)
        }
        return loaded
    }

    // MARK: - 元数据

    private struct Metadata {
        var name: String?
        var kind: String?
        var version: String?
    }

    private static func readMetadata(at url: URL, isDirectory: Bool) -> Metadata {
        var meta = Metadata()
        let fm = FileManager.default

        var manifestCandidates: [URL] = []
        var plistCandidates: [URL] = []
        if isDirectory {
            manifestCandidates = [
                url.appendingPathComponent("manifest.json"),
                url.appendingPathComponent("Contents/manifest.json"),
                url.appendingPathComponent("Contents/Resources/manifest.json"),
            ]
            plistCandidates = [
                url.appendingPathComponent("Contents/Info.plist"),
                url.appendingPathComponent("Info.plist"),
            ]
        } else {
            // 单文件插件：同目录下 <name>.json 作为 manifest。
            manifestCandidates = [
                url.deletingPathExtension().appendingPathExtension("json"),
                url.appendingPathExtension("json"),
            ]
        }

        for candidate in manifestCandidates where fm.fileExists(atPath: candidate.path) {
            if let data = try? Data(contentsOf: candidate),
               let object = try? JSONSerialization.jsonObject(with: data),
               let dict = object as? [String: Any] {
                meta.name = (dict["name"] as? String) ?? (dict["displayName"] as? String)
                meta.kind = dict["kind"] as? String
                meta.version = (dict["version"] as? String)
                    ?? (dict["version"] as? NSNumber).map { $0.stringValue }
                break
            }
        }

        if meta.name == nil || meta.version == nil {
            for candidate in plistCandidates where fm.fileExists(atPath: candidate.path) {
                if let data = try? Data(contentsOf: candidate),
                   let object = try? PropertyListSerialization.propertyList(
                       from: data, options: [], format: nil),
                   let dict = object as? [String: Any] {
                    if meta.name == nil {
                        meta.name = (dict["HoperPluginName"] as? String)
                            ?? (dict["CFBundleDisplayName"] as? String)
                            ?? (dict["CFBundleName"] as? String)
                    }
                    if meta.kind == nil {
                        meta.kind = dict["HoperPluginKind"] as? String
                    }
                    if meta.version == nil {
                        meta.version = (dict["HoperPluginVersion"] as? String)
                            ?? (dict["CFBundleShortVersionString"] as? String)
                            ?? (dict["CFBundleVersion"] as? String)
                    }
                    break
                }
            }
        }
        return meta
    }

}

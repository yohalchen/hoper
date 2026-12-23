import SwiftUI

enum Iris {
    static let pink = Color(red: 0.98, green: 0.48, blue: 0.82)
    static let action = LinearGradient(colors: [Color(red: 0.77, green: 0.16, blue: 0.68), Color(red: 0.46, green: 0.19, blue: 0.9)], startPoint: .topLeading, endPoint: .bottomTrailing)
}

struct WorkspaceBackdrop: View {
    @Environment(\.colorScheme) var scheme
    var body: some View {
        GeometryReader { geo in
            let dark = scheme == .dark
            let width = geo.size.width
            ZStack {
                (dark ? Color(red: 0.073, green: 0.047, blue: 0.23) : Color(red: 0.95, green: 0.94, blue: 1))
                RadialGradient(colors: [.purple.opacity(dark ? 0.65 : 0.19), .clear], center: UnitPoint(x: 0, y: 0.32), startRadius: 0, endRadius: width * 0.57)
                RadialGradient(colors: [Color.indigo.opacity(dark ? 0.72 : 0.16), .clear], center: UnitPoint(x: 0.77, y: 1.24), startRadius: 0, endRadius: width * 0.72)
            }
        }.ignoresSafeArea()
    }
}

private struct Surface: ViewModifier {
    @Environment(\.colorScheme) var scheme
    let editor: Bool
    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: 16, style: .continuous)
        let dark = scheme == .dark
        content
            .background(dark ? (editor ? Color(red: 0.094, green: 0.073, blue: 0.195) : .white.opacity(0.095)) : .white.opacity(editor ? 0.96 : 0.72))
            .clipShape(shape)
            .overlay(shape.strokeBorder(.primary.opacity(0.10)).allowsHitTesting(false))
    }
}

extension View {
    func surface(editor: Bool = false) -> some View { modifier(Surface(editor: editor)) }
}

struct ToolStyle: ButtonStyle {
    var selected = false
    @Environment(\.isEnabled) var enabled
    func makeBody(configuration: Configuration) -> some View {
        Face(label: configuration.label, active: selected, pressed: configuration.isPressed)
            .opacity(enabled ? 1 : 0.4)
    }
    private struct Face: View {
        let label: ButtonStyleConfiguration.Label
        let active: Bool
        let pressed: Bool
        @State private var hover = false
        var body: some View {
            label.padding(.horizontal, 8).frame(minWidth: 28, minHeight: 29)
                .foregroundStyle(active ? Color.white : .primary)
                .background {
                    if active { Iris.action }
                    else { Color.primary.opacity(hover ? 0.14 : 0.045) }
                }
                .clipShape(RoundedRectangle(cornerRadius: 9))
                .contentShape(Rectangle())
                .opacity(pressed ? 0.65 : 1)
                .onHover { hover = $0 }
        }
    }
}

struct LaunchWorkspace: View {
    @EnvironmentObject var state: AppState
    @State private var targeted = false
    @FocusState private var focusOpen: Bool

    var body: some View {
        VStack(spacing: 16) {
            HStack {
                Image(systemName: "chevron.left.forwardslash.chevron.right").foregroundStyle(Iris.pink)
                Text("hoper").font(.system(size: 21, weight: .bold, design: .rounded))
                Spacer()
                Button { state.sheet = .palette } label: { Label("命令面板", systemImage: "command") }
                Button { state.sheet = .preferences } label: { Image(systemName: "gearshape") }.help("偏好设置")
            }.buttonStyle(ToolStyle())
            HStack(spacing: 16) {
                VStack(alignment: .leading, spacing: 15) {
                    Text("快速开始").font(.headline)
                    launch("doc.badge.gearshape", "高级加载", "指定架构与基址") { state.openFileWithOptionsPanel() }
                    launch("externaldrive", "打开数据库", "继续 .hop 分析项目") { state.openDatabasePanel() }
                    Divider()
                    launch("play.circle", "示例文件", "分析 /bin/ls") { state.openFile(url: URL(fileURLWithPath: "/bin/ls")) }
                    Spacer(minLength: 0)
                }.padding(20).frame(width: 240).surface()
                hero
                VStack(alignment: .leading, spacing: 18) {
                    Text("支持的格式").font(.headline)
                    ForEach([("macwindow","macOS","Mach-O · FAT · dyld"),("terminal","Linux","ELF"),("square.grid.2x2","Windows","PE"),("cpu","其他","AR · RAW")], id: \.1) { entry in
                        HStack(spacing: 12) {
                            Image(systemName: entry.0).font(.title3).foregroundStyle(Iris.pink).frame(width: 26)
                            VStack(alignment: .leading, spacing: 4) {
                                Text(entry.1).font(.body.weight(.medium))
                                Text(entry.2).font(.callout).foregroundStyle(.secondary)
                            }
                        }
                    }
                    Spacer(minLength: 0)
                }.padding(20).frame(width: 226, alignment: .leading).surface()
            }
            HStack(spacing: 14) {
                Text("常用工具").font(.headline)
                Spacer()
                tool("chevron.left.forwardslash.chevron.right", "脚本编辑器", .scriptEditor)
                tool("play.circle", "调试器", .debugger)
                tool("list.bullet.rectangle", "运行日志", nil)
                tool("terminal", "Python 控制台", nil, tab: .python)
            }.padding(16).surface()
            HStack {
                Image(systemName: "terminal")
                Text(state.logLines.last ?? state.statusMessage).lineLimit(1)
                Spacer()
                Text("⌘O  打开文件")
            }.font(.callout).foregroundStyle(.secondary).buttonStyle(.plain)
        }.padding(.horizontal, 24).padding(.vertical, 16)
        .defaultFocus($focusOpen, true)
    }

    private var hero: some View {
        ZStack {
            LinearGradient(colors: [Color(red: 0.29, green: 0.19, blue: 0.54), Color(red: 0.66, green: 0.33, blue: 0.74), Iris.pink], startPoint: .top, endPoint: .bottom)
            GeometryReader { geo in
                let w = geo.size.width
                let h = geo.size.height
                ForEach(0..<3) { i in
                    let f = CGFloat(i)
                    Ellipse().stroke(.white.opacity(0.24 - f * 0.045), lineWidth: 1)
                        .frame(width: w * (0.55 + f * 0.17), height: h * (0.21 + f * 0.055))
                        .rotationEffect(.degrees(-10)).position(x: w/2, y: h*0.39)
                }
                ForEach([CGPoint(x: 0.18,y: 0.37),CGPoint(x: 0.78,y: 0.24),CGPoint(x: 0.74,y: 0.49)], id: \.x) { p in
                    Circle().fill(.white.opacity(0.88)).frame(width: 7,height: 7).position(x: w*p.x,y: h*p.y)
                }
                if let url = Bundle.main.url(forResource: "AppIcon", withExtension: "icns"), let image = NSImage(contentsOf: url) {
                    let size = min(160, h*0.36, w*0.4)
                    Image(nsImage: image).resizable().frame(width: size,height: size)
                        .clipShape(RoundedRectangle(cornerRadius: size*0.23,style: .continuous))
                        .shadow(color: .black.opacity(0.24), radius: 18, y: 10)
                        .position(x: w/2,y: h*0.38)
                }
                VStack(spacing: 12) {
                    Button { state.openFilePanel() } label: {
                        Label("打开文件", systemImage: "folder").font(.system(size: 16, weight: .semibold))
                            .padding(.horizontal, 34).frame(height: 46).background(.white,in: Capsule())
                            .foregroundStyle(Color(red: 0.38,green: 0.13,blue: 0.62))
                    }.buttonStyle(.plain).focused($focusOpen).help("打开文件 ⌘O")
                    Text(targeted ? "松开以载入文件" : "或将文件拖到这里").foregroundStyle(Color(red: 0.2,green: 0.05,blue: 0.34)).font(.body.weight(.medium))
                }.position(x: w/2,y: h*0.78)
            }
        }.clipShape(RoundedRectangle(cornerRadius: 20))
        .overlay(RoundedRectangle(cornerRadius: 20).strokeBorder(.white.opacity(targeted ? 1 : 0.18),lineWidth: targeted ? 3 : 1))
        .dropDestination(for: URL.self) { urls, _ in
            guard urls.count == 1, let url = urls.first, url.isFileURL, !url.hasDirectoryPath else { return false }
            state.openFile(url: url)
            return true
        } isTargeted: { targeted = $0 }
    }

    private func launch(_ symbol: String, _ title: String, _ detail: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 12) {
                Image(systemName: symbol).font(.title2).frame(width: 26)
                VStack(alignment: .leading, spacing: 4) {
                    Text(title).font(.body.weight(.semibold))
                    Text(detail).font(.callout).foregroundStyle(.secondary)
                }
                Spacer()
            }.padding(.vertical, 12).padding(.horizontal, 4)
        }.buttonStyle(ToolStyle())
    }

    private func tool(_ symbol: String, _ title: String, _ sheet: SheetKind?, tab: DrawerTab = .log) -> some View {
        Button {
            if let sheet { state.sheet = sheet }
            else { state.drawerTab = tab; state.showDrawer = true }
        } label: {
            Label(title, systemImage: symbol).frame(minWidth: 136,minHeight: 36)
        }.buttonStyle(ToolStyle())
    }
}

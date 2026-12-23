import SwiftUI
import AppKit

@main
struct HoperApp: App {
    @StateObject private var state = AppState()

    init() {
        // --self-test：同步跑完自测并 exit，不进入窗口流程
        SelfTest.handleLaunchArgumentsIfNeeded()
    }

    private static let menuIcon: NSImage = {
        let image = NSImage(size: NSSize(width: 22, height: 22))
        for name in ["HoperMenuTemplate", "HoperMenuTemplate@2x"] {
            if let url = Bundle.main.url(forResource: name, withExtension: "png"),
               let data = try? Data(contentsOf: url), let rep = NSBitmapImageRep(data: data) {
                rep.size = image.size
                image.addRepresentation(rep)
            }
        }
        image.isTemplate = true
        return image
    }()

    var body: some Scene {
        WindowGroup("hoper", id: "main") {
            MainWindowView()
                .environmentObject(state)
                .frame(minWidth: 1100, minHeight: 700)
                .preferredColorScheme(state.themeFollowSystem ? nil : (state.themeDark ? .dark : .light))
                .onAppear {
                    state.handleLaunchArguments()
                }
        }
        .windowStyle(.titleBar)
        .commands {
            fileCommands
            editCommands
            viewCommands
            markCommands
            analysisCommands
            debugCommands
            scriptCommands
            windowCommands
            helpCommands
        }

        MenuBarExtra {
            HoperMenu(state: state)
        } label: {
            Image(nsImage: Self.menuIcon)
                .renderingMode(.template)
                .accessibilityLabel("hoper")
        }

        Settings {
            PreferencesContentView()
                .environmentObject(state)
                .frame(width: 640, height: 520)
                .preferredColorScheme(state.themeFollowSystem ? nil : (state.themeDark ? .dark : .light))
        }
    }

    // 菜单项标题带快捷键标注；实际按键由 AppState 的 NSEvent 监听分发
    // （避免与文本编辑的 ⌘Z/⌘F 冲突），仅 ⌘O/⌘S 绑定真实快捷键。

    private var fileCommands: some Commands {
        CommandMenu("文件") {
            Button("打开文件…  ⌘O") { state.executeCommand("open") }
                .keyboardShortcut("o", modifiers: .command)
            Button("以高级选项打开…") { state.executeCommand("openOptions") }
            Button("打开数据库（.hop）…") { state.executeCommand("openDatabase") }
            Divider()
            Button("保存数据库…  ⌘S") { state.executeCommand("saveDatabase") }
                .keyboardShortcut("s", modifiers: .command)
            Button("附加加载文件…") { state.executeCommand("attachLoad") }
            Divider()
            Button("产生新可执行文件…") { state.executeCommand("produce") }
            Button("补丁列表…") { state.executeCommand("patchList") }
            Divider()
            Button("导出 Objective-C 头文件…") { state.executeCommand("exportObjC") }
            Button("导出 CFG 为 PDF…") { state.executeCommand("exportCFG_PDF") }
            Button("导出 CFG 为 SVG…") { state.executeCommand("exportCFG_SVG") }
        }
    }

    private var editCommands: some Commands {
        CommandMenu("编辑") {
            Button("撤销  ⌘Z") { state.executeCommand("undo") }
                .disabled(!(state.doc?.canUndo ?? false))
            Button("重做  ⇧⌘Z") { state.executeCommand("redo") }
                .disabled(!(state.doc?.canRedo ?? false))
            Divider()
            Button("查找…  ⌘F") { state.executeCommand("find") }
            Button("转到地址/符号…  G") { state.executeCommand("goto") }
            Button("命令面板…  ⇧⌘P") { state.executeCommand("palette") }
            Divider()
            Button("复制当前地址") { state.executeCommand("copyAddress") }
        }
    }

    private var viewCommands: some Commands {
        CommandMenu("视图") {
            Button("汇编视图") { state.executeCommand("viewAssembly") }
            Button("控制流图视图") { state.executeCommand("viewCFG") }
            Button("伪代码视图") { state.executeCommand("viewPseudo") }
            Button("十六进制视图") { state.executeCommand("viewHex") }
            Button("切换视图  Tab") { state.executeCommand("cycleView") }
            Divider()
            Button(state.showSidebar ? "隐藏侧栏" : "显示侧栏") { state.executeCommand("toggleSidebar") }
            Button(state.showInspector ? "隐藏检查器" : "显示检查器") { state.executeCommand("toggleInspector") }
            Button(state.showDrawer ? "隐藏底部抽屉" : "显示底部抽屉") { state.executeCommand("toggleDrawer") }
            Divider()
            Button("导航后退  Esc") { state.executeCommand("goBack") }
                .disabled(!state.canGoBack)
            Button("导航前进") { state.executeCommand("goForward") }
                .disabled(!state.canGoForward)
            Button("跟随引用  Enter") { state.executeCommand("follow") }
        }
    }

    private var markCommands: some Commands {
        CommandMenu("标记") {
            Button("标记为数据（int8→16→32→64）  D") { state.executeCommand("markData") }
            Button("标记为 ASCII 字符串  A") { state.executeCommand("markASCII") }
            Button("标记为 Unicode 字符串  ⇧A") { state.executeCommand("markUnicode") }
            Button("标记为代码  C") { state.executeCommand("markCode") }
            Button("创建过程  P") { state.executeCommand("markProcedure") }
            Button("取消定义  U") { state.executeCommand("markUndefined") }
            Divider()
            Button("重命名…  N") { state.executeCommand("rename") }
            Button("编辑内联注释…  ;") { state.executeCommand("commentInline") }
            Button("编辑前置注释…  ⇧;") { state.executeCommand("commentPrefix") }
            Button("切换书签  ⌘B") { state.executeCommand("bookmark") }
            Button("切换断点") { state.executeCommand("breakpoint") }
            Divider()
            Button("原位汇编…  ⌥A") { state.executeCommand("assemble") }
            Button("NOP 当前指令  ⌥N") { state.executeCommand("nop") }
            Button("反转条件跳转") { state.executeCommand("invertBranch") }
            Button("创建数组…") { state.executeCommand("makeArray") }
            Divider()
            Button("查看交叉引用…  X") { state.executeCommand("xrefs") }
            Button("调用图…") { state.executeCommand("callGraph") }
            Button("类型编辑器…") { state.executeCommand("typeEditor") }
            Button("编辑方法签名…") { state.executeCommand("signature") }
            Button("编辑局部变量…") { state.executeCommand("locals") }
            Button("Switch/Case 提示…") { state.executeCommand("switchHint") }
        }
    }

    private var analysisCommands: some Commands {
        CommandMenu("分析") {
            Button("重新分析") { state.executeCommand("reanalyze") }
            Button("分析选项…") { state.executeCommand("analysisOptions") }
            Divider()
            Button("段/节管理…") { state.executeCommand("segments") }
            Button("重定位基址（Rebase）…") { state.executeCommand("rebase") }
            Button("导入/导出符号…") { state.executeCommand("importsExports") }
            Button("问题列表…") { state.executeCommand("problems") }
            Divider()
            Button("二进制对比（BinDiff）…") { state.executeCommand("binDiff") }
        }
    }

    private var debugCommands: some Commands {
        CommandMenu("调试") {
            Button("调试器…") { state.executeCommand("debugger") }
            Divider()
            Button("继续  F5") { state.executeCommand("debugContinue") }
            Button("单步进入  F7") { state.executeCommand("debugStepInto") }
            Button("单步越过  F8") { state.executeCommand("debugStepOver") }
            Button("单步跳出") { state.executeCommand("debugStepOut") }
            Button("中断") { state.executeCommand("debugInterrupt") }
            Button("停止") { state.executeCommand("debugStop") }
        }
    }

    private var scriptCommands: some Commands {
        CommandMenu("脚本") {
            Button("脚本编辑器…") { state.executeCommand("scriptEditor") }
            Button("偏好设置与插件…  ⌘,") { state.executeCommand("preferences") }
        }
    }

    private var windowCommands: some Commands {
        CommandMenu("窗口") {
            Button("主窗口") {
                NSApp.windows.first?.makeKeyAndOrderFront(nil)
            }
            Divider()
            Button(state.showSidebar ? "隐藏侧栏" : "显示侧栏") { state.executeCommand("toggleSidebar") }
            Button(state.showInspector ? "隐藏检查器" : "显示检查器") { state.executeCommand("toggleInspector") }
            Button(state.showDrawer ? "隐藏底部抽屉" : "显示底部抽屉") { state.executeCommand("toggleDrawer") }
        }
    }

    private var helpCommands: some Commands {
        CommandMenu("帮助") {
            Button("关于 hoper") { state.executeCommand("about") }
            Button("快捷键查看…") { state.executeCommand("preferences") }
        }
    }
}


private struct HoperMenu: View {
    @ObservedObject var state: AppState
    @Environment(\.openWindow) private var openWindow

    private func showMain() {
        NSApp.activate(ignoringOtherApps: true)
        if let window = NSApp.windows.first(where: { $0.identifier?.rawValue.hasPrefix("main-") == true && $0.canBecomeMain }) {
            window.deminiaturize(nil)
            window.makeKeyAndOrderFront(nil)
        } else {
            openWindow(id: "main")
        }
    }

    var body: some View {
        Button("显示 hoper") { showMain() }
        Button("打开文件…") {
            showMain()
            DispatchQueue.main.async { state.openFilePanel() }
        }
        Divider()
        Button("退出 hoper") { NSApp.terminate(nil) }
    }
}

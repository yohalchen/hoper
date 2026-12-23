# hoper 代码地图

本项目采用纯 Swift 单工程（无第三方依赖、swiftc 直接编译），已知架构与功能限制详见简化项。

## 目录

- `hoper/Core/` Models.swift（契约类型）、Document.swift（Segment/Document、Undo、Rebase）
- `hoper/Loaders/` Loader（探测/FAT/AR/DYLD/RAW/附加加载）、MachOLoader、ELFLoader、PELoader、Demangler、ObjCMetadata、SwiftMetadata
- `hoper/CPU/` CPU（分发/NOP/反转/寄存器类/PPC）、ARM64Decoder、X86Decoder、ARMDecoder、Assembler
- `hoper/Analysis/` Analyzer（8 阶段）、Decompiler、HexRegex（+FuzzySearch）、BinDiff、TypeSystem（CHeaderParser）、Patcher
- `hoper/Services/` HopDatabase（.hop）、PythonScripting、PluginHost、Debugger（LLDB 管道）
- `hoper/App/` HoperApp（@main/菜单）、AppState、SelfTest（--self-test/--open/--demo）
- `hoper/UI/` MainWindowView、SidebarView、AssemblyView、CFGView、PseudoCodeView、HexView、InspectorsView（13 检查器）、Dialogs（全部弹窗）
- `Tools/CLI/main.swift` hoper-cli；`Tools/MCP/main.swift` hoper-mcp（与 Core/Loaders/CPU/Analysis 及 Services 的 Foundation 文件一起编译）
- `python/hoper_api.py` Python API；`Plugins/` C-ABI v1 头文件 + Example6502 示例
- `build.command` 可复现构建链；`hoper/Info.plist`（com.local.hoper）；`hoper/AppIcon.iconset`

## 构建与签名

`bash build.command` 输出 macOS arm64 应用及 CLI/MCP；默认使用本机 ad-hoc 签名，可显式提供自己的签名证书。构建仅写入 build 目录，不改变系统信任设置。

## 简化项（与规格的差异，逐项）

1. 架构：纯 Swift 单进程，无 Rust core、无 XPC 隔离进程（汇编/调试/插件未隔离）；arm64 单架构（非 Universal）。
2. dyld_shared_cache：映射全部 mapping 并标注镜像，未逐镜像重建段表/符号，未处理 subcache 多文件与 local symbols。
3. chained fixups multi-page start 页跳过；bind addend 未叠加；threaded bind 符号名近似。
4. Swift/Itanium demangle 为合理子集（不还原完整类型签名）；Swift 元数据只解析类型/协议名与父链。
5. ELF PLT 对应按惯例推断，未解析 DWARF/.eh_frame；PE 重定位只记录不修正，Rich Header 未解析。
6. CPU：LSE 原子、部分 SIMD/NEON/VFP、EVEX 多数、PPC VSX/AltiVec 未展开（返回 .word/.byte）；汇编器只支持常用助记符形式。
7. 反编译无完整 SSA/支配树：表达式传播+结构化覆盖常见 if/while/switch，复杂 CFG 回退 goto；switch case 值为序号。
8. 字符串识别仅非可执行段、NUL 结尾；UTF-16 仅 ASCII 子集。
9. .hop 为自研 JSON+binary 格式（无 SQLite/zstd 压缩）；指令表不持久化，打开后重分析。
10. Python 为快照+子进程而非嵌入式解释器；ask/message 降级；assemble/produceNewExecutable 在 Python 侧降级。
11. 调试器直连 lldb CLI 管道（非长度前缀 JSON 隔离协议）；无 writeByte/selectThread/completeCommand 等。
12. 插件只做发现+元数据+Bundle 加载尝试，未注册进 CPU/Loader、无沙箱；MCP 独立进程直连文档（非 Unix socket 连主程序）。
13. UI：跳转箭头为方向指示；CFG 无独立窗口/跨块键盘导航，Minimap 无视口框拖拽；Hex 分页窗口+弹窗编辑；快捷键自定义为文本描述符；BinDiff 无并排对比、不兼容 .BinDiff 文件导入。
14. 段 length 按 filesize（BSS 尾部不映射，记 problems）；__PAGEZERO length=0 保留记录；单段映射上限 256MB。

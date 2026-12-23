# Example6502 — hoper CPU 插件示例

MOS 6502 解码插件骨架，演示 hoper 插件 C-ABI v1（见上级目录
`hoper_plugin.h`）。覆盖常用官方操作码与全部寻址模式
（implied/accumulator/immediate/zeropage/absolute/indirect/relative
及 X/Y 变体），分支/调用/返回带 `branch_kind` 与 `branch_target`，
绝对/零页操作数带 `mem_refs`。未覆盖的非法操作码返回 `false`，
宿主按数据字节处理。

## 文件

- `example6502.c` — 插件实现，导出 `hoper_plugin_init`
- `../hoper_plugin.h` — 插件 SDK 头文件（C-ABI v1 定义）

## 独立自测（不需要 hoper）

```sh
cc -DEXAMPLE6502_TEST example6502.c -o /tmp/example6502_test
/tmp/example6502_test
# $8000: LDA #$42 ...
# OK
```

## 构建插件包

```sh
mkdir -p Example6502.cpu/Contents/MacOS
clang -dynamiclib -O2 -o Example6502.cpu/Contents/MacOS/Example6502 example6502.c
cat > Example6502.cpu/manifest.json <<'JSON'
{"name": "Example 6502 CPU", "kind": "cpu", "version": "1.0.0"}
JSON
cp -R Example6502.cpu ~/Library/Application\ Support/hoper/PlugIns/
```

插件目录：`~/Library/Application Support/hoper/PlugIns/`，
包扩展名 `.cpu` / `.loader` / `.tool` 分别对应 CPU / Loader / Tool
插件。元数据也可写 `Contents/Info.plist` 的
`HoperPluginName` / `HoperPluginKind` / `HoperPluginVersion` 键。

## 当前宿主接入状态（如实说明）

宿主 `PluginHost.scan()` 已实现：扫描 PlugIns 目录、解析
manifest.json / Info.plist 元数据、对目录 bundle 做
`Bundle.load()` 加载尝试（失败只记日志不崩溃）。

尚未接入：调用 `hoper_plugin_init` 并把 `cpu_decode` 注册进
CPU 解码注册表（规格 12.3 的沙箱子进程隔离也未做）。因此当前
安装本插件只会被登记显示，不会真正参与反汇编；接入点在宿主
侧完成 C-ABI 调用后，本示例无需改代码即可工作。

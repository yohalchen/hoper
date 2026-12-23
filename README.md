# hoper

<img src="hoper/AppIcon.iconset/icon_512x512.png" width="112" alt="hoper 图标">

hoper 是面向 Apple Silicon Mac 的自主实现的原生二进制分析 IDE，使用 Swift、SwiftUI 和 AppKit，提供简体中文界面。

**官方网站：[yohal.cn/hoper](https://yohal.cn/hoper)** · **MIT License**

## 功能

- Mach-O、FAT、ELF、PE、AR、RAW 及部分 dyld shared cache 加载。
- ARM64、ARM/Thumb、x86/x86_64、PowerPC 基础解码、常用指令汇编。
- 汇编、控制流图（CFG）、伪代码和十六进制视图，交叉引用、字符串、符号、基础 Objective-C / Swift 元数据。
- 文档数据库、差异分析、支持的补丁与导出、LLDB 调试、Python 脚本、CLI、STDIO MCP、实验性 C 插件接口。

当前为早期版本，反编译器、加载器与指令覆盖均有限，并非完整商业级实现。详见 [CODEMAP.md](CODEMAP.md) 的简化项。仅分析拥有或获准分析的程序与数据。插件、脚本及调试目标需要来自可信来源；插件尚无隔离沙箱。

## 自行构建

要求 macOS 14+、Apple Silicon（arm64）、Xcode 或命令行开发工具。Python 脚本功能依赖系统可用的 Python 3。

```bash
git clone https://github.com/yohalchen/hoper.git
cd hoper
bash build.command
open build/hoper.app
```

默认本机 ad-hoc 签名，适用于自行编译测试；本脚本不会修改信任设置、移除隔离标记、安装证书或覆盖已安装应用。可用自己的代码签名身份：`CODE_SIGN_IDENTITY="你的证书名称" bash build.command`。源码发布不包含经 Apple 公证的二进制安装包。

输出位于 `build/hoper.app`，应用及 CLI/MCP 都经过本机编译。自测可用 `build/hoper.app/Contents/MacOS/hoper --self-test`，CLI：`build/hoper.app/Contents/MacOS/hoper-cli --version`。

## License

MIT，详见 [LICENSE](LICENSE)。独立项目，与其他商业逆向工程软件及其开发商无隶属关系。

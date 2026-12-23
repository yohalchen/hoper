/*
 * hoper_plugin.h - hoper 插件 SDK，C-ABI v1
 *
 * 三种插件包：.loader / .cpu / .tool（目录 bundle 或动态库文件），
 * 安装到 ~/Library/Application Support/hoper/PlugIns/。
 * 包内可放 manifest.json（{"name","kind","version"}）或
 * Contents/Info.plist（HoperPluginName/HoperPluginKind/HoperPluginVersion），
 * 宿主 PluginHost 据此登记插件。
 *
 * 动态库须导出入口：
 *   const HoperPluginDescriptorV1 *hoper_plugin_init(const HoperHostServicesV1 *host);
 * 返回的描述符由插件持有（静态存储），宿主不释放。
 *
 * ABI 规则：结构体只在尾部追加字段；abi_version 必须为 1；
 * 字符串为 UTF-8、NUL 结尾；回调在宿主线程调用，不得阻塞过久。
 */
#ifndef HOPER_PLUGIN_H
#define HOPER_PLUGIN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HOPER_PLUGIN_ABI_VERSION 1u

typedef enum HoperPluginKind {
    HOPER_PLUGIN_LOADER = 0,
    HOPER_PLUGIN_CPU = 1,
    HOPER_PLUGIN_TOOL = 2
} HoperPluginKind;

/* 分支类型，与宿主 BranchKind 对应 */
typedef enum HoperBranchKind {
    HOPER_BRANCH_NONE = 0,
    HOPER_BRANCH_CONDITIONAL = 1,
    HOPER_BRANCH_UNCONDITIONAL = 2,
    HOPER_BRANCH_CALL = 3,
    HOPER_BRANCH_RET = 4,
    HOPER_BRANCH_INDIRECT = 5,
    HOPER_BRANCH_TRAP = 6
} HoperBranchKind;

/* 宿主提供给插件的服务（v1） */
typedef struct HoperHostServicesV1 {
    uint32_t abi_version;                 /* = HOPER_PLUGIN_ABI_VERSION */
    void (*log)(const char *message);     /* 写宿主日志（可为 NULL 检查后调用） */
    void *(*alloc)(size_t size);          /* 宿主分配器 */
    void (*free)(void *ptr);
    /* 尾部预留：后续版本在此追加，插件不得假设结构体大小 */
} HoperHostServicesV1;

/* CPU 插件解码结果 */
typedef struct HoperDecodedInstructionV1 {
    uint64_t address;
    uint8_t length;                       /* 指令字节数，0 表示解码失败 */
    char mnemonic[16];                    /* 如 "LDA" */
    char operands[64];                    /* 如 "#$42"、"$2000,X" */
    int32_t branch_kind;                  /* HoperBranchKind */
    uint64_t branch_target;               /* has_branch_target 时有效 */
    bool has_branch_target;
    uint64_t mem_refs[4];                 /* 内存引用地址 */
    uint8_t mem_ref_count;
} HoperDecodedInstructionV1;

/*
 * CPU 解码回调：在 address 处用 bytes[0..length) 解码一条指令，
 * 结果写入 out；成功返回 true，字节不足/非法操作码返回 false。
 * thumb/att_syntax 对不支持的架构忽略。
 */
typedef bool (*HoperCPUDecodeFn)(void *context,
                                 const uint8_t *bytes, size_t length,
                                 uint64_t address,
                                 bool thumb, bool att_syntax,
                                 HoperDecodedInstructionV1 *out);

/*
 * Loader 探测回调：判断 data 是否为本加载器支持的格式，
 * 返回 0=不支持，1..100=置信度（越高越优先）。
 */
typedef int32_t (*HoperLoaderProbeFn)(void *context,
                                      const uint8_t *data, size_t length,
                                      const char *file_name);

/* Tool 动作回调：对当前文档执行工具动作；document 为宿主不透明句柄。 */
typedef bool (*HoperToolRunFn)(void *context, void *document);

typedef struct HoperPluginDescriptorV1 {
    uint32_t abi_version;                 /* = HOPER_PLUGIN_ABI_VERSION */
    int32_t kind;                         /* HoperPluginKind */
    const char *identifier;               /* 如 "cn.yohal.example6502" */
    const char *name;                     /* 显示名 */
    const char *version;                  /* 如 "1.0.0" */
    void *context;                        /* 插件自有状态，回调时原样传回 */
    /* 按 kind 取其一，其余置 NULL */
    HoperCPUDecodeFn cpu_decode;
    HoperLoaderProbeFn loader_probe;
    HoperToolRunFn tool_run;
    const char *cpu_name;                 /* CPU 插件：架构名，如 "6502" */
    uint8_t cpu_address_size;             /* CPU 插件：指针字节数，如 2 */
    /* 尾部预留 */
} HoperPluginDescriptorV1;

/* 插件动态库必须导出的入口符号 */
typedef const HoperPluginDescriptorV1 *(*HoperPluginInitFn)(
    const HoperHostServicesV1 *host);

#ifdef __cplusplus
}
#endif

#endif /* HOPER_PLUGIN_H */

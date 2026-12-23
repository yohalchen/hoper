/*
 * example6502.c - hoper CPU 插件示例：MOS 6502 解码骨架（C-ABI v1）
 *
 * 覆盖常用官方操作码与全部寻址模式；未覆盖操作码返回 false
 * （宿主按数据字节处理）。构建见同目录 README.md。
 * 独立自测：cc -DEXAMPLE6502_TEST example6502.c -o /tmp/example6502_test
 */
#include "../hoper_plugin.h"

#include <stdio.h>
#include <string.h>

typedef enum AddressingMode {
    MODE_IMPLIED,     /* 无操作数 */
    MODE_ACCUMULATOR, /* A */
    MODE_IMMEDIATE,   /* #$42 */
    MODE_ZEROPAGE,    /* $42 */
    MODE_ZEROPAGE_X,  /* $42,X */
    MODE_ZEROPAGE_Y,  /* $42,Y */
    MODE_ABSOLUTE,    /* $1234 */
    MODE_ABSOLUTE_X,  /* $1234,X */
    MODE_ABSOLUTE_Y,  /* $1234,Y */
    MODE_INDIRECT,    /* ($1234) */
    MODE_INDIRECT_X,  /* ($42,X) */
    MODE_INDIRECT_Y,  /* ($42),Y */
    MODE_RELATIVE     /* 分支相对偏移 */
} AddressingMode;

typedef struct OpcodeInfo {
    const char *mnemonic; /* NULL = 未实现/非法 */
    uint8_t mode;
    int8_t branch_kind;   /* HoperBranchKind */
} OpcodeInfo;

#define OP(m, mode) { m, mode, HOPER_BRANCH_NONE }
#define OPB(m, kind) { m, MODE_RELATIVE, kind }
#define OPX { NULL, MODE_IMPLIED, HOPER_BRANCH_NONE }

/* 官方 6502 操作码表（常用子集，未填为 OPX） */
static const OpcodeInfo kOpcodes[256] = {
    /* 0x00 */ { "BRK", MODE_IMPLIED, HOPER_BRANCH_TRAP },
               OP("ORA", MODE_INDIRECT_X), OPX, OPX, OPX,
               OP("ORA", MODE_ZEROPAGE), OP("ASL", MODE_ZEROPAGE), OPX,
               OP("PHP", MODE_IMPLIED), OP("ORA", MODE_IMMEDIATE),
               OP("ASL", MODE_ACCUMULATOR), OPX, OPX,
               OP("ORA", MODE_ABSOLUTE), OP("ASL", MODE_ABSOLUTE), OPX,
    /* 0x10 */ OPB("BPL", HOPER_BRANCH_CONDITIONAL),
               OP("ORA", MODE_INDIRECT_Y), OPX, OPX, OPX,
               OP("ORA", MODE_ZEROPAGE_X), OP("ASL", MODE_ZEROPAGE_X), OPX,
               OP("CLC", MODE_IMPLIED), OP("ORA", MODE_ABSOLUTE_Y), OPX, OPX, OPX,
               OP("ORA", MODE_ABSOLUTE_X), OP("ASL", MODE_ABSOLUTE_X), OPX,
    /* 0x20 */ { "JSR", MODE_ABSOLUTE, HOPER_BRANCH_CALL },
               OP("AND", MODE_INDIRECT_X), OPX, OPX,
               OP("BIT", MODE_ZEROPAGE), OP("AND", MODE_ZEROPAGE),
               OP("ROL", MODE_ZEROPAGE), OPX,
               OP("PLP", MODE_IMPLIED), OP("AND", MODE_IMMEDIATE),
               OP("ROL", MODE_ACCUMULATOR), OPX,
               OP("BIT", MODE_ABSOLUTE), OP("AND", MODE_ABSOLUTE),
               OP("ROL", MODE_ABSOLUTE), OPX,
    /* 0x30 */ OPB("BMI", HOPER_BRANCH_CONDITIONAL),
               OP("AND", MODE_INDIRECT_Y), OPX, OPX, OPX,
               OP("AND", MODE_ZEROPAGE_X), OP("ROL", MODE_ZEROPAGE_X), OPX,
               OP("SEC", MODE_IMPLIED), OP("AND", MODE_ABSOLUTE_Y), OPX, OPX, OPX,
               OP("AND", MODE_ABSOLUTE_X), OP("ROL", MODE_ABSOLUTE_X), OPX,
    /* 0x40 */ { "RTI", MODE_IMPLIED, HOPER_BRANCH_RET },
               OP("EOR", MODE_INDIRECT_X), OPX, OPX, OPX,
               OP("EOR", MODE_ZEROPAGE), OP("LSR", MODE_ZEROPAGE), OPX,
               OP("PHA", MODE_IMPLIED), OP("EOR", MODE_IMMEDIATE),
               OP("LSR", MODE_ACCUMULATOR), OPX,
               { "JMP", MODE_ABSOLUTE, HOPER_BRANCH_UNCONDITIONAL },
               OP("EOR", MODE_ABSOLUTE), OP("LSR", MODE_ABSOLUTE), OPX,
    /* 0x50 */ OPB("BVC", HOPER_BRANCH_CONDITIONAL),
               OP("EOR", MODE_INDIRECT_Y), OPX, OPX, OPX,
               OP("EOR", MODE_ZEROPAGE_X), OP("LSR", MODE_ZEROPAGE_X), OPX,
               OP("CLI", MODE_IMPLIED), OP("EOR", MODE_ABSOLUTE_Y), OPX, OPX, OPX,
               OP("EOR", MODE_ABSOLUTE_X), OP("LSR", MODE_ABSOLUTE_X), OPX,
    /* 0x60 */ { "RTS", MODE_IMPLIED, HOPER_BRANCH_RET },
               OP("ADC", MODE_INDIRECT_X), OPX, OPX, OPX,
               OP("ADC", MODE_ZEROPAGE), OP("ROR", MODE_ZEROPAGE), OPX,
               OP("PLA", MODE_IMPLIED), OP("ADC", MODE_IMMEDIATE),
               OP("ROR", MODE_ACCUMULATOR), OPX,
               { "JMP", MODE_INDIRECT, HOPER_BRANCH_INDIRECT },
               OP("ADC", MODE_ABSOLUTE), OP("ROR", MODE_ABSOLUTE), OPX,
    /* 0x70 */ OPB("BVS", HOPER_BRANCH_CONDITIONAL),
               OP("ADC", MODE_INDIRECT_Y), OPX, OPX, OPX,
               OP("ADC", MODE_ZEROPAGE_X), OP("ROR", MODE_ZEROPAGE_X), OPX,
               OP("SEI", MODE_IMPLIED), OP("ADC", MODE_ABSOLUTE_Y), OPX, OPX, OPX,
               OP("ADC", MODE_ABSOLUTE_X), OP("ROR", MODE_ABSOLUTE_X), OPX,
    /* 0x80 */ OPX, OP("STA", MODE_INDIRECT_X), OPX, OPX,
               OP("STY", MODE_ZEROPAGE), OP("STA", MODE_ZEROPAGE),
               OP("STX", MODE_ZEROPAGE), OPX,
               OP("DEY", MODE_IMPLIED), OPX, OP("TXA", MODE_IMPLIED), OPX,
               OP("STY", MODE_ABSOLUTE), OP("STA", MODE_ABSOLUTE),
               OP("STX", MODE_ABSOLUTE), OPX,
    /* 0x90 */ OPB("BCC", HOPER_BRANCH_CONDITIONAL),
               OP("STA", MODE_INDIRECT_Y), OPX, OPX,
               OP("STY", MODE_ZEROPAGE_X), OP("STA", MODE_ZEROPAGE_X),
               OP("STX", MODE_ZEROPAGE_Y), OPX,
               OP("TYA", MODE_IMPLIED), OP("STA", MODE_ABSOLUTE_Y),
               OP("TXS", MODE_IMPLIED), OPX, OPX,
               OP("STA", MODE_ABSOLUTE_X), OPX, OPX,
    /* 0xA0 */ OP("LDY", MODE_IMMEDIATE), OP("LDA", MODE_INDIRECT_X),
               OP("LDX", MODE_IMMEDIATE), OPX,
               OP("LDY", MODE_ZEROPAGE), OP("LDA", MODE_ZEROPAGE),
               OP("LDX", MODE_ZEROPAGE), OPX,
               OP("TAY", MODE_IMPLIED), OP("LDA", MODE_IMMEDIATE),
               OP("TAX", MODE_IMPLIED), OPX,
               OP("LDY", MODE_ABSOLUTE), OP("LDA", MODE_ABSOLUTE),
               OP("LDX", MODE_ABSOLUTE), OPX,
    /* 0xB0 */ OPB("BCS", HOPER_BRANCH_CONDITIONAL),
               OP("LDA", MODE_INDIRECT_Y), OPX, OPX,
               OP("LDY", MODE_ZEROPAGE_X), OP("LDA", MODE_ZEROPAGE_X),
               OP("LDX", MODE_ZEROPAGE_Y), OPX,
               OP("CLV", MODE_IMPLIED), OP("LDA", MODE_ABSOLUTE_Y),
               OP("TSX", MODE_IMPLIED), OPX,
               OP("LDY", MODE_ABSOLUTE_X), OP("LDA", MODE_ABSOLUTE_X),
               OP("LDX", MODE_ABSOLUTE_Y), OPX,
    /* 0xC0 */ OP("CPY", MODE_IMMEDIATE), OP("CMP", MODE_INDIRECT_X), OPX, OPX,
               OP("CPY", MODE_ZEROPAGE), OP("CMP", MODE_ZEROPAGE),
               OP("DEC", MODE_ZEROPAGE), OPX,
               OP("INY", MODE_IMPLIED), OP("CMP", MODE_IMMEDIATE),
               OP("DEX", MODE_IMPLIED), OPX,
               OP("CPY", MODE_ABSOLUTE), OP("CMP", MODE_ABSOLUTE),
               OP("DEC", MODE_ABSOLUTE), OPX,
    /* 0xD0 */ OPB("BNE", HOPER_BRANCH_CONDITIONAL),
               OP("CMP", MODE_INDIRECT_Y), OPX, OPX, OPX,
               OP("CMP", MODE_ZEROPAGE_X), OP("DEC", MODE_ZEROPAGE_X), OPX,
               OP("CLD", MODE_IMPLIED), OP("CMP", MODE_ABSOLUTE_Y), OPX, OPX, OPX,
               OP("CMP", MODE_ABSOLUTE_X), OP("DEC", MODE_ABSOLUTE_X), OPX,
    /* 0xE0 */ OP("CPX", MODE_IMMEDIATE), OP("SBC", MODE_INDIRECT_X), OPX, OPX,
               OP("CPX", MODE_ZEROPAGE), OP("SBC", MODE_ZEROPAGE),
               OP("INC", MODE_ZEROPAGE), OPX,
               OP("INX", MODE_IMPLIED), OP("SBC", MODE_IMMEDIATE),
               OP("NOP", MODE_IMPLIED), OPX,
               OP("CPX", MODE_ABSOLUTE), OP("SBC", MODE_ABSOLUTE),
               OP("INC", MODE_ABSOLUTE), OPX,
    /* 0xF0 */ OPB("BEQ", HOPER_BRANCH_CONDITIONAL),
               OP("SBC", MODE_INDIRECT_Y), OPX, OPX, OPX,
               OP("SBC", MODE_ZEROPAGE_X), OP("INC", MODE_ZEROPAGE_X), OPX,
               OP("SED", MODE_IMPLIED), OP("SBC", MODE_ABSOLUTE_Y), OPX, OPX, OPX,
               OP("SBC", MODE_ABSOLUTE_X), OP("INC", MODE_ABSOLUTE_X), OPX
};

static uint8_t mode_length(uint8_t mode) {
    switch (mode) {
    case MODE_IMPLIED:
    case MODE_ACCUMULATOR:
        return 1;
    case MODE_ABSOLUTE:
    case MODE_ABSOLUTE_X:
    case MODE_ABSOLUTE_Y:
    case MODE_INDIRECT:
        return 3;
    default:
        return 2;
    }
}

static bool decode_6502(void *context, const uint8_t *bytes, size_t length,
                        uint64_t address, bool thumb, bool att_syntax,
                        HoperDecodedInstructionV1 *out) {
    (void)context;
    (void)thumb;
    (void)att_syntax;
    if (bytes == NULL || out == NULL || length < 1) {
        return false;
    }
    const OpcodeInfo *info = &kOpcodes[bytes[0]];
    if (info->mnemonic == NULL) {
        return false;
    }
    uint8_t insn_length = mode_length(info->mode);
    if (length < insn_length) {
        return false;
    }

    memset(out, 0, sizeof(*out));
    out->address = address;
    out->length = insn_length;
    out->branch_kind = info->branch_kind;
    snprintf(out->mnemonic, sizeof(out->mnemonic), "%s", info->mnemonic);

    uint8_t byte_operand = insn_length >= 2 ? bytes[1] : 0;
    uint16_t word_operand = insn_length >= 3
        ? (uint16_t)(bytes[1] | ((uint16_t)bytes[2] << 8))
        : 0;

    switch (info->mode) {
    case MODE_IMPLIED:
        out->operands[0] = '\0';
        break;
    case MODE_ACCUMULATOR:
        snprintf(out->operands, sizeof(out->operands), "A");
        break;
    case MODE_IMMEDIATE:
        snprintf(out->operands, sizeof(out->operands), "#$%02X", byte_operand);
        break;
    case MODE_ZEROPAGE:
        snprintf(out->operands, sizeof(out->operands), "$%02X", byte_operand);
        out->mem_refs[0] = byte_operand;
        out->mem_ref_count = 1;
        break;
    case MODE_ZEROPAGE_X:
        snprintf(out->operands, sizeof(out->operands), "$%02X,X", byte_operand);
        break;
    case MODE_ZEROPAGE_Y:
        snprintf(out->operands, sizeof(out->operands), "$%02X,Y", byte_operand);
        break;
    case MODE_ABSOLUTE:
        snprintf(out->operands, sizeof(out->operands), "$%04X", word_operand);
        out->mem_refs[0] = word_operand;
        out->mem_ref_count = 1;
        if (info->branch_kind == HOPER_BRANCH_CALL ||
            info->branch_kind == HOPER_BRANCH_UNCONDITIONAL) {
            out->branch_target = word_operand;
            out->has_branch_target = true;
        }
        break;
    case MODE_ABSOLUTE_X:
        snprintf(out->operands, sizeof(out->operands), "$%04X,X", word_operand);
        break;
    case MODE_ABSOLUTE_Y:
        snprintf(out->operands, sizeof(out->operands), "$%04X,Y", word_operand);
        break;
    case MODE_INDIRECT:
        snprintf(out->operands, sizeof(out->operands), "($%04X)", word_operand);
        out->mem_refs[0] = word_operand;
        out->mem_ref_count = 1;
        break;
    case MODE_INDIRECT_X:
        snprintf(out->operands, sizeof(out->operands), "($%02X,X)", byte_operand);
        break;
    case MODE_INDIRECT_Y:
        snprintf(out->operands, sizeof(out->operands), "($%02X),Y", byte_operand);
        break;
    case MODE_RELATIVE: {
        int8_t offset = (int8_t)byte_operand;
        uint64_t target = address + insn_length + offset;
        snprintf(out->operands, sizeof(out->operands), "$%04llX",
                 (unsigned long long)target);
        out->branch_target = target;
        out->has_branch_target = true;
        break;
    }
    default:
        return false;
    }
    return true;
}

static const HoperHostServicesV1 *g_host = NULL;

static const HoperPluginDescriptorV1 kDescriptor = {
    .abi_version = HOPER_PLUGIN_ABI_VERSION,
    .kind = HOPER_PLUGIN_CPU,
    .identifier = "cn.yohal.example6502",
    .name = "Example 6502 CPU",
    .version = "1.0.0",
    .context = NULL,
    .cpu_decode = decode_6502,
    .loader_probe = NULL,
    .tool_run = NULL,
    .cpu_name = "6502",
    .cpu_address_size = 2
};

const HoperPluginDescriptorV1 *hoper_plugin_init(
    const HoperHostServicesV1 *host) {
    if (host == NULL || host->abi_version != HOPER_PLUGIN_ABI_VERSION) {
        return NULL;
    }
    g_host = host;
    if (host->log != NULL) {
        host->log("Example6502 插件已初始化");
    }
    return &kDescriptor;
}

#ifdef EXAMPLE6502_TEST
int main(void) {
    HoperHostServicesV1 host = { HOPER_PLUGIN_ABI_VERSION, NULL, NULL, NULL };
    const HoperPluginDescriptorV1 *desc = hoper_plugin_init(&host);
    if (desc == NULL || desc->cpu_decode == NULL) {
        printf("FAIL: init\n");
        return 1;
    }
    static const uint8_t program[] = {
        0xA9, 0x42,       /* LDA #$42 */
        0x8D, 0x00, 0x20, /* STA $2000 */
        0xD0, 0xFB,       /* BNE $8002 */
        0x20, 0x00, 0x90, /* JSR $9000 */
        0x60              /* RTS */
    };
    uint64_t pc = 0x8000;
    size_t offset = 0;
    while (offset < sizeof(program)) {
        HoperDecodedInstructionV1 insn;
        if (!desc->cpu_decode(desc->context, program + offset,
                              sizeof(program) - offset, pc, false, false,
                              &insn)) {
            printf("FAIL: decode at $%04llX\n", (unsigned long long)pc);
            return 1;
        }
        printf("$%04llX: %s %s (len=%u branch=%d target=$%04llX)\n",
               (unsigned long long)pc, insn.mnemonic, insn.operands,
               insn.length, insn.branch_kind,
               (unsigned long long)insn.branch_target);
        offset += insn.length;
        pc += insn.length;
    }
    printf("OK\n");
    return 0;
}
#endif

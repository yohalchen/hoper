import Foundation

// Python 3 脚本引擎：把 Document 导出为 JSON 快照临时文件，写出
// hoper_api.py（及 hopper_api.py 别名）与用户脚本，用 /usr/bin/python3
// 子进程运行；脚本通过 api 记录 mutations JSON，结束后应用回 Document。
// 同步执行（CLI 批处理需要完成语义）；stdout/stderr 逐行回调 log，
// 回调可能来自后台读线程，UI 调用方需自行切主队列。

public enum PythonScripting {

    /// 内嵌的 hoper_api.py 源码，与 python/hoper_api.py 内容一致。
    public static var apiSource: String {
        return #"""
# hoper_api.py - hoper Python 脚本 API（对齐 hopper_api.py 的常用子集）
#
# 运行方式：hoper 的 PythonScripting 把当前 Document 导出为 JSON 快照，
# 用 /usr/bin/python3 子进程运行用户脚本；本模块从环境变量
# HOPER_SNAPSHOT 读取快照，脚本产生的修改以 mutations JSON 写到
# HOPER_MUTATIONS 指向的文件，再由 Swift 侧应用回 Document。
# 因此读操作基于快照，写操作先更新本地快照（后续读可见）并记录 mutation。
#
# 降级说明：ask/askFile/askDirectory/message 无 GUI，降级为 print 并返回
# 默认值；assemble/produceNewExecutable 无对应后端，降级为 log 并返回
# None/False。decompile() 优先返回 Swift 侧预计算的伪代码，没有时用
# 快照里的指令生成近似文本。

import atexit
import base64
import json
import os
import struct
import sys

__all__ = [
    "Document", "Segment", "Section", "Procedure", "BasicBlock",
    "Instruction", "CallReference", "LocalVariable", "Tag",
    "GlobalInformation", "getCurrentDocument", "log",
    "BAD_ADDRESS",
]

BAD_ADDRESS = 0xFFFFFFFFFFFFFFFF

# ByteType 原始值（与 hoper Core/Models.swift 一致）
BT_UNDEFINED = 0
BT_OUTSIDE = 1
BT_NEXT = 2
BT_INT8 = 3
BT_INT16 = 4
BT_INT32 = 5
BT_INT64 = 6
BT_ASCII = 7
BT_UNICODE = 8
BT_ALIGN = 63
BT_CODE = 65
BT_PROCEDURE = 66
BT_STRUCTURE = 67

_snapshot = None
_document = None
_mutations = []


def _record(op, **fields):
    entry = {"op": op}
    entry.update(fields)
    _mutations.append(entry)


def _flush_mutations():
    path = os.environ.get("HOPER_MUTATIONS")
    if not path:
        return
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(_mutations, fh)
    except Exception as exc:  # 写失败不能让脚本崩溃
        print("[hoper] 写 mutations 失败: %s" % exc, file=sys.stderr)


atexit.register(_flush_mutations)


def _load_snapshot(path=None):
    global _snapshot, _document
    if path is None:
        path = os.environ.get("HOPER_SNAPSHOT")
    if path and os.path.exists(path):
        with open(path, "r", encoding="utf-8") as fh:
            _snapshot = json.load(fh)
    else:
        _snapshot = {
            "version": 1, "name": "", "arch": "unknown",
            "endianness": "little", "entryPoint": 0, "baseAddress": 0,
            "segments": [], "tags": {}, "bookmarks": {}, "colors": {},
            "operandFormats": {}, "typeLibrary": [], "objcClasses": [],
            "imports": [], "exports": [], "libraries": [], "problems": [],
            "swiftTypeNames": [], "decompiled": {},
        }
    _document = Document(_snapshot)
    return _document


def _ensure_loaded():
    if _document is None:
        _load_snapshot()
    return _document


def getCurrentDocument():
    return _ensure_loaded()


def log(message):
    print(str(message))


def _addr_key(addr):
    return str(int(addr))


class Tag(object):
    def __init__(self, name):
        self._name = str(name)

    def getName(self):
        return self._name

    @property
    def name(self):
        return self._name

    def __str__(self):
        return self._name

    def __repr__(self):
        return "Tag(%r)" % self._name

    def __eq__(self, other):
        return isinstance(other, Tag) and other._name == self._name

    def __hash__(self):
        return hash(self._name)


class LocalVariable(object):
    def __init__(self, name, displacement, type_name="int64_t"):
        self.name = name
        self.displacement = int(displacement)
        self.typeName = type_name

    def getName(self):
        return self.name

    def getDisplacement(self):
        return self.displacement

    def getTypeName(self):
        return self.typeName

    def __repr__(self):
        return "LocalVariable(%r, %d)" % (self.name, self.displacement)


class CallReference(object):
    CALL_NONE = 0
    CALL_UNKNOWN = 1
    CALL_DIRECT = 2
    CALL_OBJC = 3

    def __init__(self, ref_type, from_address, to_address, kind="call"):
        self.type = ref_type
        self.fromAddress = int(from_address)
        self.toAddress = int(to_address)
        self.kind = kind

    def getType(self):
        return self.type

    def getFromAddress(self):
        return self.fromAddress

    def getToAddress(self):
        return self.toAddress

    def __repr__(self):
        return "CallReference(%#x -> %#x, %s)" % (
            self.fromAddress, self.toAddress, self.kind)


def _call_ref_from_xref(xref):
    kind = xref.get("kind", "call")
    if kind == "objc":
        ref_type = CallReference.CALL_OBJC
    elif kind in ("call", "jump", "condJump"):
        ref_type = CallReference.CALL_DIRECT
    else:
        ref_type = CallReference.CALL_UNKNOWN
    return CallReference(ref_type, xref.get("from", 0), xref.get("to", 0), kind)


class GlobalInformation(object):
    @staticmethod
    def getVersion():
        return "1.0.0"

    @staticmethod
    def getAPIVersion():
        return 1

    @staticmethod
    def getPluginDirectory():
        return os.path.expanduser(
            "~/Library/Application Support/hoper/PlugIns")


class Section(object):
    def __init__(self, segment, data):
        self._segment = segment
        self._data = data

    def getName(self):
        return self._data.get("name", "")

    def getSegmentName(self):
        return self._data.get("segmentName", "")

    def getStartingAddress(self):
        return int(self._data.get("start", 0))

    def getLength(self):
        return int(self._data.get("length", 0))

    def getEndingAddress(self):
        return self.getStartingAddress() + self.getLength()

    def getFileOffset(self):
        return int(self._data.get("fileOffset", 0))

    def getFlags(self):
        return int(self._data.get("flags", 0))

    def getSegment(self):
        return self._segment

    def __repr__(self):
        return "Section(%r, %#x)" % (self.getName(), self.getStartingAddress())


class Instruction(object):
    ARCHITECTURE_UNKNOWN = 0
    ARCHITECTURE_I386 = 1
    ARCHITECTURE_X86_64 = 2
    ARCHITECTURE_ARM = 3
    ARCHITECTURE_ARM_THUMB = 4
    ARCHITECTURE_AARCH64 = 5
    ARCHITECTURE_POWERPC = 6

    _ARCH_IDS = {
        "unknown": 0, "i386": 1, "x86_64": 2, "arm": 3,
        "armThumb": 4, "aarch64": 5, "powerPC": 6,
    }

    def __init__(self, segment, data):
        self._segment = segment
        self._data = data

    def getAddress(self):
        return int(self._data.get("address", 0))

    def getArchitecture(self):
        arch = self._segment.getDocument().getArchitecture()
        return self._ARCH_IDS.get(arch, 0)

    def getMnemonic(self):
        return self._data.get("mnemonic", "")

    def getInstructionString(self):
        operands = self._data.get("operandsText", "")
        mnemonic = self.getMnemonic()
        return mnemonic + (" " + operands if operands else "")

    def _arguments(self):
        text = self._data.get("operandsText", "").strip()
        if not text:
            return []
        args = []
        depth = 0
        current = ""
        for ch in text:
            if ch in "[({":
                depth += 1
            elif ch in "])}":
                depth = max(0, depth - 1)
            if ch == "," and depth == 0:
                args.append(current.strip())
                current = ""
            else:
                current += ch
        if current.strip():
            args.append(current.strip())
        return args

    def getArgumentCount(self):
        return len(self._arguments())

    def getRawArgument(self, index):
        args = self._arguments()
        if 0 <= index < len(args):
            return args[index]
        return ""

    def getFormattedArgument(self, index):
        # 快照不含操作数格式化结果，降级返回原始文本。
        return self.getRawArgument(index)

    def getBranchKind(self):
        return self._data.get("branchKind", "none")

    def getBranchTarget(self):
        target = self._data.get("branchTarget")
        return BAD_ADDRESS if target is None else int(target)

    def isAConditionalJump(self):
        return self.getBranchKind() == "conditional"

    def isAnInconditionalJump(self):
        return self.getBranchKind() == "unconditional"

    # 正确拼写别名
    def isAnUnconditionalJump(self):
        return self.isAnInconditionalJump()

    def isACall(self):
        return self.getBranchKind() == "call"

    def isAReturn(self):
        return self.getBranchKind() == "ret"

    def getInstructionLength(self):
        return int(self._data.get("length", 0))

    def getSegment(self):
        return self._segment

    def __repr__(self):
        return "Instruction(%#x: %s)" % (
            self.getAddress(), self.getInstructionString())


class BasicBlock(object):
    def __init__(self, procedure, data):
        self._procedure = procedure
        self._data = data

    def getProcedure(self):
        return self._procedure

    def getStartingAddress(self):
        return int(self._data.get("start", 0))

    def getEndingAddress(self):
        return int(self._data.get("end", 0))

    def getSuccessorCount(self):
        return len(self._data.get("successors", []))

    def getSuccessorAddress(self, index):
        succ = self._data.get("successors", [])
        if 0 <= index < len(succ):
            return int(succ[index])
        return BAD_ADDRESS

    def getSuccessorList(self):
        return [int(a) for a in self._data.get("successors", [])]

    def getPredecessorCount(self):
        return len(self._data.get("predecessors", []))

    def getPredecessorAddress(self, index):
        pred = self._data.get("predecessors", [])
        if 0 <= index < len(pred):
            return int(pred[index])
        return BAD_ADDRESS

    def getPredecessorList(self):
        return [int(a) for a in self._data.get("predecessors", [])]

    def getTagList(self):
        doc = self._procedure.getSegment().getDocument()
        return doc.getTagsAtAddress(self.getStartingAddress())

    def addTag(self, tag):
        doc = self._procedure.getSegment().getDocument()
        doc.addTagAtAddress(self.getStartingAddress(), tag)

    def removeTag(self, tag):
        doc = self._procedure.getSegment().getDocument()
        doc.removeTagAtAddress(self.getStartingAddress(), tag)

    def hasTag(self, tag):
        name = tag.getName() if isinstance(tag, Tag) else str(tag)
        return any(t.getName() == name for t in self.getTagList())

    def __repr__(self):
        return "BasicBlock(%#x-%#x)" % (
            self.getStartingAddress(), self.getEndingAddress())


class Procedure(object):
    REGCLS_GENERAL = 0
    REGCLS_FLOAT = 1
    REGCLS_VECTOR = 2
    REGIDX_NONE = -1

    def __init__(self, segment, data):
        self._segment = segment
        self._data = data

    def getSegment(self):
        return self._segment

    def getEntryPoint(self):
        return int(self._data.get("entry", 0))

    def getStartingAddress(self):
        return self.getEntryPoint()

    def getEndingAddress(self):
        return int(self._data.get("end", 0))

    def getName(self):
        return self._data.get("name", "")

    def setName(self, name):
        self._data["name"] = str(name)
        self._segment.setLabelAtAddress(self.getEntryPoint(), str(name))

    rename = setName

    def getBasicBlockCount(self):
        return len(self._data.get("blocks", []))

    def getBasicBlock(self, index):
        blocks = self._data.get("blocks", [])
        if 0 <= index < len(blocks):
            return BasicBlock(self, blocks[index])
        return None

    def getBasicBlockList(self):
        return [BasicBlock(self, b) for b in self._data.get("blocks", [])]

    def getHeapSize(self):
        # 对齐 hopper_api 的命名；实际是栈帧大小。
        return int(self._data.get("stackSize", 0))

    getStackSize = getHeapSize

    def getLocalVariableList(self):
        return [LocalVariable(v.get("name", ""), v.get("displacement", 0),
                              v.get("typeName", "int64_t"))
                for v in self._data.get("locals", [])]

    def getTagList(self):
        return [Tag(t) for t in self._data.get("tags", [])]

    def addTag(self, tag):
        name = tag.getName() if isinstance(tag, Tag) else str(tag)
        tags = self._data.setdefault("tags", [])
        if name not in tags:
            tags.append(name)
        _record("addTag", addr=self.getEntryPoint(), tag=name)

    def removeTag(self, tag):
        name = tag.getName() if isinstance(tag, Tag) else str(tag)
        tags = self._data.setdefault("tags", [])
        if name in tags:
            tags.remove(name)
        _record("removeTag", addr=self.getEntryPoint(), tag=name)

    def hasTag(self, tag):
        name = tag.getName() if isinstance(tag, Tag) else str(tag)
        return name in self._data.get("tags", [])

    def getAllCallers(self):
        return self._segment.getXRefsToAddress(self.getEntryPoint())

    def getAllCallees(self):
        result = []
        start = self.getEntryPoint()
        end = self.getEndingAddress()
        for key, xrefs in self._segment._data.get("xrefsFrom", {}).items():
            addr = int(key)
            if addr >= start and (end == 0 or addr < end):
                for xref in xrefs:
                    if xref.get("kind") in ("call", "objc"):
                        result.append(_call_ref_from_xref(xref))
        return result

    def getCallerProcedures(self):
        doc = self._segment.getDocument()
        result = []
        seen = set()
        for ref in self.getAllCallers():
            proc = doc.getProcedureAtAddress(ref.fromAddress)
            if proc is not None and proc.getEntryPoint() not in seen:
                seen.add(proc.getEntryPoint())
                result.append(proc)
        return result

    def getCalleeProcedures(self):
        doc = self._segment.getDocument()
        result = []
        seen = set()
        for ref in self.getAllCallees():
            proc = doc.getProcedureAtAddress(ref.toAddress)
            if proc is not None and proc.getEntryPoint() not in seen:
                seen.add(proc.getEntryPoint())
                result.append(proc)
        return result

    def getLocalLabelList(self):
        labels = self._data.get("localLabels", {})
        return [(int(k), v) for k, v in sorted(labels.items(),
                                                key=lambda kv: int(kv[0]))]

    def getLocalLabelAtAddress(self, addr):
        return self._data.get("localLabels", {}).get(_addr_key(addr))

    def setLocalLabelAtAddress(self, addr, name):
        self._data.setdefault("localLabels", {})[_addr_key(addr)] = str(name)
        _record("setLocalLabel", proc=self.getEntryPoint(),
                addr=int(addr), name=str(name))

    def removeLocalLabelAtAddress(self, addr):
        self._data.get("localLabels", {}).pop(_addr_key(addr), None)
        _record("removeLocalLabel", proc=self.getEntryPoint(), addr=int(addr))

    def decompile(self):
        doc = self._segment.getDocument()
        precomputed = doc._data.get("decompiled", {})
        text = precomputed.get(_addr_key(self.getEntryPoint()))
        if text:
            return text
        # 降级：用快照指令拼近似伪代码文本。
        lines = ["// %s (降级反编译：指令列表)" % self.getName(),
                 "void %s() {" % (self.getName() or "sub")]
        start = self.getEntryPoint()
        end = self.getEndingAddress()
        instructions = self._segment._data.get("instructions", {})
        for key in sorted(instructions.keys(), key=lambda k: int(k)):
            addr = int(key)
            if addr >= start and (end == 0 or addr < end):
                ins = Instruction(self._segment, instructions[key])
                lines.append("    // %#x: %s" % (addr,
                                                 ins.getInstructionString()))
        lines.append("}")
        return "\n".join(lines)

    def signatureString(self):
        sig = self._data.get("signature")
        if sig:
            return sig
        return "void %s()" % (self.getName() or "sub")

    getSignature = signatureString

    def setSignature(self, signature):
        self._data["signature"] = str(signature)
        _record("setSignature", proc=self.getEntryPoint(),
                signature=str(signature))

    def renameRegister(self, register, new_name):
        self._data.setdefault("registerOverrides", {})[str(register)] = str(new_name)
        _record("renameRegister", proc=self.getEntryPoint(),
                register=str(register), name=str(new_name))

    def registerNameOverride(self, register):
        return self._data.get("registerOverrides", {}).get(str(register))

    def clearRegisterNameOverride(self, register):
        self._data.get("registerOverrides", {}).pop(str(register), None)
        _record("clearRegisterNameOverride", proc=self.getEntryPoint(),
                register=str(register))

    def __repr__(self):
        return "Procedure(%r, %#x)" % (self.getName(), self.getEntryPoint())


class Segment(object):
    TYPE_UNDEFINED = BT_UNDEFINED
    TYPE_OUTSIDE = BT_OUTSIDE
    TYPE_NEXT = BT_NEXT
    TYPE_INT8 = BT_INT8
    TYPE_INT16 = BT_INT16
    TYPE_INT32 = BT_INT32
    TYPE_INT64 = BT_INT64
    TYPE_ASCII = BT_ASCII
    TYPE_UNICODE = BT_UNICODE
    TYPE_ALIGN = BT_ALIGN
    TYPE_CODE = BT_CODE
    TYPE_PROCEDURE = BT_PROCEDURE
    TYPE_STRUCTURE = BT_STRUCTURE

    def __init__(self, document, data):
        self._document = document
        self._data = data
        raw = data.get("bytesB64", "")
        self._bytes = bytearray(base64.b64decode(raw)) if raw else bytearray()

    def getDocument(self):
        return self._document

    def getName(self):
        return self._data.get("name", "")

    def getStartingAddress(self):
        return int(self._data.get("start", 0))

    def getLength(self):
        return int(self._data.get("length", 0))

    def getEndingAddress(self):
        return self.getStartingAddress() + self.getLength()

    def getFileOffset(self):
        return int(self._data.get("fileOffset", 0))

    def getPermissions(self):
        return self._data.get("permissions", "")

    def containsAddress(self, addr):
        return self.getStartingAddress() <= int(addr) < self.getEndingAddress()

    def _offset(self, addr):
        if not self.containsAddress(addr):
            return None
        return int(addr) - self.getStartingAddress()

    # ---- Section ----
    def getSectionCount(self):
        return len(self._data.get("sections", []))

    def getSection(self, index):
        sections = self._data.get("sections", [])
        if 0 <= index < len(sections):
            return Section(self, sections[index])
        return None

    def getSectionList(self):
        return [Section(self, s) for s in self._data.get("sections", [])]

    def getSectionAtAddress(self, addr):
        for section in self.getSectionList():
            if section.getStartingAddress() <= int(addr) < section.getEndingAddress():
                return section
        return None

    # ---- 字节读写 ----
    def readByte(self, addr):
        off = self._offset(addr)
        if off is None or off >= len(self._bytes):
            return None
        return self._bytes[off]

    readUInt8 = readByte

    def readBytes(self, addr, count):
        off = self._offset(addr)
        if off is None:
            return b""
        return bytes(self._bytes[off:off + int(count)])

    def _read_int(self, addr, size, signed):
        data = self.readBytes(addr, size)
        if len(data) != size:
            return None
        order = "big" if self._document.getEndianness() == "big" else "little"
        return int.from_bytes(data, order, signed=signed)

    def readUInt16(self, addr):
        return self._read_int(addr, 2, False)

    def readUInt32(self, addr):
        return self._read_int(addr, 4, False)

    def readUInt64(self, addr):
        return self._read_int(addr, 8, False)

    def readInt8(self, addr):
        return self._read_int(addr, 1, True)

    def readInt16(self, addr):
        return self._read_int(addr, 2, True)

    def readInt32(self, addr):
        return self._read_int(addr, 4, True)

    def readInt64(self, addr):
        return self._read_int(addr, 8, True)

    def readPointer(self, addr):
        return self.readUInt64(addr) if self._document.is64Bit() else self.readUInt32(addr)

    def readFloat(self, addr):
        data = self.readBytes(addr, 4)
        if len(data) != 4:
            return None
        fmt = ">f" if self._document.getEndianness() == "big" else "<f"
        return struct.unpack(fmt, data)[0]

    def readDouble(self, addr):
        data = self.readBytes(addr, 8)
        if len(data) != 8:
            return None
        fmt = ">d" if self._document.getEndianness() == "big" else "<d"
        return struct.unpack(fmt, data)[0]

    def readCString(self, addr, max_length=4096):
        off = self._offset(addr)
        if off is None:
            return None
        end = off
        limit = min(len(self._bytes), off + int(max_length))
        while end < limit and self._bytes[end] != 0:
            end += 1
        if end == off:
            return None
        return bytes(self._bytes[off:end]).decode("utf-8", "replace")

    readString = readCString

    def writeBytes(self, addr, data):
        if isinstance(data, (list, tuple)):
            data = bytes(data)
        off = self._offset(addr)
        if off is None:
            return False
        data = bytes(data)[:max(0, len(self._bytes) - off)]
        if not data:
            return False
        self._bytes[off:off + len(data)] = data
        _record("writeBytes", addr=int(addr), bytesHex=data.hex())
        return True

    def writeByte(self, addr, value):
        return self.writeBytes(addr, bytes([int(value) & 0xFF]))

    writeUInt8 = writeByte

    def _write_int(self, addr, value, size):
        order = "big" if self._document.getEndianness() == "big" else "little"
        masked = int(value) & ((1 << (size * 8)) - 1)
        return self.writeBytes(addr, masked.to_bytes(size, order))

    def writeUInt16(self, addr, value):
        return self._write_int(addr, value, 2)

    def writeUInt32(self, addr, value):
        return self._write_int(addr, value, 4)

    def writeUInt64(self, addr, value):
        return self._write_int(addr, value, 8)

    writeInt8 = writeByte

    def writeInt16(self, addr, value):
        return self._write_int(addr, value, 2)

    def writeInt32(self, addr, value):
        return self._write_int(addr, value, 4)

    def writeInt64(self, addr, value):
        return self._write_int(addr, value, 8)

    def writeCString(self, addr, text):
        return self.writeBytes(addr, str(text).encode("utf-8") + b"\x00")

    # ---- 类型标记 ----
    def getByteTypeAtAddress(self, addr):
        off = self._offset(addr)
        types = self._data.get("byteTypes", [])
        if off is None or off >= len(types):
            return BT_OUTSIDE
        return int(types[off])

    def _mark(self, addr, byte_type, length=1):
        off = self._offset(addr)
        if off is None:
            return False
        length = max(1, int(length))
        types = self._data.setdefault("byteTypes", [])
        applied = []
        for i in range(length):
            value = byte_type if i == 0 else BT_NEXT
            if off + i < len(types):
                types[off + i] = value
            applied.append(value)
        _record("setByteTypes", addr=int(addr), types=applied)
        return True

    def markAsUndefined(self, addr, length=1):
        return self._mark(addr, BT_UNDEFINED, length)

    def markAsCode(self, addr, length=1):
        return self._mark(addr, BT_CODE, length)

    def markAsProcedure(self, addr, length=1):
        return self._mark(addr, BT_PROCEDURE, length)

    def markAsAscii(self, addr, length=1):
        return self._mark(addr, BT_ASCII, length)

    def markAsUnicode(self, addr, length=1):
        return self._mark(addr, BT_UNICODE, length)

    def markAsInt8(self, addr):
        return self._mark(addr, BT_INT8, 1)

    def markAsInt16(self, addr):
        return self._mark(addr, BT_INT16, 2)

    def markAsInt32(self, addr):
        return self._mark(addr, BT_INT32, 4)

    def markAsInt64(self, addr):
        return self._mark(addr, BT_INT64, 8)

    def markAsDataArray(self, addr, element_type, element_size, count):
        self.setArrayAtAddress(addr, element_type, element_size, count)
        return self._mark(addr, int(element_type),
                          int(element_size) * int(count))

    def setTypeAtAddress(self, addr, type_name):
        self._data.setdefault("structsAt", {})[_addr_key(addr)] = str(type_name)
        _record("setType", addr=int(addr), typeName=str(type_name))
        return self._mark(addr, BT_STRUCTURE, 1)

    def getTypeAtAddress(self, addr):
        return self._data.get("structsAt", {}).get(_addr_key(addr))

    def makeAlignment(self, addr, length):
        return self._mark(addr, BT_ALIGN, length)

    def isThumbAtAddress(self, addr):
        off = self._offset(addr)
        flags = self._data.get("byteFlags", [])
        if off is None or off >= len(flags):
            return self._document.getArchitecture() == "armThumb"
        return bool(int(flags[off]) & 0x01)

    def setThumbModeAtAddress(self, addr):
        return self._set_thumb(addr, True)

    def setARMModeAtAddress(self, addr):
        return self._set_thumb(addr, False)

    def _set_thumb(self, addr, thumb):
        off = self._offset(addr)
        if off is None:
            return False
        flags = self._data.setdefault("byteFlags", [])
        if off < len(flags):
            flags[off] = (int(flags[off]) | 0x01) if thumb else (int(flags[off]) & ~0x01)
        _record("setThumb", addr=int(addr), value=bool(thumb))
        return True

    def disassembleWholeSegment(self):
        # 快照已含分析结果；返回指令列表（不重新反汇编）。
        instructions = self._data.get("instructions", {})
        return [Instruction(self, instructions[k])
                for k in sorted(instructions.keys(), key=lambda k: int(k))]

    # ---- Label / Comment / XRef ----
    def getLabelAtAddress(self, addr):
        return self._data.get("labels", {}).get(_addr_key(addr))

    def getDemangledLabelAtAddress(self, addr):
        return self._data.get("demangledLabels", {}).get(_addr_key(addr))

    def setLabelAtAddress(self, addr, name):
        if name:
            self._data.setdefault("labels", {})[_addr_key(addr)] = str(name)
        else:
            self._data.get("labels", {}).pop(_addr_key(addr), None)
        _record("rename", addr=int(addr), name=str(name) if name else None)
        return True

    def removeLabelAtAddress(self, addr):
        return self.setLabelAtAddress(addr, None)

    def getCommentAtAddress(self, addr):
        return self._data.get("prefixComments", {}).get(_addr_key(addr))

    def setCommentAtAddress(self, addr, text):
        if text:
            self._data.setdefault("prefixComments", {})[_addr_key(addr)] = str(text)
        else:
            self._data.get("prefixComments", {}).pop(_addr_key(addr), None)
        _record("comment", addr=int(addr),
                prefix=str(text) if text else None,
                inline=self.getInlineCommentAtAddress(addr))
        return True

    def getInlineCommentAtAddress(self, addr):
        return self._data.get("inlineComments", {}).get(_addr_key(addr))

    def setInlineCommentAtAddress(self, addr, text):
        if text:
            self._data.setdefault("inlineComments", {})[_addr_key(addr)] = str(text)
        else:
            self._data.get("inlineComments", {}).pop(_addr_key(addr), None)
        _record("comment", addr=int(addr),
                prefix=self.getCommentAtAddress(addr),
                inline=str(text) if text else None)
        return True

    def getXRefsToAddress(self, addr):
        xrefs = self._data.get("xrefsTo", {}).get(_addr_key(addr), [])
        return [_call_ref_from_xref(x) for x in xrefs]

    def getXRefsFromAddress(self, addr):
        xrefs = self._data.get("xrefsFrom", {}).get(_addr_key(addr), [])
        return [_call_ref_from_xref(x) for x in xrefs]

    def addXRef(self, from_addr, to_addr, kind="manual"):
        xref = {"from": int(from_addr), "to": int(to_addr),
                "kind": str(kind), "manual": True}
        self._data.setdefault("xrefsTo", {}).setdefault(
            _addr_key(to_addr), []).append(xref)
        _record("addXRef", **xref)
        return True

    def removeXRef(self, from_addr, to_addr, kind="manual"):
        _record("removeXRef", **{"from": int(from_addr), "to": int(to_addr),
                                  "kind": str(kind), "manual": True})
        return True

    # ---- Procedure / Array / String / Instruction ----
    def getProcedureAtAddress(self, addr):
        for proc in self._data.get("procedures", []):
            entry = int(proc.get("entry", 0))
            end = int(proc.get("end", 0))
            if int(addr) == entry or (entry <= int(addr) and (end == 0 or int(addr) < end)):
                return Procedure(self, proc)
        return None

    def getProcedureList(self):
        return [Procedure(self, p) for p in self._data.get("procedures", [])]

    def createProcedureAtAddress(self, addr, name=None):
        proc = {"entry": int(addr), "end": 0,
                "name": str(name) if name else "sub_%x" % int(addr),
                "blocks": [], "locals": [], "signature": None,
                "stackSize": 0, "tags": [], "registerOverrides": {},
                "localLabels": {}}
        self._data.setdefault("procedures", []).append(proc)
        _record("createProcedure", addr=int(addr), name=proc["name"])
        return Procedure(self, proc)

    def deleteProcedureAtAddress(self, addr):
        procs = self._data.get("procedures", [])
        self._data["procedures"] = [
            p for p in procs if int(p.get("entry", 0)) != int(addr)]
        _record("deleteProcedure", addr=int(addr))
        return True

    def getArrayAtAddress(self, addr):
        return self._data.get("arrays", {}).get(_addr_key(addr))

    def setArrayAtAddress(self, addr, element_type, element_size, count):
        meta = {"elementType": int(element_type),
                "elementSize": int(element_size), "count": int(count)}
        self._data.setdefault("arrays", {})[_addr_key(addr)] = meta
        _record("setArray", addr=int(addr), **meta)
        return True

    def getStringAtAddress(self, addr):
        return self.readCString(addr)

    def getStringList(self):
        result = []
        for addr in self._data.get("stringsIndex", []):
            text = self.readCString(int(addr))
            if text is not None:
                result.append((int(addr), text))
        return result

    def getInstructionAtAddress(self, addr):
        data = self._data.get("instructions", {}).get(_addr_key(addr))
        return Instruction(self, data) if data else None

    def __repr__(self):
        return "Segment(%r, %#x)" % (self.getName(), self.getStartingAddress())


class Document(object):
    def __init__(self, data):
        self._data = data
        self._segments = [Segment(self, s) for s in data.get("segments", [])]
        self._current_address = int(data.get("entryPoint", 0))
        self._selection = None

    # ---- 静态方法 ----
    @staticmethod
    def getCurrentDocument():
        return _ensure_loaded()

    @staticmethod
    def getAllDocuments():
        return [_ensure_loaded()]

    @staticmethod
    def newDocument(path=None):
        # 降级：子进程里不能新建文档，返回当前文档。
        print("[hoper] newDocument 降级：返回当前文档")
        return _ensure_loaded()

    @staticmethod
    def ask(message, default=""):
        # 降级：无 GUI，返回环境变量或默认值。
        print("[hoper] ask: %s" % message)
        return os.environ.get("HOPER_ASK_ANSWER", default)

    @staticmethod
    def askFile(message, default=""):
        print("[hoper] askFile: %s" % message)
        return os.environ.get("HOPER_ASK_FILE", default)

    @staticmethod
    def askDirectory(message, default=""):
        print("[hoper] askDirectory: %s" % message)
        return os.environ.get("HOPER_ASK_DIRECTORY", default)

    @staticmethod
    def message(text):
        print("[hoper] %s" % text)

    @staticmethod
    def log(text):
        print(str(text))

    # ---- 文档信息 ----
    def getName(self):
        return self._data.get("name", "")

    def getArchitecture(self):
        return self._data.get("arch", "unknown")

    def is64Bit(self):
        return self.getArchitecture() in ("x86_64", "aarch64", "powerPC")

    def getEndianness(self):
        return self._data.get("endianness", "little")

    def getEntryPoint(self):
        return int(self._data.get("entryPoint", 0))

    def getBaseAddress(self):
        return int(self._data.get("baseAddress", 0))

    def getExecutablePath(self):
        return self._data.get("executablePath")

    def getLoaderName(self):
        return self._data.get("loaderName", "")

    def getLibraries(self):
        return list(self._data.get("libraries", []))

    def getProblems(self):
        return list(self._data.get("problems", []))

    def getImports(self):
        return list(self._data.get("imports", []))

    def getExports(self):
        return list(self._data.get("exports", []))

    def getObjCClasses(self):
        return list(self._data.get("objcClasses", []))

    # ---- Segment ----
    def getSegmentCount(self):
        return len(self._segments)

    def getSegment(self, index):
        if 0 <= index < len(self._segments):
            return self._segments[index]
        return None

    def getSegmentList(self):
        return list(self._segments)

    def getSegmentAtAddress(self, addr):
        for segment in self._segments:
            if segment.containsAddress(addr):
                return segment
        return None

    def addSegment(self, name, start, length):
        # 降级：快照模型不支持新增段，仅记录并返回 None。
        print("[hoper] addSegment 降级：不支持")
        return None

    def removeSegment(self, segment):
        print("[hoper] removeSegment 降级：不支持")
        return False

    # ---- 光标与选区（本地状态） ----
    def getCurrentAddress(self):
        return self._current_address

    def setCurrentAddress(self, addr):
        self._current_address = int(addr)

    def getSelection(self):
        return self._selection

    def setSelection(self, start, end):
        self._selection = (int(start), int(end))

    # ---- Label / Comment / Tag / Bookmark / Color / OperandFormat ----
    def getLabelAtAddress(self, addr):
        segment = self.getSegmentAtAddress(addr)
        return segment.getLabelAtAddress(addr) if segment else None

    def setLabelAtAddress(self, addr, name):
        segment = self.getSegmentAtAddress(addr)
        return segment.setLabelAtAddress(addr, name) if segment else False

    def getAddressForLabel(self, name):
        for segment in self._segments:
            for key, value in segment._data.get("labels", {}).items():
                if value == name:
                    return int(key)
            for key, value in segment._data.get("demangledLabels", {}).items():
                if value == name:
                    return int(key)
        return BAD_ADDRESS

    def getAllLabels(self):
        result = []
        for segment in self._segments:
            for key, value in segment._data.get("labels", {}).items():
                result.append((int(key), value))
        return sorted(result)

    def getCommentAtAddress(self, addr):
        segment = self.getSegmentAtAddress(addr)
        return segment.getCommentAtAddress(addr) if segment else None

    def setCommentAtAddress(self, addr, text):
        segment = self.getSegmentAtAddress(addr)
        return segment.setCommentAtAddress(addr, text) if segment else False

    def getTagsAtAddress(self, addr):
        return [Tag(t) for t in self._data.get("tags", {}).get(_addr_key(addr), [])]

    def addTagAtAddress(self, addr, tag):
        name = tag.getName() if isinstance(tag, Tag) else str(tag)
        tags = self._data.setdefault("tags", {}).setdefault(_addr_key(addr), [])
        if name not in tags:
            tags.append(name)
        _record("addTag", addr=int(addr), tag=name)
        return True

    def removeTagAtAddress(self, addr, tag):
        name = tag.getName() if isinstance(tag, Tag) else str(tag)
        tags = self._data.get("tags", {}).get(_addr_key(addr), [])
        if name in tags:
            tags.remove(name)
        _record("removeTag", addr=int(addr), tag=name)
        return True

    def getBookmarkAtAddress(self, addr):
        return self._data.get("bookmarks", {}).get(_addr_key(addr))

    def setBookmarkAtAddress(self, addr, text):
        if text:
            self._data.setdefault("bookmarks", {})[_addr_key(addr)] = str(text)
        else:
            self._data.get("bookmarks", {}).pop(_addr_key(addr), None)
        _record("bookmark", addr=int(addr),
                text=str(text) if text else None)
        return True

    def getColorAtAddress(self, addr):
        value = self._data.get("colors", {}).get(_addr_key(addr))
        return None if value is None else int(value)

    def setColorAtAddress(self, addr, color):
        if color is None:
            self._data.get("colors", {}).pop(_addr_key(addr), None)
        else:
            self._data.setdefault("colors", {})[_addr_key(addr)] = int(color)
        _record("color", addr=int(addr),
                value=None if color is None else int(color))
        return True

    def setOperandFormatAtAddress(self, addr, index, kind):
        key = "%d:%d" % (int(addr), int(index))
        self._data.setdefault("operandFormats", {})[key] = {"kind": int(kind)}
        _record("operandFormat", addr=int(addr), index=int(index),
                kind=int(kind))
        return True

    def getOperandFormatAtAddress(self, addr, index):
        key = "%d:%d" % (int(addr), int(index))
        spec = self._data.get("operandFormats", {}).get(key)
        return None if spec is None else int(spec.get("kind", 0))

    # ---- 读写委托 ----
    def readByte(self, addr):
        segment = self.getSegmentAtAddress(addr)
        return segment.readByte(addr) if segment else None

    def readBytes(self, addr, count):
        segment = self.getSegmentAtAddress(addr)
        return segment.readBytes(addr, count) if segment else b""

    def readUInt16(self, addr):
        segment = self.getSegmentAtAddress(addr)
        return segment.readUInt16(addr) if segment else None

    def readUInt32(self, addr):
        segment = self.getSegmentAtAddress(addr)
        return segment.readUInt32(addr) if segment else None

    def readUInt64(self, addr):
        segment = self.getSegmentAtAddress(addr)
        return segment.readUInt64(addr) if segment else None

    def readCString(self, addr):
        segment = self.getSegmentAtAddress(addr)
        return segment.readCString(addr) if segment else None

    def writeBytes(self, addr, data):
        segment = self.getSegmentAtAddress(addr)
        return segment.writeBytes(addr, data) if segment else False

    def writeByte(self, addr, value):
        segment = self.getSegmentAtAddress(addr)
        return segment.writeByte(addr, value) if segment else False

    # ---- Procedure ----
    def getProcedureAtAddress(self, addr):
        segment = self.getSegmentAtAddress(addr)
        return segment.getProcedureAtAddress(addr) if segment else None

    def getAllProcedures(self):
        result = []
        for segment in self._segments:
            result.extend(segment.getProcedureList())
        return sorted(result, key=lambda p: p.getEntryPoint())

    # ---- 其他 ----
    def rebase(self, new_base):
        delta = int(new_base) - self.getBaseAddress()
        self._data["baseAddress"] = int(new_base)
        self._data["entryPoint"] = self.getEntryPoint() + delta
        _record("rebase", newBase=int(new_base))
        return True

    def generateObjectiveCHeader(self, class_filter=None):
        lines = ["// Generated by hoper", ""]
        for cls in self._data.get("objcClasses", []):
            name = cls.get("name", "")
            if class_filter and class_filter not in name:
                continue
            superclass = cls.get("superclassName") or "NSObject"
            protocols = cls.get("protocols", [])
            proto = " <%s>" % ", ".join(protocols) if protocols else ""
            lines.append("@interface %s : %s%s" % (name, superclass, proto))
            for prop in cls.get("properties", []):
                lines.append("@property %s;" % prop.get("name", ""))
            for method in cls.get("methods", []):
                sign = "+" if method.get("isClassMethod") else "-"
                lines.append("%s (void)%s;" % (sign, method.get("selector", "")))
            lines.append("@end")
            lines.append("")
        return "\n".join(lines)

    generateObjCHeader = generateObjectiveCHeader

    def assemble(self, addr, text):
        print("[hoper] assemble 降级：无汇编后端 (%#x: %s)" % (int(addr), text))
        return None

    def produceNewExecutable(self, path):
        print("[hoper] produceNewExecutable 降级：不支持 (%s)" % path)
        return False

    def save(self, path=None):
        # 修改经 mutations 回写；保存 .hop 由宿主负责。
        _flush_mutations()
        return True

    def close(self):
        _flush_mutations()
        return True

    def startBackgroundAnalysis(self):
        print("[hoper] 后台分析由宿主负责，脚本内降级为空操作")
        return True

    def waitForBackgroundAnalysis(self):
        return True

    def __repr__(self):
        return "Document(%r, %s)" % (self.getName(), self.getArchitecture())
"""#
    }

    public static func run(script: String, doc: Document, log: @escaping (String) -> Void) {
        let pythonPath = "/usr/bin/python3"
        guard FileManager.default.isExecutableFile(atPath: pythonPath) else {
            log("[hoper] 未找到 \(pythonPath)，无法运行 Python 脚本")
            return
        }
        let fm = FileManager.default
        let workDir = fm.temporaryDirectory
            .appendingPathComponent("hoper-python-\(UUID().uuidString)", isDirectory: true)
        do {
            try fm.createDirectory(at: workDir, withIntermediateDirectories: true)
        } catch {
            log("[hoper] 创建临时目录失败：\(error.localizedDescription)")
            return
        }
        defer { try? fm.removeItem(at: workDir) }

        let snapshotURL = workDir.appendingPathComponent("snapshot.json")
        let mutationsURL = workDir.appendingPathComponent("mutations.json")
        let apiURL = workDir.appendingPathComponent("hoper_api.py")
        let aliasURL = workDir.appendingPathComponent("hopper_api.py")
        let userURL = workDir.appendingPathComponent("user_script.py")
        let runnerURL = workDir.appendingPathComponent("runner.py")

        do {
            let snapshot = makeSnapshot(doc: doc)
            let snapshotData = try JSONSerialization.data(withJSONObject: snapshot, options: [])
            try snapshotData.write(to: snapshotURL)
            try apiSource.write(to: apiURL, atomically: true, encoding: .utf8)
            try apiSource.write(to: aliasURL, atomically: true, encoding: .utf8)
            try script.write(to: userURL, atomically: true, encoding: .utf8)
            // runner 预加载快照后以 __main__ 身份执行用户脚本，
            // 这样脚本里 from hoper_api import * / import hopper_api 都可用。
            let runner = """
            import os
            import runpy
            import sys
            sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
            import hoper_api
            hoper_api._load_snapshot(os.environ.get("HOPER_SNAPSHOT"))
            runpy.run_path(os.path.join(os.path.dirname(os.path.abspath(__file__)), "user_script.py"), run_name="__main__")
            """
            try runner.write(to: runnerURL, atomically: true, encoding: .utf8)
        } catch {
            log("[hoper] 准备脚本运行环境失败：\(error.localizedDescription)")
            return
        }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: pythonPath)
        process.arguments = ["-u", runnerURL.path]
        var env = ProcessInfo.processInfo.environment
        env["HOPER_SNAPSHOT"] = snapshotURL.path
        env["HOPER_MUTATIONS"] = mutationsURL.path
        env["PYTHONPATH"] = workDir.path
        env["PYTHONIOENCODING"] = "utf-8"
        process.environment = env
        process.currentDirectoryURL = workDir

        let outPipe = Pipe()
        let errPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError = errPipe
        process.standardInput = FileHandle.nullDevice

        let outReader = LineReader(handle: outPipe.fileHandleForReading, log: log)
        let errReader = LineReader(handle: errPipe.fileHandleForReading, log: log)
        outReader.start()
        errReader.start()

        do {
            try process.run()
        } catch {
            log("[hoper] 启动 python3 失败：\(error.localizedDescription)")
            outReader.stop()
            errReader.stop()
            return
        }
        process.waitUntilExit()
        // 给读线程一点时间排空管道尾部。
        outReader.finish()
        errReader.finish()
        if process.terminationStatus != 0 {
            log("[hoper] Python 脚本以退出码 \(process.terminationStatus) 结束")
        }

        guard let mutationsData = try? Data(contentsOf: mutationsURL),
              let mutations = (try? JSONSerialization.jsonObject(with: mutationsData)) as? [[String: Any]] else {
            return
        }
        applyMutations(mutations, to: doc, log: log)
    }

    // MARK: - 快照导出

    private static func num(_ v: UInt64) -> NSNumber { NSNumber(value: v) }
    private static func num32(_ v: UInt32) -> NSNumber { NSNumber(value: v) }

    private static func textDict(_ dict: [Address: String]) -> [String: String] {
        var out: [String: String] = [:]
        for (k, v) in dict { out[String(k)] = v }
        return out
    }

    private static func xrefDict(_ dict: [Address: [XRef]]) -> [String: [[String: Any]]] {
        var out: [String: [[String: Any]]] = [:]
        for (k, v) in dict {
            out[String(k)] = v.map { xrefObject($0) }
        }
        return out
    }

    private static func xrefObject(_ x: XRef) -> [String: Any] {
        ["from": num(x.from), "to": num(x.to), "kind": x.kind, "manual": x.manual]
    }

    private static func makeSnapshot(doc: Document) -> [String: Any] {
        var segments: [[String: Any]] = []
        for seg in doc.segments {
            var instructions: [String: [String: Any]] = [:]
            for (addr, ins) in seg.instructions {
                var obj: [String: Any] = [
                    "address": num(ins.address),
                    "length": ins.length,
                    "mnemonic": ins.mnemonic,
                    "operandsText": ins.operandsText,
                    "branchKind": ins.branchKind.rawValue,
                    "memRefs": ins.memRefs.map { num($0) },
                ]
                if let target = ins.branchTarget { obj["branchTarget"] = num(target) }
                instructions[String(addr)] = obj
            }
            var arrays: [String: [String: Any]] = [:]
            for (addr, meta) in seg.arrays {
                arrays[String(addr)] = [
                    "elementType": Int(meta.elementType.rawValue),
                    "elementSize": meta.elementSize,
                    "count": meta.count,
                ]
            }
            let procedures: [[String: Any]] = seg.procedures.values
                .sorted { $0.entry < $1.entry }
                .map { p in
                    var obj: [String: Any] = [
                        "entry": num(p.entry),
                        "end": num(p.end),
                        "name": p.name,
                        "blocks": p.blocks.map { b -> [String: Any] in
                            ["start": num(b.start), "end": num(b.end),
                             "successors": b.successors.map { num($0) },
                             "predecessors": b.predecessors.map { num($0) }]
                        },
                        "locals": p.locals.map { v -> [String: Any] in
                            ["name": v.name, "displacement": v.displacement, "typeName": v.typeName]
                        },
                        "stackSize": p.stackSize,
                        "tags": p.tags,
                        "registerOverrides": p.registerOverrides,
                        "localLabels": textDict(p.localLabels),
                    ]
                    if let sig = p.signature { obj["signature"] = sig }
                    return obj
                }
            segments.append([
                "id": seg.id,
                "name": seg.name,
                "start": num(seg.start),
                "length": num(seg.length),
                "fileOffset": num(seg.fileOffset),
                "permissions": seg.permissions,
                "bytesB64": Data(seg.bytes).base64EncodedString(),
                "byteTypes": seg.byteTypes.map { Int($0.rawValue) },
                "byteFlags": seg.byteFlags.map { Int($0) },
                "sections": seg.sections.map { s -> [String: Any] in
                    ["name": s.name, "segmentName": s.segmentName, "start": num(s.start),
                     "length": num(s.length), "fileOffset": num(s.fileOffset), "flags": num(s.flags)]
                },
                "labels": textDict(seg.labels),
                "demangledLabels": textDict(seg.demangledLabels),
                "prefixComments": textDict(seg.prefixComments),
                "inlineComments": textDict(seg.inlineComments),
                "xrefsTo": xrefDict(seg.xrefsTo),
                "xrefsFrom": xrefDict(seg.xrefsFrom),
                "procedures": procedures,
                "arrays": arrays,
                "structsAt": textDict(seg.structsAt),
                "stringsIndex": seg.stringsIndex.map { num($0) },
                "instructions": instructions,
            ])
        }

        // 预计算伪代码：过程太多时跳过，Python 侧降级为指令列表文本。
        var decompiled: [String: String] = [:]
        let allProcedures = doc.allProcedures
        if allProcedures.count <= 500 {
            for proc in allProcedures {
                let lines = Decompiler.decompile(doc: doc, procedure: proc, options: DecompilerOptions())
                decompiled[String(proc.entry)] = lines
                    .map { String(repeating: "    ", count: max(0, $0.indent)) + $0.text }
                    .joined(separator: "\n")
            }
        }

        var tags: [String: [String]] = [:]
        for (k, v) in doc.tagsByAddress { tags[String(k)] = v }
        var colors: [String: NSNumber] = [:]
        for (k, v) in doc.colors { colors[String(k)] = num32(v) }
        var operandFormats: [String: [String: Any]] = [:]
        for (k, v) in doc.operandFormats {
            var obj: [String: Any] = ["kind": Int(v.kind.rawValue)]
            if let rel = v.relativeTo { obj["relativeTo"] = num(rel) }
            if let tn = v.typeName { obj["typeName"] = tn }
            operandFormats[k] = obj
        }

        var snapshot: [String: Any] = [
            "version": 1,
            "name": doc.name,
            "arch": doc.arch.rawValue,
            "endianness": doc.endianness.rawValue,
            "entryPoint": num(doc.entryPoint),
            "baseAddress": num(doc.baseAddress),
            "loaderName": doc.loaderName,
            "segments": segments,
            "tags": tags,
            "bookmarks": textDict(doc.bookmarks),
            "colors": colors,
            "operandFormats": operandFormats,
            "typeLibrary": doc.typeLibrary.values.sorted { $0.name < $1.name }.map { t -> [String: Any] in
                ["name": t.name, "kind": t.kind, "underlying": t.underlying, "size": t.size,
                 "fields": t.fields.map { f -> [String: Any] in
                     ["name": f.name, "typeName": f.typeName, "offset": f.offset, "size": f.size]
                 },
                 "enumCases": t.enumCases.map { c -> [String: Any] in
                     ["name": c.name, "value": NSNumber(value: c.value)]
                 }]
            },
            "objcClasses": doc.objcClasses.map { c -> [String: Any] in
                ["name": c.name, "superclassName": c.superclassName, "protocols": c.protocols,
                 "address": num(c.address),
                 "ivars": c.ivars.map { v -> [String: Any] in
                     ["name": v.name, "type": v.type, "offset": v.offset]
                 },
                 "properties": c.properties.map { p -> [String: Any] in
                     ["name": p.name, "attributes": p.attributes]
                 },
                 "methods": c.methods.map { m -> [String: Any] in
                     ["className": m.className, "selector": m.selector, "imp": num(m.imp),
                      "isClassMethod": m.isClassMethod, "typeEncoding": m.typeEncoding]
                 }]
            },
            "imports": doc.imports.map { symbolObject($0) },
            "exports": doc.exports.map { symbolObject($0) },
            "libraries": doc.libraries,
            "problems": doc.problems,
            "swiftTypeNames": doc.swiftTypeNames,
            "decompiled": decompiled,
        ]
        if let path = doc.executablePath { snapshot["executablePath"] = path }
        return snapshot
    }

    private static func symbolObject(_ s: SymbolInfo) -> [String: Any] {
        var obj: [String: Any] = ["name": s.name, "address": num(s.address), "kind": s.kind]
        if let d = s.demangled { obj["demangled"] = d }
        if let lib = s.library { obj["library"] = lib }
        return obj
    }

    // MARK: - mutations 应用

    private static func addrValue(_ v: Any?) -> Address? {
        if let n = v as? NSNumber { return n.uint64Value }
        if let s = v as? String { return UInt64(s) }
        return nil
    }

    private static func applyMutations(_ mutations: [[String: Any]], to doc: Document,
                                       log: @escaping (String) -> Void) {
        var applied = 0
        for mutation in mutations {
            guard let op = mutation["op"] as? String else { continue }
            let addr = addrValue(mutation["addr"])
            switch op {
            case "rename":
                if let addr {
                    doc.setLabel(at: addr, name: mutation["name"] as? String, recordUndo: false)
                    applied += 1
                }
            case "comment":
                if let addr {
                    doc.setComment(at: addr,
                                   prefix: mutation["prefix"] as? String,
                                   inline: mutation["inline"] as? String,
                                   recordUndo: false)
                    applied += 1
                }
            case "writeBytes":
                if let addr, let hex = mutation["bytesHex"] as? String {
                    doc.writeBytes(at: addr, hexBytes(hex), recordUndo: false)
                    applied += 1
                }
            case "setByteTypes":
                if let addr, let rawTypes = mutation["types"] as? [Any] {
                    let types = rawTypes.compactMap { ($0 as? NSNumber)?.uint8Value }
                        .map { ByteType(rawValue: $0) ?? .undefined }
                    doc.setByteTypes(at: addr, types: types, recordUndo: false)
                    applied += 1
                }
            case "setThumb":
                if let addr {
                    doc.setThumb(at: addr, (mutation["value"] as? Bool) ?? false)
                    applied += 1
                }
            case "setType":
                if let addr, let seg = doc.segment(containing: addr) {
                    seg.structsAt[addr] = mutation["typeName"] as? String
                    applied += 1
                }
            case "setArray":
                if let addr, let seg = doc.segment(containing: addr) {
                    let elementType = (mutation["elementType"] as? NSNumber)?.uint8Value ?? 0
                    seg.arrays[addr] = ArrayMeta(
                        elementType: ByteType(rawValue: elementType) ?? .undefined,
                        elementSize: (mutation["elementSize"] as? NSNumber)?.intValue ?? 1,
                        count: (mutation["count"] as? NSNumber)?.intValue ?? 0)
                    applied += 1
                }
            case "addTag":
                if let addr, let tag = mutation["tag"] as? String {
                    if !(doc.tagsByAddress[addr]?.contains(tag) ?? false) {
                        doc.tagsByAddress[addr, default: []].append(tag)
                    }
                    if let seg = doc.segment(containing: addr), var proc = seg.procedures[addr],
                       !proc.tags.contains(tag) {
                        proc.tags.append(tag)
                        seg.procedures[addr] = proc
                    }
                    applied += 1
                }
            case "removeTag":
                if let addr, let tag = mutation["tag"] as? String {
                    doc.tagsByAddress[addr]?.removeAll { $0 == tag }
                    if doc.tagsByAddress[addr]?.isEmpty == true { doc.tagsByAddress[addr] = nil }
                    if let seg = doc.segment(containing: addr), var proc = seg.procedures[addr] {
                        proc.tags.removeAll { $0 == tag }
                        seg.procedures[addr] = proc
                    }
                    applied += 1
                }
            case "bookmark":
                if let addr {
                    doc.bookmarks[addr] = mutation["text"] as? String
                    applied += 1
                }
            case "color":
                if let addr {
                    doc.colors[addr] = (mutation["value"] as? NSNumber)?.uint32Value
                    applied += 1
                }
            case "operandFormat":
                if let addr {
                    let index = (mutation["index"] as? NSNumber)?.intValue ?? 0
                    let kindRaw = (mutation["kind"] as? NSNumber)?.uint8Value ?? 0
                    doc.operandFormats["\(addr):\(index)"] =
                        OperandFormatSpec(kind: OperandFormatKind(rawValue: kindRaw) ?? .default)
                    applied += 1
                }
            case "addXRef":
                if let from = addrValue(mutation["from"]), let to = addrValue(mutation["to"]) {
                    doc.addXRef(XRef(from: from, to: to,
                                     kind: mutation["kind"] as? String ?? "manual",
                                     manual: true))
                    applied += 1
                }
            case "removeXRef":
                if let from = addrValue(mutation["from"]), let to = addrValue(mutation["to"]) {
                    doc.removeXRef(XRef(from: from, to: to,
                                        kind: mutation["kind"] as? String ?? "manual",
                                        manual: true))
                    applied += 1
                }
            case "createProcedure":
                if let addr, let seg = doc.segment(containing: addr), seg.procedures[addr] == nil {
                    seg.procedures[addr] = Procedure(
                        entry: addr, name: mutation["name"] as? String ?? "sub_\(String(addr, radix: 16))")
                    applied += 1
                }
            case "deleteProcedure":
                if let addr, let seg = doc.segment(containing: addr) {
                    seg.procedures[addr] = nil
                    applied += 1
                }
            case "setSignature":
                if let entry = addrValue(mutation["proc"]),
                   let seg = doc.segment(containing: entry), var proc = seg.procedures[entry] {
                    proc.signature = mutation["signature"] as? String
                    seg.procedures[entry] = proc
                    applied += 1
                }
            case "setLocalLabel":
                if let entry = addrValue(mutation["proc"]), let addr,
                   let seg = doc.segment(containing: entry), var proc = seg.procedures[entry] {
                    proc.localLabels[addr] = mutation["name"] as? String
                    seg.procedures[entry] = proc
                    applied += 1
                }
            case "removeLocalLabel":
                if let entry = addrValue(mutation["proc"]), let addr,
                   let seg = doc.segment(containing: entry), var proc = seg.procedures[entry] {
                    proc.localLabels[addr] = nil
                    seg.procedures[entry] = proc
                    applied += 1
                }
            case "renameRegister":
                if let entry = addrValue(mutation["proc"]),
                   let register = mutation["register"] as? String,
                   let seg = doc.segment(containing: entry), var proc = seg.procedures[entry] {
                    proc.registerOverrides[register] = mutation["name"] as? String
                    seg.procedures[entry] = proc
                    applied += 1
                }
            case "clearRegisterNameOverride":
                if let entry = addrValue(mutation["proc"]),
                   let register = mutation["register"] as? String,
                   let seg = doc.segment(containing: entry), var proc = seg.procedures[entry] {
                    proc.registerOverrides[register] = nil
                    seg.procedures[entry] = proc
                    applied += 1
                }
            case "rebase":
                if let newBase = addrValue(mutation["newBase"]) {
                    doc.rebase(to: newBase)
                    applied += 1
                }
            default:
                log("[hoper] 忽略未知 mutation：\(op)")
            }
        }
        if applied > 0 {
            doc.dirty = true
            log("[hoper] 已应用 \(applied) 条脚本修改")
        }
    }

    private static func hexBytes(_ hex: String) -> [UInt8] {
        var bytes: [UInt8] = []
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2, limitedBy: hex.endIndex) ?? hex.endIndex
            if let byte = UInt8(hex[index..<next], radix: 16) {
                bytes.append(byte)
            }
            index = next
        }
        return bytes
    }

    // MARK: - 逐行读取子进程输出

    private final class LineReader {
        private let handle: FileHandle
        private let log: (String) -> Void
        private var buffer = Data()
        private let lock = NSLock()
        private var finished = false

        init(handle: FileHandle, log: @escaping (String) -> Void) {
            self.handle = handle
            self.log = log
        }

        func start() {
            handle.readabilityHandler = { [weak self] fh in
                let data = fh.availableData
                guard let self else { return }
                if data.isEmpty {
                    self.flushRemaining()
                    fh.readabilityHandler = nil
                    return
                }
                self.lock.lock()
                self.buffer.append(data)
                var lines: [String] = []
                while let newline = self.buffer.firstIndex(of: 0x0A) {
                    let lineData = self.buffer.subdata(in: self.buffer.startIndex..<newline)
                    self.buffer.removeSubrange(self.buffer.startIndex...newline)
                    if let line = String(data: lineData, encoding: .utf8) {
                        lines.append(line)
                    }
                }
                self.lock.unlock()
                for line in lines { self.log(line) }
            }
        }

        func stop() {
            handle.readabilityHandler = nil
        }

        func finish() {
            // 等 EOF 触发 flush；最多等约 1 秒，避免挂死。
            for _ in 0..<50 {
                lock.lock()
                let done = finished
                lock.unlock()
                if done { return }
                Thread.sleep(forTimeInterval: 0.02)
            }
            flushRemaining()
            stop()
        }

        private func flushRemaining() {
            lock.lock()
            if finished {
                lock.unlock()
                return
            }
            finished = true
            let rest = buffer
            buffer = Data()
            lock.unlock()
            if !rest.isEmpty, let line = String(data: rest, encoding: .utf8), !line.isEmpty {
                log(line)
            }
        }
    }
}

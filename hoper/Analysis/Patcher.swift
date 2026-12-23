import Foundation

// 补丁差异与重建可执行文件（规格第 9 节）。
// produceExecutable 以原始文件为底稿，仅把与 originalBytes 不同的字节按
// sliceOffset + segment.fileOffset 回写（FAT 只动目标切片区间），保留未映射区域；
// removeSignature 时移除 Mach-O LC_CODE_SIGNATURE 并截断/清零签名 blob。
// 非 Mach-O 文件 removeSignature 无操作（原样返回补丁后的数据）。

public enum Patcher {
    public static func patchDiff(doc: Document) -> [(address: Address, old: UInt8, new: UInt8)] {
        var out: [(address: Address, old: UInt8, new: UInt8)] = []
        for seg in doc.segments {
            let n = min(seg.bytes.count, seg.originalBytes.count)
            for i in 0..<n where seg.bytes[i] != seg.originalBytes[i] {
                out.append((seg.start &+ Address(i), seg.originalBytes[i], seg.bytes[i]))
            }
        }
        return out.sorted { $0.address < $1.address }
    }

    public static func produceExecutable(doc: Document, removeSignature: Bool) throws -> Data {
        var data: [UInt8]
        if !doc.originalFileData.isEmpty {
            data = [UInt8](doc.originalFileData)
        } else {
            // 无原始文件底稿：按 segment fileOffset 拼装（空洞填 0）
            var size = 0
            for seg in doc.segments where !isPageZero(seg) {
                guard seg.fileOffset <= UInt64(Int.max) else { continue }
                let (end, overflow) = Int(seg.fileOffset).addingReportingOverflow(seg.bytes.count)
                guard !overflow, end <= Int(HLDUtil.maxSegmentBytes) * 4 else { continue }
                size = max(size, end)
            }
            guard size > 0 else { throw HoperError.message("没有可写出的内容：原始文件为空且无 segment 数据") }
            data = [UInt8](repeating: 0, count: size)
            for seg in doc.segments where !isPageZero(seg) {
                guard seg.fileOffset < UInt64(data.count) else { continue }
                let off = Int(seg.fileOffset)
                for i in 0..<seg.bytes.count where off + i < data.count {
                    data[off + i] = seg.bytes[i]
                }
            }
        }

        // 回写补丁字节（只写差异处，避免 __PAGEZERO / BSS 填充覆盖文件头）
        guard doc.sliceOffsetInFile <= UInt64(data.count) else {
            throw HoperError.message("切片偏移越界，拒绝写出损坏文件")
        }
        let sliceBase = Int(doc.sliceOffsetInFile)
        let sliceEnd: Int
        if doc.sliceLengthInFile > 0 {
            let (end, ov) = sliceBase.addingReportingOverflow(Int(clamping: doc.sliceLengthInFile))
            sliceEnd = ov ? data.count : min(data.count, end)
        } else {
            sliceEnd = data.count
        }
        for seg in doc.segments where !isPageZero(seg) {
            guard seg.fileOffset <= UInt64(data.count) else { continue }
            let (fileBase, ov) = sliceBase.addingReportingOverflow(Int(seg.fileOffset))
            guard !ov, fileBase >= sliceBase, fileBase < sliceEnd else { continue }
            let n = min(seg.bytes.count, seg.originalBytes.count)
            for i in 0..<n where seg.bytes[i] != seg.originalBytes[i] {
                let (pos, posOv) = fileBase.addingReportingOverflow(i)
                if !posOv, pos >= sliceBase, pos < sliceEnd, pos < data.count {
                    data[pos] = seg.bytes[i]
                }
            }
        }

        if removeSignature {
            data = stripCodeSignature(data: data, sliceBase: sliceBase, sliceEnd: sliceEnd,
                                      knownRange: doc.codeSignatureFileRange)
        }
        return Data(data)
    }

    private static func isPageZero(_ seg: Segment) -> Bool {
        seg.name.contains("PAGEZERO") || (seg.fileOffset == 0 && seg.permissions == "---")
    }

    // MARK: - Mach-O 签名移除

    private static func stripCodeSignature(data: [UInt8], sliceBase: Int, sliceEnd: Int,
                                           knownRange: (offset: UInt64, length: UInt64)?) -> [UInt8] {
        var data = data
        guard sliceBase + 28 <= data.count else { return data }
        let magic = Array(data[sliceBase..<(sliceBase + 4)])
        // MH_MAGIC 0xfeedface / MH_MAGIC_64 0xfeedfacf，及字节交换版 CIGAM
        let is64: Bool
        let bigEndian: Bool
        switch magic {
        case [0xCF, 0xFA, 0xED, 0xFE]: is64 = true; bigEndian = false   // MH_MAGIC_64 (LE)
        case [0xCE, 0xFA, 0xED, 0xFE]: is64 = false; bigEndian = false  // MH_MAGIC (LE)
        case [0xFE, 0xED, 0xFA, 0xCF]: is64 = true; bigEndian = true    // MH_CIGAM_64
        case [0xFE, 0xED, 0xFA, 0xCE]: is64 = false; bigEndian = true   // MH_CIGAM
        default: return data // 非 Mach-O：原样返回
        }
        func read32(_ off: Int) -> UInt32? {
            guard off >= 0, off + 4 <= data.count else { return nil }
            let b = Array(data[off..<(off + 4)])
            if bigEndian {
                return (UInt32(b[0]) << 24) | (UInt32(b[1]) << 16) | (UInt32(b[2]) << 8) | UInt32(b[3])
            }
            return UInt32(b[0]) | (UInt32(b[1]) << 8) | (UInt32(b[2]) << 16) | (UInt32(b[3]) << 24)
        }
        func write32(_ off: Int, _ v: UInt32) {
            guard off >= 0, off + 4 <= data.count else { return }
            if bigEndian {
                data[off] = UInt8((v >> 24) & 0xFF); data[off + 1] = UInt8((v >> 16) & 0xFF)
                data[off + 2] = UInt8((v >> 8) & 0xFF); data[off + 3] = UInt8(v & 0xFF)
            } else {
                data[off] = UInt8(v & 0xFF); data[off + 1] = UInt8((v >> 8) & 0xFF)
                data[off + 2] = UInt8((v >> 16) & 0xFF); data[off + 3] = UInt8((v >> 24) & 0xFF)
            }
        }
        func read64(_ off: Int) -> UInt64? {
            guard let lo = read32(off), let hi = read32(off + 4) else { return nil }
            return bigEndian ? (UInt64(lo) << 32) | UInt64(hi) : UInt64(lo) | (UInt64(hi) << 32)
        }
        func write64(_ off: Int, _ v: UInt64) {
            if bigEndian {
                write32(off, UInt32(v >> 32)); write32(off + 4, UInt32(v & 0xFFFF_FFFF))
            } else {
                write32(off, UInt32(v & 0xFFFF_FFFF)); write32(off + 4, UInt32(v >> 32))
            }
        }

        let headerSize = is64 ? 32 : 28
        guard let ncmds0 = read32(sliceBase + 16), let sizeofcmds0 = read32(sliceBase + 20) else { return data }
        var ncmds = Int(ncmds0)
        var sizeofcmds = Int(sizeofcmds0)
        guard ncmds >= 0, ncmds < 10000, sizeofcmds >= 0,
              sliceBase + headerSize + sizeofcmds <= data.count else { return data }

        let LC_CODE_SIGNATURE: UInt32 = 0x1D
        let LC_SEGMENT: UInt32 = 0x1
        let LC_SEGMENT_64: UInt32 = 0x19

        var sigDataOff: Int? = nil
        var sigDataSize: Int = 0
        var cmdOff = sliceBase + headerSize
        var i = 0
        while i < ncmds {
            guard let cmd = read32(cmdOff), let cmdsize32 = read32(cmdOff + 4) else { break }
            let cmdsize = Int(cmdsize32)
            guard cmdsize >= 8, cmdOff + cmdsize <= sliceBase + headerSize + sizeofcmds else { break }
            if cmd == LC_CODE_SIGNATURE, cmdsize >= 16,
               let dataoff = read32(cmdOff + 8), let datasize = read32(cmdOff + 12) {
                sigDataOff = Int(dataoff)
                sigDataSize = Int(datasize)
                // 后续 load commands 前移覆盖本条，尾部清零
                let cmdsEnd = sliceBase + headerSize + sizeofcmds
                let tailStart = cmdOff + cmdsize
                if tailStart < cmdsEnd {
                    let tail = Array(data[tailStart..<cmdsEnd])
                    data.replaceSubrange(cmdOff..<(cmdOff + tail.count), with: tail)
                }
                for p in (cmdsEnd - cmdsize)..<cmdsEnd where p >= 0 && p < data.count { data[p] = 0 }
                ncmds -= 1
                sizeofcmds -= cmdsize
                write32(sliceBase + 16, UInt32(ncmds))
                write32(sliceBase + 20, UInt32(sizeofcmds))
                break // 一般只有一个 LC_CODE_SIGNATURE
            }
            cmdOff += cmdsize
            i += 1
        }

        // 已知签名区间兜底（loader 记录的、相对文件或相对切片均尝试）
        if sigDataOff == nil, let kr = knownRange {
            let rel = Int(clamping: kr.offset) - sliceBase
            sigDataOff = rel >= 0 ? rel : Int(clamping: kr.offset)
            sigDataSize = Int(clamping: kr.length)
        }
        guard let dataOff = sigDataOff, dataOff > 0 else { return data }

        // 调整 __LINKEDIT 的 filesize/vmsize，使其不再覆盖签名区
        cmdOff = sliceBase + headerSize
        i = 0
        while i < ncmds {
            guard let cmd = read32(cmdOff), let cmdsize32 = read32(cmdOff + 4) else { break }
            let cmdsize = Int(cmdsize32)
            guard cmdsize >= 8 else { break }
            if cmd == LC_SEGMENT_64, cmdsize >= 72 {
                let nameBytes = Array(data[(cmdOff + 8)..<min(data.count, cmdOff + 24)])
                let name = String(bytes: nameBytes.prefix(while: { $0 != 0 }), encoding: .ascii) ?? ""
                if name == "__LINKEDIT",
                   let fileoff = read64(cmdOff + 40), let filesize = read64(cmdOff + 48) {
                    let (endOff, ov) = fileoff.addingReportingOverflow(filesize)
                    if !ov, fileoff <= UInt64(dataOff), endOff > UInt64(dataOff) {
                        let newSize = UInt64(dataOff) - fileoff
                        write64(cmdOff + 48, newSize)              // filesize
                        if let vmsize = read64(cmdOff + 32), vmsize > newSize {
                            let page: UInt64 = 0x4000
                            let (padded, pOv) = newSize.addingReportingOverflow(page - 1)
                            if !pOv { write64(cmdOff + 32, (padded / page) * page) }
                        }
                    }
                }
            } else if cmd == LC_SEGMENT, cmdsize >= 56 {
                let nameBytes = Array(data[(cmdOff + 8)..<min(data.count, cmdOff + 24)])
                let name = String(bytes: nameBytes.prefix(while: { $0 != 0 }), encoding: .ascii) ?? ""
                if name == "__LINKEDIT",
                   let fileoff = read32(cmdOff + 32), let filesize = read32(cmdOff + 36),
                   UInt64(fileoff) <= UInt64(dataOff),
                   UInt64(fileoff) + UInt64(filesize) > UInt64(dataOff) {
                    let newSize = UInt32(clamping: dataOff - Int(fileoff))
                    write32(cmdOff + 36, newSize)
                    if let vmsize = read32(cmdOff + 28), vmsize > newSize {
                        let page: UInt64 = 0x1000
                        let aligned = ((UInt64(newSize) + page - 1) / page) * page
                        write32(cmdOff + 28, UInt32(clamping: aligned))
                    }
                }
            }
            cmdOff += cmdsize
            i += 1
        }

        // 截断签名 blob：签名位于切片尾部且切片位于文件尾部时直接截断；
        // FAT 中间切片不能截断全文件，改为清零 blob 区间。
        let absSigStart = sliceBase + dataOff
        let absSigEnd = absSigStart + max(0, sigDataSize)
        if absSigStart > sliceBase, absSigStart <= sliceEnd {
            if sliceEnd >= data.count {
                data.removeSubrange(absSigStart..<data.count)
            } else {
                for p in absSigStart..<min(absSigEnd, sliceEnd) where p < data.count { data[p] = 0 }
            }
        }
        return data
    }
}

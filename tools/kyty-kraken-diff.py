#!/usr/bin/env python3
r"""Differential decoder testing harness for one Kraken block of a PS5 package.

This tool is deliberately *not* a decoder.  It performs three things:

  1. Walks FIH, CNT, the outer PFS and naps_pkg_layout.dat with plain Python
     (an independent port of the NAPS block-walk algorithm -- no project code,
     and no GPL-licensed module, is imported) to enumerate Kraken blocks.
  2. Extracts the compressed payload of exactly one block (--index) from
     pfs_image.dat and writes ``payload.bin`` plus ``descriptor.json`` into a
     directory under /tmp.  The package is only ever opened read-only.
  3. Optionally hashes a candidate decoder output file (--out) and compares it
     against a reference SHA-256 (--expected-sha256).

Verification semantics are strict: without --expected-sha256 the result is
always reported as PENDING (exit 0).  The tool never reports success when no
reference digest was supplied.  With a reference, a matching digest yields
MATCH (exit 0) and a differing digest yields MISMATCH (exit 1).

Usage:
    tools/kyty-kraken-diff.py --pkg PACKAGE.pkg --index 0
    tools/kyty-kraken-diff.py --pkg PACKAGE.pkg --index 0 \
        --out /tmp/candidate.bin \
        --expected-sha256 0123...abcd

The verified decoded output of TABS KRAKEN[0] (--index 0, payload sha256
f9c3048376d35d24ff14daee72943b54e2df839f800dfc8b589df84d0784211f) is
1258f566e799b42467de22e334e22497e823c824ef0451e56907777af1970f49. Supply it
explicitly with --expected-sha256 to check a candidate decoder; omitting it
always leaves the run PENDING.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

# --- On-disk format constants ------------------------------------------------

MAX_READ = 256 * 1024 * 1024
FIH_MAGIC = b"\x7fFIH"
CNT_MAGIC = b"\x7fCNT"
PFS_MAGIC = 20130315  # 0x01332A0B
MOUNT_KIND = 0x40
UBLOCK_SIZE = 0x40000
OUTER_BLOCK_SIZE = 0x10000
TMP_ROOT = "/tmp"

SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

# Verified offline reference (not auto-applied): SHA-256 of the decoded output
# of TABS KRAKEN[0]. It is only used to annotate a --expected-sha256 that matches
# this known value; verification still requires an explicit --out candidate.
KNOWN_TARGET_OUTPUT_SHA256 = (
    "1258f566e799b42467de22e334e22497e823c824ef0451e56907777af1970f49"
)


class FormatError(Exception):
    """Raised when the package structure is malformed or unsupported."""


# --- Low-level helpers -------------------------------------------------------


class PkgReader:
    """Positional, read-only package reader with a hard cumulative read budget."""

    def __init__(self, path: str) -> None:
        self._f = open(path, "rb")
        self.length = os.fstat(self._f.fileno()).st_size
        self.total_read = 0

    def close(self) -> None:
        self._f.close()

    def read_at(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0 or size > MAX_READ - self.total_read:
            raise FormatError("read budget exceeded")
        if offset > self.length or size > self.length - offset:
            raise FormatError(
                f"read at {offset:#x} + {size} is past the end of the package"
            )
        self._f.seek(offset)
        data = self._f.read(size)
        if len(data) != size:
            raise FormatError(f"short read at {offset:#x}")
        self.total_read += size
        return data


def align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def u16le(data: bytes, at: int) -> int:
    return int.from_bytes(data[at : at + 2], "little")


def u32le(data: bytes, at: int) -> int:
    return int.from_bytes(data[at : at + 4], "little")


def u64le(data: bytes, at: int) -> int:
    return int.from_bytes(data[at : at + 8], "little")


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


# --- FIH / CNT ---------------------------------------------------------------


def read_fih(reader: PkgReader) -> Dict[str, int]:
    header = reader.read_at(0, 0x100)
    if header[:4] != FIH_MAGIC:
        raise FormatError("not a PS5 package (bad FIH magic)")
    if header[5] != 0:
        raise FormatError("retail packages are not supported")
    fih = {
        "version": u16le(header, 6),
        "pfsOffset": u64le(header, 0x10),
        "pfsSize": u64le(header, 0x18),
        "superblockOffset": u64le(header, 0x20),
        "cntOffset": u64le(header, 0x58),
    }
    if (
        fih["pfsOffset"] <= 0
        or fih["pfsOffset"] > reader.length
        or fih["pfsSize"] > reader.length - fih["pfsOffset"]
    ):
        raise FormatError("PFS segment does not fit inside the package")
    if not (0 < fih["cntOffset"] < reader.length):
        raise FormatError("CNT offset lies outside the package")
    return fih


def read_content_id(reader: PkgReader, cnt_offset: int) -> str:
    header = reader.read_at(cnt_offset, 0x80)
    if header[:4] != CNT_MAGIC:
        raise FormatError("no CNT container at the FIH offset")
    return header[0x40:0x64].split(b"\x00", 1)[0].decode("utf-8", "replace")


# --- Outer PFS ---------------------------------------------------------------


def inode_layout(mode: int) -> Tuple[int, int, int, int, bool]:
    """Return (inode_size, window_at, stride, pointer_at, is_64)."""
    signed = bool(mode & 0x1)
    wide = bool(mode & 0x2)
    if signed and not wide:
        return (0x2C8, 0x64, 36, 32, False)
    if signed and wide:
        return (0x310, 0x68, 40, 32, True)
    if not signed and not wide:
        return (0xA8, 0x64, 4, 0, False)
    return (0x100, 0x68, 8, 0, True)


def pointer_from(data: bytes, layout: Tuple[int, int, int, int, bool], index: int) -> int:
    _, _, stride, pointer_at, is_64 = layout
    at = index * stride + pointer_at
    width = 8 if is_64 else 4
    if at < 0 or at + width > len(data):
        raise FormatError("PFS block pointer lies outside its block")
    return u64le(data, at) if is_64 else u32le(data, at)


class OuterPfs:
    def __init__(self, reader: PkgReader, fih: Dict[str, int]) -> None:
        self.reader = reader
        self.base = fih["pfsOffset"]
        self.size = fih["pfsSize"]

        sb_offset = fih["superblockOffset"]
        in_segment = self.base <= sb_offset <= self.base + self.size - 0x400
        sb = reader.read_at(sb_offset if in_segment else self.base, 0x400)
        version = u64le(sb, 0)
        if u64le(sb, 8) != PFS_MAGIC or version not in (1, 2):
            raise FormatError("no PFS superblock (bad version or magic)")
        self.block_size = u32le(sb, 0x20)
        if self.block_size == 0 or self.block_size > (1 << 20) or self.block_size % 0x1000:
            raise FormatError("unsupported outer PFS block size")
        self.mode = u16le(sb, 0x1C)
        if self.mode & 0x4 and sb[0x370:0x380] != b"PPRPLAIN-NOAUTH!":
            raise FormatError("encrypted outer PFS is not supported")

        inode_count = u64le(sb, 0x30)
        inode_block_count = max(1, u64le(sb, 0x40))
        inode_table_block = u64le(sb, 0xD8)
        if not (0 < inode_count <= (1 << 20)):
            raise FormatError("implausible outer PFS inode count")
        self.layout = inode_layout(self.mode)
        inode_size = self.layout[0]
        per_block = self.block_size // inode_size
        if per_block == 0:
            raise FormatError("outer PFS block is too small for its inodes")
        if (
            inode_block_count > self.size // self.block_size
            or inode_table_block > self.size // self.block_size
        ):
            raise FormatError("outer PFS inode table does not fit in the segment")

        table = reader.read_at(
            self.base + inode_table_block * self.block_size,
            inode_block_count * self.block_size,
        )
        self.inodes: List[Dict[str, Any]] = []
        for i in range(inode_count):
            offset = (i // per_block) * self.block_size + (i % per_block) * inode_size
            record = table[offset : offset + inode_size]
            window_at, stride = self.layout[1], self.layout[2]
            window = record[window_at : window_at + stride * 17]
            self.inodes.append(
                {
                    "size": u64le(record, 8),
                    "direct": [pointer_from(window, self.layout, k) for k in range(12)],
                    "indirect": [
                        pointer_from(window, self.layout, 12 + k) for k in range(5)
                    ],
                }
            )

    def block_offset(self, block: int) -> int:
        if block < 0:
            raise FormatError("negative outer PFS block pointer")
        return self.base + block * self.block_size

    def open_file(self, inode_index: int) -> List[int]:
        if inode_index >= len(self.inodes):
            raise FormatError("outer PFS inode is out of range")
        node = self.inodes[inode_index]
        if node["size"] > self.size:
            raise FormatError("outer PFS inode is larger than the PFS segment")
        count = (node["size"] + self.block_size - 1) // self.block_size
        blocks = list(node["direct"][:12])
        per_block = self.block_size // self.layout[2]

        def walk(block: int, depth: int) -> None:
            if depth >= 2:
                raise FormatError("unsupported outer PFS indirection depth")
            buf = self.reader.read_at(self.block_offset(block), self.block_size)
            for i in range(per_block):
                if len(blocks) >= count:
                    break
                pointer = pointer_from(buf, self.layout, i)
                if depth == 0:
                    blocks.append(pointer)
                else:
                    inner = self.reader.read_at(
                        self.block_offset(pointer), self.block_size
                    )
                    for j in range(per_block):
                        if len(blocks) >= count:
                            break
                        blocks.append(pointer_from(inner, self.layout, j))

        level = 0
        while len(blocks) < count:
            if level >= 3 or level >= len(node["indirect"]):
                raise FormatError("outer PFS needs unsupported indirection")
            walk(node["indirect"][level], level)
            level += 1
        return blocks[:count]

    def read_range(self, blocks: Sequence[int], offset: int, size: int) -> bytes:
        """Read ``size`` bytes at logical ``offset`` of an outer-PFS file.

        Only the touched 64 KiB blocks are fetched, so extracting a single small
        Kraken payload never loads the whole inner image into memory.
        """
        if offset < 0 or size < 0:
            raise FormatError("negative file range")
        out = bytearray()
        done = 0
        while done < size:
            logical = offset + done
            index = logical // self.block_size
            within = logical % self.block_size
            if index >= len(blocks):
                raise FormatError("outer file block index is out of range")
            count = min(self.block_size - within, size - done)
            out += self.reader.read_at(
                self.block_offset(blocks[index]) + within, count
            )
            done += count
        return bytes(out)

    def read_file(self, blocks: Sequence[int], size: int) -> bytes:
        return self.read_range(blocks, 0, size)

    def find(self, name: str) -> int:
        stack: List[int] = [0]
        seen: set[int] = set()
        while stack:
            directory = stack.pop()
            if directory in seen or directory >= len(self.inodes):
                continue
            seen.add(directory)
            blocks = self.open_file(directory)
            size = self.inodes[directory]["size"]
            if size > (8 << 20):
                raise FormatError("outer PFS directory is implausibly large")
            buf = self.read_file(blocks, size)
            position = 0
            while position < len(buf):
                rest = len(buf) - position
                if rest < 16:
                    if any(buf[position:]):
                        raise FormatError("truncated PFS directory record")
                    break
                inode = u32le(buf, position)
                kind = u32le(buf, position + 4)
                name_length = u32le(buf, position + 8)
                record_size = u32le(buf, position + 12)
                if inode == kind == name_length == record_size == 0:
                    skip = self.block_size - position % self.block_size
                    position += min(skip if skip > 0 else rest, rest)
                    continue
                if (
                    record_size < 16
                    or record_size > 0x1000
                    or name_length > record_size - 16
                    or record_size > rest
                ):
                    raise FormatError("bad PFS directory record")
                entry_name = buf[position + 16 : position + 16 + name_length].split(
                    b"\x00", 1
                )[0]
                position += record_size
                if not entry_name:
                    raise FormatError("PFS directory record without a name")
                if kind in (3, 4, 5) and entry_name in (b".", b".."):
                    continue
                if inode >= len(self.inodes):
                    continue
                if kind == 3:
                    stack.append(inode)
                elif kind == 2 and entry_name == name.encode():
                    return inode
        raise FormatError(f"outer PFS has no {name!r}")


# --- NAPS walk (independent port of the layout parser) -----------------------


def decode_cblock(blob: bytes, at: int) -> Dict[str, Any]:
    if at + 9 > len(blob):
        raise FormatError("truncated NAPS CblockInfo record")
    lo, hi = u64le(blob, at), blob[at + 8]
    block: Dict[str, Any] = {
        "coffsetMod": lo & 0x3FFFF,
        "isRunBase": False,
        "clenEvenMinus1": 0,
        "kdePredictor": 0,
        "shuffleIdx": 0,
        "coffsetStart256K": 0,
    }
    if (lo >> 18) & 1:
        block["isRunBase"] = True
        block["coffsetStart256K"] = ((lo >> 49) & 0x7FFF) | ((hi & 0x1FF) << 15)
        return block
    block["clenEvenMinus1"] = (lo >> 38) & 0x1FFFF
    block["kdePredictor"] = (lo >> 56) & 7
    block["shuffleIdx"] = (lo >> 59) & 0xF
    return block


def run_on_disk(base: Dict[str, Any], data: Dict[str, Any]) -> int:
    return (base["coffsetStart256K"] // 2) * UBLOCK_SIZE + data["coffsetMod"]


class Naps:
    def __init__(self, blob: bytes) -> None:
        if len(blob) < 16:
            raise FormatError("truncated NAPS header")
        w0, w1 = u64le(blob, 0), u64le(blob, 8)
        self.num_files = (w0 & 0xFFFFFF) + 1
        num_shuffle = (w0 >> 28) & 0xF
        num_ublocks = (w0 >> 32) & 0xFFFFFF
        num_outer_blocks = w1 & 0xFFFFFF
        self.num_cblock_info = ((w1 >> 24) & 0xFFFFFF) + 2
        num_u2c = (num_ublocks + 8) >> 3

        pos = 16 + num_outer_blocks * 8 + num_shuffle * 8
        if pos + self.num_files * 6 > len(blob):
            raise FormatError("NAPS file-offset table is truncated")
        self.file_offsets: List[Tuple[int, int]] = []
        for i in range(self.num_files):
            at = pos + i * 6
            self.file_offsets.append(
                (int.from_bytes(blob[at : at + 5], "little"), blob[at + 5])
            )
        self.file_offsets.sort(key=lambda entry: entry[0])

        file_offsets_end = pos + self.num_files * 6
        starts: List[int] = []
        for u2c in (align_up(file_offsets_end, 16), file_offsets_end):
            start = align_up(u2c + num_u2c * 10, 8)
            if not starts or starts[-1] != start:
                starts.append(start)

        self.candidates: List[List[Dict[str, Any]]] = []
        image_size = num_outer_blocks * OUTER_BLOCK_SIZE
        for start in starts:
            end = start + self.num_cblock_info * 9
            if start < 0 or end > len(blob):
                continue
            records = [
                decode_cblock(blob, start + i * 9)
                for i in range(self.num_cblock_info)
            ]
            valid = True
            for i, record in enumerate(records):
                if not record["isRunBase"]:
                    continue
                if i + 1 >= len(records) or records[i + 1]["isRunBase"]:
                    valid = False
                    break
                if run_on_disk(record, records[i + 1]) >= image_size:
                    valid = False
                    break
            if valid:
                self.candidates.append(records)
        if not self.candidates:
            raise FormatError("no valid NAPS CblockInfo table")

        self.mount = 0
        for offset, kind in reversed(self.file_offsets):
            if kind == MOUNT_KIND:
                self.mount = offset
                break
        if self.mount == 0:
            raise FormatError("NAPS has no mount size entry")

    def next_boundary(self, current: int) -> int:
        for offset, _ in self.file_offsets:
            if offset > current:
                return min(offset, self.mount)
        return self.mount

    def first_at_or_after(self, offset: int) -> Optional[Tuple[int, int]]:
        for entry in self.file_offsets:
            if entry[0] >= offset:
                return entry
        return None

    def walk(self, records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []

        def append_sparse(uncompressed: int) -> int:
            while uncompressed < self.mount:
                entry = self.first_at_or_after(uncompressed)
                if (
                    entry is None
                    or entry[1] != MOUNT_KIND
                    or entry[0] != uncompressed
                ):
                    break
                length = min(
                    UBLOCK_SIZE, self.next_boundary(uncompressed) - uncompressed
                )
                if length <= 0:
                    raise FormatError("empty sparse region in NAPS")
                out.append(
                    {
                        "logical": uncompressed,
                        "onDisk": 0,
                        "comp": 0,
                        "uncomp": length,
                        "kraken": False,
                        "flags": 0,
                        "evenComp": 0,
                    }
                )
                uncompressed += length
            return uncompressed

        on_disk = 0
        uncompressed = 0
        i = 0
        while i < len(records):
            record = records[i]
            if record["isRunBase"]:
                if i + 1 >= len(records) or records[i + 1]["isRunBase"]:
                    raise FormatError("NAPS run base is not followed by data")
                on_disk = run_on_disk(record, records[i + 1])
                i += 1
                continue
            uncompressed = append_sparse(uncompressed)
            if uncompressed >= self.mount or i + 1 >= len(records):
                break
            file_end = self.next_boundary(uncompressed)
            length = min(UBLOCK_SIZE, max(file_end - uncompressed, 0))
            if length == 0:
                break
            diff = records[i + 1]["coffsetMod"] - record["coffsetMod"]
            if diff <= 0:
                diff += UBLOCK_SIZE
            out.append(
                {
                    "logical": uncompressed,
                    "onDisk": on_disk,
                    "comp": diff,
                    "uncomp": length,
                    "kraken": bool(record["kdePredictor"] & 2) or diff != length,
                    "flags": record["kdePredictor"] | (record["shuffleIdx"] << 4),
                    "evenComp": record["clenEvenMinus1"] + 1,
                }
            )
            on_disk += diff
            uncompressed += length
            if uncompressed >= self.mount:
                break
            i += 1
        uncompressed = append_sparse(uncompressed)
        if uncompressed != self.mount:
            raise FormatError(
                f"NAPS blocks cover {uncompressed:#x}, mount is {self.mount:#x}"
            )
        return out


def collect_kraken_blocks(pkg: str) -> Tuple[str, str, List[Dict[str, Any]], int, Dict[str, int]]:
    """Return (content_id, package_path, kraken_blocks, read_bytes, fih)."""
    reader = PkgReader(pkg)
    try:
        fih = read_fih(reader)
        content_id = read_content_id(reader, fih["cntOffset"])
        outer = OuterPfs(reader, fih)
        layout_inode = outer.find("naps_pkg_layout.dat")
        layout_size = outer.inodes[layout_inode]["size"]
        if layout_size > MAX_READ:
            raise FormatError("naps_pkg_layout.dat exceeds the read budget")
        layout_blob = outer.read_file(outer.open_file(layout_inode), layout_size)
        naps = Naps(layout_blob)

        walks: List[List[Dict[str, Any]]] = []
        for records in naps.candidates:
            try:
                walks.append(naps.walk(records))
            except FormatError:
                continue
        if not walks:
            raise FormatError("no NAPS candidate maps the whole image")
        blocks = walks[0]
        kraken = [b for b in blocks if b["kraken"] and b["comp"] > 0]
        return content_id, pkg, kraken, reader.total_read, fih
    finally:
        reader.close()


def extract_payload(
    pkg: str, fih: Dict[str, int], block: Dict[str, Any]
) -> bytes:
    reader = PkgReader(pkg)
    try:
        outer = OuterPfs(reader, fih)
        image_inode = outer.find("pfs_image.dat")
        blocks = outer.open_file(image_inode)
        payload = outer.read_range(blocks, block["onDisk"], block["comp"])
        return payload
    finally:
        reader.close()


# --- Output / reporting ------------------------------------------------------


def write_payload(output_dir: str, payload: bytes) -> str:
    os.makedirs(output_dir, exist_ok=True)
    payload_path = os.path.join(output_dir, "payload.bin")
    with open(payload_path, "wb") as stream:
        stream.write(payload)
    return payload_path


def print_report(descriptor: Dict[str, Any]) -> None:
    block = descriptor["block"]
    payload = descriptor["payload"]
    candidate = descriptor["candidate"]
    print(f"kyty-kraken-diff: {descriptor['status'].upper()}: {descriptor['message']}")
    print(f"package={descriptor['package']} contentId={descriptor['contentId']}")
    print(
        f"index={descriptor['index']} krakenBlocks={descriptor['krakenBlockCount']} "
        f"logical={block['logical']:#x} onDisk={block['onDisk']:#x} "
        f"comp={block['comp']} uncomp={block['uncomp']} "
        f"flags={block['flags']:#x} evenComp={block['evenComp']}"
    )
    print(
        f"payload={payload['path']} bytes={payload['size']} sha256={payload['sha256']}"
    )
    print(f"descriptor={descriptor['descriptorPath']}")
    if candidate is None:
        print("candidate=(none)")
    else:
        print(f"candidate={candidate['path']} sha256={candidate['sha256']}")
    expected = descriptor["expectedSha256"]
    print(f"expectedSha256={expected if expected else '(not provided)'}")
    if expected == KNOWN_TARGET_OUTPUT_SHA256:
        print("expectedRef=verified:TABS-KRAKEN[0]-comp282")


# --- CLI ---------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--pkg", required=True, help="PS5 package to read (read-only)")
    parser.add_argument(
        "--index",
        required=True,
        type=int,
        metavar="N",
        help="zero-based index into the Kraken block list",
    )
    parser.add_argument(
        "--expected-sha256",
        metavar="HEX",
        help="reference SHA-256 of the correctly decoded payload (64 hex digits)",
    )
    parser.add_argument(
        "--out",
        metavar="FILE",
        help="candidate decoder output file to hash and compare",
    )
    parser.add_argument(
        "--out-dir",
        metavar="DIR",
        help="directory for payload.bin/descriptor.json (default: under /tmp)",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.index < 0:
        parser.error("--index must be non-negative")
    expected = args.expected_sha256
    if expected is not None:
        if not SHA256_RE.fullmatch(expected):
            parser.error("--expected-sha256 must be exactly 64 hex digits")
        expected = expected.lower()
    if args.out is not None and not os.path.isfile(args.out):
        parser.error(f"--out is not a file: {args.out}")

    content_id, package, kraken, read_bytes, fih = collect_kraken_blocks(args.pkg)
    if args.index >= len(kraken):
        raise FormatError(
            f"--index {args.index} is out of range ({len(kraken)} Kraken blocks)"
        )
    block = kraken[args.index]
    payload = extract_payload(args.pkg, fih, block)

    safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", content_id) or "unknown"
    output_dir = args.out_dir or os.path.join(
        TMP_ROOT, "kyty-kraken-diff", safe_id, f"block-{args.index}"
    )
    payload_path = write_payload(output_dir, payload)
    descriptor_path = os.path.join(output_dir, "descriptor.json")

    candidate_hash: Optional[str] = None
    if args.out is not None:
        candidate_hash = sha256_file(args.out)

    if expected is None:
        status = "pending"
        if args.out is not None:
            message = (
                "no --expected-sha256 supplied; candidate hash is informational "
                "only and the decoder result cannot be verified"
            )
        else:
            message = (
                "no --expected-sha256 supplied and no --out candidate; "
                "payload dumped for manual decoding"
            )
        exit_code = 0
    else:
        if args.out is None:
            status = "pending"
            message = (
                "--expected-sha256 supplied but no --out candidate decoder "
                "output file; nothing to compare"
            )
            exit_code = 1
        elif candidate_hash == expected:
            status = "match"
            message = (
                f"candidate decoder output sha256 {candidate_hash} matches "
                f"expected {expected}"
            )
            exit_code = 0
        else:
            status = "mismatch"
            message = (
                f"candidate decoder output sha256 {candidate_hash} does not "
                f"match expected {expected}"
            )
            exit_code = 1

    digest = hashlib.sha256(payload).hexdigest()
    descriptor = {
        "tool": "kyty-kraken-diff",
        "package": package,
        "contentId": content_id,
        "index": args.index,
        "krakenBlockCount": len(kraken),
        "block": {
            "logical": block["logical"],
            "onDisk": block["onDisk"],
            "comp": block["comp"],
            "uncomp": block["uncomp"],
            "kraken": block["kraken"],
            "flags": block["flags"],
            "evenComp": block["evenComp"],
        },
        "payload": {
            "path": payload_path,
            "size": len(payload),
            "sha256": digest,
        },
        "expectedSha256": expected,
        "candidate": (
            {"path": args.out, "sha256": candidate_hash} if args.out else None
        ),
        "status": status,
        "message": message,
        "descriptorPath": descriptor_path,
        "packageReadBytes": read_bytes,
    }
    with open(descriptor_path, "w", encoding="utf-8") as stream:
        json.dump(descriptor, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print_report(descriptor)
    return exit_code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (FormatError, OSError, ValueError) as exc:
        print(f"kyty-kraken-diff: {exc}", file=sys.stderr)
        sys.exit(1)

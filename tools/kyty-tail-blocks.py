#!/usr/bin/env python3
"""Extract one TABS metadata-tail block payload for framing analysis.

Read-only helper for the KytyPS5 differential-testing harness. It reuses the
positional package reader, outer-PFS walker and NAPS mapper of
``kyty-pkg-dump-blocks.py``: it walks FIH, CNT, the outer PFS and
``naps_pkg_layout.dat``, derives the metadata tail base exactly as the
``ListFiles`` probe does (the last file boundary below the mount), and extracts
the stored bytes of one tail block. No payload is decompressed, no decoder is
implemented and no repository file is edited. Writes go only under ``/tmp``.

The output directory holds ``payload.bin`` (the raw stored bytes) and
``descriptor.json`` (block geometry from NAPS plus byte-level framing
observations such as chunk split, seed prefixes and control bytes). All reads
are positional and share the 256 MiB budget of the reused PkgReader.

Usage:
    tools/kyty-tail-blocks.py [--pkg PACKAGE] [--tail-index N] [--out-dir DIR]
    (default package: the TABS pkg under $HOME/ROMS/ps5-roms; default block: 0)
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import sys
from typing import Any, Dict, List, Optional

DUMP_NAME = "kyty_dump_blocks"
DUMP_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "kyty-pkg-dump-blocks.py")
TMP_ROOT = "/tmp"
DEFAULT_TAIL_INDEX = 0


class TailError(Exception):
    """Raised for a malformed package or an invalid selection."""


def load_dump():
    """Load the existing read-only block-dump tool as a module."""
    spec = importlib.util.spec_from_file_location(DUMP_NAME, DUMP_FILE)
    if spec is None or spec.loader is None:
        raise TailError(f"cannot load {DUMP_FILE}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read_range(outer: Any, blocks: List[int], offset: int, size: int) -> bytes:
    """Read ``size`` bytes at logical ``offset`` of an outer-PFS file.

    Only the touched outer blocks are fetched, so a single small tail payload
    never loads the whole inner image. Mirrors kyty-kraken-diff.py.
    """
    if offset < 0 or size < 0:
        raise TailError("negative file range")
    out = bytearray()
    done = 0
    while done < size:
        logical = offset + done
        index = logical // outer.block_size
        within = logical % outer.block_size
        if index >= len(blocks):
            raise TailError("outer file block index is out of range")
        count = min(outer.block_size - within, size - done)
        out += outer.reader.read_at(outer.block_offset(blocks[index]) + within, count)
        done += count
    return bytes(out)


def find_metadata_tail(db: Any, naps: Any, blocks: List[Dict[str, Any]]):
    """Return (meta_base, tail_index) using the ListFiles tail definition."""
    mount = naps.mount
    meta_base = 0
    for offset, _kind in naps.file_offsets:
        if 0 < offset < mount and offset > meta_base:
            meta_base = offset
    tail_index = None
    for index, block in enumerate(blocks):
        if block["logical"] + block["uncomp"] > meta_base:
            tail_index = index
            break
    if tail_index is None:
        raise TailError("no block starts at/after the metadata tail base")
    return meta_base, tail_index


def flag_fields(flags: int) -> Dict[str, Any]:
    """Pure bit inspection of a Kraken flag byte (no semantics asserted)."""
    return {
        "flags": flags,
        "lowNibble": flags & 0x0F,
        "highNibble": (flags >> 4) & 0x0F,
        "chunk0LiteralBit": bool(flags & 0x01),
        "chunk0NewLzBit": bool(flags & 0x02),
        "chunk0Bit04": bool(flags & 0x04),
        "chunk1LiteralBit": bool(flags & 0x10),
        "chunk1NewLzBit": bool(flags & 0x20),
        "chunk1RestartBit": bool(flags & 0x40),
        "bit80": bool(flags & 0x80),
    }


def ascii_view(data: bytes) -> str:
    """Printable ASCII rendering; non-printable bytes become dots."""
    return "".join(chr(byte) if 0x20 <= byte <= 0x7E else "." for byte in data)


def inspect_framing(payload: bytes, even_comp: int) -> Dict[str, Any]:
    """Inspect the two chunk starts; report bytes only, do not decode."""
    if not 0 < even_comp < len(payload):
        raise TailError("EvenComp does not split the payload into two chunks")
    chunk0_seed = payload[:8]
    chunk1_seed = payload[even_comp : even_comp + 8]
    result: Dict[str, Any] = {
        "chunk0": {
            "storedStart": 0,
            "storedBytes": even_comp,
            "seedHex": chunk0_seed.hex(),
            "seedAscii": ascii_view(chunk0_seed),
        },
        "chunk1": {
            "storedStart": even_comp,
            "storedBytes": len(payload) - even_comp,
            "seedHex": chunk1_seed.hex(),
            "seedAscii": ascii_view(chunk1_seed),
        },
    }
    for name, base in (("chunk0", 0), ("chunk1", even_comp)):
        control_at = base + 8
        if control_at < len(payload):
            result[name]["controlByteOffset"] = control_at
            result[name]["controlByte"] = f"0x{payload[control_at]:02x}"
            result[name]["controlHighBitSet"] = bool(payload[control_at] & 0x80)
    return result


def collect(db: Any, pkg: str, tail_index: int):
    """Walk the package and return the descriptor dict for one tail block."""
    reader = db.PkgReader(pkg)
    try:
        fih = db.read_fih(reader)
        content_id = db.read_cnt_id(reader, fih["cntOffset"])
        outer = db.OuterPfs(reader, fih)
        layout_inode = outer.find("naps_pkg_layout.dat")
        layout_size = outer.inodes[layout_inode]["size"]
        if layout_size > db.MAX_READ:
            raise TailError("naps_pkg_layout.dat exceeds the read budget")
        layout_blob = outer.read_file(outer.open_file(layout_inode), layout_size)
        naps = db.Naps(layout_blob)

        walks = []
        for records in naps.candidates:
            try:
                walks.append(naps.walk(records))
            except db.FormatError:
                continue
        if not walks:
            raise TailError("no NAPS candidate maps the whole image")
        blocks = walks[0]
        meta_base, tail_start = find_metadata_tail(db, naps, blocks)
        index = tail_start + tail_index
        if index >= len(blocks):
            raise TailError(
                f"tail index {tail_index} is out of range "
                f"({len(blocks) - tail_start} tail blocks)"
            )
        block = blocks[index]

        comp = block["comp"]
        uncomp = block["uncomp"]
        if comp <= 0 or comp == uncomp:
            raise TailError(
                f"tail block {tail_index} is not a Kraken payload "
                f"(comp={comp}, uncomp={uncomp})"
            )
        if comp > db.MAX_READ - reader.total_read:
            raise TailError("payload read would exceed the 256 MiB read budget")

        image_inode = outer.find("pfs_image.dat")
        image_blocks = outer.open_file(image_inode)
        payload = read_range(outer, image_blocks, block["onDisk"], comp)

        return {
            "tool": "kyty-tail-blocks",
            "package": pkg,
            "contentId": content_id,
            "tailIndex": tail_index,
            "metaBase": meta_base,
            "tailBase": blocks[tail_start]["logical"],
            "tailStartBlockIndex": tail_start,
            "tailBlockCount": len(blocks) - tail_start,
            "mount": naps.mount,
            "block": {
                "logical": block["logical"],
                "onDisk": block["onDisk"],
                "comp": block["comp"],
                "uncomp": block["uncomp"],
                "kraken": block["kraken"],
                "flags": block["flags"],
                "evenComp": block["evenComp"],
            },
            "chunkSplit": {
                "chunk0StoredBytes": block["evenComp"],
                "chunk1StoredBytes": block["comp"] - block["evenComp"],
            },
            "flagsBits": flag_fields(block["flags"]),
            "framing": inspect_framing(payload, block["evenComp"]),
            "payload": {
                "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "first16Hex": payload[:16].hex(),
                "last16Hex": payload[-16:].hex(),
            },
            "packageReadBytes": reader.total_read,
            "_payload": payload,
        }
    finally:
        reader.close()


def main(argv: Optional[List[str]] = None) -> int:
    db = load_dump()
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--pkg", default=db.default_package(), help="PS5 package to read (read-only)")
    parser.add_argument(
        "--tail-index",
        type=int,
        default=DEFAULT_TAIL_INDEX,
        metavar="N",
        help="zero-based index into metadata-tail blocks (default: 0)",
    )
    parser.add_argument(
        "--out-dir",
        metavar="DIR",
        help="directory for payload.bin/descriptor.json (default: under /tmp)",
    )
    args = parser.parse_args(argv)
    if args.tail_index < 0:
        parser.error("--tail-index must be non-negative")

    descriptor = collect(db, args.pkg, args.tail_index)
    payload = descriptor.pop("_payload")
    safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", descriptor["contentId"]) or "unknown"
    out_dir = args.out_dir or os.path.join(
        TMP_ROOT, "kyty-tail-blocks", safe_id, f"tail-{args.tail_index}"
    )
    os.makedirs(out_dir, exist_ok=True)
    payload_path = os.path.join(out_dir, "payload.bin")
    descriptor_path = os.path.join(out_dir, "descriptor.json")
    with open(payload_path, "wb") as stream:
        stream.write(payload)
    descriptor["payload"]["path"] = payload_path
    descriptor["descriptorPath"] = descriptor_path
    with open(descriptor_path, "w", encoding="utf-8") as stream:
        json.dump(descriptor, stream, indent=2, sort_keys=True)
        stream.write("\n")

    block = descriptor["block"]
    split = descriptor["chunkSplit"]
    framing = descriptor["framing"]
    print(f"kyty-tail-blocks: extracted TABS metadata tail block {args.tail_index}")
    print(f"package={descriptor['package']} contentId={descriptor['contentId']}")
    print(
        f"tailBase={descriptor['tailBase']:#x} tailBlocks={descriptor['tailBlockCount']} "
        f"mount={descriptor['mount']:#x}"
    )
    print(
        f"logical={block['logical']:#x} onDisk={block['onDisk']:#x} "
        f"comp={block['comp']} uncomp={block['uncomp']} "
        f"flags={block['flags']:#x} evenComp={block['evenComp']} "
        f"chunk0Bytes={split['chunk0StoredBytes']} "
        f"chunk1Bytes={split['chunk1StoredBytes']}"
    )
    print(
        f"payload={payload_path} bytes={descriptor['payload']['size']} "
        f"sha256={descriptor['payload']['sha256']}"
    )
    print(f"payload[0:16]  = {descriptor['payload']['first16Hex']}")
    print(f"payload[-16:]  = {descriptor['payload']['last16Hex']}")
    for name in ("chunk0", "chunk1"):
        info = framing[name]
        print(
            f"{name}: start={info['storedStart']} bytes={info['storedBytes']} "
            f"seed={info['seedHex']} ascii={info['seedAscii']!r} "
            f"controlByte={info.get('controlByte', '(none)')}"
        )
    print(f"descriptor={descriptor_path} readBytes={descriptor['packageReadBytes']}")
    print("decode=(none: this tool only extracts raw bytes)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (TailError, OSError, ValueError) as exc:
        print(f"kyty-tail-blocks: {exc}", file=sys.stderr)
        sys.exit(1)

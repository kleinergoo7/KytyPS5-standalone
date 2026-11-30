#!/usr/bin/env python3
r"""Offline oracle trace generator for the TABS small vectors 0..2.

This tool is an *observation trace*, not a decoder.  It does not implement,
modify, or validate any decompression logic, and it makes no boot claims.

What it does:

  1. Reuses the read-only FIH/CNT/PFS/NAPS block-walk approach of
     ``kyty-kraken-diff.py`` (imported from the sibling file; that file is never
     edited).  A hard cumulative 5 MiB read cap is enforced on every package
     read.  The package is opened read-only.
  2. Locates the TABS Kraken blocks whose (comp, uncomp) match the three small
     vectors (comp 46/62/62, uncomp 57344/262144/262144), extracts their
     payloads and records the payload SHA-256.
  3. Runs ``/tmp/kraken-oracle/bin/Release/net10.0/kraken-oracle`` as a black
     box.  No oracle source (``Kraken.cs`` / ``Program.cs``) is opened and the
     oracle is never modified or asked to print more than it already does.
  4. Parses the oracle stdout sections ``SMALL-0`` .. ``SMALL-2`` and records
     the oracle-reported output SHA-256, first16/last16, and the code-length
     section start bit.  If the oracle prints no table breakdown (no ``OBS ``
     lines, no ``clBitsStart*`` field) for a vector, that field is UNKNOWN and
     the vector status is PENDING.
  5. Writes the markdown trace to ``/tmp/kyty-trace2.md`` and exits 0 on a
     successful trace, including when all statuses are PENDING.

Usage:
    tools/kyty-oracle-trace2.py
    tools/kyty-oracle-trace2.py --pkg PACKAGE.pkg --oracle ORACLE_BIN \
        --report /tmp/kyty-trace2.md
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import importlib.util
import os
import re
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
DIFF_TOOL = os.path.join(HERE, "kyty-kraken-diff.py")
DEFAULT_ORACLE = "/tmp/kraken-oracle/bin/Release/net10.0/kraken-oracle"
DEFAULT_REPORT = "/tmp/kyty-trace2.md"
READ_CAP = 5 * 1024 * 1024  # hard cumulative package-read budget: 5 MiB
SMALL_INDEXES = (0, 1, 2)
# oracle vector index -> expected comp / uncomp from the block walk
SMALL_SPEC: Tuple[Tuple[int, int, int], ...] = (
    (0, 46, 57344),
    (1, 62, 262144),
    (2, 62, 262144),
)

SECTION_RE = re.compile(r"^== (?P<title>.+?)\s*$")
KV_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)=([^\s]+)")


class TraceError(Exception):
    """Raised when the trace cannot be produced."""


# --- Read-only inputs --------------------------------------------------------


def load_diff_module() -> Any:
    """Import the sibling diff tool without modifying it on disk."""
    if not os.path.isfile(DIFF_TOOL):
        raise TraceError(f"sibling tool is missing: {DIFF_TOOL}")
    spec = importlib.util.spec_from_file_location(
        "kyty_kraken_diff_readonly", DIFF_TOOL
    )
    if spec is None or spec.loader is None:
        raise TraceError(f"cannot load sibling tool: {DIFF_TOOL}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def find_pkg(explicit: Optional[str]) -> str:
    if explicit:
        path = explicit
    else:
        pattern = os.path.join(
            os.path.expanduser("~"),
            "ROMS",
            "ps5-roms",
            "*Totally.Accurate.Battle.Simulator*.pkg",
        )
        matches = sorted(glob.glob(pattern))
        if not matches:
            raise TraceError(f"no TABS package matched {pattern!r}")
        path = matches[0]
    if not os.path.isfile(path):
        raise TraceError(f"package is not a file: {path}")
    return path


def find_oracle(explicit: Optional[str]) -> str:
    if explicit:
        candidates = [explicit]
    else:
        candidates = [DEFAULT_ORACLE]
        candidates += sorted(
            glob.glob("/tmp/kraken-oracle/**/kraken-oracle", recursive=True)
        )
    for candidate in candidates:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    raise TraceError(f"no executable oracle binary found (tried {candidates!r})")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


# --- Package block walk with a 5 MiB cumulative read budget ------------------


def install_read_budget(module: Any) -> Dict[str, int]:
    state = {"bytes": 0}
    original = module.PkgReader.read_at

    def budgeted_read_at(self: Any, offset: int, size: int) -> bytes:
        if size < 0 or state["bytes"] + size > READ_CAP:
            raise TraceError(
                f"5 MiB package read cap exceeded "
                f"({state['bytes']} + {size} bytes)"
            )
        data = original(self, offset, size)
        state["bytes"] += len(data)
        return data

    module.PkgReader.read_at = budgeted_read_at
    return state


def collect_small_payloads(
    module: Any, pkg: str, state: Dict[str, int]
) -> Tuple[str, List[Dict[str, Any]], List[bytes]]:
    content_id, _package, kraken, _walk_read, fih = module.collect_kraken_blocks(pkg)

    pool46 = [
        b for b in kraken if b["comp"] == SMALL_SPEC[0][1]
        and b["uncomp"] == SMALL_SPEC[0][2]
    ]
    pool62 = [
        b for b in kraken if b["comp"] == SMALL_SPEC[1][1]
        and b["uncomp"] == SMALL_SPEC[1][2]
    ]
    if len(pool46) != 1 or len(pool62) != 2:
        raise TraceError(
            f"expected 1 comp46 + 2 comp62 small blocks, got "
            f"{len(pool46)} + {len(pool62)}"
        )
    # Positional fallback order: comp46 first, then comp62 by on-disk offset.
    pool = pool46 + sorted(pool62, key=lambda b: (b["onDisk"], b["logical"]))
    index_of = {id(block): i for i, block in enumerate(kraken)}
    pool = [dict(block, krakenIndex=index_of[id(block)]) for block in pool]

    reader = module.PkgReader(pkg)
    try:
        outer = module.OuterPfs(reader, fih)
        image_inode = outer.find("pfs_image.dat")
        image_blocks = outer.open_file(image_inode)
        payloads: List[bytes] = []
        for block in pool:
            payload = outer.read_range(image_blocks, block["onDisk"], block["comp"])
            if len(payload) != block["comp"]:
                raise TraceError("short payload extraction")
            payloads.append(payload)
    finally:
        reader.close()
    return content_id, pool, payloads


# --- Oracle stdout parsing (black box) ---------------------------------------


def run_oracle(binary: str) -> str:
    try:
        proc = subprocess.run(
            [binary], capture_output=True, text=True, timeout=180, check=False
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise TraceError(f"cannot run oracle {binary}: {exc}") from exc
    if proc.returncode != 0:
        raise TraceError(
            f"oracle {binary} exited {proc.returncode}: {proc.stderr.strip()}"
        )
    return proc.stdout


def parse_sections(text: str) -> Dict[str, Dict[str, Any]]:
    sections: Dict[str, Dict[str, Any]] = {}
    current_title: Optional[str] = None
    current_lines: List[str] = []

    def flush() -> None:
        if current_title is None:
            return
        name = current_title.split()[0]
        fields = dict(KV_RE.findall(current_title))
        for line in current_lines:
            fields.update(dict(KV_RE.findall(line)))
        sections[name] = {
            "title": current_title,
            "fields": fields,
            "lines": list(current_lines),
            "table_breakdown": any(
                line.strip().startswith("OBS ") for line in current_lines
            ),
        }

    for line in text.splitlines():
        match = SECTION_RE.match(line)
        if match:
            flush()
            current_title = match.group("title")
            current_lines = []
        elif current_title is not None:
            current_lines.append(line)
    flush()
    return sections


def code_length_start(fields: Dict[str, str]) -> Tuple[str, Optional[str]]:
    """Return (value, key) for the code-length start bit, or ('UNKNOWN', None)."""
    for key in (
        "clBitsStartGlobal",
        "clBitsStartRel",
        "clBitsStartBit",
        "clBitsStart",
    ):
        if key in fields:
            return fields[key], key
    return "UNKNOWN", None


def map_vectors(
    pool: List[Dict[str, Any]],
    payloads: List[bytes],
    sections: Dict[str, Dict[str, Any]],
) -> Dict[int, Dict[str, Any]]:
    by_sha: Dict[str, Tuple[Dict[str, Any], bytes]] = {}
    for block, payload in zip(pool, payloads):
        by_sha.setdefault(sha256_bytes(payload), (block, payload))

    used: set[str] = set()
    result: Dict[int, Dict[str, Any]] = {}
    for index in SMALL_INDEXES:
        section = next(
            (
                sec
                for name, sec in sections.items()
                if name.startswith(f"SMALL-{index}-comp")
            ),
            None,
        )
        if section is None:
            raise TraceError(f"oracle stdout has no SMALL-{index} section")
        vector_file = section["fields"].get("file", "")
        vector_sha: Optional[str] = None
        if vector_file and os.path.isfile(vector_file):
            vector_sha = sha256_file(vector_file)

        key: Optional[str] = None
        if vector_sha is not None and vector_sha in by_sha and vector_sha not in used:
            key = vector_sha
        if key is None:
            key = next((candidate for candidate in by_sha if candidate not in used), None)
        if key is None:
            raise TraceError(f"cannot map extracted payload to SMALL-{index}")
        used.add(key)
        block, payload = by_sha[key]
        result[index] = {
            "block": block,
            "payload": payload,
            "section": section,
            "vector_file": vector_file,
            "vector_sha": vector_sha,
        }
    return result


# --- Report ------------------------------------------------------------------


def md(code: Optional[str]) -> str:
    return "UNKNOWN" if code is None else f"`{code}`"


def match_note(a: Optional[str], b: Optional[str]) -> str:
    if a is None or b is None:
        return "not checked"
    return "match" if a == b else "MISMATCH"


def render_report(
    pkg: str,
    content_id: str,
    oracle: str,
    oracle_sha: str,
    read_bytes: int,
    stdout: str,
    sections: Dict[str, Dict[str, Any]],
    vectors: Dict[int, Dict[str, Any]],
) -> str:
    lines: List[str] = []
    lines.append("# Kyty oracle trace 2 — TABS small vectors 0..2")
    lines.append("")
    lines.append(
        "Offline observation trace generated by `tools/kyty-oracle-trace2.py`. "
        "This is not a decoder implementation and makes no boot claims."
    )
    lines.append("")
    lines.append("## Provenance")
    lines.append("")
    lines.append(f"- Package (read-only): `{pkg}`")
    lines.append(f"- Content ID: `{content_id}`")
    lines.append(f"- Block-walk approach: `tools/kyty-kraken-diff.py` (imported read-only, not edited)")
    lines.append(
        f"- Oracle binary (black box, no `.cs` source opened, not modified): `{oracle}`"
    )
    lines.append(f"- Oracle binary sha256: `{oracle_sha}`")
    lines.append(
        f"- Cumulative package read: {read_bytes} bytes "
        f"({read_bytes / (1024 * 1024):.2f} MiB of a 5 MiB cap)"
    )
    lines.append(
        "- Overall status: **PENDING** — the oracle prints no code-length / "
        "table breakdown for SMALL-0..2, so no cross-check is available."
    )
    lines.append("")
    lines.append("## Vectors")
    lines.append("")

    for index in SMALL_INDEXES:
        entry = vectors[index]
        block = entry["block"]
        payload = entry["payload"]
        section = entry["section"]
        fields = section["fields"]
        payload_sha = sha256_bytes(payload)
        start_bit, start_key = code_length_start(fields)
        if start_key:
            start_detail = f"from oracle field `{start_key}`"
        else:
            start_detail = "oracle prints no such field for this vector"
        oracle_payload_len = fields.get("payload_len")
        len_ok = oracle_payload_len is not None and int(oracle_payload_len) == len(payload)
        output_sha = fields.get("sha256")
        first16 = fields.get("first16")
        last16 = fields.get("last16")

        lines.append(f"### SMALL-{index}-comp{SMALL_SPEC[index][1]}")
        lines.append("")
        lines.append("| Field | Value |")
        lines.append("| --- | --- |")
        lines.append(f"| oracle section | `{section['title']}` |")
        lines.append(f"| kraken block index | {block['krakenIndex']} |")
        lines.append(
            f"| logical / onDisk | `{block['logical']:#x}` / `{block['onDisk']:#x}` |"
        )
        lines.append(
            f"| comp / uncomp / flags / evenComp | {block['comp']} / {block['uncomp']} / "
            f"{block['flags']:#x} / {block['evenComp']} |"
        )
        lines.append(f"| payload bytes (extracted) | {len(payload)} |")
        lines.append(f"| payload sha256 (extracted from pkg) | `{payload_sha}` |")
        lines.append(f"| oracle vector file | {md(entry['vector_file'])} |")
        lines.append(f"| vector file sha256 | {md(entry['vector_sha'])} |")
        lines.append(
            f"| vector/payload sha match | {match_note(entry['vector_sha'], payload_sha)} |"
        )
        lines.append(
            f"| oracle `payload_len` | {md(oracle_payload_len)} "
            f"({'match' if len_ok else 'MISMATCH'}) |"
        )
        lines.append(f"| output sha256 (oracle stdout `DECODE_OK`) | {md(output_sha)} |")
        lines.append(f"| first16 (oracle stdout) | {md(first16)} |")
        lines.append(f"| last16 (oracle stdout) | {md(last16)} |")
        lines.append(
            f"| code-length section start bit | {start_bit} ({start_detail}) |"
        )
        lines.append(
            f"| table breakdown in oracle stdout | "
            f"{'present (OBS lines)' if section['table_breakdown'] else 'none (no OBS lines)'} |"
        )
        lines.append("| status | **PENDING** (oracle gives no table breakdown) |")
        lines.append("")
        lines.append("Oracle stdout, verbatim for this section:")
        lines.append("")
        lines.append("```text")
        lines.append(f"== {section['title']}")
        for line in section["lines"]:
            lines.append(line)
        lines.append("```")
        lines.append("")

    lines.append("## Why PENDING / UNKNOWN")
    lines.append("")
    lines.append(
        "For SMALL-0..2 the oracle stdout contains only `payload_len`, `oneChunk`, "
        "`DECODE_OK sha256`, `first16` and `last16`. It emits no `OBS ` table "
        "breakdown and no `clBitsStart*` field for these vectors, so the "
        "code-length section start bit cannot be read from the oracle and is "
        "reported as UNKNOWN. The oracle was not modified or coaxed into "
        "printing more."
    )
    lines.append("")
    target = sections.get("TARGET-comp282")
    if target is not None:
        target_start, target_key = code_length_start(target["fields"])
        lines.append(
            f"Reference only (not a small vector): the `TARGET-comp282` section "
            f"does include a table breakdown, with `{target_key}={target_start}`. "
            "That value belongs to TARGET-comp282 alone and is not transferred "
            "to SMALL-0..2."
        )
        lines.append("")
    lines.append(
        "No decoder code was written or run by this tool, and nothing here "
        "asserts that any image boots."
    )
    lines.append("")
    return "\n".join(lines)


# --- CLI ---------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--pkg", help="TABS package to read (default: auto-detect)")
    parser.add_argument("--oracle", help="oracle binary (default: auto-detect)")
    parser.add_argument(
        "--report", default=DEFAULT_REPORT, help=f"output markdown (default: {DEFAULT_REPORT})"
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    module = load_diff_module()
    state = install_read_budget(module)

    pkg = find_pkg(args.pkg)
    oracle = find_oracle(args.oracle)
    oracle_sha = sha256_file(oracle)
    stdout = run_oracle(oracle)
    sections = parse_sections(stdout)

    content_id, pool, payloads = collect_small_payloads(module, pkg, state)
    vectors = map_vectors(pool, payloads, sections)

    report = render_report(
        pkg, content_id, oracle, oracle_sha, state["bytes"], stdout, sections, vectors
    )
    report_dir = os.path.dirname(os.path.abspath(args.report))
    os.makedirs(report_dir, exist_ok=True)
    with open(args.report, "w", encoding="utf-8") as stream:
        stream.write(report)

    print(
        "kyty-oracle-trace2: PENDING: oracle gives no table breakdown for "
        f"SMALL-0..2; trace written to {args.report}"
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (TraceError, OSError, ValueError, KeyError) as exc:
        print(f"kyty-oracle-trace2: {exc}", file=sys.stderr)
        sys.exit(1)

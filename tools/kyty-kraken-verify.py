#!/usr/bin/env python3
r"""Differential verification harness for one decoded Kraken candidate.

This tool is deliberately *not* a decoder and does not read a package. It takes
an already-extracted Kraken payload (--payload), an independently supplied
reference SHA-256 of the correctly decoded output (--expected-sha256), and a
candidate decoder output file (--out). It then:

  1. Hashes the candidate output and compares it with --expected-sha256.
     MATCH / MISMATCH is reported only when BOTH are supplied; otherwise the
     result is PENDING (exit 0). A PENDING run never claims success.
  2. When --payload and --out are both present, compares the two files byte by
     byte (streamed, no decode) and reports the first divergent offset. A
     candidate that is byte-identical to the stored payload is flagged: that
     is a copy of the compressed bytes, not a decode result.
  3. Prints the stored payload SHA-256 for traceability. It is only annotated
     against the published TABS reference when it actually matches; nothing is
     auto-applied and no expected digest is inferred from a payload digest.

The byte comparison is a differential-debugging aid only: it never changes the
MATCH / MISMATCH decision, which is made purely from the SHA-256 comparison.

Usage:
    tools/kyty-kraken-verify.py --payload /tmp/kyty-target-comp282.bin
    tools/kyty-kraken-verify.py --payload /tmp/kyty-target-comp282.bin \
        --out /tmp/candidate.bin \
        --expected-sha256 1258f566e799b42467de22e334e22497e823c824ef0451e56907777af1970f49

Exit codes: MATCH -> 0, PENDING -> 0, MISMATCH -> 1, bad arguments/IO -> 2.

Published references (annotations only; never auto-applied):
    TABS KRAKEN[0] stored payload sha256
        f9c3048376d35d24ff14daee72943b54e2df839f800dfc8b589df84d0784211f
    TABS KRAKEN[0] verified decoded output sha256
        1258f566e799b42467de22e334e22497e823c824ef0451e56907777af1970f49
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
from typing import Optional, Tuple

SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
COMPARE_CHUNK = 1 << 20

# Annotations only. Supplying a digest explicitly is still required for a
# MATCH/MISMATCH decision; these constants never enable verification by
# themselves.
KNOWN_TARGET_PAYLOAD_SHA256 = (
    "f9c3048376d35d24ff14daee72943b54e2df839f800dfc8b589df84d0784211f"
)
KNOWN_TARGET_OUTPUT_SHA256 = (
    "1258f566e799b42467de22e334e22497e823c824ef0451e56907777af1970f49"
)


class VerifyError(Exception):
    """An argument or I/O error that prevents a comparison."""


def sha256_file(path: str) -> Tuple[str, int]:
    """Return (hex digest, byte count) for a file, read-only and streamed."""
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(COMPARE_CHUNK), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def first_divergence(a: str, b: str) -> Tuple[Optional[int], int, int]:
    """Return (first differing offset or None, size_a, size_b).

    Streams equal-length prefixes; no file is decoded or rewritten. When the
    sizes differ, the first divergent offset is the first byte past the shorter
    file, which is where a trailing byte exists in only one of the two files.
    """
    size_a = os.path.getsize(a)
    size_b = os.path.getsize(b)
    common = min(size_a, size_b)
    offset = 0
    with open(a, "rb") as fa, open(b, "rb") as fb:
        while offset < common:
            chunk_a = fa.read(min(COMPARE_CHUNK, common - offset))
            chunk_b = fb.read(len(chunk_a))
            if chunk_a != chunk_b:
                for i in range(len(chunk_a)):
                    if chunk_a[i] != chunk_b[i]:
                        return offset + i, size_a, size_b
                # Unreachable for equal-length chunks, but stay defensive.
                return offset, size_a, size_b
            offset += len(chunk_a)
    if size_a != size_b:
        return common, size_a, size_b
    return None, size_a, size_b


def check_file(path: Optional[str], flag: str) -> None:
    if path is not None and not os.path.isfile(path):
        raise VerifyError(f"{flag} is not a file: {path}")


def print_report(report: dict) -> None:
    print(f"kyty-kraken-verify: {report['status'].upper()}: {report['message']}")
    payload = report["payload"]
    if payload is None:
        print("payload=(none)")
    else:
        note = ""
        if payload["sha256"] == KNOWN_TARGET_PAYLOAD_SHA256:
            note = " ref=TABS-KRAKEN[0]-comp282-payload"
        print(
            f"payload={payload['path']} bytes={payload['size']} "
            f"sha256={payload['sha256']}{note}"
        )
    candidate = report["candidate"]
    if candidate is None:
        print("candidate=(none)")
    else:
        print(
            f"candidate={candidate['path']} bytes={candidate['size']} "
            f"sha256={candidate['sha256']}"
        )
    expected = report["expectedSha256"]
    expected_note = ""
    if expected == KNOWN_TARGET_OUTPUT_SHA256:
        expected_note = " ref=TABS-KRAKEN[0]-comp282-output"
    print(f"expectedSha256={expected if expected else '(not provided)'}{expected_note}")
    if report["byteCompare"] is None:
        print("byteCompare=(not performed: --payload and --out are both required)")
    else:
        comparison = report["byteCompare"]
        if comparison["identical"]:
            print(
                "byteCompare=IDENTICAL firstDivergentOffset=(none) "
                "warning=candidate is a byte-for-byte copy of the stored payload "
                "(no decoding happened)"
            )
        else:
            print(
                f"byteCompare=DIVERGENT firstDivergentOffset={comparison['offset']} "
                f"payloadBytes={comparison['payloadBytes']} "
                f"candidateBytes={comparison['candidateBytes']}"
            )
    print("decode=(none: this tool only hashes and byte-compares files)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--payload",
        metavar="FILE",
        help="already-extracted compressed Kraken payload (read-only, never decoded)",
    )
    parser.add_argument(
        "--out",
        metavar="FILE",
        help="candidate decoder output file (hashed and byte-compared)",
    )
    parser.add_argument(
        "--expected-sha256",
        metavar="HEX",
        help="reference SHA-256 of the correctly decoded output (64 hex digits)",
    )
    return parser


def main(argv: Optional[list] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    expected = args.expected_sha256
    if expected is not None:
        if not SHA256_RE.fullmatch(expected):
            parser.error("--expected-sha256 must be exactly 64 hex digits")
        expected = expected.lower()

    try:
        check_file(args.payload, "--payload")
        check_file(args.out, "--out")
    except VerifyError as exc:
        parser.error(str(exc))

    payload = None
    if args.payload is not None:
        payload_sha, payload_size = sha256_file(args.payload)
        payload = {"path": args.payload, "size": payload_size, "sha256": payload_sha}

    candidate = None
    if args.out is not None:
        candidate_sha, candidate_size = sha256_file(args.out)
        candidate = {
            "path": args.out,
            "size": candidate_size,
            "sha256": candidate_sha,
        }

    byte_compare = None
    if args.payload is not None and args.out is not None:
        offset, size_a, size_b = first_divergence(args.payload, args.out)
        byte_compare = {
            "identical": offset is None,
            "offset": offset,
            "payloadBytes": size_a,
            "candidateBytes": size_b,
        }

    if args.out is None or expected is None:
        status = "pending"
        if args.out is None and expected is None:
            message = (
                "no --out candidate and no --expected-sha256; "
                "nothing can be verified, result stays PENDING"
            )
        elif args.out is None:
            message = (
                "--expected-sha256 supplied but no --out candidate file; "
                "result stays PENDING"
            )
        else:
            message = (
                "--out candidate supplied but no --expected-sha256 reference; "
                "result stays PENDING"
            )
        exit_code = 0
    elif candidate["sha256"] == expected:
        status = "match"
        message = (
            f"candidate decoder output sha256 {candidate['sha256']} matches "
            f"expected {expected}"
        )
        exit_code = 0
    else:
        status = "mismatch"
        message = (
            f"candidate decoder output sha256 {candidate['sha256']} does not "
            f"match expected {expected}"
        )
        exit_code = 1

    print_report(
        {
            "status": status,
            "message": message,
            "payload": payload,
            "candidate": candidate,
            "expectedSha256": expected,
            "byteCompare": byte_compare,
        }
    )
    return exit_code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (VerifyError, OSError) as exc:
        print(f"kyty-kraken-verify: {exc}", file=sys.stderr)
        sys.exit(2)

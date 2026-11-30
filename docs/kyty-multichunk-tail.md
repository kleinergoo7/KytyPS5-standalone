# Multi-chunk tail framing — TABS metadata-tail block 0

**Scope:** documentation-only framing analysis of one real block. **No decoding,
no decoder implementation, no wiring, no boot claim, no repository source
edit.** The only new files are this document and
`tools/kyty-tail-blocks.py`; the tool performs positional, read-only PKG reads
under the existing 256 MiB budget and writes only under `/tmp`.

## Evidence tags

| Tag | Meaning |
| --- | --- |
| **[observed]** | Read directly from the extracted bytes or the NAPS descriptor by this analysis. |
| **[doc]** | Stated in `docs/pkg-kraken-format.md` (public prose-derived format notes); not verified byte-for-byte here. |
| **[inferred]** | Arithmetic or rule application combining **[observed]** with **[doc]**; a reasoned reading, not a decode. |
| **[open]** | Not settled by the sources used; listed as an open question in `pkg-kraken-format.md` §8. |

Every claim below carries one of these tags. Nothing in this document asserts
that the payload *was* decoded or *can* be decoded by current code.

---

## 1. Extraction and reproducibility

The extraction tool reuses `tools/kyty-pkg-dump-blocks.py` for FIH → CNT → outer
PFS → `naps_pkg_layout.dat` → NAPS block walk, then reads only the touched outer
blocks covering the target payload. **[observed]**

```
python3 tools/kyty-tail-blocks.py --help
python3 tools/kyty-tail-blocks.py            # tail block 0, default TABS package
```

Result of the verification run: both commands exited 0; total package bytes read
were **1,738,893** (≈ 1.66 MiB), below the 256 MiB cap. **[observed]**

- Package content id: `UP3456-PPSA06081_00-7423111174326993` **[observed]**
- NAPS mount: `0x133000000`; metadata tail base: `0x132e80000`; tail blocks: 6 **[observed]**
- Output: `/tmp/kyty-tail-blocks/UP3456-PPSA06081_00-7423111174326993/tail-0/payload.bin` **[observed]**
- Descriptor: `/tmp/kyty-tail-blocks/UP3456-PPSA06081_00-7423111174326993/tail-0/descriptor.json` **[observed]**
- Payload size 7861 bytes; SHA-256 `073237115d260a9d3de7a50e2cf39e080c0bfc1b0924f034a77a4d819582bba3` **[observed]**
- First 16 payload bytes: `02 00 00 00 00 00 00 00 89 20 2c 6c 09 dd 48 1a` **[observed]**
- Last 16 payload bytes: `90 51 c3 18 12 fe 25 00 7d e3 80 39 ea 80 60 10` **[observed]**

---

## 2. Block geometry from NAPS

The descriptor comes from the NAPS `CblockInfo` walk; no leading magic inside
the stored bytes is used. **[doc]** **[observed]**

| Field | Value | Tag |
| --- | --- | --- |
| logical block start | `0x132e80000` | [observed] |
| on-disk offset (from NAPS run base + offset) | `0x5fea0000` | [observed] |
| `comp` (stored bytes) | 7861 | [observed] |
| `uncomp` (decoded bytes) | 262144 (`0x40000`) | [observed] |
| `flags` | `0x33` (51) | [observed] |
| `evenComp` (`clen_even_minus_1 + 1`) | 4283 | [observed] |

`uncomp = 0x40000` exactly equals two times the single-chunk cap
`0x20000`; therefore this block must be treated as a **two-chunk** block, not a
single 256 KiB chunk. **[doc]** **[inferred]** A single-chunk-only geometry
check would therefore be inconsistent with this block; this document does not
assert what any current code does with it. **[inferred]**

---

## 3. EvenComp split

`EvenComp` splits the *stored* payload, independently of the uncompressed size.
**[doc]**

- chunk 0 = stored bytes `[0, 4283)` → **4283 bytes** **[observed]** **[inferred]**
- chunk 1 = stored bytes `[4283, 7861)` → `7861 − 4283` = **3578 bytes** **[inferred]**
- both stored chunks are far below `0x20000`; the split is driven by the
  uncompressed size, not the stored size **[doc]** **[inferred]**
- chunk 1 is present and non-empty; the edge cases `EvenComp == 0` and
  `EvenComp == comp` do not apply here **[observed]** (see §8 of
  `pkg-kraken-format.md` for those unresolved cases) **[open]**

Only the byte boundary is established. Nothing here says how many output bytes
each chunk produces or where chunk 1's output is placed. **[open]**

---

## 4. Flag byte `0x33`: per-chunk nibbles

Flags are composed as `kde_predictor | (shuffle_idx << 4)`; bit meanings are
defined per chunk in `pkg-kraken-format.md` §2.3. **[doc]**

`0x33 = 0b0011_0011` → low nibble `0x3`, high nibble `0x3`. **[observed]**

| Bit | Value here | Scope | Documented meaning | Tag for meaning |
| --- | --- | --- | --- | --- |
| `0x01` | set | chunk 0 | sub/delta literal model | [doc] |
| `0x02` | **set** | chunk 0 | chunk uses newLZ | [doc] |
| `0x04` | clear | chunk 0 | no documented meaning | [doc] |
| `0x10` | set | chunk 1 | sub/delta literal model | [doc] |
| `0x20` | **set** | chunk 1 | chunk uses newLZ | [doc] |
| `0x40` | **clear** | chunk 1 | restart (fresh decoding window) | [doc] |
| `0x80` | clear | — | no documented meaning | [doc] |

Key correction to the working question "chunk 1 newLZ + restart?": the newLZ
bit **is** set for both chunks, but the restart bit `0x40` is **not** set in
this block. **[observed]** **[doc]** Consequently the documented reading is
that chunk 1 *continues* chunk 0's output window and may back-reference it,
rather than starting a fresh window. **[doc]** **[inferred]** The final output
placement of even a restarted chunk 1 is an open question, and does not arise
for `0x33`. **[open]**

---

## 5. Chunk starts: seed prefixes

A newLZ chunk is documented to begin with an 8-byte literal seed copied to the
output before entropy data. **[doc]**

### Chunk 0 (stored offset 0)

- bytes: `02 00 00 00 00 00 00 00` **[observed]**
- little-endian u64 value: `2` **[inferred]**
- printable-ASCII check: **no** — none of the eight bytes is printable ASCII,
  so they do not spell an ASCII word **[observed]**
- under §3.1 this is read as the chunk-0 seed because `0x02` (newLZ, chunk 0)
  is set **[doc]** **[inferred]**

### Chunk 1 (stored offset 4283)

- bytes: `89 20 2d 50 0a 94 48 66` **[observed]**
- little-endian u64 value: `7370303562207535241` **[inferred]**
- printable-ASCII check: **no** — only byte `0x20` (space) is printable; the
  run does not spell an ASCII word **[observed]**
- the newLZ bit for chunk 1 is set, but the restart bit is clear **[observed]**,
  and §8 question 5 explicitly leaves open whether a continuing chunk 1 has
  its own seed at all **[open]**; therefore these 8 bytes must **not** be
  asserted to be a seed. They may instead be the start of an entropy-array
  header. **[inferred, unconfirmed]**
- arithmetic only (not a decode): the first byte `0x89` has bit 7 set and bits
  4..6 equal to `0`, which §4.1/§4.2 would call a short *stored* array, giving a
  12-bit source length of `(0x9 << 8) | 0x20 = 2336` from the next byte.
  This is a hypothesis derived from documented bit positions, not a verified
  parse. **[inferred]** **[open]**

So the "ASCII seed" hypothesis is **not supported** for either chunk start in
this block: neither 8-byte run is ASCII text. **[observed]** This says nothing
about other blocks. **[open]**

---

## 6. Control bytes

After a newLZ seed comes a control byte; a set high bit (`0x80`) selects excess
framing, with the low six bits counting trailing excess bytes. **[doc]**

| Chunk | Byte offset in payload | Byte | High bit | Low six bits | Reading | Tag |
| --- | --- | --- | --- | --- | --- | --- |
| 0 | 8 (`evenComp` base + 8) | `0x89` | set | 9 | excess framing selected; count 9 | [observed] + [doc] → [inferred] |
| 1 | 4291 (`evenComp` base + 8) | `0x02` | clear | 2 | no excess framing | [observed] + [doc] → [inferred] |

Caveats that must not be skipped:

- The `0x89` at payload offset 8 is the byte *after* chunk 0's first 8 bytes;
  calling it a control byte relies on the §3.1 seed rule and the chunk-0 newLZ
  bit. **[doc]** **[inferred]**
- The `0x02` at payload offset 4291 is only a control byte if chunk 1 actually
  starts with a seed; §8 question 5 leaves that undecided. **[open]** If it is
  not a seed, `0x02` is just an unidentified payload byte. **[inferred]**
- The documented excess bytes are *trailing* bytes of the chunk; their exact
  continuation rule and maximum count are open, and this analysis does not
  locate or validate them. **[doc]** **[open]**
- No byte was decoded as a literal, command, offset or match length; the u64
  values and the `2336` above are arithmetic only. No decode happened. **[observed]**

---

## 7. What a general two-chunk decoder would have to consume, in order

This section is a **checklist derived from the format notes**, written to scope
future work. It is not an implementation, not a port, and not a claim that
current code does any of it. **[doc]** **[inferred]**

1. **Descriptor first.** Take `comp`, `uncomp`, `flags`, `evenComp` and the
   on-disk offset from NAPS; there is no in-payload header to validate.
   **[doc]** **[observed]**
2. **Split the stored bytes** at `evenComp`: chunk 0 = `[0, evenComp)`, chunk 1
   = `[evenComp, comp)`. **[doc]** **[observed]**
3. **Decide per chunk whether it is newLZ** from its own nibble (`0x02` for
   chunk 0, `0x20` for chunk 1); a non-newLZ chunk is a bare entropy array.
   **[doc]** **[inferred]**
4. **For a newLZ chunk**, read the documented 8-byte seed (chunk 0 here) and
   then the control byte; if the control byte's high bit is set, account for
   the trailing excess substream before/while reading the arrays. **[doc]**
   **[inferred]** For this block that means chunk 0's `0x89` would select
   excess framing and chunk 1's seed/control interpretation is unresolved.
   **[observed]** **[open]**
5. **Parse the four entropy arrays in order** — literals, commands, offsets,
   packed literal/length — each with its own header, decoding offsets from the
   forward end and lengths from the backward end of the shared window.
   **[doc]** **[inferred]** Array type 1/3/5 are rejected rather than guessed.
   **[doc]**
6. **Apply per-chunk literal model** (sub/delta vs raw) from the literal bit;
   the exact delta source is open. **[doc]** **[open]**
7. **Emit chunk 0 output** starting at output position 0, capped at `0x20000`.
   **[doc]** **[inferred]**
8. **Handle chunk 1 according to the restart bit.** Here it is clear, so the
   documented reading is one shared window in which chunk 1 may back-reference
   chunk 0; the final placement of a restarted chunk 1 into the 256 KiB block
   is not needed for this block and remains open. **[doc]** **[inferred]**
   **[open]**
9. **Validate** the produced size against `uncomp` and reject on mismatch; no
   such validation has been run here. **[doc]**

Steps 4–9 are all unexecuted for this block. The extraction tool stops at step
2's byte split and the first-byte inspections in §5–§6. **[observed]**

---

## 8. Non-claims

- No decoder, entropy reader, LZ window or output buffer was implemented or
  exercised. **[observed]**
- No output SHA-256, decompressed size, file listing or boot result is claimed.
  **[observed]**
- No repository source was edited; the earlier `ListFiles` probe result in
  `/tmp/kyty-tail-probe.md` was a separate, read-only investigation and is not
  evidence that this block decodes. **[observed]**
- Anything not tagged **[observed]** or a direct arithmetic consequence is
  explicitly **[inferred]** or **[open]** and must be settled from a clean-room
  format source before implementation. **[doc]**

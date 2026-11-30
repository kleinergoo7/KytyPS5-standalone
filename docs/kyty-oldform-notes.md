# Old-form RLE alphabet and code-length format — research notes

**Scope:** documentation-only. No implementation, no wiring, no decode/boot
claim. No GPL-3.0 source was read. Nothing outside this file was created or
modified.

**Allowed sources used:**

- `docs/pkg-kraken-format.md` (the repo's factual bitstream specification);
- `/tmp/kyty-oracle-vectors.md` and `/tmp/kyty-oracle-tables.md`, **numbers only**;
- read-only Python byte inspection of `/tmp/kyty-target-comp282.bin`, a single
  positional read of at most 1 KiB starting at byte offset 14;
- **header comments only** of `src/common/pkg/kraken/huffmanTables.h` and of
  `src/common/pkg/kraken/huffmanTables.cpp` (the leading comment block). The
  implementation bodies of those files were not used as evidence.

Everything below is either a quotation of one of those sources, an arithmetic
consequence of the recorded numbers, or a hypothesis explicitly labelled as
such.

---

## (a) What the existing old-form parser assumes

The header comment block of `huffmanTables.cpp` documents the alphabet as
follows (verbatim, lines 15–21 of that file):

> // Old run-length code-length alphabet (original design, consistent with the
> // 11-bit code-length limit stated in the format notes). Symbols are 4 bits:
> //   0..11  literal code length (0 = unused, 1..11 = code length in bits)
> //   12     repeat the previous non-zero length 3..6 times (2 extra bits)
> //   13     repeat zero 3..6 times (2 extra bits)
> //   14     repeat zero 7..22 times (4 extra bits)
> //   15     end of table; remaining entries are unused

So the documented assumptions are:

| Symbol (4 bits) | Documented meaning | Extra bits |
| --- | --- | --- |
| `0..11` | literal code length; `0` = unused, `1..11` = length in bits | 0 |
| `12` | repeat previous **non-zero** length 3–6 times | 2 (LSB-first) |
| `13` | repeat zero 3–6 times | 2 |
| `14` | repeat zero 7–22 times | 4 |
| `15` | end of table; all remaining entries unused | 0 |

The header `huffmanTables.h` adds, in its comments (lines 19–36): there are two
encodings, "old" run-length (supported) and "new" Golomb-Rice with fluff/range
tables (deferred); the form selector is a **one-bit** field read from the
forward bit reader (`0` = old run-length, `1` = new Golomb); the old form parses
`count` lengths into `out`, with `0` denoting an unused symbol, and a run that
would overrun `count` is treated as corrupt. The canonical LUT comment restates
the 11-bit maximum, which the format document also records at §4.3.

The format document §4.4 describes the old encoding more generically and does
**not** give the symbol table:

> **Old encoding** — a run-length form: lengths are emitted as (length, run
> count) pairs.

It explicitly lists "alphabet size" and the selector bit among the open questions
(§8, item 9). So the 4-bit/16-symbol alphabet above is an **original design
decision** of this repo, not a format fact established by the public prose
documentation.

---

## (b) The exact divergence

### Oracle numbers used (from `/tmp/kyty-oracle-tables.md` only)

- The only Huffman array is Lit: type `2` (huff2way), `byteStart=9`,
  `byteEnd=223`, `headerSize=5`, Huffman source = global payload bytes
  **14..222 inclusive** (209 bytes), `outLen=281`.
- Code-length bit region: relative bits **0..223 (exclusive)** inside the
  Huffman source, i.e. **global bits 112..335 (exclusive)**.
- Compressed data begins at Huffman-source byte 28 = global payload byte 42
  (global bit 336). The 223-bit code-length region therefore ends at global bit
  335, with the last 7 bits living in payload byte 41.
- `variant = old-rle`, `numSyms = 43`; the observed length array has 43 nonzero
  entries, the first at **index 10** (`10:6`) and the last at `122:7`.
- `length[0] = 0` (index 0 is unused). Histogram of the 43 nonzero lengths:
  `4:5, 5:13, 6:14, 7:5, 8:6`; the sum of 2^-length is 1.000000.

### Byte-level observation at the start of the region

The positional read from offset 14 begins:

```
0014  51 73 08 e1 e5 ef ea 4a 4b 48 92 45 df 2a 45 4a  Qs.....JKH.E.*EJ
```

Global bit 112 is the low bit of byte 14 (`0x51` = `0101 0001b`). Reading the
first four bits LSB-first (the bit-reader direction recorded in the format
document §7) gives `1,0,0,0` → symbol value **1**. Under the documented alphabet
in (a), symbol 1 is a literal length, so the parser writes:

> **parsed `len[0] = 1`**, whereas the oracle requires **`len[0] = 0`**.

This is the first divergence, and it occurs at the very first symbol. The next
full 4-bit symbols under the same documented reading are
`1, 5, 3, 7, 8, 0, 1, 14, ...` at relative bits `0, 4, 8, 12, 16, 20, 24, 28, ...`;
the oracle's first nonzero entry is not until index 10, which the documented
mapping does not produce.

### Stop-bit divergence

Applying only the documented alphabet and the LSB-first bit order to the bytes
read above (arithmetic simulation of the documented rules, not a decoder):

| Budget assumed by the reader | What stops it | Stop bit (global / relative to bit 112) | Entries filled |
| --- | --- | --- | --- |
| `count = 43` (`numSyms`) | symbol `14` at relative bit 44 with 4 extra bits = 10 → zero-run of 17, pushing position from 41 to 58, past the 43-entry budget | **164 / 52** | 58 (overshoot) |
| `count = 256` (full byte-symbol table) | first end-of-table symbol `15`, at relative bit 96 (global 208), consumed through global bit 212 | **212 / 100** | 84 |

The oracle says the code-length region runs to **global bit 335** (relative
223) and that compressed data starts at byte 42. Therefore:

> Documented old-form reading terminates at **164** (43-entry budget) or
> **212** (256-entry budget), while the true region ends at **335** — a shortfall
> of 171 or 123 bits respectively.

Early `14` and `15` nibbles (at relative bits 28, 36, 40, 44, 96, 144, 168,
180) show that at least some of these positions are extra bits or different
control codes in the true format; the documented 4-bit framing cannot be
right. Note also that 223 is not divisible by 4 (55 whole nibbles + 3 bits), so
even a correct fixed-width 4-bit alphabet would end mid-symbol — the extra-bit
widths must be included in the 223-bit budget.

---

## (c) Three concrete alphabet hypotheses, each with a predicted first symbol

All three are **hypotheses only**. Each is written so that parsing the single
first symbol of the region, or locating the end of the region, discriminates it.
"First symbol" below means the value written at `len[0]` when the hypothesis is
applied to the observed first four bits `1000` (LSB-first → nibble value 1) of
byte `0x51`.

### H1 — Different literal-offset mapping (one-based symbol numbering)

Suppose the literal symbols are numbered `1..11` for lengths `1..11` and the
symbol value `0` is not "length 0" but an escape; equivalently, for the literal
range the actual length is `symbol - 1`. Symbol `1` then means "unused/zero".

- **Predicted first symbol:** `len[0] = 0` — **matches** the oracle's index 0.
- **Test by parsing:** apply `length = symbol - 1` across the region and compare
  the resulting 43 nonzero `(index:length)` pairs and the length histogram with
  the oracle's `10:6, ..., 122:7` / `4:5,5:13,6:14,7:5,8:6`. A global shift
  would move every length down by one, so a single mismatch (e.g. symbol `10`
  needing length 6 where the raw nibble stream supplies 3 at relative bit 8)
  falsifies the simple form; a hybrid where only zero-length codes are shifted
  needs a separate rule for nonzero literals.
- **Why it is attractive:** it fixes the index-0 divergence without changing
  where the control codes sit, but by itself it does **not** move the stop bit
  from 212/164 toward 335.

### H2 — Paired (length, run count) alphabet, with code 1 as a zero-run

The format document §4.4 says the old form emits "(length, run count) pairs".
Suppose the 4-bit value is not a literal length but a length/run class, and
value `1` is a **zero-run** code with 4 extra bits. The following bits at
relative 4..7 are `1,0,1,0` → extra value 5 (LSB-first). A base of 5 would give
a run of `5 + 5 = 10` zeros, exactly covering indices 0..9 and leaving index 10
for the first nonzero length.

- **Predicted first symbol:** `len[0] = 0` as the first entry of a **10-long zero
  run** — **matches** the oracle's index 0 and its first nonzero index 10.
- **Test by parsing:** try extra widths 2 and 4 with bases 1/5/7/9 for value 1;
  for each, check (i) that the run ends at exactly index 10, (ii) that the next
  code yields length 6 for symbol 10 as the oracle requires, and (iii) where
  the end-of-table code falls. The quick falsifier is (ii): with a 4-bit extra
  field the next full nibble is at relative bit 8 with value 3, so the mapping
  would have to turn 3 into 6 — if it cannot, this hypothesis is rejected.
- **Why it is attractive:** it explains both the zero at index 0 and the early
  apparent "control" nibbles being extra bits rather than codes.

### H3 — Wider symbols / reassigned control codes (different repeat values and end marker)

Suppose the symbol width is not 4 bits but **5 bits** (32 symbols), with the
extra 16 codes used for zero/length runs and a different end marker; the
literal-offset mapping stays as in H1 (so a literal value `v` maps to length
`v - 1`). The first five bits of byte `0x51` are `1,0,0,0,1` → value **17**
(LSB-first), which falls in the run-code half. Alternatively keep 4 bits but
make value `14` the end marker and `15` a long zero-run, while shifting literal
values so symbol 1 still means length 0.

- **Predicted first symbol:** the first word decodes as a **run code**, so
  `len[0] = 0` (not a literal length) — **matches** the oracle's index 0 under
  either variant. If instead the literal mapping of (a) is kept unchanged, the
  predicted first symbol is a literal length **1** and the hypothesis is
  immediately falsified by the index-0 check.
- **Test by parsing:** align the region at global bit 112 with 5-bit words (or
  with 4-bit words under the reassigned end marker), require the first decoded
  entry to be `0`, require a nonzero entry of length 6 at index 10, and require
  the end marker to consume the last bits at global bit 335. The observed
  nibble-15 positions at relative bits 96/144/168/180 must be reclassified as
  extra bits or literals under the new assignment; a parse that still stops at
  relative 100 (global 212) is falsified.

---

### Discriminator summary

| Hypothesis | Predicted `len[0]` | First-symbol test against oracle (`len[0]=0`) |
| --- | --- | --- |
| H1 literal-offset shift | 0 | passes; must then be checked against the 43 length pairs |
| H2 code 1 = zero-run, paired length/run | 0 (run of ~10) | passes only if the run ends at index 10 and the next code gives 6 |
| H3 5-bit symbols / reassigned controls | 0 (run code) | passes only if the new end marker lands at global bit 335 |

No hypothesis is asserted as correct here. The only established facts are the
documented alphabet quoted in (a), the first-nibble value 1 at global bit 112,
the parsed-versus-expected index-0 mismatch, and the 164/212 versus 335 stop-bit
mismatch.

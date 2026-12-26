# Firefly Infected Trials

| | |
|---|---|
| **Points** | 150 |
| **Author** | jasuskixd |
| **Input** | `Firefly_Infected_Trials.json` |
| **Flag** | `BYPASS_CTF{7h3_1mp05518l3_m4ch1n3_dr34m3d}` |

## TL;DR

The JSON is a chain of encrypted puzzles. Each answer is the key to the next page.

1. **Stage 1:** 33 single puzzles (`L01` to `L33`). Page 34 is an ASCII token.
2. The token decrypts `sealed_archive`, which holds a second JSON.
3. **Stage 2:** a GF(2) linear system gives a "dispatch" string, which unlocks 19 batches of two puzzles each. Record 20 is the flag.

There is no crypto weakness to exploit. The work is solving 71 small puzzles exactly, most of them with corrupted data.

Replay everything with `files/run_all.sh` (Python 3.10+, `numpy`, `numba`, `z3-solver`).

## Stage 1: the chain

The `register` object describes the encryption:

```text
key    = SHA256(compact JSON of previous result)
stream = SHA3-256(key || nonce || counter_u32be), counter from 0
page   = ciphertext XOR stream
digest = SHA256(page)
```

The `digest` field makes this pleasant: a wrong answer never matches, so every step is confirmed before moving on.

```python
def dec(i, res):
    p = D['sealed_experiments'][i]
    k = hashlib.sha256(json.dumps(res, separators=(',', ':'), ensure_ascii=True).encode()).digest()
    c = bytes.fromhex(p['ciphertext']); n = bytes.fromhex(p['nonce'])
    s = b''; j = 0
    while len(s) < len(c):
        s += hashlib.sha3_256(k + n + j.to_bytes(4, 'big')).digest(); j += 1
    m = bytes(a ^ b for a, b in zip(c, s))
    return m if hashlib.sha256(m).hexdigest() == p['digest'] else None
```

### Worked example: L01

17 gates with known wiring and unknown type. Thirteen trace rows each contain one wrong bit. For each gate, count mismatches for all six types and take the lowest:

```text
gate 0   OR   1 mismatch    XOR  45   AND 74
gate 1   NOR  2 mismatches  XNOR 56   AND 70
```

The mismatches total exactly 13, as stated. This "minimum disagreement" idea solves most of the noisy puzzles.

### All stage 1 puzzles

| # | Puzzle | Method |
|---|---|---|
| L01 | Unknown gates, noisy | Fewest mismatches per gate |
| L02 | Unknown gate inputs, noisy | Fewest mismatches over all input pairs |
| L03 | Gates with only some outputs tapped | Brute force, 4^4 after fixed gates |
| L04 | Reversible gates in unknown order | All 9! orders. 90 fit, all giving the same input |
| L05 | Two wrong gate labels | Compare each gate with its trace |
| L06 | ROBDD node counts | Count distinct subfunctions per level whose halves differ |
| L07 | Exact signal probability | Enumerate 2^13 inputs with fractions |
| L08 | Minimal sum of products | Exact cover search with tie-breaks |
| L09 | SAT | Brute force, one model |
| L10 | Three-valued gates, noisy | Fewest mismatches |
| L11 | Unknown multiplexers, noisy | Fewest mismatches over (a, b, c) |
| L12 | Sorting network with swap bits | Undo swaps in reverse |
| L13 | GF(2)[t] multiplication | Inverse by extended Euclid |
| L14 | Least and greatest fixed points | Iterate from all 0 and all 1 |
| L15 | Weighted model count | Brute force 2^14 |
| L16 | Transport-delay waveform | Event queue simulation |
| L17 | Affine accumulators, off-by-one noise | Least squares, then round. 12 bad cells, as stated |
| L18 | Noisy parity | Brute force over mask and bias |
| L19 | Minimum hitting set | Brute force |
| L20 | Maximum weight independent set | Brute force |
| L21 | Walsh spectrum | Inverse transform |
| L22 | Unknown LFSR | First 9 bits are the state. Brute force the mask |
| L23 | Fault propagation | Simulate each flipped wire, inputs included |
| L24 | Permutation cycles | Compose and count |
| L25 | Distinguishing words | Shortest-first search |
| L26 | Toggle sensitivity | Full truth table |
| L27 | Shuffled probe columns | Match full traces |
| L28 | Hamming distance | Popcount of XOR |
| L29 | Affine orbit | Simulate to first repeat |
| L30 | SAT backbone | AND and OR over all models |
| L31 | Accepted word counts | DP modulo 1000000007 |
| L32 | Weighted threshold fit | Brute force 512 masks |
| L33 | XOR constraints | Contradictory (`[7,7,1]`), so the answer is `[]` |

L33 gives the token:

```text
29f14f58e2172cf056fd421ac309230a2667ddba48e239d087505d3788d1dbbd
```

## Opening the sealed archive

```text
key    = SHA256(token)
stream = HMAC-SHA256(key, nonce || counter_u32be)
output = zlib_inflate(base64_decode(data) XOR stream)
```

The result is 245156 bytes and its SHA-256 matches the descriptor (`36d5b045...`).

## Stage 2: the second set

### Dispatch

Each 64-bit block is hidden behind 64 parity observations: `parity(mask[row] AND block)`. Every block has full rank, so Gaussian elimination over GF(2) gives one answer. The CRC32 matches:

```text
DISPATCH-5046693F11014701A87C8C3F8CB592D3EEE7A8B38E13A2AA
```

### Record encryption

```text
stream = SHAKE256("IL" || sequence_u32be || previous)
record = zlib_inflate(ciphertext XOR stream)
```

`previous` is the dispatch for record 1, then the previous batch's two answers joined by a newline. There is no digest here, but zlib's header and Adler-32 checksum reject wrong answers. The drawback is that a rejection does not say which of the two answers is wrong.

### All batches

| # | Puzzle A | Puzzle B |
|---|---|---|
| 1 | Reversible cellular automaton: brute force 256 rules, rewind 3612 steps | Missing image bits: GF(2) elimination, CRC check |
| 2 | Two mixed polynomials (below) | Viterbi with lexicographic tie-break |
| 3 | VM with unknown opcodes and register order (below) | Unknown moduli: 4! maps, reverse the program |
| 4 | Nonogram with missing runs: line patterns, propagation, search | `p` maps the `p^k` column to the `p^(k+1)` column |
| 5 | Two-value subset sum: meet in the middle, 2^18 per side | Quadratic assignment: branch and bound over 11! |
| 6 | Bin packing: ordered search | 16-bit VM: 7! opcode maps |
| 7 | CRT with 5 bad channels: try all C(24,5) exclusions | Packed VM: recover field order and masks, then as batch 3 |
| 8 | Graph from noisy neighbour sums: random subset solving | Seating constraints: backtracking |
| 9 | Postfix operators: 6! maps, 30 of 35 agree | Killer-style Latin square: z3 |
| 10 | Masked instruction bus: majority vote, 4! maps | Hamming(7,4) with unknown wiring: majority vote, correct, CRC |
| 11 | Noisy quadratic over F257: random subset solving | Weighted CYK parse |
| 12 | Triangular quadratic map: linear solve per product pair | Weighted 4-colouring: branch and bound |
| 13 | Stable matching: 9! with pruning | Grid from noisy projections: random subset solving |
| 14 | Mealy machine: invert per state | Noisy affine map: Walsh transform (below) |
| 15 | Polyform exact cover | Two mixed integer models (below) |
| 16 | Affine maps over F65537: two points each, then reverse | Integer updates undone in reverse |
| 17 | Bit permutation plus common parity: random subset solving | Subset sum with cube check: meet in the middle |
| 18 | Polygon triangulation: interval DP | Balanced min-cut: enumerate C(21,10) |
| 19 | Noisy quadratic S-box: random subset solving over 37 monomials | Bit permutation and mask: fewest mismatches |

### Puzzles worth explaining

**Batch 2, two polynomials without labels.** Each point gives `{f(x), g(x)}` in unknown order, with nine corrupt pairs. The sum and product do not depend on order:

- `S = f + g` has degree 7 and `P = f * g` has degree 14.
- Berlekamp-Welch decodes both. For `P`, 36 points and degree 14 allow 10 errors, so 9 is fine.
- `S^2 - 4P = (f - g)^2`, so take a polynomial square root. Then `f` and `g` are `(S ± D) / 2`.

**Batch 3, scrambled VM.** Try all 5040 opcode maps. For each one, simulate the traces and keep, for every export slot, the registers whose value always matches. Wrong maps quickly leave a slot with no candidates. One map survives and also fixes the register order. Every operation is invertible, so the 2600-instruction program runs backwards.

**Batch 8, a wording trap.** The seating data has `"kind": "before", "value": 0`. Reading 0 as "false" gives a unique but wrong seating, the exact mirror image of the right one. The value is filler: `before` always means `a` is earlier than `b`.

**Batch 14, noisy linear map.** This is learning parity with noise in 20 variables. A Walsh-Hadamard transform over 2^20 entries scores every mask at once. The right mask scores 91 to 95 out of 95, while the runner-up is at most 49.

**Batch 15, the majority is wrong.** Instrument A mixes two exact integer models. Sampling nine rows at a time finds both, with 25 and 23 supporting rows. The puzzle says 25 rows are bad, so the 23-row model is the genuine one. Instrument B confirms it with exactly 37 rejected rows, against 73 for the other model.

## Flag

Answering batch 19 decrypts record 20, which is plain text:

```text
BYPASS_CTF{7h3_1mp05518l3_m4ch1n3_dr34m3d}
```

## Takeaways

- Use the built-in checks (digest, CRC, zlib) as an oracle, and never move on without one.
- With sparse errors, either count mismatches per hypothesis or solve random subsets until one fits.
- Compare the number of errors found with the number stated. A match is strong evidence.
- A unique solution is not proof of the right reading, as the seating puzzle shows.

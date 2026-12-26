# Cordyceps Census (200 pts)

**Author:** jasuskixd  
**Flag:** `BYPASS_CTF{cordyceps_census_d2cb6be32e9057854b43abc5ade69799}`

> A handwritten quarantine register was transcribed shortly before its keeper disappeared. The final entries point to an account that was deliberately buried.

## Overview

The file `Cordyceps_Census.csv` is a chain of 55 encrypted records. The first row is a JSON control block:

- second set, count 55
- stream: `XOR SHAKE256(domain ASCII || sequence u32be || previous UTF-8)`, then zlib inflate
- domain `"CC"`

Once decrypted, each record is a CSV with the columns `record,name,specification,observations`. Each record holds one or two puzzles. The observations are JSON lists of `{name, json}` or `{name, base64}`.

## The chain

The `previous` input is the canonical answers of the preceding record in printed order, joined by LF with no trailing LF. Record 1 uses a dispatch string recovered from a starter puzzle.

```python
key = shake_256(b"CC" + n.to_bytes(4, "big") + prev).digest(len(ct))
text = zlib.decompress(bytes(a ^ b for a, b in zip(ct, key))).decode()
```

This makes the chain self-verifying. A wrong answer produces a garbage keystream, and the next record fails with a zlib "incorrect header check". So every answer is checked by the next record. A puzzle's own `answer_sha256`, when present, gives an extra check.

The workflow:

1. A driver (`run.py N`) decrypts record n and looks up a solver by puzzle name.
2. An unknown name prints `NEED SOLVER: <name>` plus the spec.
3. I wrote a solver, cached the answer, and reran.
4. Record 55 is not a CSV. It decrypts directly to the flag.

## Puzzle techniques

Across the 54 puzzle records, the techniques included:

| Area | Examples |
|---|---|
| Optimisation | min-cost flow (OR-Tools), branch-and-bound scheduling (Red Dispatch), brute force over 352k partitions (Balanced Severance) |
| Modular algebra | discrete log in F65537, CRT, Gaussian elimination mod p, Berlekamp-Welch Reed-Solomon decoding (Numbered Shares) |
| Robust fitting | RANSAC for affine maps, projective maps over F257, rational homographies, and integer models with an interaction term (Ghost Instrument, Interaction Ghost) |
| Signal and coding | spread-spectrum despreading with Hamming(7,4), Goertzel decoding, Viterbi, arithmetic decoding with `Fraction` |
| Automata | Mealy-machine inference from compound traces (State Echo), state-bus decoding |
| Data forensics | journal replay with rollback (Directory Rollback), ledger reconciliation with clock-offset correction (Copper Ledger), base32 with a permuted alphabet and CRC filtering (Reordered Alphabet) |
| Search | meet-in-the-middle subset search, exact cover DFS, Dijkstra |

Many puzzle types were shared with the Firefly archive, so existing solvers were reused.

## Selected solves

**Numbered Shares.**
- The x index is hidden. The first two fields of each share are `x²+17x+9` and `x³+3x`, so x can be recovered uniquely.
- The third field is a degree-11 polynomial with 9 bad points out of 40.
- Berlekamp-Welch with an error locator of degree 9 recovers it. The polynomial has 12 coefficients, so `40 - 2*9 = 22 ≥ 12` and decoding works.
- The result matched the published hash.

**Hidden Dendrite.**
- Each pair has 7 replicate measurements, 2 of them altered, so the mode (≥5 agreeing) is the true value.
- Agglomerative merging on the minimum pairwise height gives the tree. Every cluster pair had a single common distance, which confirms it is ultrametric.

**Signed Road Register.**
- Constraints are `pos[b] - pos[a] = d`, and 6 are false. I built random spanning trees and kept the one with exactly 6 violations.
- The sign convention was settled by the answer hash.

**State Echo.**
- First emissions are trusted and give the 44-entry output table.
- Outputs at positions ≥3 identify the hidden state, so consecutive states give transitions directly. Only position 2 was ever wrong.
- The table decodes the recording, ending in the trusted final state with a matching CRC.

**Copper Ledger.**
- Offsets come from the mode of five consistent raw-minus-trusted values per terminal.
- Payments and credits are grouped by terminal, auth, rate and converted amount, with rounding done as `(2nA + d) // 2d` (ties up).
- Replaying payments and refunds leaves exactly 11 accounts that differ from the reported closing balance, as the spec says.

**Serpentine Film.**
- Pixels are XORed with `mask ^ 17`, odd rows are reversed, and row y is taken from 0.
- The 32 indexed pixels map through the base32 alphabet to the message, which matched its hash.

## Final step

After record 54's answers were fed in, record 55 decrypted directly:

`BYPASS_CTF{cordyceps_census_d2cb6be32e9057854b43abc5ade69799}`

## Takeaways

- Self-verifying chains let you trust each step without a checker. Build a driver that stops on the first unknown puzzle.
- When a convention is ambiguous (axis order, sign, sort order), test every variant against the next record or a hash instead of guessing.
- RANSAC with exact integer or rational solves handles most "some observations are false" puzzles.

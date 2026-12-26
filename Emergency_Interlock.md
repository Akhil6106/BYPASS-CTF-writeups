# Emergency Interlock — BYPASS CTF Writeup

| | |
|---|---|
| **Category** | Forensics / Hardware |
| **Points** | 100 |
| **Author** | `jasuskixd` |
| **Flag** | `BYPASS_CTF{0n3_m0r3_h34r78347}` |

> A portable recorder found in the hospital basement captured the final activity of a safety interlock. The electrical lines were rewired after a fault, and some of the readings are incomplete. Patterns in the observed signals suggest the circuit was trying to preserve a message before it failed.

## TL;DR

The file is a **VCD (Value Change Dump)** logic capture of 10 multiplexed serial modules. Decoding them gives the first key. Two `$comment` blocks hold the protocol description (`CONTROL4`) and a base64 notebook (`NOTES4`) of **21 sealed notes**. Each note's answer decrypts the next one, and note 21 is the flag. It's the same sealed-notes format as this author's other challenges.

---

## 1. The VCD

Signals: `clk`, `valid`, `reset`, `cal`, `module[3:0]`, `line`.

`CONTROL4` explains the rules:

- Each module samples on its own clock edge (rising or falling).
- `reset=1` starts a new word and sets the line's start level. `valid=1, reset=0` captures one bit.
- A word is **8 data bits + 1 even parity bit**. Data is either LSB-first or MSB-first per module.
- **Differential line coding:** the line toggles only when the logical bit equals an unknown fixed value `t ∈ {0,1}`.
- `cal=1` marks the 3 training words `[150, 59, 208]`. Everything else is data (9 words per module).

### Decoding

1. Parse the VCD and record a snapshot of every signal at each clock edge.
2. For each module, keep only snapshots on its sampling edge with `module == m` and no `x`/`z` values ("ignore all other edge values").
3. Group into words, then turn line levels into bits: `bit = t if level != previous else 1−t`.
4. Try all 4 combinations of {LSB, MSB} × {t=0, t=1}. Exactly one reproduces the training bytes.

Every module decodes cleanly with all parity bits valid. The 90 data bytes, in hex, are the native token `8a86e5f0…b068`.

## 2. Sealed notes

```
key_n     = SHA256(previous_answer || salt)
keystream = HMAC-SHA256(key_n, u16be(n) || u32be(counter))
plaintext = zlib.decompress(base64(body) XOR keystream)
```

## 3. The 21 notes

| # | Puzzle | Approach |
|---|---|---|
| 1 | Two instruments, affine model with a coherent **decoy model** (majority in A!) | Permutation by vote. Brute force gain/bias on quantised readings. RANSAC finds **both** models in A; the genuine one is the model whose reject counts match *both* stated bad counts (A=25, B=37) |
| 2 | Key/door/switch maze with a timed gate and terrain cost | Dijkstra on (position, keys, doors, switch bits, time mod 5), heap ordered by (time, move string) for the lexicographic tie-break → `124|UUULL…` |
| 3 | Canonical Huffman + lane interleave + 2 bit bursts | Brute force missing lengths × burst positions, check CRC |
| 4 | Reversible VM: unknown opcode bijection + register export permutation | Try 7! opcode maps; prune with register-operand ranges and per-slot candidate intersection over 120 traces. One survivor, then run the program backwards |
| 5 | Mealy machine from compound traces | First outputs are trusted → output table. Next-state = majority over which state's output matches the 2nd emission. Decode the recording, check terminal state + CRC |
| 6 | 9-tap filter with bias, rotated ring | RANSAC kernel, try each rotation, invert, CRC |
| 7 | Reversible 2-row cellular automaton | Brute force rule (256) × rotation (47) on calibrations, then rewind 3612 steps. The rotation direction matters (integer rotate-left → 22) |
| 8 | VM again, plus 3-byte instruction packing | Field order/masks by vote over fixtures, then as note 4 |
| 9 | 6×6 projection grid with 7 false readings | RANSAC on exact linear solves |
| 10 | GF(2) parity image | Gaussian elimination, CRC |
| 11 | Degree-2 Boolean byte permutation | RANSAC per output bit over 37 ANF monomials, build the full S-box, invert |
| 12 | Rational function over GF(65537), 12 faults | Linearise `N(x) − y·D'(x) = y·x⁴`, RANSAC |
| 13 | Letter-labelled affine cell updates | Changed cell = target index. Solve `(j, a, b)` from probe pairs, undo the program |
| 14 | Bit permutation + common parity, 32-bit | Generic affine GF(2) fit per output bit, invert |
| 15 | 4-byte packed VM with XOR/ADD/ROL/SWAP | Field order + masks by vote, 4! opcode maps checked against traces, run backwards |
| 16 | Quadratic polynomial over GF(257), 18 false | RANSAC with 29 unknowns |
| 17 | GF(31) affine 6-channel CBC-style chain | Channel permutation by vote, RANSAC affine map (9 bad IDs), invert block by block |
| 18 | Order-11 linear recurrence, one bad value per trace | First post-seed value gives a clean linear equation per trace. RANSAC, verify each trace has exactly one mismatch, forecast |
| 19 | Dual-tone codebook from training WAV | Learn tone pairs (clock factor 0.975), run-length decode, check sync + CRC |
| 20 | Affine bijections per letter | Fit each from probe pairs (vote), undo the program |
| 21 | — | Plain text flag |

Where a note gave a hash or CRC, the answer matched it.

## Flag

```
BYPASS_CTF{0n3_m0r3_h34r78347}
```

## Takeaways

- **VCD files are plain text.** Parse them as snapshots per clock edge, and respect each module's own sampling edge.
- **Training words unlock unknown conventions.** Bit order × line polarity is only 4 options, and the known bytes pick one.
- **"Never assume the majority is genuine."** Note 1's trap was a decoy model that was the *majority* in instrument A. The cross-instrument reject counts identify the real one.
- Several stage solvers (Huffman, filter, projection grid, parity image, tone codebook) carried over from my other writeups for this author.

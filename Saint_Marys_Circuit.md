# Saint Mary's Circuit — BYPASS CTF Writeup

| | |
|---|---|
| **Category** | Forensics / Hardware |
| **Points** | 150 |
| **Author** | `jasuskixd` |
| **Flag** | `BYPASS_CTF{7h3_pul53_r3fu53d_70_d13}` |

> A signal recorder found beneath Saint Mary's Hospital captured the last activity of an unfamiliar research circuit. The laboratory equipment was damaged during the evacuation, and several signal lines appear to have changed their behavior. The surviving trace includes repeated activity and readings from before the failure. Within those observations, the circuit may have preserved the results of its final operation.

## TL;DR

There are three layers:

1. **VCD #1:** 16 bus modules with rewired bits, Gray-coded indices, Hamming(12,8) and XOR chaining. They give a token that decrypts an embedded `SEALED9` blob, which is…
2. **VCD #2:** a calibrated 8-bit bus carrying a "dispatch" string, plus a 256-bit archive bus holding 21 encrypted records.
3. **Record chain:** each record holds **2 puzzles**. Both answers (joined by `\n`) key the next record. Record 21 is the flag.

---

## Layer 1: Rewired bus

`$comment CONFIG9` describes each module:

- **Sampling:** use the module's active edge (rising or falling) with `valid=1` and a matching `module` id. `cal=1` marks the training words.
- **Wiring:** each module has an unknown 12-bit permutation and XOR mask. The training words are `0, 1, 2, 4, …, 2048, …`, so word 0 gives the mask and the one-hot words give the permutation directly. The 7 extra training words confirm it.
- **Index:** Gray code, `seq = gray⁻¹(g)`, position `(seq − start) mod 256`.
- **Payload:** Hamming(12,8) (parity at 1,2,4,8, corrects one bit), then `orig[k] = decoded[k] XOR orig[k−1]`.

All 16 modules × 12 bytes decode, and the token is their hex. Then `SHA256(token)` → HMAC-SHA256 keystream → zlib → **a 2.6 MB inner VCD**, whose SHA-256 matches.

## Layer 2: Calibrated bus

The inner VCD's `CONTROL` comment says to sample on rising `CLK`. `MODE` selects the stream:

- **MODE 0:** pairs of (known byte, bus byte) with 11 faulty bits. A per-bit vote gives the bit permutation and polarity.
- **MODE 1:** the dispatch, which reads `DISPATCH-23C8802C1B0D8781FA036B3E47C39487102BAC16EC44EFC9`. The anchor CRC matches.
- **MODE 2:** 256-bit archive words, which split into 21 length-prefixed ciphertexts.

Records decrypt with `SHAKE256("QC" ‖ u32be(n) ‖ previous)` then zlib. Each is `FWR3` + a series of `SPEC`/`DATA` chunks. `previous` = the preceding record's answers joined by `\n`.

## Layer 3: 21 records, 40 puzzles

| Rec | Puzzle A | Puzzle B |
|---|---|---|
| 1 | Postfix calculator, unknown operator tags (6! search) | 9-tap filter: RANSAC kernel + ring rotation |
| 2 | Reversible VM: opcode bijection + export bus (7! search) | Mealy table lookup from state 0 |
| 3 | 16-bit "halfword" VM (7! search, run backwards) | GF(2) affine 20-bit map |
| 4 | Parity-coupled 32-bit permutation (affine GF(2)) | Predicate VM: opcode → modulus {3,5,7,11}, conditional add/xor, invert |
| 5 | Hamming(7,4) with scrambled serializer + plane order | Min-cost HMM path |
| 6 | Exact integer lifts `x_i += c·x_j²`, undo | 6-dim affine map over F257, RANSAC |
| 7 | Feedback cipher mod 251 | Letter-labelled affine cell updates |
| 8 | Reversible cellular automaton (rule 204, rotation 35) | GF(31) affine CBC chain + channel permutation |
| 9 | Masked parity rows: byte permutation/mask by vote, erased byte from XOR parity | 4-byte packed VM (XOR/ADD/ROL/SWAP) |
| 10 | Canonical Huffman + bit bursts | Linear state update over F65537 (vote `a,b`, undo) |
| 11 | Rational function over F65537 (linearise + RANSAC) | Order-11 recurrence with one bad value per trace |
| 12 | Convolutional code: masks by training, Viterbi | **Fixed-point pendulum:** vectorised search over `(x₀, v₀, d)`, keep final position; fit clock shift, gain and bias with 6 outliers |
| 13 | Circular convolution over F257 | Rotated 32-bit bit bus |
| 14 | Key/door/switch maze (Dijkstra, lexicographic) | GF(2) parity image |
| 15 | 6×6 projection grid, 7 false readings | Twin degree-7 polynomials from unlabelled pairs |
| 16 | Degree-2 Boolean S-box (ANF RANSAC) | Affine bijections per letter |
| 17 | Affine map over **GF(2⁸)** (AES polynomial), RANSAC | **Phase mesh** on K₅₅: vote each node via 2-paths from the anchor, refine iteratively; 260 of 1485 edges altered |
| 18 | Carry cipher: linear in `(a, b, S₀)` per probe | Dual-tone codebook from training WAV |
| 19 | Hidden network: label permutation by vote, then RANSAC for each node's 0/1 adjacency row | Mealy machine from compound traces |
| 20 | **Lost modulus:** GCDs of `a·b+c−result` give prime 65543; affine tag relabel; twin polynomials | Packed 3-byte VM + export bus |
| 21 | — | Flag |

Puzzles that included an `answer_sha256`, CRC or digest were checked against it.

## Flag

```
BYPASS_CTF{7h3_pul53_r3fu53d_70_d13}
```

## Takeaways

- **One-hot training words make wiring trivial.** `wired(0)` is the mask and `wired(2ᵏ) ⊕ mask` locates bit k.
- **Gray code + XOR chaining.** Decode the index first, then error-correct, then un-chain. In the wrong order everything shifts.
- **Nested captures.** A `$comment` can carry an encrypted second VCD with its own format.
- **Records can hold more than one puzzle,** and the key chain uses *all* answers of the previous record.
- New tricks this time: recovering a lost prime from GCDs, and voting along 2-paths to clean a heavily corrupted phase graph.

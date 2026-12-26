# Firefly Radio Silence — BYPASS CTF Writeup

| | |
|---|---|
| **Category** | Forensics / Signals |
| **Points** | 150 |
| **Author** | `jasuskixd` |
| **Flag** | `BYPASS_CTF{7h3_57471c_l34rn3d_70_51n9}` |

> A radio recovered from an abandoned Firefly shelter still repeats a series of unfamiliar bursts. At first, the recording sounds like nothing more than interference and static, but someone carefully arranged the transmissions before leaving. Several brief signals recur throughout the recording, suggesting that the damaged audio preserves more of the original message than its appearance would suggest.

## TL;DR

There are three nested layers:

1. **WAV #1** has 16 bursts in 8 different modulation schemes, mixed with interference. Demodulating them gives a key, which decrypts a hidden chunk containing…
2. **WAV #2**: two overlapping DTMF transmitters (one is a decoy). Separating them gives Hamming-coded packets carrying a "dispatch" string, which decrypts…
3. **A chain of 17 encrypted records.** Each holds 2 puzzles, and their answers decrypt the next record. Record 17 is the flag.

---

## Layer 1: Mixed-modulation bursts

The WAV has extra RIFF chunks:

- `bCFG`: JSON describing the signal.
- `bDAT`: a 4.9 MB encrypted archive.

### Unmixing

The two channels are an unknown 2×2 integer mix of `[source, interference]` plus noise. The first 96 frames come with their pre-mix values, so least squares gives the mix matrix `M` (`X = cal · M`). Inverting it recovers the source.

### Demodulation

There are 16 bursts, each with its own mode (FSK, QAM, Walsh, PPM, multi-tone, PWM, PSK, chirp) and its own symbol length. For each symbol window:

- Build all 16 templates from the formulas in the config (amplitude 1600).
- Pick the template with the smallest squared error.

Each burst also relabels symbols with an unknown **affine map** `k = a·label + b (mod 16)`, `a` odd. The first four symbols are training labels `[0,3,5,10]`, which give a unique `(a,b)`. The remaining symbols are nibbles, high then low.

The token is all bursts' bytes concatenated, as hex. `bDAT` decrypts with `HMAC-SHA256(SHA256(token), nonce‖ctr)` as a keystream, then zlib → **another WAV**.

## Layer 2: Two DTMF transmitters

The inner WAV (8 kHz stereo) has a `nrly` chunk: `model NR2`, DTMF, `Hamming(7,4)/column/MSB`, and packet layout `NR|idx|total|stream_crc|len|data|crc`.

What tripped me up:

- **Shifted tones.** The tones are DTMF scaled by about 0.975: low 680/751/831/925 Hz, high 1185/1301/1445/1590 Hz.
- **Two transmitters, one per polarity.** Decoding either channel directly gave gibberish: no repeating sync, no pilot. Measuring the ch1/ch0 amplitude ratio per tone showed two clusters, **+0.997** and **−0.993**. So there are two sources with opposite polarity in one channel. `x1 − r·x0` cancels one and isolates the other.
- **The real source** (B) starts with the pilot `0123456789ABCDEF`, which defines the keypad → hex mapping. Then it repeats the sync `DABCA1`. Source A is a decoy.
- **Variable tone lengths** (480/600 samples) were handled with a DP segmentation.

Packets: sync, a 3-hex-digit byte length, then the data with Hamming(7,4) (parity at positions 1,2,4) written **column-major**. All 8 packets pass their CRC. Indices 1 and 4 appear twice (stale copies), and the **stream CRC** picks the right combination. Inflating gives:

```
DISPATCH-6BF8878E29E77858F898C3F0A5BF922B5544684FA871AB5C
```

## Layer 3: The record chain

The `nARC` chunk stores the low nibble of each u16 sample. Joined up, it holds 17 length-prefixed ciphertexts.

```
key  = SHAKE256("QB" || u32be(n) || previous)
rec  = zlib.decompress(ct XOR key)
```

Two traps:

- Each decrypted record (`NRC4` + repeated `u32le length | JSON`) holds **two puzzles**, not one.
- `previous` = **only the preceding record's** answers joined by `\n`, not every answer so far.

| Rec | Puzzle A | Puzzle B |
|---|---|---|
| 1 | Prefix-free lexicon inference | Serpentine pixel rows (odd rows reversed, mask XOR 17) |
| 2 | GF(2) affine 20-bit map: RANSAC per output bit, then invert | Base32 with a permuted alphabet |
| 3 | Permuted XOR lanes | Min-cost HMM path (lexicographic tie-break) |
| 4 | 6×6 projection grid with 7 false readings: RANSAC on exact linear solves | Two-revision block archive (A/B headers, RLE, XOR-delta, parent chain) |
| 5 | Differential stereo DTMF, clock ×41/40, decoys in common mode | 9-tap filter: RANSAC kernel, find rotation, invert |
| 6 | Feedback cipher mod 251: brute force `a` and period | Canonical Huffman + lane interleave + bit bursts |
| 7 | DSSS: pilot gives 3 samples/chip, +1 every 19th; despread, column Hamming | Sequence alignment DP |
| 8 | GF(2) parity image (63 unknowns) | Exact arithmetic decoding |
| 9 | Hamming(7,4) with permuted/inverted serializer + plane reorder | Triangular map (linear + one AND per bit): try every pair, solve GF(2) |
| 10 | RAID-style XOR stripes | GF(257) polynomial rack with corrupt shards |
| 11 | Circular convolution over GF(257) | Dual-tone codebook learned from training WAV, alternating durations |
| 12 | PPM film: red-channel prototypes + row shifts | Deg-11 polynomial RANSAC |
| 13 | Substitution + block transposition | Damaged inscriptions (one substitution + one indel) |
| 14 | Permuted, inverted bit planes + RLE | BMP plates: find the genuine axis-aligned fiducial lattice among decoys, XOR LSBs |
| 15 | 32-bit bit-permutation bus | Chirp alphabet: complex templates with freq `(14 + s·n/L)/L` |
| 16 | Twin degree-7 polynomials from unlabelled pairs | BWT + MTF textile codec |
| 17 | — | Flag |

Most answers were checked against an `answer_sha256`, a CRC or an archive digest in the record.

## Flag

```
BYPASS_CTF{7h3_57471c_l34rn3d_70_51n9}
```

## Takeaways

- **Metadata hides in RIFF chunks.** List every chunk, not only `fmt`/`data`.
- **"Interference" in stereo usually means mixing.** Least squares (with calibration) or polarity ratios (without) separate the sources.
- **Two sources, one decoy.** Only the real stream has the pilot and the repeating sync.
- **Read the key-chaining rule carefully.** "Previous answers" meant only the preceding record's answers.
- This author reuses puzzle types across challenges, so keeping a library of stage solvers made the 30+ sub-puzzles manageable.

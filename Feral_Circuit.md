# Feral Circuit

| | |
|---|---|
| **CTF** | BYPASS CTF |
| **Points** | 200 |
| **Author** | `jasuskixd` |
| **File** | `Feral_Circuit.vcd` |
| **Flag** | `BYPASS_CTF{feral_circuit_73fbfc602356d5cc79253748c5511ec1}` |

> A salvaged electronic recorder captured the final moments of an underground laboratory. Its last activity remains unexplained.

## TL;DR

1. The `.vcd` file is a logic-analyser recording. A comment in its header explains the format.
2. The bus bytes are scrambled. Known input/output pairs show how to unscramble them, which gives a dispatch code.
3. The dispatch code opens record 1 of 55 encrypted records. Records 1 to 54 hold two puzzles each, and their answers open the next record.
4. Record 55 is the flag.

## 1. Recon

VCD (Value Change Dump) is a text format that lists when each wire changes value.

```bash
head -12 Feral_Circuit.vcd
```

The signals are:

| Signal | Width | Meaning |
|---|---|---|
| `CLK` | 1 | Read the other signals on each rising edge |
| `MODE` | 2 | Which part of the recording this is |
| `REF` | 8 | Known logical byte |
| `BUS` | 8 | Scrambled physical byte |
| `ARCHIVE` | 256 | Encrypted archive data |

The `$comment CONTROL` line is JSON that gives the rules:

| MODE | Contents |
|---|---|
| 0 | `REF` is the real byte and `BUS` is the scrambled one. Eleven probe bits are wrong. |
| 1 | 57 scrambled bytes: the dispatch code (CRC32 given) |
| 2 | 256-bit words: join them and cut to 1,575,824 bytes |

## 2. Unscramble the bus

The bus applies a fixed bit permutation and XOR. So each output bit is just **one input bit, sometimes flipped**.

For each output bit, try all 8 input bits, flipped and not flipped, and count mismatches over the 80 probes. The right choice has 0 to 3 mismatches; a wrong one has far more.

| Output bit | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
|---|---|---|---|---|---|---|---|---|
| Input bit | 0 | 3 | 5 | 6 | 2 | 1 | 7 | 4 |
| Flipped | no | no | no | no | yes | yes | yes | no |
| Mismatches | 0 | 3 | 2 | 1 | 1 | 3 | 1 | 0 |

The mismatches add up to 11, exactly as the header says. Reversing the mapping on the MODE 1 bytes gives:

```
DISPATCH-A0E25A9E8A60280987624EA7041BD051F20C1DBC90B6F84E
```

## 3. Open the archive

The archive is a list of records, each with a 4-byte big-endian length. For record `n`, starting at 1:

```
keystream = SHAKE256("FC" || uint32be(n) || previous_answer)
record    = zlib_inflate(ciphertext XOR keystream)
```

An opened record starts with `FWR3`, then repeats `SPEC` (the puzzle text) and `DATA` (JSON). Each section has a 4-byte tag and a 4-byte length.

This script does everything up to opening record 1:

```python
import json, hashlib, zlib

# --- read the VCD, sampling on rising CLK edges ---
state, rows, control, clk = {}, [], None, '0'
for line in open('Feral_Circuit.vcd'):
    if line.startswith('$comment'):
        control = json.loads(line[line.index('{'):line.rindex('}') + 1])
    elif line[0] == 'b':
        value, name = line[1:].split()
        state[name] = int(value, 2)
    elif line[0] in '01' and line[1:].strip() == 'A':
        if line[0] == '1' and clk == '0':
            rows.append((state['B'], state['C'], state['D'], state['E']))
        clk = line[0]

# --- MODE 0: learn the bit mapping ---
probes = [(ref, bus) for mode, ref, bus, _ in rows if mode == 0]
mapping = []
for out in range(8):
    mapping.append(min((sum((r >> i & 1) ^ (b >> out & 1) ^ flip for r, b in probes), i, flip)
                       for i in range(8) for flip in (0, 1)))

def unscramble(byte):
    return sum(((byte >> out & 1) ^ flip) << i for out, (_, i, flip) in enumerate(mapping))

# --- MODE 1: the dispatch code ---
dispatch = bytes(unscramble(bus) for mode, _, bus, _ in rows if mode == 1)
assert zlib.crc32(dispatch) == control['anchor_crc32']
print(dispatch.decode())

# --- MODE 2: split the archive into records ---
archive = b''.join(a.to_bytes(32, 'big') for mode, _, _, a in rows if mode == 2)[:control['archive_bytes']]
records, pos = [], 0
while pos < len(archive):
    size = int.from_bytes(archive[pos:pos + 4], 'big')
    records.append(archive[pos + 4:pos + 4 + size])
    pos += 4 + size
print(len(records), 'records')

def open_record(n, previous):
    c = records[n - 1]
    ks = hashlib.shake_256(b'FC' + n.to_bytes(4, 'big') + previous.encode()).digest(len(c))
    return zlib.decompress(bytes(x ^ y for x, y in zip(c, ks)))

def sections(plain):
    assert plain[:4] == b'FWR3'
    pos = 4
    while pos < len(plain):
        size = int.from_bytes(plain[pos + 4:pos + 8], 'big')
        yield plain[pos:pos + 4].decode(), plain[pos + 8:pos + 8 + size]
        pos += 8 + size

for tag, body in sections(open_record(1, dispatch.decode())):
    print(tag, body[:200].decode())
```

After that it is a loop. Solve both puzzles in record `n`, join the answers with a newline, and open the next record:

```python
open_record(n + 1, answer1 + '\n' + answer2)
```

A wrong answer makes zlib fail, so you find out straight away.

## 4. Methods that solve most of the puzzles

**Fit a small sample, then vote (RANSAC).** Most puzzles hide a rule and mix in false rows. Take just enough random rows to solve for the rule, then count how many of the other rows agree. Repeat until the number of bad rows is no more than the puzzle allows.

**Run it backwards.** Many puzzles give a program and its final state. Work out what each opcode does by trying every mapping against the example traces (7 opcodes is only 5,040 mappings). Then undo the instructions from last to first.

**Cost to go.** For "cheapest, then alphabetically smallest" puzzles, first compute the cheapest cost from every state to the end. Then walk from the start, always taking the smallest move that still reaches that cost.

**Use the checksum as a judge.** When a few options remain, try each one and keep the one whose CRC32 or SHA-256 matches.

## 5. The 54 records

| # | Puzzle 1 | Puzzle 2 |
|---|---|---|
| 1 | **Coupled Placement:** branch and bound over 11 sites | **Frozen Recurrence:** RANSAC for 11 coefficients mod 65537 |
| 2 | **Packed Oracle:** find field order and masks, try 5,040 opcode maps, run back | **Halfword Machine:** same idea with 16-bit registers |
| 3 | **Predicate Machine:** try 24 modulus maps, run back | **Quadrature Watermark:** FFT each block, match to the pilot |
| 4 | **Interference Spectrum:** graph colouring with branch and bound | **Factory Interlock:** job shop with cost to go |
| 5 | **Fragmented Seating:** backtracking | **Eight-Lane Stegogram:** bit mapping, then Hamming(7,4) |
| 6 | **Postfix Scriptorium:** try 720 operator maps | **Rational Refraction:** RANSAC on `N(x) - y*D(x) = 0` |
| 7 | **Split Codeword:** RANSAC a degree-9 polynomial, test all roots | **Projective Alphabet:** fit `(ax+b)/(cx+d)` from 3 points |
| 8 | **Fractional Press:** arithmetic decoding with exact fractions | **Threefold Budget:** 3-D knapsack |
| 9 | **Mosaic of Salt:** rotate tiles, match edges, backtrack | **Last Logbook:** fix clock offsets, follow the hash chain back |
| 10 | **Textile Codec:** undo run-length, move-to-front and BWT; CRC picks the row | **Physical Instruction Bus:** find byte order and masks, run back |
| 11 | **State Echo:** narrow down each next state until one is left | **Masked Parity Volume:** unmask, rebuild the erased byte by XOR |
| 12 | **Sheared Codebook:** find bit order and polarity, Hamming decode | **Serial Operators:** fit each letter as `ax+b`, run back |
| 13 | **State Bus:** reverse table lookup | **Reversible Loom:** try 256 rules and 47 rotations, rewind |
| 14 | **Noncommuting Operations:** fit each letter, run back | **Spectrum Card:** learn tone pairs from the training audio, then decode |
| 15 | **Column Cipher:** find the permutation by consistency, then the substitution | **Balanced Severance:** try every 11-vertex half that meets the quotas |
| 16 | **Interaction Ghost:** RANSAC for each of the 15 feature pairs | **Unwritten Parities:** Gaussian elimination over GF(2) |
| 17 | **Network Projection:** RANSAC each row of a 0/1 adjacency matrix | **Matching Vault:** vote for axis, sign and offset; match on 4 of 5 values |
| 18 | **Unglossed Register:** backtracking for a prefix-free dictionary | **Prism Matrix:** affine map mod 31, undo block chaining |
| 19 | **Feedback Alphabet:** try each period and multiplier, vote for the key | **Sable Grammar:** split off prefixes and endings, build a word table |
| 20 | **Causal Order:** list 4-slot options per group, backtrack | **Phase Mesh:** majority vote over neighbours |
| 21 | **Red Dispatch:** DP over crews, tracking used jobs and rig times | **Parity-Coupled Permutation:** XOR two outputs to cancel the shared parity |
| 22 | **Clockwork Oracle:** find opcodes and register order together, run back | **Field of Mirrors:** find the prime and tag map, then split two polynomials |
| 23 | **Sequence Alignment:** edit-distance DP with cost to go | **Quiet Carrier:** correlate chip codes, despread, Hamming, CRC |
| 24 | **Mixed Radix:** match digit columns to find the permutation | **Feedback Cell:** solve for `a` and `b`, run back |
| 25 | **Composite Register:** affine map over F257 | **Congruence Matrix:** RANSAC per prime, then CRT |
| 26 | **Drift Register:** try each gain and period, vote for the bias | **Weighted Syntax:** CYK parsing with costs |
| 27 | **Carry Cipher:** brute-force `a` and `S`, solve for `b` | **Phantom Choir:** subtract the stereo channels, then decode tones |
| 28 | **Extension Field Bus:** affine map over GF(2^8) | **Numbered Shares:** recover `x`, then RANSAC a degree-11 polynomial |
| 29 | **Overlapping Export:** undo rotations and overlay the fragments | **Clockwork Labyrinth:** shortest path with keys, doors, switches and time mod 5 |
| 30 | **Trajectory Forge:** try all velocities and accelerations | **Two Half-Rounds:** read F, then G, from the probes |
| 31 | **Stripe Morgue:** find 8 shards that agree with the rest, interpolate | **Subset Transcript:** meet in the middle |
| 32 | **Glass Orchard:** try each marker triple, read LSBs, check CRC | **Residue Chronicle:** CRT, dropping 5 of 24 channels |
| 33 | **Reservoir Relay:** min-cost flow | **Relative Datum:** chain frame transforms, solve the beacon from 4 ranges |
| 34 | **Polyform Foundry:** exact cover using the anchors | **Copper Ledger:** match payments to credits, replay the balances |
| 35 | **Adjacent Powers:** the last two columns are already one step apart | **Broken Telegraph:** brute-force Huffman lengths and bursts |
| 36 | **Root Register:** test all 1,000,003 values | **Serpentine Film:** sort rows, unmask, reverse the odd ones |
| 37 | **Binary Lattice:** Walsh-Hadamard transform per output bit | **Black Pendulum:** run the physics back from every final velocity |
| 38 | **Integer Lifts:** undo each update in reverse | **Exponent Ledger:** discrete log base 3, then invert |
| 39 | **Trellis Echo:** try 31 masks per channel, then Viterbi | **Ivory Mosaic:** nonogram with line filtering and guessing |
| 40 | **Cipher Cages:** killer-sudoku style backtracking | **Twofold Inventory:** meet in the middle on two sums |
| 41 | **Scarred Inscription:** undo one indel and one substitution, check CRC | **Rotated Bit Bus:** the MODE 0 method with 32 bits |
| 42 | **Triangular Function:** linear algebra over GF(2), solve bits low to high | **Nonlinear Parity:** RANSAC on quadratic terms, then invert the table |
| 43 | **Twin Choirs:** fit the sum and product, take a square root | **Blackout Timetable:** fit gate schedules, then time-based route DP |
| 44 | **Latent Channel:** Viterbi with cost to go | **Hidden Dendrite:** majority vote, then merge the closest clusters |
| 45 | **Resonance Kernel:** RANSAC the filter, try 96 rotations | **Projection Calc:** RANSAC with the trusted totals fixed |
| 46 | **Single-Pass Itinerary:** bitmask DP | **Broken Directory:** keep CRC-valid blocks, search the chain |
| 47 | **Circular Multiplication:** solve the kernel from one probe | **Ghost Instrument:** find both models, use sensor B to pick the real one |
| 48 | **Single-Pass Itinerary** again | **Congruence Matrix** again |
| 49 | **Integer Lifts** again | **Interaction Ghost** again |
| 50 | **Halfword Machine** again | **Phase Mesh** again |
| 51 | **Interference Spectrum** again | **Glass Orchard** again |
| 52 | **Factory Interlock** again | **Triangular Function** again |
| 53 | **Threefold Budget** again | **Broken Directory** again |
| 54 | **Twin Choirs** again | **Causal Order** again |

Records 48 to 54 only reuse earlier puzzle types with new data, so it pays to write each solver as a function.

### Some answers, to check your work

| # | Answer |
|---|---|
| 1 (first) | `2,10,6,1,5,7,8,0,3,9,4\|7000` |
| 3 (first) | `9992855c9c942ef0` |
| 7 (first) | `9,19,26,65,86,133,150,186,244` |
| 12 (second) | `5979` |
| 13 (second) | `88,0,131231271856349,46557667398981` |
| 24 (first) | `201252915409` |
| 24 (second) | `25544` |
| 38 (first) | `-12,15,-13,27,30,-26,22,10` |
| 46 (first) | `526\|0,8,10,4,2,1,13,9,11,6,5,3,12,7,14` |
| 49 (first) | `5,-3,15,-20,15,-6,11,6` |

In the real answers the separator is a plain `|`, with no backslash.

## 6. Three puzzles worth a closer look

### Red herring majority (record 47, Ghost Instrument)
Sensor A fits two different models: one matches 25 rows and the other matches 23. The bigger group is the **fake** one. Sensor B settles it: the 23-row model matches 73 of B's 110 rows, and the 25-row model matches only 37.

### Cancelling the unknown (record 21, Parity-Coupled Permutation)
Every output bit is `one input bit XOR shared parity XOR constant`. The shared parity depends on many bits, so it hides everything. XOR two output bits and it cancels, leaving only two input bits, which are easy to find by correlation.

### Splitting two polynomials (records 22, 43 and 54)
You get two values per point but not which polynomial each belongs to. The sum `S = f + g` and product `Q = f * g` don't care about the order. Fit both, then use `S² - 4Q = (f - g)²`. A polynomial square root gives `f - g`, and from there `f` and `g`.

## Flag

Opening record 55 with the record 54 answers gives:

```
BYPASS_CTF{feral_circuit_73fbfc602356d5cc79253748c5511ec1}
```

## Takeaways

- **Read the header first.** The whole format was written in one VCD comment.
- **Known input/output pairs break simple scrambling.** 80 probes were enough even with 11 wrong bits.
- **The biggest group is not always right.** Check it against a second source.
- **Write reusable solvers.** The last seven records needed almost no new ideas.

# Quarantine Ward Six — BYPASS CTF Writeup

| | |
|---|---|
| **Category** | Forensics / Misc |
| **Points** | 100 |
| **Author** | `jasuskixd` |
| **Flag** | `BYPASS_CTF{7h3_d00r5_cl053d_47_d4wn}` |

> FEDRA personnel abandoned a records terminal when Ward Six was sealed. Some versions of the medical register contradict each other, and a few entries appear to have been rewritten during the evacuation. The last committed record may explain what happened to the patients before the doors were permanently closed.

## TL;DR

The SQLite file looks like a single "find the real record" task, but it is the entry point to a **chain of 22 encrypted notes**. Rebuilding the patient revision chains gives the first key. Each note is a separate puzzle, and its answer is the key to the next note. Note 22 holds the flag.

```bash
python3 solve.py   # solver available on request
```

---

## 1. Recon

`PRAGMA integrity_check` returns `ok` and the freelist is empty, so there are no deleted pages to carve. Everything is in the live tables:

| Table | Rows | Content |
|---|---|---|
| `note` | 1 | Instructions (`readout`) for the patient chain and the token |
| `patient` | 589 | `id, generation, before, after, patch, crc` revision records |
| `commits` | 31 | The committed `terminal` hash per patient ID |
| `sealed_notes` | 1 | JSON: salt, decryption rule and 22 encrypted `pages` |

The `readout` note explains the rules:

- Each patient has 4 cells. A `["base",[a,b,c,d]]` patch sets them, and `["add",i,delta]` changes one cell.
- `before`/`after` = SHA-256 of the compact JSON cell array. The chain starts from an all-zero hash.
- `crc` = CRC32 of the exact UTF-8 patch text.
- Start from the **committed terminal** and walk backwards. *"Older or unused branches can have good CRC."*
- Token = SHA-256 of the compact JSON `[[id, final_cells], ...]`, sorted by id.

## 2. Stage 0: Rebuilding the patient register

The traps in `patient`:

- **Exact duplicates.**
- **Near-duplicates with a trailing space** (`'["add",2,-20] '`). These are different bytes, so the CRC check sorts them out.
- **Decoy rows** such as `["add",0,100000]` with a valid CRC but hashes that belong to no real chain.
- **Dead branches** that never reach the committed terminal.

Method (the solver):

1. Drop rows whose CRC32 does not match the patch text.
2. Index the rest by `(id, after_hash)`.
3. For each commit, walk `after → before` back to the zero hash, listing every path.
4. Replay each path forward and keep it only if **every** step's recomputed SHA-256 equals its `after`.

All 31 IDs give exactly one valid history. Hashing the sorted final cells gives:

```
native token = 7e4d6f02c3485cf0468c2ec8657f4e9efd3502c51119222f13454ab3791d1fbf
```

## 3. The sealed notes

```
key_n      = SHA256( previous_answer || salt )
keystream  = HMAC-SHA256(key_n, u16be(n) || u32be(counter)), counter = 0,1,2,...
plaintext  = zlib.decompress( base64(body) XOR keystream )   # then check its SHA-256
```

The first `previous_answer` is the native token. A wrong answer fails zlib straight away, so every step can be checked on its own .

## 4. The 22 notes

| # | Puzzle | Key idea |
|---|---|---|
| 1 | Payment ledger reconciliation | Clock offset per terminal = mode of 6 calibrations. Match payments to credits by (terminal, auth, rate, amount) in order, apply refunds with separate rounding, and list the 11 false closing balances |
| 2 | Split journal fragments | Fix two media clock offsets, try amber+obsidian halves within ±2 ticks against each header digest, and walk the chain from terminal to genesis |
| 3 | BWT + MTF + RLE archive | Majority vote on the MTF table. Runs repeat an MTF *index* (not a character). Find the BWT primary row by trying every row against the CRC, then link blocks by parent CRC byte |
| 4 | Prefix-free inscription code | Backtracking search over 3-symbol compounds gives a unique dictionary. Decode the long text and check length + CRC |
| 5 | Event chronology | Permute each 4-event group under precedence and weighted-position sums. CRC picks the unique order |
| 6 | Damaged copies | Each copy has one substitution plus one indel. Try every deletion + substitution, filter by CRC and edit distance ≤ 2 to all copies |
| 7 | Job shop, 5×3 | Memoised search over dispatch states for minimum makespan (33), then greedy lexicographically smallest sequence |
| 8 | Seating constraints | Brute force all 10! orders |
| 9 | Arithmetic coding | Exact `Fraction` decoding of the tag. CRC matches |
| 10 | Homography with outliers | RANSAC over exact rationals (denominator constant fixed at 101), then test the 11×11 grid → `7,11` |
| 11 | Quadratic channel clocks | Fit integer quadratics from point triples and keep the best inlier count. Solve each target with `isqrt` |
| 12 | Street offsets with 6 lies | Random spanning-tree propagation until 83/89 constraints agree, then sort west → east |
| 13 | Rotated overlapping fragments | Undo the left rotation and lay out on the 101-cell ring. There are zero conflicts |
| 14 | RAID-like XOR parity | The missing lane was the parity lane. Check the CRC of every shard, then the archive hash |
| 15 | Filesystem journal replay | Sort by transaction number, then apply checkpoint/rollback/rename/xor |
| 16 | Permuted XOR lanes | Mode over calibration vectors gives (position, mask) per lane. 4 of 38 calibrations are damaged |
| 17 | Chained frames | Undo the per-frame feedback XOR and keep frames whose CRC and parent link check out |
| 18 | Affine byte cipher with feedback | Brute force (odd mult, bias) for best fit = `229x+149`, 35/41 inliers. Invert the CBC-style feedback |
| 19 | Records in a byte image | Scan for marker `9d5352` and check SHA-256 digest + CRC. Walk parents from the trusted terminal |
| 20 | Reed–Solomon over GF(257) | Lagrange-interpolate each stripe from 6 of its 7 surviving points, check the 7th |
| 21 | Five noisy replicas | Majority vote per column, then undo the XOR feedback and check CRC |
| 22 | — | Plain text flag |

Many notes include `answer_sha256`, and every answer here matches its hash.

## 5. Flag

```
BYPASS_CTF{7h3_d00r5_cl053d_47_d4wn}
```

## Takeaways

- **Check integrity at every layer.** CRC alone lets decoys through. You need the CRC *plus* the hash chain *plus* the commit anchor.
- **Majority vote and RANSAC** handled every "some records are false" stage.
- **Use exact arithmetic** (`Fraction`, integer `isqrt`) for coders and fits. Floats would quietly give the wrong answer.
- **Build the pipeline as you go.** Each answer is a key, so a script per stage plus a shared decryptor made 22 layers manageable.

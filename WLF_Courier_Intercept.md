# WLF Courier Intercept — BYPASS CTF Writeup

| | |
|---|---|
| **Category** | Forensics / Network |
| **Points** | 100 |
| **Author** | `jasuskixd` |
| **Flag** | `BYPASS_CTF{7h3_3mp7y_ch4nn3l_r3m41n5}` |

> A field unit near a Seattle roadblock recorded fragments of a WLF courier's last communication. Several copies of the transmissions survived, including messages from earlier sessions and material that arrived out of sequence. Follow the genuine exchange until the courier's concealed dispatch can be reconstructed.

## TL;DR

The pcap holds **fragmented IPv4/UDP** traffic. After reassembly there are three kinds of payload:

- a control message (`WLCCTRL`) that documents the protocol,
- 9 XOR-masked data streams (`WLC4`) that give the first key,
- a chunked JSON notebook (`NOTE`) holding **17 encrypted notes**.

Each note is a separate puzzle, and its answer decrypts the next note. Note 17 holds the flag. It is the same "sealed field notes" format this author used in *Quarantine Ward Six*.

---

## 1. Recon

The pcap is classic format with no tshark available, so I parsed it by hand in Python. It has 712 frames, all UDP to `198.51.100.20:43100`, and many have the IP **MF flag / fragment offset** set.

| Source | Ports | Magic | Datagrams | Meaning |
|---|---|---|---|---|
| `192.0.2.1` | 40000 | `WLCC` | 1 | Control / protocol description (JSON) |
| `192.0.2.2–.10` | 43000–43008 | `WLC4` | 18 each | Data streams 0–8 |
| `192.0.2.100` | 44100 | `NOTE` | 58 | Notebook fragments |

**Reassembly:** group fragments by `(src, dst, protocol, IP id)`, sort by `offset*8` and concatenate.

## 2. The control message

`WLCCTRL` is JSON describing everything:

- **WLC4 frame:** `magic(4) | stream u8 | sequence u16be | epoch u8 | 2 data bytes | CRC32be`.
- Reject frames with a bad CRC, and **stale epochs** (replays from earlier sessions).
- `index = (sequence - start_sequence) % 65536`. The start sequences sit near 65530, so the counter wraps.
- Each stream is XORed with a repeating 4-byte mask beginning at offset `2*index`. The mask comes from 3 calibration pairs (plain/cipher) per stream.
- Each stream's 20 bytes have a SHA-256. The **token** is all streams concatenated in id order, as hex.
- **NOTE frame:** `magic | index u32be | JSON fragment | CRC32be`. Join in index order and check `notebook_sha256`.

## 3. Stage 0: Streams → token

For each stream:

1. Keep frames whose CRC is valid and whose epoch equals the stream's epoch. That drops the old-session copies.
2. Index them and remove duplicates.
3. Mask = most common `plain XOR cipher` over the calibration pairs.
4. Unmask byte `j` of index `k` with `mask[(2k+j) % 4]`.

All 9 streams match their SHA-256. The token is the 180-byte hex string `724f5644…6dad0e`.

The 58 NOTE fragments reassemble into the notebook JSON, and its SHA-256 matches.

## 4. The sealed notes

```
key_n     = SHA256( previous_answer || salt )
keystream = HMAC-SHA256(key_n, u16be(n) || u32be(counter))
plaintext = zlib.decompress( base64(body) XOR keystream )   # check its SHA-256
```

## 5. The 17 notes

| # | Puzzle | Key idea |
|---|---|---|
| 1 | Two deg-7 polynomials, unlabelled pairs, GF(65537) | The pair **sum** `f+g` is one deg-7 polynomial. RANSAC on it finds the 9 bad x's. Then try the 2⁷ label choices on 8 points to split f and g |
| 2 | Canonical Huffman + 4-lane interleave + 2 bit bursts | Try the 24 assignments of the missing lengths × every burst position/length in both windows. CRC32 picks the one answer |
| 3 | Polynomial-coded rack stripes, GF(257) | Per group, drop 3 of 11 shards, interpolate from 8, and keep the choice where exactly 2 disagree. Coefficients form the frame. 16 bad shard IDs |
| 4 | BWT + MTF + RLE archive | Same codec as *Quarantine Ward Six*: majority-vote MTF table, runs repeat an MTF index, try every BWT row against the CRC, link by parent byte |
| 5 | Recorder clocks `raw = g·t + b + ⌊t/period⌋` | Brute force gain and period, mode of the bias (5 bad readings per device), then invert each event time |
| 6 | Rate-1/3 convolutional code, K=5 | Brute force mask and polarity per channel from training data, then **Viterbi** with Hamming metric ending in state 0. CRC32 checks |
| 7 | Min-cost HMM path | Backward DP for cost-to-go, then forward greedy for the lexicographically smallest optimal path |
| 8 | Damaged copies (one substitution + one indel each) | Try every deletion + substitution, filter by CRC and edit distance ≤ 2 |
| 9 | Weighted sequence alignment | Suffix DP, then greedy D < I < M for the lexicographically smallest op string |
| 10 | Unknown circular convolution kernel, GF(257) | Solve for the kernel from probe pairs (consensus), then invert the 17×17 circulant system per block |
| 11 | Deg-11 polynomial, 9 altered | Recover x from the two position fields, then RANSAC |
| 12 | Single-cycle permutation | Each probe `(x, pᵏ(x), pᵏ⁺¹(x))` gives one edge of p directly. Invert for the preimages |
| 13 | Base32 with a permuted alphabet | Vote on the alphabet from calibration examples, keep CRC-valid records, re-pad and decode |
| 14 | Bit permutation + polarity + RLE bit planes | Consensus mapping per output bit from samples, then rebuild bytes from the planes |
| 15 | Records hidden in a byte image | Scan for `9d5352`, check SHA-256 digest + CRC, walk parents from the terminal |
| 16 | Paged frames with a BLAKE2s-96 chain | Rebuild frames from CRC-valid pages, check BLAKE2s(digest_size=12), walk from the terminal |
| 17 | — | Plain text flag |

Where a note included `answer_sha256`, the answer matched it.

## 6. Flag

```
BYPASS_CTF{7h3_3mp7y_ch4nn3l_r3m41n5}
```

## Takeaways

- **Reassemble IP fragments before anything else.** Most of the data was split across fragments.
- **"Earlier sessions" = stale epochs**, and **"out of sequence" = wrapping sequence numbers plus shuffled fragments**. The control packet tells you exactly how to filter them.
- **Reuse your tooling.** This author reuses the sealed-notes format, so the decryptor and several stage solvers carried straight over from *Quarantine Ward Six*.
- RANSAC, majority vote and CRC checks keep handling the "some records are lies" layers.

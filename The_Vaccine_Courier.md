# The Vaccine Courier

| | |
|---|---|
| **CTF** | BYPASS CTF |
| **Points** | 100 |
| **Author** | `jasuskixd` |
| **File** | `The_Vaccine_Courier.dat` |
| **Flag** | `BYPASS_CTF{50m3wh3r3_83y0nd_7h3_w4ll}` |

> A Firefly courier carried a coded medical dispatch toward the hospital, but the terminal was damaged before it arrived. Redundant observations survived alongside damaged symbols and torn sequences. Recovering the communication requires understanding how the sender protected the information before it was lost.

## TL;DR

1. The file is a short `VAC4` header followed by JSON.
2. Five damaged records use five different error-correcting codes. Repairing them gives a token.
3. The token opens page 1 of a 22-page encrypted notebook. The answer to each page is the key to the next one.
4. Page 22 is the flag.

## 1. Recon

```bash
file The_Vaccine_Courier.dat                 # data
head -c 200 The_Vaccine_Courier.dat | strings
tail -c +9 The_Vaccine_Courier.dat | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.keys(), [r['mode'] for r in d['records']])"
```

The first 8 bytes are the header (`VAC4` plus 4 more bytes). The rest is JSON with three keys: `records`, `rule` and `notebook`.

## 2. Repair the five records

"Understanding how the sender protected the information" means error-correcting codes. The sender adds extra bits so that damaged data can still be recovered.

| # | Record | Repair | Recovered bytes (hex) |
|---|---|---|---|
| 1 | Extended Hamming (8,4) | Nearest codeword | `d8bfe0cff663d0af05` |
| 2 | Affine Boolean code, 32-bit words | Nearest codeword | `5fb88a36b354ba9c31` |
| 3 | Binary field basis (24,8) | Nearest codeword | `2dc13520e652d1a712` |
| 4 | Convolutional code | Viterbi (5 bit errors fixed) | `acb57fe86bd8794e209d0f1d` |
| 5 | Polynomial over F257, 4 bad rows | Interpolate 10 random rows, keep the polynomial matching at least 18 of 22 | `47ea5cb37f4e5263419e` |

"Nearest codeword" means: list every valid codeword and pick the one that differs from the damaged word in the fewest bits.

Joined together, the token is:

```
d8bfe0cff663d0af055fb88a36b354ba9c312dc13520e652d1a712acb57fe86bd8794e209d0f1d47ea5cb37f4e5263419e
```

## 3. Open the notebook

For page `n`:

```
key       = SHA256(previous_answer || salt)
keystream = HMAC-SHA256(key, uint16be(n) || uint32be(counter)),  counter = 0, 1, 2, ...
page      = zlib_inflate(base64_decode(body) XOR keystream)
```

Each page also has a SHA-256, so a wrong answer is caught straight away. This script repairs the records and opens page 1:

```python
import json, hashlib, hmac, base64, zlib, random

raw = open('The_Vaccine_Courier.dat', 'rb').read()
d = json.loads(raw[raw.index(b'{'):])
R = d['records']
par = lambda x: bin(x).count('1') & 1

def nearest(word, book):
    return min(range(len(book)), key=lambda m: bin(word ^ book[m]).count('1'))

def pack(msgs, k):
    bits = ''.join(format(m, f'0{k}b') for m in msgs)
    return int(bits, 2).to_bytes(len(bits) // 8, 'big')

# 1: extended Hamming
def ham(m):
    b = [0] * 9
    for pos, j in zip((3, 5, 6, 7), range(4)): b[pos] = m >> j & 1
    for p in (1, 2, 4): b[p] = sum(b[q] for q in range(1, 8) if q & p and q != p) & 1
    b[8] = sum(b[1:8]) & 1
    return sum(b[q] << (q - 1) for q in range(1, 9))
book1 = [ham(m) for m in range(16)]

# 2: affine Boolean code
book2 = [sum((par(m & 31 & x) ^ (m >> 5)) << x for x in range(32)) for m in range(64)]

# 3: binary field basis
book3 = []
for m in range(256):
    v = 0
    for j, b in enumerate(R[2]['basis']):
        if m >> j & 1: v ^= b
    book3.append(v)

out = b''
for r, book in zip(R, (book1, book2, book3)):
    out += pack([nearest(w, book) for w in r['words']], r['message_bits'])

# 4: Viterbi, two output bits per input bit
bits, S = R[3]['bits'], {0: (0, ())}
for t in range(0, len(bits), 2):
    N = {}
    for s, (cost, path) in S.items():
        for u in (0, 1):
            z = s << 1 | u
            c = (cost + (par(z & 7) != bits[t]) + (par(z & 5) != bits[t + 1]), path + (u,))
            if z & 3 not in N or c < N[z & 3]: N[z & 3] = c
    S = N
out += pack(S[0][1][:-2], 1)          # drop the two tail bits

# 5: polynomial over F257 with four bad rows
P, rows = 257, R[4]['rows']
def interp(pts):
    co = [0] * len(pts)
    for a, (x, y) in enumerate(pts):
        q, den = [1], 1
        for b, (X, _) in enumerate(pts):
            if a != b:
                q = [((q[k-1] if k else 0) - X * (q[k] if k < len(q) else 0)) % P for k in range(len(q) + 1)]
                den = den * (x - X) % P
        f = y * pow(den, -1, P)
        co = [(c + f * v) % P for c, v in zip(co, q)]
    return co
while True:
    co = interp(random.sample(rows, 10))
    if sum(sum(c * pow(x, k, P) for k, c in enumerate(co)) % P == y for x, y in rows) >= 18: break
out += bytes(co)

token = out.hex()
print('token:', token)

def open_page(n, prev):
    nb = d['notebook']
    page = nb['pages'][n - 1]
    body = base64.b64decode(page['body'])
    key = hashlib.sha256(prev.encode() + bytes.fromhex(nb['salt'])).digest()
    ks = b''.join(hmac.new(key, n.to_bytes(2, 'big') + c.to_bytes(4, 'big'), hashlib.sha256).digest()
                  for c in range(len(body) // 32 + 1))
    pt = zlib.decompress(bytes(a ^ b for a, b in zip(body, ks)))
    assert hashlib.sha256(pt).hexdigest() == page['sha256']
    return pt

print(open_page(1, token)[:300].decode())
```

From here it is a loop: solve page `n`, then call `open_page(n + 1, answer)`.

## 4. The 21 notes

Most notes hide a rule and mix in a few false records. The same trick keeps working: **guess the rule from a small sample, then keep the guess that most of the data agrees with** (RANSAC).

### Note 1: two mixed polynomials
Each row gives two values, but not which polynomial each came from. The order does not matter for the **sum** `S = f + g` or the **product** `Q = f * g`.
- Fit `S` (degree 7) by random sampling. Rows that disagree are the nine bad ones.
- Interpolate `Q` (degree 14) from the good rows.
- `S² - 4Q = (f - g)²`, so take a polynomial square root and get `f, g = (S ± (f - g)) / 2`.

### Note 2: lost archive directory
Parse every fragment as both header revisions. Undo the XOR whitening, the run-length coding and the XOR-delta, then keep only blocks with a correct CRC32. 93 unique blocks survive. Search backwards from the trusted final CRC. 512 chains fit, and only one matches the archive SHA-256.

### Note 3: spread-spectrum radio
The pilot shows 3 samples per chip, with one extra sample every 19th chip. Correlate every chip code and start position with the sync bits. The best match is code 7 at sample 112. Then despread, deinterleave, Hamming-correct and check the CRC32.

Answer: `TXDMUXZFHWYU6C4HWYZHJYDGG4NFJTBU`

### Note 4: Huffman with missing lengths
There are 24 ways to assign the four missing code lengths and 48 possible bursts per window, so about 55,000 cases. Try them all against the length and CRC32. The bursts are `40:3` and `257:4`, and the lengths are `F:4,G:6,J:7,Y:5`.

### Note 5: six-channel encoder
A majority vote over the label cards gives the output order `(4,0,5,1,3,2)`. Fit the affine map mod 31 from 7 random samples and keep the one with nine failures. Invert it, then subtract the previous block to undo the chaining.

### Note 6: noisy GF(2) map
Each output bit is the parity of some of the 20 input bits. A **Walsh-Hadamard transform** scores all 2^20 possible masks at once, and the largest peak is the right one. Then solve the linear system for each captured block.

### Note 7: note 1 with two locks first
Test every prime in the interval: 65543 satisfies 16 of the 21 register tests. Fit the tag map from pairs of points: gain 16557, bias 28441. Convert tags back to x values and repeat the note 1 method with degree 8.

### Note 8: phase network
55 nodes, 1485 differences, 260 of them false. Give each node the phase that most of its neighbours vote for, and repeat until nothing changes. 1225 edges agree, which leaves exactly 260 bad ones.

### Note 9: unknown dictionary
Backtracking search. Split each example into three words of 2 to 4 letters, and reject any split that contradicts the dictionary or breaks the "no word is a prefix of another" rule. Exactly one dictionary fits.

### Note 10: unknown operators
Only 6! = 720 mappings. The right one matches 30 of the 35 traces: `ko=MIX, ra=MUL, ve=SUB, su=ROL, mi=XOR, ez=ADD`.

### Note 11: affine map over F257
Fit each output column separately from 7 random probes, then invert the matrix.

Answer: `MABF7Q5M3SG76LXYPLFYTVQ58Y3WP42C`

### Note 12: hidden exponents
65537 is small, so build a full log table for base 3 to read each channel's exponent `e`. Undo it with `m = c^(e⁻¹ mod 65536) mod 65537`.

Answer: `WUMYM56JN8WPJ2KZAB766RMSDZAJWE5A`

### Note 13: residues with tags
For each small prime, only one value matches the sum, product, quadratic tag and cubic tag. Combine the 12 residues with the Chinese Remainder Theorem.

### Note 14: fractional-linear map
`y = (ax + b) / (cx + d)` is fixed by 3 points. Try triples until at least 32 of the 41 probes agree: `(21x + 25) / (95x + 1)`. Invert it and apply it to the target.

Answer: `3G8Y9PHXW4YNNJ856YU3L6J826GZ8HZR`

### Note 15: roots of a polynomial
The field has about a million elements, so test each one.

Answer: `65334,141812,269519,273287,338909,533868,797161,837630,846809`

### Note 16: lost shard
Lane 6 is the XOR of lanes 0 to 5, like RAID 5. Only lane 1 is missing, so XOR the other six to rebuild it, then read 48 bytes at offset 256.

Answer: `TLX5O7DFW7XJ3JATFZ7EHZ3MDS3CEH6YN5UIO3TFYXUCYVXO`

### Note 17: distinct bit XOR common parity
XOR two output bits and the common parity cancels, leaving just two input bits. Find those pairs by correlation to get the permutation. A majority vote then gives the common parity for each probe, and Gaussian elimination gives its mask.

Answer: `3JVQXXS5GXYY7QTFGC8U8A7N3FXYUG8VZYJWLWNZUKQLNJMX`

### Note 18: bit permutation and Hamming
For each output bit, choose the input bit and inversion with the fewest mismatches. Undo the mapping, then correct each word with Hamming(7,4).

Answer: `SGHL53H5WXFRKDFCGD5G7ZHRNFPHZ7APWPML4AZASMBSVD6M`

### Note 19: homography
Fit the map from 4 random control points, using exact modular arithmetic instead of floats. 20 of the 25 points agree. Only one point in the 11×11 grid lands on the photograph's coordinates.

Answer: `6,2`

### Note 20: run it backwards
Undo each `cell[i] += c * cell[j]²` in reverse order.

```python
for i, j, c in reversed(operations):
    cells[i] -= c * cells[j] ** 2
```

Answer: `12,-17,-28,-9,-27,30,-14,-17`

### Note 21: erased lanes
Each stripe has 7 of its 9 values, and a degree-5 polynomial needs only 6. Interpolate from six and use the seventh as a check. The coefficients are the ASCII message.

Answer: `M2HKUW7ZK3YT3KW7JUUZGHLZ9Y42THJBU6RS9A9V7XBB6DQJ`

## Flag

Opening page 22 with the note 21 answer gives:

```
BYPASS_CTF{50m3wh3r3_83y0nd_7h3_w4ll}
```

## Takeaways

- **Redundancy beats damage.** Parity, CRCs and extra samples let you repair data without knowing where the errors are.
- **Use a consensus fit when some data is false.** One bad row ruins an ordinary fit, but random sampling plus counting matches ignores it.
- **Look for something that cancels the unknown.** Sum and product remove the ordering in note 1, and XORing two outputs removes the common parity in note 17.
- **Check the size before getting clever.** 720 mappings, 55,000 Huffman cases and a million field elements are all quick to brute-force.

# The Drawer Ledger

| | |
|---|---|
| **CTF** | BYPASS CTF |
| **Points** | 150 |
| **Author** | `jasuskixd` |
| **File** | `The_Drawer_Ledger.png` |
| **Flag** | `BYPASS_CTF{l457_5p00n_54v3d_c1v1l1z4710n}` |

> Firefly scavengers kept a running joke about the treasures they rescued from abandoned offices. The archive clerk's duplicate-colored filing labels were shuffled during a blackout, and the inventory registers still disagree. With the final supply run approaching, recover the one selection worth saving.

## TL;DR

1. The PNG palette has 256 entries but only 64 different colours. Each colour appears 4 times, so every pixel can secretly hold a value from 0 to 3.
2. The hidden layer shows an instruction sheet and a shuffled 208×208 grid.
3. Unshuffling the grid gives a JSON puzzle: three linked 16×16 grids, then a lowest-cost selection of 16 cells.
4. The answer decrypts a last puzzle: a damaged Boolean function. Repairing it with Reed-Muller decoding opens the flag.

## Setup

```bash
pip install numpy pillow scipy python-sat
```

The Python blocks below are one script split into parts. Run them in order, in the same folder as the image.

## 1. Find the hidden layer

The story says "duplicate-colored filing labels". The image is a **palette PNG**: each pixel stores a number from 0 to 255 that points to a colour in a table. In this table, every colour is listed exactly 4 times.

Think of four drawers with the same colour label. The picture looks the same whichever drawer a pixel uses, so the choice of drawer can carry a secret.

```python
from PIL import Image
import numpy as np, hashlib, hmac, itertools, json, random
from collections import Counter

im = Image.open("The_Drawer_Ledger.png")
px = np.array(im)
palette = np.array(im.getpalette()).reshape(-1, 3)

groups = {}
for i, colour in enumerate(map(tuple, palette.tolist())):
    groups.setdefault(colour, []).append(i)
print(len(groups), "colours,", {len(v) for v in groups.values()}, "copies each")

copy_no, colour_no = np.zeros(256, int), np.zeros(256, int)
for k, (colour, idx) in enumerate(sorted(groups.items())):
    for n, i in enumerate(idx):
        copy_no[i], colour_no[i] = n, k
copy, col = copy_no[px], colour_no[px]

# The side margins hold no data, so each colour uses only its default copy there
margin = np.zeros(px.shape, bool)
margin[650:2080, :290] = margin[650:2080, 2000:] = True
seen = np.zeros((64, 4), int)
np.add.at(seen, (col[margin], copy[margin]), 1)
default = seen.argmax(1)

hidden = copy != default[col]
Image.fromarray((hidden * 255).astype(np.uint8)).save("hidden.png")
```

Open `hidden.png`. It shows this text, with a noisy square below it:

```
INVENTORY REGISTER / ALIASES / ONE INK PER CELL
208 SQUARE AT 78,40 / FIRST 16 ROWS-COLS RAILS
YIJ = RI(CJ(XIJ)) / PERMUTATIONS OF FOUR INKS
ANCHOR 16X16: X=SHA256 ASCII JSON [I,J]
FIRST BYTE MOD 4 / COMPACT JSON / R0 GAUGE ID
DATA ROW COLS 0:7 X=J MOD4
DATA COL ROWS 0:7 X=I MOD4
GROUPS OF FOUR QUADS / INDICES MSB AT 8:11
CHECK SUM MOD4, XOR, 3,2 AT 12:15
INNER 192 / DRWR U16 LENGTH
```

In plain words:

- The square is 208×208 cells, starting at row 78, column 40. Each cell is 8×8 pixels.
- All pixels in a cell use the same "ink" (a value from 0 to 3).
- Every row and every column swapped its inks around with its own secret permutation.
- The first 16 rows and columns ("rails") have known contents, so they reveal those permutations.
- The rails also store the real position of each row and column, plus check values.

## 2. Read the inks

The four copies of each colour are also in a different order for each colour. All pixels in one cell share one ink, so cells that contain two colours tell us how their labels line up. Start with the most common colour and add the others one by one, always taking the clearest match next.

```python
N = 208
box = np.s_[78 * 8:(78 + N) * 8, 40 * 8:(40 + N) * 8]
cell = np.arange(N * 8) // 8
cell = cell[:, None] * N + cell[None, :]
T = np.zeros((N * N, 64, 4), np.int32)          # cell, colour, copy -> pixel count
np.add.at(T, (cell.ravel(), col[box].ravel(), copy[box].ravel()), 1)

ink = np.zeros((N * N, 4), int)
left = [int(k) for k in np.bincount(col[box].ravel(), minlength=64).argsort()[::-1]]

def add_colour(k, order):
    for copy_id in range(4):
        ink[:, order[copy_id]] += T[:, k, copy_id]

def orders(k):                                  # the default copy is always ink 0
    others = [c for c in range(4) if c != default[k]]
    for z in itertools.permutations((1, 2, 3)):
        order = [0] * 4
        for c, v in zip(others, z):
            order[c] = v
        yield order

first = left.pop(0)
add_colour(first, next(orders(first)))
while left:
    best = None
    for k in left:
        M = T[:, k].T @ ink
        s = sorted(((int(sum(M[c, o[c]] for c in range(4))), o) for o in orders(k)), reverse=True)
        gap = s[0][0] - s[1][0]
        if best is None or gap > best[0]:
            best = (gap, k, s[0][1])
    left.remove(best[1])
    add_colour(best[1], best[2])

assert (ink.max(1) == ink.sum(1)).all()         # every cell has exactly one ink
Y = ink.argmax(1).reshape(N, N)
```

## 3. Undo the shuffle

In the 16×16 corner the original values are known: SHA-256 of the text `[i,j]`, first byte, mod 4. There are only 24 permutations of four inks, so guess some, then keep improving rows and columns in turn until all 256 cells match.

```python
PERMS = list(itertools.permutations(range(4)))
inverse = lambda p: tuple(p.index(v) for v in range(4))
A = [[hashlib.sha256(f"[{i},{j}]".encode()).digest()[0] % 4 for j in range(16)] for i in range(16)]

rng = random.Random(1)
score = 0
while score < 256:
    cols, score = [rng.choice(PERMS) for _ in range(16)], -1
    while True:
        rows = [max(PERMS, key=lambda p: sum(p[cols[j][A[i][j]]] == Y[i, j] for j in range(16))) for i in range(16)]
        cols = [max(PERMS, key=lambda p: sum(rows[i][p[A[i][j]]] == Y[i, j] for i in range(16))) for j in range(16)]
        new = sum(rows[i][cols[j][A[i][j]]] == Y[i, j] for i in range(16) for j in range(16))
        if new <= score:
            break
        score = new

def position(q):                                # 4 index values, then 4 check values
    assert q[4:] == [sum(q[:4]) % 4, q[0] ^ q[1] ^ q[2] ^ q[3], 3, 2]
    return q[0] * 64 + q[1] * 16 + q[2] * 4 + q[3]

row_pos, col_pos = [], []
for i in range(16, N):
    p = max(PERMS, key=lambda p: sum(p[cols[j][j % 4]] == Y[i, j] for j in range(8)))
    row_pos.append(position([inverse(cols[j])[inverse(p)[Y[i, j]]] for j in range(8, 16)]))
    rows.append(p)
for j in range(16, N):
    p = max(PERMS, key=lambda p: sum(rows[i][p[i % 4]] == Y[i, j] for i in range(8)))
    col_pos.append(position([inverse(p)[inverse(rows[i])[Y[i, j]]] for i in range(8, 16)]))
    cols.append(p)

X = np.zeros((192, 192), int)
for i in range(192):
    for j in range(192):
        X[row_pos[i], col_pos[j]] = inverse(cols[j + 16])[inverse(rows[i + 16])[Y[i + 16, j + 16]]]

q = X.reshape(-1, 4)
data = bytes((q @ [64, 16, 4, 1]).tolist())
assert data[:4] == b"DRWR"
size = int.from_bytes(data[4:6], "big")
info = json.loads(data[6:6 + size])
raw = data[6 + size:6 + size + 256 * 9]
```

All 256 corner cells match and every row and column passes its check. The result starts with `DRWR`, then JSON, then 256 records of 9 bytes.

## 4. Solve the three grids

The JSON describes three 16×16 grids, A, B and C, a bit like three sudokus at once:

- Each grid has every symbol 0 to 15 once in every row, column and group.
- Each cell has 8 possible values per grid (the "candidate masks").
- For any two grids, every ordered pair of symbols appears exactly once.
- Each cell must satisfy `(3A + 5B + 7C + AB + BC + CA) mod 13 = relation`.

My own backtracking search was too slow. A **SAT solver** finds the answer in under a second. Each variable means "this cell has this value", and the rules become "exactly one of these is true".

```python
from pysat.solvers import Cadical153

rec = []
for i in range(256):
    z = raw[9 * i:9 * i + 9]
    g = int.from_bytes(z[:2], "big")
    rec.append(([g >> 8 & 15, g >> 4 & 15, g & 15],
                [int.from_bytes(z[k:k + 2], "big") for k in (2, 4, 6)], z[8]))

solver, count = Cadical153(), 0
def var():
    global count
    count += 1
    return count

def exactly_one(xs):
    solver.add_clause(xs)
    before = None                               # "one of the earlier ones is true"
    for x in xs:
        now = var()
        solver.add_clause([-x, now])
        if before:
            solver.add_clause([-x, -before])
            solver.add_clause([-before, now])
        before = now

V = [[{v: var() for v in range(16) if rec[i][1][k] >> v & 1} for i in range(256)] for k in range(3)]
for k in range(3):
    for i in range(256):
        exactly_one(list(V[k][i].values()))
    for v in range(16):
        for n in range(16):
            for line in ([16 * n + c for c in range(16)], [16 * r + n for r in range(16)],
                         [i for i in range(256) if rec[i][0][k] == n]):
                exactly_one([V[k][i][v] for i in line if v in V[k][i]])

triples = [[(a, b, c) for a in V[0][i] for b in V[1][i] for c in V[2][i]
            if (3*a + 5*b + 7*c + a*b + b*c + c*a) % 13 == rec[i][2]] for i in range(256)]
for x, y, z in ((0, 1, 2), (0, 2, 1), (1, 2, 0)):
    where = {}
    for i in range(256):
        third = {}
        for t in triples[i]:
            third.setdefault((t[x], t[y]), []).append(V[z][i][t[z]])
        for a in V[x][i]:
            for b in V[y][i]:
                if (a, b) not in third:
                    solver.add_clause([-V[x][i][a], -V[y][i][b]])
                    continue
                p = var()
                solver.add_clause([-p, V[x][i][a]])
                solver.add_clause([-p, V[y][i][b]])
                solver.add_clause([p, -V[x][i][a], -V[y][i][b]])
                solver.add_clause([-p] + third[a, b])
                where.setdefault((a, b), []).append(p)
    for pair in itertools.product(range(16), repeat=2):
        exactly_one(where[pair])

assert solver.solve()
true = {x for x in solver.get_model() if x > 0}
G = [[[next(v for v, x in V[k][16 * r + c].items() if x in true) for c in range(16)]
      for r in range(16)] for k in range(3)]

compact = lambda x: json.dumps(x, separators=(",", ":")).encode()
assert hashlib.sha256(compact(G)).hexdigest() == info["grid_sha256"]
```

## 5. The one selection worth saving

Now pick 16 cells so that every row, column, group and symbol is used exactly once, at the lowest total cost. The JSON gives the cost formula. This is a small **integer programming** problem: 256 yes/no choices and 128 "exactly one" rules.

```python
from scipy.optimize import milp, LinearConstraint, Bounds

cells, cost, rules = [], [], np.zeros((128, 256))
for i, ((gA, gB, gC), (mA, mB, mC), _) in enumerate(rec):
    r, c = divmod(i, 16)
    a, b, d = (G[k][r][c] for k in range(3))
    cells.append([r, c, a, b, d, gA, gB, gC])
    cost.append(((mA*131 + mB*137 + mC*149 + gA*73 + gB*193 + gC*211) ^ (r*257 + c*19 + a*37 + b*41 + d*43)) % 65521)
    for n, v in enumerate(cells[-1]):
        rules[16 * n + v, i] = 1

result = milp(cost, constraints=LinearConstraint(rules, 1, 1), integrality=np.ones(256), bounds=Bounds(0, 1))
assert round(result.fun) == info["minimum_cost"]
chosen = [cells[i] for i in range(256) if result.x[i] > 0.5]

def unseal(material, sealed):
    key = hashlib.sha256(material).digest()
    ct = bytes.fromhex(sealed["ciphertext"])
    ks = b"".join(hmac.new(key, n.to_bytes(4, "big"), hashlib.sha256).digest() for n in range(len(ct) // 32 + 1))
    pt = bytes(x ^ y for x, y in zip(ct, ks))
    assert hashlib.sha256(pt).hexdigest() == sealed["sha256"]
    return pt

last = json.loads(unseal(compact(G + [chosen]), info["sealed"]))
```

The minimum cost is **467324**, which matches the JSON. The grids plus this selection make the key for the next message.

## 6. Repair the last register

The new message describes a function with 10 input bits and 1 output bit, so its full truth table has 1,024 entries. We get three damaged copies, each stored in a different order.

- Each copy has 7 errors of its own. A **majority vote** of the three removes these.
- All three copies share the same 28 errors, so voting can't remove them.

The function is a polynomial of degree at most 4. Tables like this form a **Reed-Muller code**, where any two valid tables differ in at least 64 places. That means up to 31 errors can always be fixed, and we have 28.

To decode, start with the degree-4 terms. Each one can be worked out in 64 independent ways, so take the majority answer. Remove those terms from the table, then do the same for degree 3, 2, 1 and 0.

```python
copies = []
for v in last["views"]:
    bits, table = bytes.fromhex(v["data"]), [0] * 1024
    for j in range(1024):
        table[(v["a"] * j + v["b"]) % 1024] = bits[j // 8] >> (7 - j % 8) & 1
    copies.append(table)
table = [int(sum(t) >= 2) for t in zip(*copies)]

coeff = {}
for degree in range(4, -1, -1):
    found = {}
    for m in (m for m in range(1024) if bin(m).count("1") == degree):
        inside = [s for s in range(1024) if s & ~m == 0]
        outside = [u for u in range(1024) if u & m == 0]
        votes = sum(sum(table[u | s] for s in inside) % 2 for u in outside)
        found[m] = int(votes * 2 > len(outside))
    for m, c in found.items():
        if c:
            for x in range(1024):
                if x & m == m:
                    table[x] ^= 1
    coeff.update(found)

print("errors fixed:", sum(table))
print(unseal(compact([[m, coeff[m]] for m in sorted(coeff)]), last["sealed"]).decode())
```

Output:

```
errors fixed: 28
BYPASS_CTF{l457_5p00n_54v3d_c1v1l1z4710n}
```

## Flag

```
BYPASS_CTF{l457_5p00n_54v3d_c1v1l1z4710n}
```

It reads "last spoon saved civilization", just like the meme.

## Takeaways

- **Check the palette of indexed PNGs.** Repeated colours are a hiding place that ordinary LSB tools can miss.
- **Take story words literally.** "Duplicate-colored labels", "shuffled", "registers disagree" and "one selection" each name a step.
- **Use a solver for logic puzzles.** The SAT solver took under a second on grids where my own search ran for minutes.
- **Voting only fixes errors that differ.** When every copy has the same mistake, you need an error-correcting code.

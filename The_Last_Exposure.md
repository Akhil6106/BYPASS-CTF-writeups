# The Last Exposure (Steganography, 100 pts)

**Author:** 4N5H-007
**Flag:** `BYPASS_CTF{th3_c4m3r4_n3v3r_bl1nk3d}`

## Challenge

> The camera never blinked. But something between its memories changed.
> Recover the authentic transmission.

We get `footage.avi`: 40 s, 960 frames, 480x270, uncompressed 8-bit video.

## Recon

The first frames are an instruction card:

- Same CAP-ID = same exposure
- Clock is playback time (so don't trust it to match frames)
- Start tag `9f07be62`, 5 archive blocks
- `TAG = SHA256(PREV|NN|DATA)[0:8]`, with `NN` as two digits

The last card gives the expected end tag: `61c61436`.

## Finding the replays

Every surveillance frame has a `CAP nnnn` counter in the bottom bar. Grouping frames
by those pixels shows 20 exposures that appear twice. Two frames of the same exposure
should be identical, but each pair differs by exactly +4 (bit 2) on about 10,000 pixels.

## Extracting the hidden blocks

Subtracting the original from the replay and showing changed pixels as white gives a
text block with `SEQ`, `PREV`, `NEXT` and `DATA`.

```python
import collections
import numpy as np
from PIL import Image

d = open('footage.avi', 'rb').read()
# raw frames: first one starts at 1248, stride 129608, stored bottom-up
F = [np.frombuffer(d, np.uint8, 129600, 1248 + i * 129608).reshape(270, 480)[::-1]
     for i in range(960)]

groups = collections.defaultdict(list)
for i in range(72, 912):                      # skip the title cards
    groups[(F[i][247:265, 146:194] > 128).tobytes()].append(i)   # CAP-ID digits

masks = []
for g in groups.values():
    if len(g) == 2:
        a, b = g
        diff = F[b][:240] != F[a][:240]
        if diff.any():
            masks.append(diff)

sheet = Image.new('L', (480 * 4, 240 * ((len(masks) + 3) // 4)))
for n, m in enumerate(masks):
    sheet.paste(Image.fromarray(m.astype(np.uint8) * 255), ((n % 4) * 480, (n // 4) * 240))
sheet.save('blocks.png')
print(len(masks), 'hidden blocks')
```

## Rejecting the false records

There are 20 blocks but only 5 are real. Starting from `9f07be62`, several branches
look plausible (for example `th3_w4rd_w4s_n3v3r_3mpty`), but only one reaches `61c61436`.

| NN | PREV | DATA | TAG |
|----|------|------|-----|
| 01 | 9f07be62 | `BYPASS_CTF{` | 693a93d0 |
| 02 | 693a93d0 | `th3_c4m3r4_` | 84437af6 |
| 03 | 84437af6 | `n3v3r_` | 8238ab5a |
| 04 | 8238ab5a | `bl1nk3d` | d52a77bc |
| 05 | d52a77bc | `}` | 61c61436 |

Verification:

```python
import hashlib

tag = '9f07be62'
for i, data in enumerate(['BYPASS_CTF{', 'th3_c4m3r4_', 'n3v3r_', 'bl1nk3d', '}'], 1):
    tag = hashlib.sha256(f'{tag}|{i:02d}|{data}'.encode()).hexdigest()[:8]
assert tag == '61c61436'
```

## Flag

```
BYPASS_CTF{th3_c4m3r4_n3v3r_bl1nk3d}
```

## Takeaways

- Duplicate frames are a good place to diff; identical exposures should match exactly.
- Verify recovered data against the integrity chain, since readable text can be a decoy.

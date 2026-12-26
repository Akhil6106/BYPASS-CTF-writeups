# The Broken Compass — BYPASS CTF Write-up

- **Challenge:** The Broken Compass
- **Points:** 150
- **Author:** `4N5H-007`
- **Category:** Classical cryptography / puzzle
- **Flag format:** `BYPASS_CTF{...}`

## Flag

```text
BYPASS_CTF{IT_WAS_TURNING_GRILLE_CIPHER_007}
```

## Challenge overview

The supplied `The_Broken_Compass.html` is a self-contained offline puzzle. It contains:

- A field journal describing how to rebuild a 20 × 20 stencil from seven fragments.
- Two candidate compass dials, only one of which gives the correct first-transmission handshake.
- Three intercepted transmissions: `EMBER`, `QUARRY`, and `CACHE`.
- A local transmission reader that displays the characters exposed by the stencil.

The important point is that the HTML reader is deliberately neutral. It displays whatever the assembled stencil exposes; it does not solve the fragment placement, repair the damaged cells, choose the correct dial, or select the reading paths.

## 1. Reconstruct the 20 × 20 stencil

The embedded puzzle data contains seven rectangular fragments. Their dimensions and the placement recovered from the matching seam labels and frame marks are:

| Fragment | Size | Rotation | Top-left position (row, column) |
|---|---:|---:|---:|
| SILT | 6 × 9 | 0° | (1, 1) |
| ASH | 6 × 11 | 270° | (1, 10) |
| MOTH | 6 × 6 | 0° | (7, 1) |
| FLINT | 8 × 6 | 270° | (7, 7) |
| RUST | 6 × 6 | 90° | (7, 15) |
| WREN | 13 × 8 | 270° | (13, 1) |
| REED | 7 × 8 | 270° | (13, 14) |

Coordinates above are one-based, matching the workbench's row/column labels. Rotations are clockwise.

The pieces cover the complete 20 × 20 frame. The matching edge stamps constrain neighboring fragments, and the `F` marks must face the outside frame. The copper rivet identifies the upper-left corner, fixing the global orientation.

## 2. Repair the 25 damaged stencil cells

The journal's `DAY 21 — THE OLD MACHINE` entry describes four quarter-turns and says that the whole sheet must “breathe exactly once”; no location may breathe twice.

Interpret the four quarter-turn positions as the four cells in each 90° rotational orbit of the 20 × 20 stencil. Every orbit must contain exactly one aperture (`O`) across the four orientations.

Apply that condition to the damaged (`?`) cells:

- If an orbit already has one known aperture, repair its unknown cells as solid (`X`).
- If an orbit has no known aperture, make one of its damaged cells an aperture and the remaining damaged cells solid.
- Reject any orbit that already has more than one known aperture.

This resolves all 25 scars and produces 100 apertures and 300 solid cells. The repaired stencil can now be used at all four orientations.

## 3. Identify the genuine compass dial

There are two candidates in the journal:

- **WREN:** first lift EAST, then clockwise.
- **MOTH:** first lift WEST, then counterclockwise.

The first transmission is `EMBER`. The journal gives a known-plaintext check:

```text
CHECK/EMBER-27/
```

Read `EMBER` with the row-snake route: begin at the northwest corner, traverse the first row eastward, reverse direction on the next row, and continue alternating down the grid.

The MOTH dial produces the required handshake. Therefore **MOTH is the genuine dial** and its counterclockwise sense is retained for the next transmission.

The reader's displayed stencil rotation is the inverse-looking coordinate operation because the paper stays fixed while the stencil is turned. Use the orientations below as the reader's numeric rotation settings.

## 4. Decode the three transmissions

### Transmission I — EMBER

**Scan route:** row snake, northwest to east on the first row.

**Lift orientations:** `270° → 0° → 90° → 180°`.

The four visible fragments, in lift order, join into the journal instructions:

```text
CHECK/EMBER-27/ TRUE DIAL CONFIRMED. KEEP ITS SENSE FOR THE SECOND LEAF.
START THE SECOND LEAF TWO QUARTERS CLOCKWISE FROM THIS LEAF'S FIRST LIFT.
READ COLUMNS FROM THE EAST WALL; CLIMB THE FIRST FROM SOUTH TO NORTH,
THEN DESCEND THE NEXT. ALTERNATE UNTIL THE WEST WALL.
THE SECOND LEAF BEGINS ACK/QUARRY-41/.
```

The data after the first `#` is line noise and must be ignored.

The instruction establishes the second transmission's starting orientation and its column-snake scan.

### Transmission II — QUARRY

**Scan route:** begin at the east wall. Read the first column from south to north, the next from north to south, and alternate while moving west.

**Lift orientations:** `90° → 180° → 270° → 0°`.

The handshake `ACK/QUARRY-41/` confirms the transmission. The readable instructions say:

```text
THE THIRD LEAF STARTS ONE QUARTER COUNTERCLOCKWISE
FROM THIS LEAF'S FIRST LIFT. REVERSE THE TRUE DIAL'S SENSE.
FOLLOW THE PERIMETER INWARD: NORTHWEST CORNER EAST,
DOWN THE EAST WALL, WEST, THEN NORTH. REPEAT ON EACH INNER RING.
THE LAST LEAF STARTS CACHE/9/.
JOIN THE FOUR LABELLED WORD STRIPS IN NORTH EAST SOUTH WEST ORDER
WITH UNDERSCORES.
```

This defines a clockwise inward spiral for the final transmission and reverses the MOTH dial's direction for that leaf.

### Transmission III — CACHE

**Scan route:** clockwise spiral, beginning at the northwest corner and moving east along the top edge, then down the east edge, west along the bottom, and north along the west edge. Repeat on each inner ring.

**Lift orientations:** `180° → 90° → 0° → 270°`.

The final readable record gives the four labelled strips:

```text
WEST=007
EAST=TURNING_GRILLE
SOUTH=CIPHER
NORTH=IT_WAS
```

It also lists decoy supply identifiers (`GATE`, `RADIO`, and `TUNNEL`). Those are explicitly labelled as false and are not part of the flag.

## 5. Assemble the flag

The final instruction specifies the order **NORTH, EAST, SOUTH, WEST**, joined with underscores.

| Direction | Recovered strip |
|---|---|
| NORTH | `IT_WAS` |
| EAST | `TURNING_GRILLE` |
| SOUTH | `CIPHER` |
| WEST | `007` |

Joining the four strips in that order gives:

```text
IT_WAS_TURNING_GRILLE_CIPHER_007
```

Applying the required wrapper:

```text
BYPASS_CTF{IT_WAS_TURNING_GRILLE_CIPHER_007}
```

## Lessons learned

1. Treat the HTML as a data-bearing offline puzzle, not merely a web page. Its embedded JSON contains the fragment geometry and transmission grids.
2. Use the seam labels and frame marks to reconstruct the physical stencil before attempting to read the signals.
3. Interpret the journal's rotational constraint to repair the damaged apertures.
4. Use the known `EMBER` handshake to distinguish the true compass from the decoy.
5. Follow each transmission's instructions for the next scan route and orientation sequence.
6. Stop at the first `#` in each transmission; subsequent characters are noise.
7. Ignore explicitly labelled false supply identifiers and follow the final NORTH → EAST → SOUTH → WEST ordering.

# The Colours We Lost

| | |
|---|---|
| **CTF** | BYPASS CTF |
| **Points** | 150 |
| **Author** | `4N5H-007` |
| **File** | `The_Colours_We_Lost.png` |
| **Flag** | `BYPASS_CTF{18.607,73.875}` |

> Twenty years after the outbreak, a photograph was recovered from an abandoned survivor hideout. Something about it feels wrong. The world may have lost its colours, but not everything has faded.
>
> On the back of the photograph, someone had written: "Three words. Three colours. One destination. Remember the order: RGB."
>
> Recover the words and discover the location they point to. Submit the latitude and longitude, rounded to exactly three decimal places.

## TL;DR

1. The photo looks black and white, but the lowest bit of each colour channel hides a word.
2. In RGB order, the words are `IRONIC`, `PARTIES` and `SOGGY`.
3. Three words that point to a place means what3words: `ironic.parties.soggy`.
4. That address is in Pune, at 18.607, 73.875.

## 1. Read the clues

| Clue | Meaning |
|---|---|
| "lost its colours, but not everything has faded" | The image looks grey, but the colour channels still hold data |
| "Three words. Three colours." | One word in each of the red, green and blue channels |
| "One destination" | The three words together give a location |
| "Remember the order: RGB" | Red word first, then green, then blue |

## 2. Check the file

```bash
file The_Colours_We_Lost.png    # PNG image data, 1920 x 1080, 8-bit/color RGB
```

There is no useful metadata and nothing added after the end of the PNG. But the file is saved as **RGB**, even though the picture looks grey. In a truly grey image, red, green and blue are equal at every pixel. Here they are slightly different, so the channels are worth a look.

## 3. Pull out the lowest bits

Each colour value is a number from 0 to 255. Its last bit (the **LSB**, least significant bit) only changes the value by 1, which is far too small to see. That makes it a good place to hide data.

This script saves the last bit of each channel as its own black and white image:

```python
from PIL import Image
import numpy as np

a = np.array(Image.open("The_Colours_We_Lost.png").convert("RGB"))
for i, name in enumerate(["red", "green", "blue"]):
    Image.fromarray((a[:, :, i] & 1) * 255).save(f"{name}.png")
```

Most of each image is noise, but there is a black box on the left with a word in white:

| Channel | Word |
|---|---|
| Red | `IRONIC` |
| Green | `PARTIES` |
| Blue | `SOGGY` |

You can also do this without code. Open the image in StegSolve and step to **Red plane 0**, **Green plane 0** and **Blue plane 0**.

## 4. Turn the words into a location

[what3words](https://what3words.com) splits the world into 3 m squares and gives each one a unique three-word address. The order matters, which is why the note says to remember RGB.

Open:

```
https://what3words.com/ironic.parties.soggy
```

The map lands in Pune, Maharashtra, very close to the Army Institute of Technology, which hosts this CTF. That is a good sign that the order is right.

The exact coordinates are in the JSON inside the page source. Search the source for `"coordinates"` next to the three words:

```json
"coordinates": {"lng": 73.8751, "lat": 18.606929}
```

| | Exact | Rounded to 3 places |
|---|---|---|
| Latitude | 18.606929 | **18.607** |
| Longitude | 73.8751 | **73.875** |

The page lists longitude first, but the flag wants latitude first.

## Flag

```
BYPASS_CTF{18.607,73.875}
```

## Takeaways

- **Grey images can still have three channels.** If a "black and white" picture is saved as RGB, check each channel on its own.
- **Look at bit planes early.** Hidden text in the lowest bit is invisible in the photo but obvious once you separate it.
- **Three random words plus a location means what3words.**
- **Check the order of coordinates.** Some sites and data formats put longitude first.

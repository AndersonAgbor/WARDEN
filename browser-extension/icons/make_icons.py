#!/usr/bin/env python3
"""Generate the WARDEN extension icons as real PNG files.

Emits a rounded square in WARDEN's maroon (#842029) with a white "W" glyph.
Uses only the standard library (zlib + struct); Pillow is deliberately not
required.

Usage:  python3 icons/make_icons.py
"""

import os
import struct
import zlib

FG = (0x84, 0x20, 0x29)  # WARDEN maroon
BG = (0xFF, 0xFF, 0xFF)

# 5x7 bitmap "W" (1 = ink), scaled to fit each canvas.
GLYPH = [
    "10001",
    "10001",
    "10001",
    "10101",
    "10101",
    "11011",
    "10001",
]


def rounded_alpha(x, y, size, radius):
    """Coverage of a rounded square, sampled 3x3 per pixel (AA)."""
    hits = 0
    samples = 0
    for sy in (0.25, 0.5, 0.75):
        for sx in (0.25, 0.5, 0.75):
            samples += 1
            px = x + sx
            py = y + sy
            # Distance into the nearest corner circle.
            cx = min(px, size - px)
            cy = min(py, size - py)
            if cx >= radius or cy >= radius:
                hits += 1
                continue
            dx = radius - cx
            dy = radius - cy
            if dx * dx + dy * dy <= radius * radius:
                hits += 1
    return hits / samples


def glyph_mask(size):
    """Return a list of rows of booleans marking where the W is drawn."""
    rows = int((size - 2) * 0.72)
    cols = int((size - 2) * 0.72)
    rows = max(rows, len(GLYPH))
    cols = max(cols, len(GLYPH[0]))
    top = (size - rows) // 2
    left = (size - cols) // 2
    mask = [[False] * size for _ in range(size)]
    for gy in range(rows):
        src = GLYPH[min(len(GLYPH) - 1, gy * len(GLYPH) // rows)]
        for gx in range(cols):
            if src[min(len(src) - 1, gx * len(src) // cols)] != "1":
                continue
            mask[top + gy][left + gx] = True
    return mask


def chunk(tag, payload):
    return (
        struct.pack(">I", len(payload))
        + tag
        + payload
        + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)
    )


def make_png(path, size):
    radius = max(2.0, size * 0.22)
    mask = glyph_mask(size)
    raw = bytearray()
    for y in range(size):
        raw.append(0)  # filter type 0 (None)
        for x in range(size):
            cover = rounded_alpha(x, y, size, radius)
            if cover <= 0:
                raw.extend((0, 0, 0, 0))
                continue
            r, g, b = FG
            if mask[y][x]:
                r, g, b = BG
            raw.extend((r, g, b, int(round(cover * 255))))
    png = b"\x89PNG\r\n\x1a\n"
    png += chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(bytes(raw), 9))
    png += chunk(b"IEND", b"")
    with open(path, "wb") as fh:
        fh.write(png)
    print("%s %dx%d %d bytes" % (os.path.basename(path), size, size, len(png)))


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    for size in (16, 48, 128):
        make_png(os.path.join(here, "icon%d.png" % size), size)


if __name__ == "__main__":
    main()

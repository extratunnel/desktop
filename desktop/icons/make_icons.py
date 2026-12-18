# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Draw the app icons from the brand mark, with no image library.

    python desktop/icons/make_icons.py            # writes ExtraTunnel.icns, ExtraTunnel.ico and preview.png next to this file

The shapes are read from website/public/assets/mark.svg (two brackets and the square between them, on a
32-unit grid). The colours are the site's palette in website/public/assets/site.css: background #09090a,
ink #f4f3ef, accent #ff5a1f. macOS icons sit on a rounded square with the margin Apple's grid asks for;
Windows icons fill the whole square. Every size is drawn on its own, so small ones stay sharp.
"""
from __future__ import annotations

import re
import struct
import sys
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
MARK = HERE.parents[1] / "website" / "public" / "assets" / "mark.svg"
BG, INK, ACCENT, EDGE = (0x09, 0x09, 0x0A), (0xF4, 0xF3, 0xEF), (0xFF, 0x5A, 0x1F), (0x3A, 0x3A, 0x40)
FALLBACK = {"brackets": [(4.5, 6.0, 12.0, 9.0), (4.5, 6.0, 7.5, 26.0), (4.5, 23.0, 12.0, 26.0),
                         (20.0, 6.0, 27.5, 9.0), (24.5, 6.0, 27.5, 26.0), (20.0, 23.0, 27.5, 26.0)],
            "square": (13.0, 13.0, 19.0, 19.0)}


def read_mark(path=MARK):
    """The mark as rectangles on the 32-unit grid: {"brackets": [(x0, y0, x1, y1), ...], "square": (...)}.
    Understands the one path form the mark uses (M x y H x v dy h dx, a stroke of fixed width)."""
    try:
        svg = Path(path).read_text(encoding="utf-8")
        d = re.search(r'<path d="([^"]+)"', svg).group(1)
        half = float(re.search(r'stroke-width="([\d.]+)"', svg).group(1)) / 2.0
        square = re.search(r'<rect x="([\d.]+)" y="([\d.]+)" width="([\d.]+)" height="([\d.]+)" fill="#f', svg)
        x = y = 0.0
        brackets = []
        for cmd, numbers in re.findall(r"([MHhVv])([-\d. ]+)", d):
            values = [float(v) for v in re.findall(r"-?\d*\.?\d+", numbers)]
            nx, ny = x, y
            if cmd == "M":
                x, y = values[0], values[1]
                continue
            if cmd == "H":
                nx = values[0]
            elif cmd == "h":
                nx = x + values[0]
            elif cmd == "V":
                ny = values[0]
            elif cmd == "v":
                ny = y + values[0]
            brackets.append((min(x, nx) - (half if ny != y else 0), min(y, ny) - half,
                             max(x, nx) + (half if ny != y else 0), max(y, ny) + half))
            x, y = nx, ny
        sx, sy, sw, sh = (float(v) for v in square.groups())
        return {"brackets": brackets, "square": (sx, sy, sx + sw, sy + sh)}
    except (OSError, AttributeError, ValueError, IndexError):
        return FALLBACK


def _cover(px, py, rect):
    """How much of pixel (px, py) the rectangle covers, 0 to 1."""
    w = min(px + 1, rect[2]) - max(px, rect[0])
    h = min(py + 1, rect[3]) - max(py, rect[1])
    return w * h if w > 0 and h > 0 else 0.0


def _mix(under, over, amount):
    return tuple(u + (o - u) * amount for u, o in zip(under, over))


def draw(size, margin=0.0, radius=0.2237, mark=None, scale=0.60):
    """RGBA rows for a size x size icon. `margin` is the empty edge as a share of the size (0.098 on macOS),
    `radius` the corner radius as a share of the body, `scale` the mark's width as a share of the body."""
    mark = mark or read_mark()
    body0, body1 = size * margin, size * (1 - margin)
    body = body1 - body0
    r = body * radius
    unit = body * scale / 23.0                                  # the mark is 23 units wide (4.5 to 27.5)
    ox, oy = body0 + (body - 23.0 * unit) / 2 - 4.5 * unit, body0 + (body - 20.0 * unit) / 2 - 6.0 * unit
    place = lambda q: (q[0] * unit + ox, q[1] * unit + oy, q[2] * unit + ox, q[3] * unit + oy)   # noqa: E731
    brackets, square = [place(q) for q in mark["brackets"]], place(mark["square"])
    edge = max(1.0, size / 256.0)                                # a hairline so the dark body shows on a dark Dock
    rows = []
    for py in range(size):
        row = bytearray()
        cy = py + 0.5
        for px in range(size):
            cx = px + 0.5
            # distance outside the rounded square (negative inside)
            dx, dy = max(body0 + r - cx, cx - (body1 - r), 0.0), max(body0 + r - cy, cy - (body1 - r), 0.0)
            if dx and dy:
                dist = (dx * dx + dy * dy) ** 0.5 - r
            else:
                dist = max(body0 - cx, cx - body1, body0 - cy, cy - body1)
            alpha = min(1.0, max(0.0, 0.5 - dist))
            if alpha <= 0.0:
                row += b"\0\0\0\0"
                continue
            colour = BG
            ring = min(1.0, max(0.0, dist + edge + 0.5))         # 1 on the rim, fading to 0 one hairline in
            if ring > 0:
                colour = _mix(colour, EDGE, ring)
            ink = min(1.0, sum(_cover(px, py, q) for q in brackets))
            if ink > 0:
                colour = _mix(colour, INK, ink)
            dot = _cover(px, py, square)
            if dot > 0:
                colour = _mix(colour, ACCENT, dot)
            row += bytes(int(round(v)) for v in colour) + bytes([int(round(alpha * 255))])
        rows.append(bytes(row))
    return rows


def png(rows):
    size = len(rows)

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    raw = b"".join(b"\0" + row for row in rows)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)) +
            chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def icns(mark=None):
    """An .icns holding PNGs for 16 to 1024 pixels (the modern entry types)."""
    kinds = {16: [b"icp4"], 32: [b"icp5", b"ic11"], 64: [b"icp6", b"ic12"], 128: [b"ic07"], 256: [b"ic08", b"ic13"],
             512: [b"ic09", b"ic14"], 1024: [b"ic10"]}
    body = b""
    for size, types in kinds.items():
        data = png(draw(size, margin=0.098, mark=mark))
        for kind in types:
            body += kind + struct.pack(">I", len(data) + 8) + data
    return b"icns" + struct.pack(">I", len(body) + 8) + body


def _bmp(rows):
    """One .ico entry in the old bitmap form (colour rows from the bottom up, then an empty mask)."""
    size = len(rows)
    out = struct.pack("<IiiHHIIiiII", 40, size, size * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    for row in reversed(rows):
        out += b"".join(bytes((row[i + 2], row[i + 1], row[i], row[i + 3])) for i in range(0, len(row), 4))
    return out + bytes(((size + 31) // 32) * 4) * size


def ico(mark=None):
    """An .ico with bitmap entries up to 64 pixels and a PNG for 256, the layout every Windows tool reads."""
    entries = []
    for size in (16, 24, 32, 48, 64, 256):
        rows = draw(size, margin=0.0, radius=0.19, mark=mark, scale=0.64)
        entries.append((size, png(rows) if size >= 256 else _bmp(rows)))
    head = struct.pack("<HHH", 0, 1, len(entries))
    offset, table, blob = 6 + 16 * len(entries), b"", b""
    for size, data in entries:
        table += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
        blob += data
    return head + table + blob


def main(folder=HERE):
    folder = Path(folder)
    mark = read_mark()
    (folder / "ExtraTunnel.icns").write_bytes(icns(mark))
    (folder / "ExtraTunnel.ico").write_bytes(ico(mark))
    (folder / "preview.png").write_bytes(png(draw(256, margin=0.098, mark=mark)))
    for name in ("ExtraTunnel.icns", "ExtraTunnel.ico", "preview.png"):
        print("%-18s %7d bytes" % (name, (folder / name).stat().st_size))
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:2]))

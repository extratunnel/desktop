# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Makes the annotated pictures for the in-app Guide (web/assets/guide): real screenshots of the app and of the key,
with numbered orange markers that match the numbered steps on the Guide page.
   python scripts/make_guide_images.py <app screenshots dir> <key screenshots dir> <out dir>"""
import sys
from PIL import Image, ImageDraw, ImageFont

APP, KEY, OUT = sys.argv[1:4]
ORANGE = (255, 90, 31)
FONT = ImageFont.truetype("/System/Library/Fonts/Helvetica.ttc", 26, index=1)


def mark(src, out, boxes, scale=1, pad=6, margin=0):
    im = Image.open(src).convert("RGB")
    if scale != 1:
        im = im.resize((im.width * scale, im.height * scale), Image.LANCZOS)
    if margin:                                  # room round the picture so no marker is cut off at an edge
        framed = Image.new("RGB", (im.width + 2 * margin, im.height + 2 * margin), im.getpixel((0, im.height - 1)))
        framed.paste(im, (margin, margin)); im = framed
    d = ImageDraw.Draw(im)
    for n, (x, y, w, h) in enumerate(boxes, 1):
        x, y, w, h = x * scale + margin, y * scale + margin, w * scale, h * scale
        d.rounded_rectangle((x - pad, y - pad, x + w + pad, y + h + pad), radius=12, outline=ORANGE, width=4)
        cx, cy, r = x - pad, y - pad, 19                      # the number sits on the box's top-left corner
        d.ellipse((cx - r, cy - r, cx + r, cy + r), fill=ORANGE, outline=(255, 255, 255), width=3)
        d.text((cx, cy + 1), str(n), fill=(255, 255, 255), font=FONT, anchor="mm")
    im.save(out, optimize=True)


# the app (1280 x 800 screenshots)
mark(f"{APP}/home.png", f"{OUT}/app-setup.png", [(12, 64, 223, 58), (332, 190, 864, 90), (1118, 592, 78, 44)])
mark(f"{APP}/devices.png", f"{OUT}/app-devices.png", [(286, 185, 308, 258), (610, 185, 308, 258), (762, 367, 134, 30), (934, 185, 308, 258)])
mark(f"{APP}/activity.png", f"{OUT}/app-activity.png", [(286, 218, 958, 104), (286, 345, 958, 230), (286, 620, 958, 170)])
mark(f"{APP}/receipts.png", f"{OUT}/app-receipts.png", [(286, 214, 958, 110), (582, 130, 138, 32), (286, 520, 958, 270)])
mark(f"{APP}/connect.png", f"{OUT}/app-connect.png", [(1052, 168, 172, 36), (310, 316, 300, 420), (630, 316, 610, 470)])
mark(f"{APP}/settings.png", f"{OUT}/app-settings.png", [(286, 136, 220, 244), (534, 220, 706, 160)])

# the key (536 x 240 screenshots, doubled for a sharp picture, with a margin)
K = 2
_mark = mark
def mark(src, out, boxes, scale=1):  # noqa: E302
    return _mark(src, out, boxes, scale, margin=34)
mark(f"{KEY}/pin.png", f"{OUT}/key-unlock.png", [(8, 50, 520, 180), (404, 12, 112, 22)], K)
mark(f"{KEY}/intro1.png", f"{OUT}/key-intro.png", [], K)
mark(f"{KEY}/live_split.png", f"{OUT}/key-live.png", [(0, 44, 214, 168), (228, 98, 80, 76), (322, 44, 214, 168), (0, 214, 536, 26)], K)
mark(f"{KEY}/menu.png", f"{OUT}/key-menu.png", [(10, 40, 516, 190)], K)
mark(f"{KEY}/live_split.png", f"{OUT}/key-bar.png", [(8, 7, 44, 30), (56, 12, 120, 22), (260, 12, 90, 26), (500, 8, 30, 28)], K)
mark(f"{KEY}/ins1.png", f"{OUT}/key-insights.png", [(16, 64, 190, 150), (220, 70, 300, 130), (518, 88, 14, 60)], K)
mark(f"{KEY}/detail.png", f"{OUT}/key-receipt.png", [(12, 8, 512, 40), (28, 58, 480, 120), (28, 184, 200, 22)], K)
mark(f"{KEY}/link.png", f"{OUT}/key-connection.png", [(16, 74, 270, 60), (16, 150, 504, 54)], K)
mark(f"{KEY}/key.png", f"{OUT}/key-key.png", [(16, 98, 284, 24), (468, 94, 48, 48)], K)
mark(f"{KEY}/set0.png", f"{OUT}/key-settings.png", [(10, 50, 510, 160)], K)
print("ok")

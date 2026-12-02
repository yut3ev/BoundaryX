#!/usr/bin/env python3
"""Generate the animated README hero for NEXTRACE.

This is a deterministic documentation visual, not a product screenshot.
It keeps the exact architecture labels readable on GitHub and mobile.
"""
from __future__ import annotations

from pathlib import Path
from PIL import Image, ImageDraw, ImageFont, ImageOps

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs/assets/nextrace-readme.gif"
OUT.parent.mkdir(parents=True, exist_ok=True)

W, H = 1200, 560
BG = (8, 12, 24)
PANEL = (18, 27, 49)
PANEL_2 = (24, 36, 63)
TEXT = (239, 245, 255)
MUTED = (153, 170, 201)
CYAN = (67, 220, 229)
VIOLET = (147, 111, 255)
AMBER = (255, 191, 71)
GREEN = (67, 224, 145)
RED = (255, 59, 48)
ACCENT = (255, 59, 48)
WOLF = Image.open(ROOT / "brand-assets/png/nextrace-mark.png").convert("RGBA")

FONT_DIR = Path("/usr/share/fonts/truetype/dejavu")
REG = FONT_DIR / "DejaVuSans.ttf"
BOLD = FONT_DIR / "DejaVuSans-Bold.ttf"


def font(size: int, bold: bool = False):
    return ImageFont.truetype(str(BOLD if bold else REG), size)


def rounded(draw, box, radius, fill, outline=None, width=1):
    draw.rounded_rectangle(box, radius=radius, fill=fill, outline=outline, width=width)


def centered(draw, text, box, fnt, fill=TEXT):
    x1, y1, x2, y2 = box
    bb = draw.textbbox((0, 0), text, font=fnt)
    draw.text(((x1 + x2 - (bb[2] - bb[0])) / 2, (y1 + y2 - (bb[3] - bb[1])) / 2 - 2), text, font=fnt, fill=fill)


def draw_logo(im, x, y, scale=1.0):
    size = int(44 * scale)
    mark = ImageOps.contain(WOLF, (size, size))
    im.alpha_composite(mark, (int(x), int(y)))


def draw_race_lane(draw, progress, frame):
    # Clean, high-contrast sprint lane with a moving wolf and a visible finish gate.
    x0, x1, y = 64, 1136, 136
    draw.line((x0, y + 29, x1, y + 29), fill=(55, 62, 79), width=2)
    draw.line((x0, y + 43, x1, y + 43), fill=(55, 62, 79), width=2)
    for j in range(18):
        x = x0 + ((j * 78 - frame * 12) % (x1 - x0))
        draw.line((x, y + 31, x + 20, y + 41), fill=(64, 71, 87), width=2)
    finish_x = x1 - 34
    for row in range(6):
        for col in range(2):
            color = ACCENT if (row + col) % 2 == 0 else (239, 245, 255)
            draw.rectangle((finish_x + col * 10, y + row * 8, finish_x + (col + 1) * 10, y + (row + 1) * 8), fill=color)
    px = int(x0 + (x1 - x0 - 105) * progress)
    draw.line((x0, y + 22, px + 5, y + 22), fill=ACCENT, width=2)
    size = 62
    mark = ImageOps.contain(WOLF, (size, size))
    # Alternate small stride offsets to imply a running gait while preserving the supplied mark.
    stride = 4 if frame % 2 else -3
    im = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    im.alpha_composite(mark, (px, y - 14 + stride))
    return im


def make_frame(i: int) -> Image.Image:
    im = Image.new("RGBA", (W, H), BG + (255,))
    d = ImageDraw.Draw(im)

    # Subtle technical grid.
    for x in range(0, W, 40):
        d.line((x, 0, x, H), fill=(12, 20, 38), width=1)
    for y in range(0, H, 40):
        d.line((0, y, W, y), fill=(12, 20, 38), width=1)

    progress = (i % 48) / 47
    draw_logo(im, 64, 34, 1.0)
    d = ImageDraw.Draw(im)
    im.alpha_composite(draw_race_lane(d, progress, i))
    d = ImageDraw.Draw(im)
    d.text((116, 30), "NEXTRACE", font=font(34, True), fill=TEXT)
    d.text((118, 70), "AUTHORIZED SECURITY RESEARCH WORKBENCH", font=font(15, True), fill=MUTED)
    d.text((820, 43), "LOCAL • SCOPE-AWARE • AUDITABLE", font=font(14, True), fill=ACCENT)

    # Main pipeline cards.
    cards = [
        ("DEFINE", "Program + Scope", ACCENT),
        ("DISCOVER", "Bounded Adapters", (239, 245, 255)),
        ("VERIFY", "Evidence + Findings", (239, 245, 255)),
        ("REPORT", "Reviewable Output", (239, 245, 255)),
    ]
    y1, y2 = 184, 336
    left, gap, cw = 58, 22, 255
    for n, (title, subtitle, color) in enumerate(cards):
        x1 = left + n * (cw + gap)
        active = (i // 12) % 4 == n
        outline = color if active else (47, 66, 102)
        fill = (27, 42, 71) if active else PANEL
        rounded(d, (x1, y1, x1 + cw, y2), 18, fill, outline, 3 if active else 1)
        d.ellipse((x1 + 20, y1 + 22, x1 + 48, y1 + 50), fill=color)
        centered(d, str(n + 1), (x1 + 20, y1 + 20, x1 + 48, y1 + 50), font(15, True), fill=BG)
        d.text((x1 + 20, y1 + 68), title, font=font(20, True), fill=color)
        d.text((x1 + 20, y1 + 102), subtitle, font=font(17), fill=TEXT)
        d.text((x1 + 20, y1 + 128), "human review required", font=font(13), fill=MUTED)
        if n < 3:
            ax = x1 + cw + 6
            ay = (y1 + y2) // 2
            d.line((ax, ay, ax + 12, ay), fill=(91, 112, 153), width=3)
            d.polygon([(ax + 12, ay), (ax + 4, ay - 6), (ax + 4, ay + 6)], fill=(91, 112, 153))

    # Security rail.
    rounded(d, (58, 382, 1142, 492), 18, PANEL, (48, 67, 104), 1)
    d.text((84, 402), "SECURITY RAIL", font=font(15, True), fill=RED)
    rails = [("Scope enforcement", CYAN), ("Redaction + consent", VIOLET), ("Integrity metadata", AMBER), ("Local NDJSON IPC", GREEN)]
    for n, (label, color) in enumerate(rails):
        x = 84 + n * 260
        d.ellipse((x, 443, x + 12, 455), fill=color)
        d.text((x + 24, 437), label, font=font(16, True), fill=TEXT)

    d.text((60, 525), "NEXTRACE turns authorized assessment decisions into traceable, evidence-backed work.", font=font(16), fill=MUTED)
    return im


def main():
    frames = [make_frame(i) for i in range(48)]
    frames[0].save(OUT, save_all=True, append_images=frames[1:], duration=90, loop=0, optimize=True, disposal=2)
    print(f"wrote {OUT} ({OUT.stat().st_size} bytes)")


if __name__ == "__main__":
    main()

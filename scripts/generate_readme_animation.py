#!/usr/bin/env python3
"""Generate the animated README hero for NEXTRACE.

This is a deterministic documentation visual, not a product screenshot.
It keeps the exact architecture labels readable on GitHub and mobile.
"""
from __future__ import annotations

from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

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
RED = (255, 102, 139)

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


def draw_logo(draw, x, y, scale=1.0):
    s = int(34 * scale)
    # Minimal N mark: two rails and a diagonal trace.
    draw.line((x, y + s, x + s * 0.22, y), fill=CYAN, width=max(3, int(5 * scale)))
    draw.line((x + s * 0.22, y, x + s * 0.78, y + s), fill=VIOLET, width=max(3, int(5 * scale)))
    draw.line((x + s * 0.78, y + s, x + s, y), fill=CYAN, width=max(3, int(5 * scale)))
    draw.ellipse((x - 5 * scale, y + s - 5 * scale, x + 5 * scale, y + s + 5 * scale), fill=AMBER)


def make_frame(i: int) -> Image.Image:
    im = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(im)

    # Subtle technical grid.
    for x in range(0, W, 40):
        d.line((x, 0, x, H), fill=(12, 20, 38), width=1)
    for y in range(0, H, 40):
        d.line((0, y, W, y), fill=(12, 20, 38), width=1)

    # Animated trace line in the header.
    progress = (i % 48) / 47
    d.line((58, 92, 1142, 92), fill=(35, 51, 83), width=2)
    px = int(58 + 1084 * progress)
    d.line((58, 92, px, 92), fill=CYAN, width=4)
    d.ellipse((px - 7, 85, px + 7, 99), fill=AMBER)

    draw_logo(d, 64, 34, 1.0)
    d.text((116, 30), "NEXTRACE", font=font(34, True), fill=TEXT)
    d.text((118, 70), "AUTHORIZED SECURITY RESEARCH WORKBENCH", font=font(15, True), fill=MUTED)
    d.text((820, 43), "LOCAL • SCOPE-AWARE • AUDITABLE", font=font(14, True), fill=CYAN)

    # Main pipeline cards.
    cards = [
        ("DEFINE", "Program + Scope", CYAN),
        ("DISCOVER", "Bounded Adapters", VIOLET),
        ("VERIFY", "Evidence + Findings", AMBER),
        ("REPORT", "Reviewable Output", GREEN),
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

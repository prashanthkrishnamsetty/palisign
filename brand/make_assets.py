"""Generate Palisign brand assets (LinkedIn + general use).

Outputs into brand/:
  logo-1024.png              square app/profile logo, gradient tile
  logo-300.png               LinkedIn company logo size (300x300)
  logo-dark-1024.png         dark-tile variant
  linkedin-cover-2256x382.png  LinkedIn company cover at 2x (upload as-is)
  linkedin-cover-1128x191.png  exact LinkedIn cover size

The mark matches the website SVG: three rounded palisade bars on a
rounded square, blue-to-violet diagonal gradient (#0071e3 -> #7f5af0).
"""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

OUT = Path(__file__).resolve().parent
BLUE = (0, 113, 227)
VIOLET = (127, 90, 240)
INK = (29, 29, 31)

# viewBox-24 geometry from the site SVG: (x_center, y_top, y_bottom), bar width 2.4
BARS = [(7, 9.0, 17.5), (12, 6.5, 17.5), (17, 11.5, 17.5)]
BAR_W = 2.4


def diagonal_gradient(w: int, h: int, c1=BLUE, c2=VIOLET) -> Image.Image:
    img = Image.new("RGB", (w, h))
    px = []
    denom = (w - 1) + (h - 1) or 1
    for y in range(h):
        for x in range(w):
            t = (x + y) / denom
            px.append(tuple(round(a + (b - a) * t) for a, b in zip(c1, c2)))
    img.putdata(px)
    return img


def rounded_mask(w: int, h: int, radius: int) -> Image.Image:
    mask = Image.new("L", (w * 4, h * 4), 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, w * 4 - 1, h * 4 - 1], radius=radius * 4, fill=255)
    return mask.resize((w, h), Image.LANCZOS)


def draw_bars(draw: ImageDraw.ImageDraw, size: float, ox: float = 0, oy: float = 0, color=(255, 255, 255)):
    s = size / 24.0
    for xc, y0, y1 in BARS:
        half = BAR_W * s / 2
        draw.rounded_rectangle(
            [ox + xc * s - half, oy + y0 * s, ox + xc * s + half, oy + y1 * s],
            radius=half,
            fill=color,
        )


def make_logo(size: int, background: str) -> Image.Image:
    scale = 4  # supersample for crisp edges
    big = size * scale
    if background == "gradient":
        tile = diagonal_gradient(big, big)
    else:
        tile = Image.new("RGB", (big, big), INK if background == "dark" else (255, 255, 255))
    draw = ImageDraw.Draw(tile)
    draw_bars(draw, big)
    tile.putalpha(rounded_mask(big, big, radius=int(big * 6.5 / 24)))
    return tile.resize((size, size), Image.LANCZOS)


def load_font(px: int, bold: bool = True) -> ImageFont.FreeTypeFont:
    candidates = [
        ("/System/Library/Fonts/HelveticaNeue.ttc", 12),  # Bold face index varies; try a few
        ("/System/Library/Fonts/HelveticaNeue.ttc", 1),
        ("/System/Library/Fonts/Helvetica.ttc", 1),
        ("/System/Library/Fonts/Helvetica.ttc", 0),
    ]
    for path, index in candidates:
        try:
            font = ImageFont.truetype(path, px, index=index)
            name = " ".join(font.getname())
            if (not bold) or "Bold" in name:
                return font
        except OSError:
            continue
    return ImageFont.truetype("/System/Library/Fonts/Helvetica.ttc", px)


def make_cover(w: int, h: int) -> Image.Image:
    scale = 2
    W, H = w * scale, h * scale
    img = Image.new("RGB", (W, H), (10, 10, 12))
    # subtle diagonal glow, brand gradient at low alpha
    glow = diagonal_gradient(W, H)
    img = Image.blend(img, glow, 0.12)
    draw = ImageDraw.Draw(img)

    # mark
    mark_size = int(H * 0.46)
    mx, my = int(H * 0.42), int(H * 0.27)
    mark = make_logo(mark_size, "gradient")
    img.paste(mark, (mx, my), mark)

    # wordmark + tagline
    name_font = load_font(int(H * 0.30), bold=True)
    tag_font = load_font(int(H * 0.115), bold=False)
    tx = mx + mark_size + int(H * 0.18)
    draw.text((tx, my + int(mark_size * 0.02)), "Palisign", font=name_font, fill=(245, 245, 247))
    draw.text(
        (tx + int(H * 0.015), my + int(mark_size * 0.72)),
        "The decision layer for AI agent traffic.  Verify. Decide. Prove.",
        font=tag_font,
        fill=(161, 161, 166),
    )
    return img.resize((w, h), Image.LANCZOS)


def main() -> None:
    make_logo(1024, "gradient").save(OUT / "logo-1024.png")
    make_logo(300, "gradient").save(OUT / "logo-300.png")
    make_logo(1024, "dark").save(OUT / "logo-dark-1024.png")
    cover = make_cover(2256, 382)
    cover.save(OUT / "linkedin-cover-2256x382.png")
    cover.resize((1128, 191), Image.LANCZOS).save(OUT / "linkedin-cover-1128x191.png")
    for f in sorted(OUT.glob("*.png")):
        print(f.name)


if __name__ == "__main__":
    main()

"""Generate multi-resolution SplitRoute app icon (.png and .ico)."""

from __future__ import annotations

from pathlib import Path
from PIL import Image, ImageDraw

ASSETS_DIR = Path(__file__).resolve().parent
OUT_PNG = ASSETS_DIR / "splitroute.png"
OUT_ICO = ASSETS_DIR / "splitroute.ico"
ICON_SIZES = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]


def render_icon() -> Image.Image:
    # Supersample at 512x512 for crisp anti-aliased curves, then downscale to 256x256
    size = 512
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Rounded badge background with subtle vertical gradient
    pad = 24
    badge_box = [pad, pad, size - pad, size - pad]
    radius = 112

    mask = Image.new("L", (size, size), 0)
    mask_draw = ImageDraw.Draw(mask)
    mask_draw.rounded_rectangle(badge_box, radius=radius, fill=255)

    grad = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    gdraw = ImageDraw.Draw(grad)
    top_rgb = (29, 78, 216)     # royal blue
    bot_rgb = (11, 18, 40)      # deep navy
    for y in range(pad, size - pad + 1):
        t = (y - pad) / max(1, (size - 2 * pad))
        r = int(top_rgb[0] + (bot_rgb[0] - top_rgb[0]) * t)
        g = int(top_rgb[1] + (bot_rgb[1] - top_rgb[1]) * t)
        b = int(top_rgb[2] + (bot_rgb[2] - top_rgb[2]) * t)
        gdraw.line([(pad, y), (size - pad, y)], fill=(r, g, b, 255))

    img.paste(grad, (0, 0), mask)

    # Crisp subtle border ring
    draw.rounded_rectangle(
        badge_box,
        radius=radius,
        outline=(96, 165, 250, 170),
        width=8,
    )

    # Soft glow behind destination nodes
    glow = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    gl_draw = ImageDraw.Draw(glow)
    gl_draw.ellipse([322, 114, 446, 238], fill=(56, 189, 248, 85))   # sky blue glow
    gl_draw.ellipse([322, 274, 446, 398], fill=(34, 197, 94, 85))    # emerald glow
    img = Image.alpha_composite(img, glow)
    draw = ImageDraw.Draw(img)

    # Split-route fork graphic
    line_w = 34
    # Main trunk (white)
    draw.line([(106, 256), (222, 256)], fill=(255, 255, 255, 255), width=line_w)
    # Upper branch -> sky blue
    draw.line([(222, 256), (296, 176)], fill=(255, 255, 255, 255), width=line_w)
    draw.line([(296, 176), (384, 176)], fill=(56, 189, 248, 255), width=line_w)
    # Lower branch -> emerald
    draw.line([(222, 256), (296, 336)], fill=(255, 255, 255, 255), width=line_w)
    draw.line([(296, 336), (384, 336)], fill=(34, 197, 94, 255), width=line_w)

    # Smooth joint circles
    jr = line_w // 2
    for cx, cy, col in (
        (222, 256, (255, 255, 255, 255)),
        (296, 176, (224, 242, 254, 255)),
        (296, 336, (220, 252, 231, 255)),
    ):
        draw.ellipse([cx - jr, cy - jr, cx + jr, cy + jr], fill=col)

    # Nodes (start white, top sky blue, bottom emerald)
    def draw_node(cx: int, cy: int, outer_r: int, fill_col: tuple, ring_col: tuple) -> None:
        draw.ellipse([cx - outer_r, cy - outer_r, cx + outer_r, cy + outer_r], fill=ring_col)
        inner = outer_r - 12
        draw.ellipse([cx - inner, cy - inner, cx + inner, cy + inner], fill=fill_col)

    draw_node(106, 256, 42, (255, 255, 255, 255), (191, 219, 254, 255))
    draw_node(384, 176, 42, (56, 189, 248, 255), (255, 255, 255, 255))
    draw_node(384, 336, 42, (34, 197, 94, 255), (255, 255, 255, 255))

    return img.resize((256, 256), Image.Resampling.LANCZOS)


def main() -> None:
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    icon_img = render_icon()
    icon_img.save(OUT_PNG, format="PNG")
    icon_img.save(OUT_ICO, format="ICO", sizes=ICON_SIZES)
    print(f"Generated {OUT_PNG} ({OUT_PNG.stat().st_size:,} bytes)")
    print(f"Generated {OUT_ICO} ({OUT_ICO.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()

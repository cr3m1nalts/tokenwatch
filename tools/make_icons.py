#!/usr/bin/env python3
"""TokenWatch icon pipeline.

  py -3 -I tools/make_icons.py --placeholders   draw missing PNGs (never overwrites)
  py -3 -I tools/make_icons.py                  pack .ico files from the PNGs

An ICO is written by hand: ICONDIR + ICONDIRENTRY + one PNG payload per size
(valid on Windows Vista and later), so each size comes from its own PNG.
"""
import struct
import sys
from io import BytesIO
from pathlib import Path

from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent.parent / "assets" / "icons"
SS = 8  # supersampling factor

APP_SIZES = (16, 20, 24, 32, 48, 256)
TRAY_SIZES = (16, 20, 24, 32)
STATES = ("normal", "uyari", "kisitli")
THEMES = ("light", "dark")


def quad(p0, c, p1, n=24):
    pts = []
    for i in range(n + 1):
        t = i / n
        u = 1 - t
        pts.append((u * u * p0[0] + 2 * u * t * c[0] + t * t * p1[0],
                    u * u * p0[1] + 2 * u * t * c[1] + t * t * p1[1]))
    return pts


def almond(x0, ytop, x1, ybot, ymid=16.0):
    """M x0 ymid Q 16 ytop x1 ymid Q 16 ybot x0 ymid Z, flattened."""
    top = quad((x0, ymid), (16, ytop), (x1, ymid))
    bot = quad((x1, ymid), (16, ybot), (x0, ymid))
    return top + bot[1:]


def scaled(pts, k):
    return [(x * k, y * k) for x, y in pts]


def circle(d, cx, cy, r, k, fill):
    d.ellipse([(cx - r) * k, (cy - r) * k, (cx + r) * k, (cy + r) * k], fill=fill)


def keyhole(d, k, fill, cr, trap):
    circle(d, 16, 14.3, cr, k, fill)
    d.polygon(scaled(trap, k), fill=fill)


def exclaim_circle(d, k, fill):
    d.rounded_rectangle([(24.5 - 0.95) * k, 20.3 * k, (24.5 + 0.95) * k, 26.0 * k],
                        radius=0.9 * k, fill=fill)
    circle(d, 24.5, 28.3, 1.15, k, fill)


def exclaim_tri(d, k, fill):
    d.rounded_rectangle([(24.5 - 0.85) * k, 21.6 * k, (24.5 + 0.85) * k, 26.4 * k],
                        radius=0.8 * k, fill=fill)
    circle(d, 24.5, 28.5, 1.0, k, fill)


def draw(kind, size):
    k = size / 32 * SS
    px = int(round(size * SS))
    im = Image.new("RGBA", (px, px), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    if kind == "app":
        blue = "#0067C0"
        d.polygon(scaled(almond(1.5, 2.5, 30.5, 29.5), k), fill=blue)
        circle(d, 16, 16, 7.5, k, "#FFFFFF")
        keyhole(d, k, blue, 2.6,
                [(14.7, 15.6), (13.9, 20.8), (18.1, 20.8), (17.3, 15.6)])
    else:
        _, state, theme = kind.split("-")
        fg, bg = ("#1A1A1A", "#F3F3F3") if theme == "light" else ("#FFFFFF", "#202020")
        # stroked almond: closed polyline with round joins
        outline = scaled(almond(2.5, 4, 29.5, 28), k)
        w = int(round(2.2 * k))
        d.line(outline + [outline[0]], fill=fg, width=w, joint="curve")
        for x, y in outline[::2]:
            r = w / 2
            d.ellipse([x - r, y - r, x + r, y + r], fill=fg)
        keyhole(d, k, fg, 2.8,
                [(14.6, 15.6), (13.8, 21), (18.2, 21), (17.4, 15.6)])
        if state == "uyari":
            circle(d, 24.5, 24.5, 7 + 1.6, k, bg)
            circle(d, 24.5, 24.5, 7, k, "#C42B1C")
            exclaim_circle(d, k, "#FFFFFF")
        elif state == "kisitli":
            tri = [(24.5, 16.5), (32, 30.5), (17, 30.5)]
            # edge: bg-colored triangle grown by 1.4 around the centroid-ish inradius
            cx, cy = 24.5, 25.8
            g = 1 + 1.4 / 8.0
            big = [(cx + (x - cx) * g, cy + (y - cy) * g) for x, y in tri]
            d.polygon(scaled(big, k), fill=bg)
            d.polygon(scaled(tri, k), fill="#FFB900")
            exclaim_tri(d, k, "#1A1A1A")
    return im.resize((size, size), Image.LANCZOS)


def kinds():
    yield "app", APP_SIZES
    for s in STATES:
        for t in THEMES:
            yield f"tray-{s}-{t}", TRAY_SIZES


def placeholders():
    OUT.mkdir(parents=True, exist_ok=True)
    for kind, sizes in kinds():
        for sz in sizes:
            p = OUT / f"{kind}-{sz}.png"
            if p.exists():
                continue
            draw(kind, sz).save(p)
            print("wrote", p.name)


def write_ico(path, pngs):
    n = len(pngs)
    head = struct.pack("<HHH", 0, 1, n)
    off = 6 + 16 * n
    entries, body = b"", b""
    for sz, data in pngs:
        entries += struct.pack("<BBBBHHII", sz % 256, sz % 256, 0, 0, 1, 32, len(data), off)
        off += len(data)
        body += data
    path.write_bytes(head + entries + body)


def pack():
    missing = []
    for kind, sizes in kinds():
        pngs = []
        for sz in sizes:
            p = OUT / f"{kind}-{sz}.png"
            if not p.exists():
                missing.append(p)
                continue
            im = Image.open(p).convert("RGBA")
            if im.size != (sz, sz):
                sys.exit(f"{p.name}: expected {sz}x{sz}, got {im.size[0]}x{im.size[1]}")
            buf = BytesIO()
            im.save(buf, "PNG")
            pngs.append((sz, buf.getvalue()))
        if len(pngs) == len(sizes):
            write_ico(OUT / f"{kind}.ico", pngs)
            print("wrote", f"{kind}.ico")
    if missing:
        OUT.mkdir(parents=True, exist_ok=True)
        for p in missing:
            kind, sz = p.stem.rsplit("-", 1)
            draw(kind, int(sz)).save(p)
        sys.exit("missing PNGs (placeholders written, re-run): " + ", ".join(m.name for m in missing))


if __name__ == "__main__":
    if "--placeholders" in sys.argv[1:]:
        placeholders()
    else:
        pack()

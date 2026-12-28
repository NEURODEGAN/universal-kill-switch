"""Pictures drawn in code: power button, route line, app icon."""
import math
import os
import sys

from PIL import Image, ImageDraw, ImageFilter

LOGO = os.path.join(getattr(sys, "_MEIPASS", os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "assets", "logo.png")
BG = "#08080a"
BRAND = "#ff8a1f"
COLORS = {"off": "#7b8494", "safe": "#3ddc84", "blocked": "#ff4b42", "paused": "#6db7ff", "error": "#7b8494"}
SS = 3  # supersampling


def rgb(h):
    return tuple(int(h[i:i + 2], 16) for i in (1, 3, 5))


def _power_glyph(d, cx, cy, r, w, color):
    d.arc([cx - r, cy - r, cx + r, cy + r], -52, 232, fill=color, width=w)
    for a in (-52, 232):  # round caps
        x, y = cx + (r - w / 2) * math.cos(math.radians(a)), cy + (r - w / 2) * math.sin(math.radians(a))
        d.ellipse([x - w / 2, y - w / 2, x + w / 2, y + w / 2], fill=color)
    d.rounded_rectangle([cx - w / 2, cy - r * 1.22, cx + w / 2, cy - r * 0.12], radius=w / 2, fill=color)


def _mix(a, b, k):
    return tuple(int(x + (y - x) * k) for x, y in zip(a, b))


def _chrome(n):
    """Metal reflections around a ring, like the edge of the logo."""
    stops = ((0, 235), (40, 90), (75, 40), (120, 170), (150, 60), (200, 30), (235, 150), (270, 245), (300, 70), (335, 45), (360, 235))
    ramp = Image.new("L", (360, 1))
    for (a, va), (b, vb) in zip(stops, stops[1:]):
        for x in range(a, b):
            ramp.putpixel((x, 0), int(va + (vb - va) * (x - a) / (b - a)))
    img = Image.new("L", (n, n))
    d = ImageDraw.Draw(img)
    for a in range(360):
        d.pieslice([-n, -n, 2 * n, 2 * n], a, a + 1.6, fill=ramp.getpixel((a, 0)))
    return img.filter(ImageFilter.GaussianBlur(n * .006))


def power_button(mode, size, hover=False):
    n = size * SS
    on = mode in ("safe", "blocked", "paused")
    c = rgb(COLORS[mode])
    img = Image.new("RGB", (n, n), BG)

    def ring(r, w):
        m = Image.new("L", (n, n), 0)
        ImageDraw.Draw(m).ellipse([n / 2 - r, n / 2 - r, n / 2 + r, n / 2 + r], outline=255, width=int(w))
        return m

    tube = ring(n * .305, n * .022)
    glyph = Image.new("L", (n, n), 0)
    _power_glyph(ImageDraw.Draw(glyph), n / 2, n * .515, n * .115, int(n * .03), 255)
    lit = Image.new("L", (n, n), 0)
    lit.paste(255, mask=tube)
    lit.paste(255, mask=glyph)
    solid = Image.new("RGB", (n, n), c)
    metal = _chrome(n)
    img.paste(Image.merge("RGB", (metal,) * 3), mask=ring(n * .365, n * .026))
    if on:
        for blur, k in ((.055, 1.5), (.018, 1.1)):  # wide halo, then a tight one
            img.paste(solid, mask=lit.filter(ImageFilter.GaussianBlur(n * blur)).point(lambda v, k=k: min(255, int(v * k * (1.25 if hover else 1)))))
        img.paste(solid, mask=lit)
        core = lit.filter(ImageFilter.MinFilter(3)).filter(ImageFilter.GaussianBlur(n * .0045)).point(lambda v: max(0, (v - 150) * 255 // 105))
        img.paste(Image.new("RGB", (n, n), _mix(c, (255, 255, 255), .62)), mask=core)
    else:
        img.paste(Image.new("RGB", (n, n), rgb("#4a505c" if hover else "#31363f")), mask=tube)
        img.paste(Image.new("RGB", (n, n), rgb("#ffffff" if hover else "#c3cad6")), mask=glyph)
    return img.resize((size, size), Image.LANCZOS)


def route(link_vpn, link_net, w, h):
    """computer --- VPN --- internet, drawn the way traffic can actually go."""
    W, H = w * SS, h * SS
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    y, r = H * .5, H * .36
    xs = (W * .13, W * .5, W * .87)
    green, red, grey, line = rgb(COLORS["safe"]), rgb(COLORS["blocked"]), rgb("#3a4250"), rgb("#c3cad6")
    lw = int(H * .055)

    def dash(x0, x1, col):
        x = x0
        while x < x1:
            d.line([x, y, min(x + lw * 2.4, x1), y], fill=col, width=lw)
            x += lw * 4.6

    a, b, c = xs
    if link_vpn == "ok":
        d.line([a, y, b, y], fill=green, width=lw)
    else:
        dash(a + r, b - r, grey)
    if link_net == "ok":
        d.line([b, y, c, y], fill=green, width=lw)
    elif link_net == "cut":
        dash(b + r, c - r, red)
        m, k = (b + c) / 2, H * .13
        d.ellipse([m - k * 1.9, y - k * 1.9, m + k * 1.9, y + k * 1.9], fill=rgb(BG))
        d.line([m - k, y - k, m + k, y + k], fill=red, width=lw)
        d.line([m - k, y + k, m + k, y - k], fill=red, width=lw)
    else:  # open: internet is reachable around the VPN
        d.arc([a, y - H * .47, c, y + H * .47 + H * .5], 180, 360, fill=rgb(BRAND), width=int(lw * .8))
        dash(b + r, c - r, grey)
    cols = (line, green if link_vpn == "ok" else grey,
            green if link_net == "ok" else red if link_net == "cut" else rgb(BRAND))
    for x, col in zip(xs, cols):
        d.ellipse([x - r, y - r, x + r, y + r], fill=rgb("#101116"), outline=col, width=int(H * .035))
    g = r * .5  # icons
    t = int(H * .035)
    d.rounded_rectangle([a - g, y - g * .8, a + g, y + g * .45], radius=t, outline=cols[0], width=t)
    d.line([a - g * .5, y + g * .85, a + g * .5, y + g * .85], fill=cols[0], width=t)
    d.rounded_rectangle([b - g * .75, y - g * .1, b + g * .75, y + g * .9], radius=t, fill=cols[1])
    d.arc([b - g * .5, y - g * .95, b + g * .5, y + g * .05], 180, 360, fill=cols[1], width=t)
    for x in (b - g * .5, b + g * .5 - t):
        d.rectangle([x, y - g * .45, x + t - 1, y], fill=cols[1])
    d.ellipse([c - g, y - g, c + g, y + g], outline=cols[2], width=t)
    d.ellipse([c - g * .45, y - g, c + g * .45, y + g], outline=cols[2], width=t)
    d.line([c - g, y, c + g, y], fill=cols[2], width=t)
    return img.resize((w, h), Image.LANCZOS)


def logo(size):
    """The neon N blended into the window background."""
    img = Image.open(LOGO).convert("RGB").resize((size, size), Image.LANCZOS)
    fade = Image.new("L", (size, size), 0)
    p = size * .08
    ImageDraw.Draw(fade).rounded_rectangle([p, p, size - p, size - p], radius=size * .2, fill=255)
    return Image.composite(img, Image.new("RGB", (size, size), BG), fade.filter(ImageFilter.GaussianBlur(size * .045)))


def icon(mode=None, size=256):
    """App icon; with a mode it gets a coloured state dot for the tray."""
    n = max(size, 64) * 2
    img = Image.open(LOGO).convert("RGB")
    w = img.width
    img = img.crop((int(w * .06), int(w * .06), int(w * .94), int(w * .94))).resize((n, n), Image.LANCZOS)
    mask = Image.new("L", (n, n), 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, n - 1, n - 1], radius=n * .22, fill=255)
    out = Image.new("RGBA", (n, n), (0, 0, 0, 0))
    out.paste(img, mask=mask)
    if mode:
        d = ImageDraw.Draw(out)
        d.ellipse([n * .5, n * .5, n - 1, n - 1], fill=rgb(BG))
        d.ellipse([n * .57, n * .57, n * .95, n * .95], fill=rgb(COLORS[mode]))
    return out.resize((size, size), Image.LANCZOS)

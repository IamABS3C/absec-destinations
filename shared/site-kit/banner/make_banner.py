#!/usr/bin/env python3
"""Draw a repository hero banner as one self-contained SVG: a data-flow picture in the Abstract palette.

    python3 shared/site-kit/banner/make_banner.py shared/site-kit/banner/banner.json --out assets/banner-dark.svg
    python3 shared/site-kit/banner/make_banner.py shared/site-kit/banner/banner.json --out assets/banner-light.svg --light

Everything is drawn here except the logos, which are the official files, embedded byte for byte as data URIs (never
redrawn). The title font is embedded too (Barlow Semi Condensed and JetBrains Mono, SIL OFL), because an SVG shown as an
image cannot load a web font. The config names the title, one line under it, the left column (where events come from),
and the right column (the destinations: an icon file and whether it is available or planned). Reusable by any repository:
copy this folder, write its own banner.json.
"""
from __future__ import annotations

import argparse
import base64
import html
import json
import math
from pathlib import Path

PALETTE = {
    "dark": {"bg": "#060608", "bg2": "#0e0e14", "ink": "#FFFFFF", "muted": "#a3a3b2", "grid": "#ffffff0d",
             "card": "#12121a", "cardline": "#ffffff1f", "plate": "#ffffff"},
    "light": {"bg": "#FFFFFF", "bg2": "#f6f6f9", "ink": "#060608", "muted": "#55556a", "grid": "#0606080d",
              "card": "#ffffff", "cardline": "#0606081f", "plate": "#ffffff"},
}
PINK, MID, DEEP, TEAL, AMBER, BLUE = "#FF216B", "#E8005D", "#C2004C", "#01e69d", "#f5c61e", "#2e9bf0"
W, H = 1280, 420


def data_uri(path: Path, mime: str) -> str:
    return f"data:{mime};base64," + base64.b64encode(path.read_bytes()).decode()


def font_face(family: str, weight: int, path: Path) -> str:
    return (f"@font-face{{font-family:'{family}';font-weight:{weight};"
            f"src:url({data_uri(path, 'font/woff2')}) format('woff2');}}")


def esc(s: str) -> str:
    return html.escape(s, quote=True)


def build(cfg: dict, base: Path, light: bool) -> str:
    c = PALETTE["light" if light else "dark"]
    fonts = base / cfg["fonts_dir"]
    style = "".join([
        font_face("BSC", 800, fonts / "BarlowSemiCondensed-ExtraBold.woff2"),
        font_face("BSC", 600, fonts / "BarlowSemiCondensed-SemiBold.woff2"),
        font_face("JBM", 500, fonts / "JetBrainsMonoNL-Medium.woff2"),
    ])
    style += (f".t{{font-family:'BSC',Barlow,'Arial Narrow',sans-serif;font-weight:800;fill:{c['ink']};}}"
              f".s{{font-family:'BSC',Barlow,sans-serif;font-weight:600;fill:{c['muted']};}}"
              f".m{{font-family:'JBM',monospace;font-weight:500;}}"
              ".flow{stroke-dasharray:3 13;animation:run 2.4s linear infinite;}"
              "@keyframes run{to{stroke-dashoffset:-64;}}"
              ".pulse{animation:pulse 3.2s ease-in-out infinite;transform-origin:center;transform-box:fill-box;}"
              "@keyframes pulse{0%,100%{opacity:.55;}50%{opacity:1;}}"
              "@media (prefers-reduced-motion: reduce){.flow,.pulse{animation:none;}}")
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" '
           f'aria-label="{esc(cfg["title"])}">',
           f"<title>{esc(cfg['title'])}</title><desc>{esc(cfg['alt'])}</desc>",
           f"<style>{style}</style>",
           "<defs>",
           f'<linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="{c["bg"]}"/>'
           f'<stop offset="1" stop-color="{c["bg2"]}"/></linearGradient>',
           f'<radialGradient id="glow" cx="0.5" cy="0.5" r="0.5"><stop offset="0" stop-color="{PINK}" stop-opacity="{0.22 if not light else 0.14}"/>'
           f'<stop offset="1" stop-color="{PINK}" stop-opacity="0"/></radialGradient>',
           f'<linearGradient id="fin" x1="0" x2="1"><stop offset="0" stop-color="{BLUE}"/><stop offset="1" stop-color="{PINK}"/></linearGradient>',
           f'<linearGradient id="fout" x1="0" x2="1"><stop offset="0" stop-color="{PINK}"/><stop offset="1" stop-color="{TEAL}"/></linearGradient>',
           f'<pattern id="grid" width="32" height="32" patternUnits="userSpaceOnUse"><path d="M32 0H0V32" fill="none" stroke="{c["grid"]}" stroke-width="1"/></pattern>',
           "</defs>",
           f'<rect width="{W}" height="{H}" fill="url(#bg)"/>',
           f'<rect width="{W}" height="{H}" fill="url(#grid)"/>',
           f'<rect x="0" y="{H - 6}" width="{W}" height="6" fill="{PINK}"/>']

    # Title block (top left), then the flow picture across the lower part.
    logo = base / (cfg["logo_light"] if light else cfg["logo_dark"])
    # The two official lockups have different padding in their viewBox, so each variant has its own box (x, y, w, h).
    lx, ly, lw, lh = cfg.get("logo_box_light" if light else "logo_box_dark", [56, 44, 190, 34])
    out.append(f'<image href="{data_uri(logo, "image/svg+xml")}" x="{lx}" y="{ly}" height="{lh}" width="{lw}" preserveAspectRatio="xMinYMid meet"/>')
    out.append(f'<text class="t" x="56" y="132" font-size="50" letter-spacing="0.3">{esc(cfg["title"])}</text>')
    out.append(f'<text class="s" x="58" y="168" font-size="21">{esc(cfg["subtitle"])}</text>')

    # Hub: the official mark on a glow, centre of the flow band.
    hx, hy = 640, 300
    out.append(f'<circle cx="{hx}" cy="{hy}" r="120" fill="url(#glow)"/>')
    out.append(f'<circle cx="{hx}" cy="{hy}" r="46" fill="{c["card"]}" stroke="{PINK}" stroke-width="2"/>')
    mark = base / cfg["mark"]
    out.append(f'<image href="{data_uri(mark, "image/svg+xml")}" x="{hx - 26}" y="{hy - 26}" width="52" height="52"/>')

    # Left: event sources as labelled chips, each with a stream into the hub.
    srcs = cfg["sources"]
    ys = [215 + i * (170 / max(1, len(srcs) - 1)) for i in range(len(srcs))]
    for label, y in zip(srcs, ys):
        out.append(f'<rect x="56" y="{y - 15:.0f}" rx="15" width="{24 + 9.2 * len(label):.0f}" height="30" fill="{c["card"]}" stroke="{c["cardline"]}"/>')
        out.append(f'<circle cx="72" cy="{y:.0f}" r="4" fill="{BLUE}" class="pulse"/>')
        out.append(f'<text class="m" x="84" y="{y + 5:.0f}" font-size="14" fill="{c["muted"]}">{esc(label)}</text>')
        x0 = 56 + 24 + 9.2 * len(label) + 8
        path = f"M{x0:.0f} {y:.0f} C {x0 + 140:.0f} {y:.0f}, {hx - 170} {hy}, {hx - 50} {hy}"
        out.append(f'<path d="{path}" fill="none" stroke="url(#fin)" stroke-opacity=".35" stroke-width="2"/>')
        out.append(f'<path d="{path}" fill="none" stroke="url(#fin)" stroke-width="2.5" stroke-linecap="round" class="flow"/>')

    # Right: available destinations as cards stacked beside the hub, each with a stream; planned ones as dashed chips in a
    # column of their own, muted, with no stream into them.
    dests = cfg["destinations"]
    live = [d for d in dests if d.get("state") == "available"]
    planned = [d for d in dests if d.get("state") != "available"]
    cw, ch, gap = 230, 54, 16
    pw, ph, pgap = 176, 30, 8
    px = W - 56 - pw
    cx = px - 64 - cw
    top = hy - (len(live) * ch + (len(live) - 1) * gap) / 2
    for i, d in enumerate(live):
        y = top + i * (ch + gap)
        out.append(f'<rect x="{cx}" y="{y:.0f}" rx="12" width="{cw}" height="{ch}" fill="{c["card"]}" stroke="{TEAL}" stroke-width="1.5"/>')
        out.append(f'<image href="{data_uri(base / d["icon"], "image/svg+xml")}" x="{cx + 14}" y="{y + 11:.0f}" width="32" height="32"/>')
        out.append(f'<text class="s" x="{cx + 58}" y="{y + 25:.0f}" font-size="17" style="fill:{c["ink"]}">{esc(d["name"])}</text>')
        out.append(f'<text class="m" x="{cx + 58}" y="{y + 42:.0f}" font-size="11.5" fill="{TEAL}">available</text>')
        path = f"M{hx + 50} {hy} C {hx + 150} {hy}, {cx - 110} {y + ch / 2:.0f}, {cx - 4} {y + ch / 2:.0f}"
        out.append(f'<path d="{path}" fill="none" stroke="url(#fout)" stroke-opacity=".35" stroke-width="2"/>')
        out.append(f'<path d="{path}" fill="none" stroke="url(#fout)" stroke-width="2.5" stroke-linecap="round" class="flow"/>')
    if planned:
        ptop = hy - (len(planned) * ph + (len(planned) - 1) * pgap) / 2 + 8
        out.append(f'<text class="m" x="{px}" y="{ptop - 12:.0f}" font-size="11.5" fill="{c["muted"]}">planned</text>')
        for i, d in enumerate(planned):
            y = ptop + i * (ph + pgap)
            out.append(f'<rect x="{px}" y="{y:.0f}" rx="15" width="{pw}" height="{ph}" fill="none" stroke="{c["muted"]}" stroke-opacity=".55" stroke-dasharray="4 4"/>')
            out.append(f'<text class="s" x="{px + 16}" y="{y + 20:.0f}" font-size="14.5">{esc(d["name"])}</text>')
    out.append("</svg>")
    return "\n".join(out) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("config", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--light", action="store_true")
    a = ap.parse_args()
    cfg = json.loads(a.config.read_text(encoding="utf-8"))
    base = a.config.parent.resolve()
    a.out.write_text(build(cfg, base, a.light), encoding="utf-8")
    print(f"wrote {a.out} ({a.out.stat().st_size // 1024} KB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

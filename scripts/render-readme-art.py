#!/usr/bin/env python3
"""Render the README hero visual (light & dark SVGs) and social preview card.

Illustrates an end-to-end RSI optimization loop: live GPU + Python capture on
CLOCK_MONOTONIC, JSONL alignment of a GPU idle bubble to a Python GIL stall,
and automated before/after verification. Rerun after edits:

    scripts/render-readme-art.py docs/assets
"""

import base64
import pathlib
import sys
from html import escape

WIDTH, HEIGHT = 960, 540
CYCLE_S = 6.2
FONT = "'Maple Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
SANS = "'Geist', -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif"
FONTS_DIR = pathlib.Path(__file__).resolve().parents[1] / "docs/assets/fonts"
EMBEDDED_FONTS = (
    ("Maple Mono", "400", "MapleMono-Regular.woff2"),
    ("Maple Mono", "600 700", "MapleMono-Bold.woff2"),
    ("Geist", "400 500", "Geist-Regular.woff2"),
    ("Geist", "600 700", "Geist-Bold.woff2"),
)


def font_face_css() -> str:
    rules = []
    for family, weight, filename in EMBEDDED_FONTS:
        data = base64.b64encode((FONTS_DIR / filename).read_bytes()).decode("ascii")
        rules.append(
            f"@font-face {{ font-family: '{family}'; font-weight: {weight}; "
            f"font-style: normal; src: url('data:font/woff2;base64,{data}') format('woff2'); }}"
        )
    return "\n".join(rules)

THEMES = {
    "light": {
        "bg": "#ffffff",
        "panel": "#f6f8fa",
        "card": "#ffffff",
        "code_bg": "#eff2f5",
        "border": "#d0d7de",
        "grid": "#e6ebf1",
        "text": "#1f2328",
        "muted": "#59636e",
        "blue": "#0969da",
        "blue_soft": "#dbeafe",
        "purple": "#8250df",
        "purple_soft": "#f3e8ff",
        "green": "#1a7f37",
        "green_soft": "#dcfce7",
        "amber": "#bf5700",
        "amber_soft": "#ffedd5",
        "bar_bg": "#eaeef2",
    },
    "dark": {
        "bg": "#0d1117",
        "panel": "#161b22",
        "card": "#0d1117",
        "code_bg": "#11161d",
        "border": "#30363d",
        "grid": "#21262d",
        "text": "#e6edf3",
        "muted": "#8d96a0",
        "blue": "#4493f8",
        "blue_soft": "#142640",
        "purple": "#ab7df8",
        "purple_soft": "#281c40",
        "green": "#3fb950",
        "green_soft": "#132d1c",
        "amber": "#f0883e",
        "amber_soft": "#332010",
        "bar_bg": "#21262d",
    },
}


def text(x, y, content, size, fill, cls="mono", weight="400", anchor="start") -> str:
    return (
        f'<text x="{x}" y="{y}" class="{cls}" font-size="{size}" fill="{fill}" '
        f'font-weight="{weight}" text-anchor="{anchor}">{escape(content)}</text>'
    )


def pill(x, y, w, h, label, fg, bg, stroke=None, stroke_opacity=None, size=11, cls="mono", weight="600", box_cls="") -> str:
    border = f' stroke="{stroke}" stroke-width="1"' if stroke else ""
    if stroke and stroke_opacity is not None:
        border += f' stroke-opacity="{stroke_opacity}"'
    rect_cls = f' class="{box_cls}"' if box_cls else ""
    return (
        f'<rect{rect_cls} x="{x}" y="{y}" width="{w}" height="{h}" rx="{h / 2:.1f}" '
        f'fill="{bg}"{border}/>'
        + text(x + w / 2, y + h / 2 + size * 0.35, label, size, fg, cls=cls, weight=weight, anchor="middle")
    )


def style(t: dict, animated: bool, embed_fonts: bool = True) -> str:
    base = [
        *([font_face_css()] if embed_fonts else []),
        f".mono {{ font-family: {FONT}; }}",
        f".sans {{ font-family: {SANS}; }}",
    ]
    if not animated:
        base.append(".scan { display: none; }")
        return "\n".join(base)
    base.extend(
        [
            # Every animation shares an identical 0% and 100% state for seamless looping.
            # Stage 1 (2-22%): live capture command strip
            f"@keyframes pulse-s1 {{ 0%, 1% {{ stroke: {t['border']}; stroke-width: 1; }} 5%, 19% {{ stroke: {t['blue']}; stroke-width: 1.8; }} 24%, 100% {{ stroke: {t['border']}; stroke-width: 1; }} }}",
            # Stage 1-2 (5-54%): live scan playhead sweeping across the aligned timeline
            "@keyframes sweep-scan { "
            "0%, 4% { transform: translateX(0px); opacity: 0; } "
            "8% { transform: translateX(0px); opacity: 1; } "
            "23% { transform: translateX(244px); opacity: 1; } "
            "41% { transform: translateX(488px); opacity: 1; } "
            "50% { transform: translateX(750px); opacity: 0.9; } "
            "55% { transform: translateX(750px); opacity: 0; } "
            "56%, 100% { transform: translateX(0px); opacity: 0; } }",
            # Stage 2 (20-52%): timeline card & bubble-to-GIL alignment lock-on
            f"@keyframes pulse-s2-card {{ 0%, 19% {{ stroke: {t['border']}; stroke-width: 1; }} 23%, 49% {{ stroke: {t['amber']}; stroke-width: 1.8; }} 54%, 100% {{ stroke: {t['border']}; stroke-width: 1; }} }}",
            "@keyframes lock-bubble { 0%, 20% { opacity: 0.25; } 26%, 49% { opacity: 1; } 57%, 100% { opacity: 0.25; } }",
            "@keyframes lock-link { 0%, 21% { opacity: 0.25; } 27%, 49% { opacity: 1; } 57%, 100% { opacity: 0.25; } }",
            # Stage 3 (50-72%): agent JSONL script & patch card
            f"@keyframes pulse-s3 {{ 0%, 49% {{ stroke: {t['border']}; stroke-width: 1; }} 53%, 69% {{ stroke: {t['purple']}; stroke-width: 1.8; }} 74%, 100% {{ stroke: {t['border']}; stroke-width: 1; }} }}",
            f"@keyframes pulse-arrow {{ 0%, 58% {{ stroke: {t['muted']}; opacity: 0.5; }} 66%, 75% {{ stroke: {t['green']}; opacity: 1; }} 81%, 100% {{ stroke: {t['muted']}; opacity: 0.5; }} }}",
            # Stage 4 (71-97%): re-measure & keep card + smooth shrink & dimmed reset
            f"@keyframes pulse-s4 {{ 0%, 70% {{ stroke: {t['border']}; stroke-width: 1; }} 74%, 93% {{ stroke: {t['green']}; stroke-width: 1.8; }} 98%, 100% {{ stroke: {t['border']}; stroke-width: 1; }} }}",
            "@keyframes shrink-idle { "
            "0%, 69% { transform: scaleX(5.52); opacity: 0.22; } "
            "73% { transform: scaleX(5.52); opacity: 1; } "
            "83%, 93% { transform: scaleX(1); opacity: 1; } "
            "97% { transform: scaleX(1); opacity: 0.22; } "
            "99%, 100% { transform: scaleX(5.52); opacity: 0.22; } }",
            "@keyframes shrink-p95 { "
            "0%, 69% { transform: scaleX(1.52); opacity: 0.22; } "
            "73% { transform: scaleX(1.52); opacity: 1; } "
            "83%, 93% { transform: scaleX(1); opacity: 1; } "
            "97% { transform: scaleX(1); opacity: 0.22; } "
            "99%, 100% { transform: scaleX(1.52); opacity: 0.22; } }",
            # Bottom 4-step RSI loop indicator pills
            "@keyframes pill-1 { 0%, 1% { opacity: 0.52; } 5%, 19% { opacity: 1; } 24%, 100% { opacity: 0.52; } }",
            "@keyframes pill-2 { 0%, 19% { opacity: 0.52; } 23%, 49% { opacity: 1; } 54%, 100% { opacity: 0.52; } }",
            "@keyframes pill-3 { 0%, 49% { opacity: 0.52; } 53%, 69% { opacity: 1; } 74%, 100% { opacity: 0.52; } }",
            "@keyframes pill-4 { 0%, 70% { opacity: 0.52; } 74%, 93% { opacity: 1; } 98%, 100% { opacity: 0.52; } }",
            f".s1 {{ animation: pulse-s1 {CYCLE_S}s ease-in-out infinite; }}",
            f".scan {{ animation: sweep-scan {CYCLE_S}s linear infinite; }}",
            f".s2-card {{ animation: pulse-s2-card {CYCLE_S}s ease-in-out infinite; }}",
            f".s2-band {{ animation: lock-bubble {CYCLE_S}s ease-in-out infinite; }}",
            f".s2-link {{ animation: lock-link {CYCLE_S}s ease-in-out infinite; }}",
            f".s3 {{ animation: pulse-s3 {CYCLE_S}s ease-in-out infinite; }}",
            f".s3-arrow {{ animation: pulse-arrow {CYCLE_S}s ease-in-out infinite; }}",
            f".s4 {{ animation: pulse-s4 {CYCLE_S}s ease-in-out infinite; }}",
            f".bar-idle {{ transform-box: fill-box; transform-origin: left center; animation: shrink-idle {CYCLE_S}s cubic-bezier(0.22, 1, 0.36, 1) infinite; }}",
            f".bar-p95 {{ transform-box: fill-box; transform-origin: left center; animation: shrink-p95 {CYCLE_S}s cubic-bezier(0.22, 1, 0.36, 1) infinite; }}",
            f".p1 {{ animation: pill-1 {CYCLE_S}s ease-in-out infinite; }}",
            f".p2 {{ animation: pill-2 {CYCLE_S}s ease-in-out infinite; }}",
            f".p3 {{ animation: pill-3 {CYCLE_S}s ease-in-out infinite; }}",
            f".p4 {{ animation: pill-4 {CYCLE_S}s ease-in-out infinite; }}",
            "@media (prefers-reduced-motion: reduce) { "
            "* { animation: none !important; } "
            ".scan { display: none !important; } "
            ".s2-band, .s2-link, .bar-idle, .bar-p95, .p1, .p2, .p3, .p4 { opacity: 1 !important; } }",
        ]
    )
    return "\n".join(base)


def render(theme_name: str, animated: bool = True, embed_fonts: bool = True) -> str:
    t = THEMES[theme_name]
    bx0, bx1 = 384, 628
    bmid = (bx0 + bx1) / 2
    defs = (
        "<defs>"
        '<linearGradient id="scan-grad" x1="0" y1="0" x2="1" y2="0">'
        f'<stop offset="0%" stop-color="{t["blue"]}" stop-opacity="0"/>'
        f'<stop offset="100%" stop-color="{t["blue"]}" stop-opacity="0.28"/>'
        "</linearGradient>"
        '<clipPath id="clip-idle"><rect x="558" y="380" width="352" height="9" rx="4.5"/></clipPath>'
        '<clipPath id="clip-p95"><rect x="558" y="436" width="352" height="9" rx="4.5"/></clipPath>'
        "</defs>"
    )
    parts = [
        defs,
        # Outer background and window container
        f'<rect width="{WIDTH}" height="{HEIGHT}" rx="14" fill="{t["bg"]}"/>',
        f'<rect x="16" y="16" width="{WIDTH - 32}" height="{HEIGHT - 32}" rx="12" '
        f'fill="{t["panel"]}" stroke="{t["border"]}"/>',
        # Window header bar
        '<circle cx="38" cy="35" r="4.5" fill="#ff5f57"/>',
        '<circle cx="54" cy="35" r="4.5" fill="#febc2e"/>',
        '<circle cx="70" cy="35" r="4.5" fill="#28c840"/>',
        text(92, 39, "xprobe · live profiling inside an RSI optimization loop", 13, t["muted"], cls="sans", weight="500"),
        pill(772, 24, 152, 22, "CLOCK_MONOTONIC", t["blue"], t["blue_soft"], stroke=t["border"], size=10.5),
        f'<line x1="16" y1="54" x2="{WIDTH - 16}" y2="54" stroke="{t["border"]}"/>',
        # Step 1: Live Capture commands
        f'<rect class="s1" x="34" y="66" width="892" height="56" rx="8" fill="{t["code_bg"]}" stroke="{t["border"]}"/>',
        text(50, 88, "$", 13.5, t["blue"], weight="700"),
        text(66, 88, "xprobe measure --pid 4242 --trigger-idle-ms 10 --events-out spikes", 13.5, t["text"]),
        text(910, 88, "GPU JSONL", 11.5, t["green"], weight="600", anchor="end"),
        text(50, 110, "$", 13.5, t["blue"], weight="700"),
        text(66, 110, "xprobe measure --pid 4242 --python-sample --duration-ms 2000", 13.5, t["text"]),
        text(910, 110, "Python JSONL", 11.5, t["purple"], weight="600", anchor="end"),
        # Aligned CPU/Python + GPU timeline card
        f'<rect class="s2-card" x="34" y="132" width="892" height="162" rx="8" fill="{t["card"]}" stroke="{t["border"]}"/>',
        text(50, 152, "1 · LIVE ALIGNED TIMELINE", 11, t["muted"], cls="sans", weight="700"),
        text(910, 152, "same host clock · exact launch → kernel · Python GIL", 11, t["muted"], cls="mono", anchor="end"),
    ]

    # Subtle vertical grid lines in timeline
    for gx in (140, 265, 390, 515, 640, 765, 890):
        parts.append(f'<line x1="{gx}" y1="162" x2="{gx}" y2="278" stroke="{t["grid"]}" stroke-width="1"/>')

    # Vertical bubble-alignment highlight spanning Host/Python + GPU lanes
    parts.extend(
        [
            '<g class="s2-band">',
            f'<rect x="{bx0}" y="162" width="{bx1 - bx0}" height="116" fill="{t["amber_soft"]}"/>',
            f'<line x1="{bx0}" y1="162" x2="{bx0}" y2="278" stroke="{t["amber"]}" stroke-width="1.4" stroke-dasharray="4 3"/>',
            f'<line x1="{bx1}" y1="162" x2="{bx1}" y2="278" stroke="{t["amber"]}" stroke-width="1.4" stroke-dasharray="4 3"/>',
            "</g>",
            # Host / Python lane
            text(48, 200, "HOST/PY", 11, t["purple"], weight="700"),
            f'<line x1="126" y1="196" x2="906" y2="196" stroke="{t["border"]}" stroke-width="1.5"/>',
            text(238, 175, "launch → kernel (exact)", 10.5, t["blue"], anchor="middle"),
            f'<rect x="{bx0 + 4}" y="183" width="{bx1 - bx0 - 8}" height="26" rx="5" fill="{t["purple_soft"]}" stroke="{t["purple"]}" stroke-width="1.6"/>',
            text(bmid, 200, "GIL: tokenize() + sync HtoD", 11.5, t["purple"], weight="700", anchor="middle"),
            text(bmid, 175, "68% GIL samples inside gap", 10.5, t["purple"], anchor="middle"),
            text(764, 175, "resume · exact corr_id", 10.5, t["blue"], anchor="middle"),
            # Alignment connector between Python GIL stall and GPU idle bubble
            '<g class="s2-link">',
            f'<line x1="{bmid}" y1="210" x2="{bmid}" y2="236" stroke="{t["amber"]}" stroke-width="1.8" stroke-dasharray="3 2"/>',
            f'<circle cx="{bmid}" cy="211" r="3" fill="{t["purple"]}"/>',
            f'<circle cx="{bmid}" cy="236" r="3" fill="{t["amber"]}"/>',
            "</g>",
            # GPU lane
            text(48, 254, "GPU", 11, t["green"], weight="700"),
            f'<line x1="126" y1="250" x2="906" y2="250" stroke="{t["border"]}" stroke-width="1.5"/>',
        ]
    )

    # Host cuda:launch_api markers + exact correlation arcs to GPU kernels
    kernels = (
        (134, 144, 70, "attn"),
        (210, 220, 76, "gemm"),
        (292, 302, 76, "gemm"),
        (634, 644, 70, "attn"),
        (710, 720, 78, "gemm"),
        (794, 804, 86, "gemm"),
    )
    for lx, kx, kw, klabel in kernels:
        parts.append(
            f'<path d="M{lx} 200 C{lx} 222, {kx} 214, {kx} 237" '
            f'fill="none" stroke="{t["blue"]}" stroke-width="1.5" stroke-dasharray="3 2.5" opacity="0.85"/>'
            f'<circle cx="{lx}" cy="196" r="3.8" fill="{t["blue"]}"/>'
            f'<rect x="{kx}" y="238" width="{kw}" height="24" rx="5" '
            f'fill="{t["green_soft"]}" stroke="{t["green"]}" stroke-width="1.2"/>'
            + text(kx + kw / 2, 254, klabel, 11, t["green"], weight="600", anchor="middle")
        )

    # GPU idle bubble block, animated live playhead, and timeline ticks
    parts.extend(
        [
            f'<rect x="{bx0 + 4}" y="238" width="{bx1 - bx0 - 8}" height="24" rx="5" '
            f'fill="{t["amber_soft"]}" stroke="{t["amber"]}" stroke-width="1.5" stroke-dasharray="5 3"/>',
            text(bmid, 254, "14.2 ms GPU idle bubble", 11.5, t["amber"], weight="700", anchor="middle"),
            '<g class="scan">',
            '<rect x="116" y="162" width="24" height="116" fill="url(#scan-grad)"/>',
            f'<line x1="140" y1="162" x2="140" y2="278" stroke="{t["blue"]}" stroke-width="2"/>',
            f'<circle cx="140" cy="162" r="3" fill="{t["blue"]}"/>',
            "</g>",
            text(140, 289, "0 ms", 10, t["muted"]),
            text(bx0, 289, "gap_start", 10, t["amber"], anchor="middle"),
            text(bx1, 289, "gap_end", 10, t["amber"], anchor="middle"),
            text(890, 289, "+50 ms", 10, t["muted"], anchor="end"),
        ]
    )

    # Bottom Left: Step 2 - Agent one-off script & patch
    parts.extend(
        [
            f'<rect class="s3" x="34" y="306" width="430" height="160" rx="8" fill="{t["card"]}" stroke="{t["border"]}"/>',
            text(50, 328, "2 · AGENT SCRIPTS JSONL & PATCHES", 11, t["purple"], cls="sans", weight="700"),
            f'<rect x="48" y="338" width="402" height="114" rx="6" fill="{t["code_bg"]}"/>',
            text(60, 358, "# Join GPU bubble + Python stacks on CLOCK_MONOTONIC", 11, t["muted"]),
            text(60, 378, "gap = analyze_trace.py spikes/window-1.jsonl", 11.5, t["text"]),
            text(60, 398, "→ top_idle_gaps[0]: 14.2 ms (all_gpu_activity: true)", 11.5, t["amber"]),
            text(60, 418, "→ py.jsonl slice:   68% GIL in tokenize()", 11.5, t["purple"]),
            text(60, 438, "→ patch: pinned async HtoD + off-GIL tokenizer", 11.5, t["blue"], weight="600"),
        ]
    )

    # Connector arrow between Step 2 and Step 3
    parts.append(
        f'<path class="s3-arrow" d="M470 386 L488 386 M483 381 L489 386 L483 391" '
        f'fill="none" stroke="{t["muted"]}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>'
    )

    # Bottom Right: Step 3 - Re-measure & Keep (RSI diff)
    parts.extend(
        [
            f'<rect class="s4" x="496" y="306" width="430" height="160" rx="8" fill="{t["card"]}" stroke="{t["border"]}"/>',
            text(512, 328, "3 · RE-MEASURE SAME SPEC (RSI DIFF)", 11, t["green"], cls="sans", weight="700"),
            pill(846, 314, 66, 20, "KEEP ✓", t["green"], t["green_soft"], stroke=t["green"], size=10.5),
            # Metric 1: GPU idle share
            text(512, 356, "GPU idle share", 12, t["text"], cls="sans", weight="600"),
            text(910, 356, "34% → 6%", 12, t["green"], weight="700", anchor="end"),
            text(512, 373, "before", 10, t["muted"]),
            f'<rect x="558" y="365" width="352" height="9" rx="4.5" fill="{t["bar_bg"]}"/>',
            f'<rect x="558" y="365" width="210" height="9" rx="4.5" fill="{t["amber"]}" opacity="0.8"/>',
            text(512, 388, "after", 10, t["muted"]),
            f'<rect x="558" y="380" width="352" height="9" rx="4.5" fill="{t["bar_bg"]}"/>',
            f'<g clip-path="url(#clip-idle)"><rect class="bar-idle" x="558" y="380" width="38" height="9" fill="{t["green"]}"/></g>',
            # Metric 2: Step latency p95
            text(512, 412, "Step latency p95", 12, t["text"], cls="sans", weight="600"),
            text(910, 412, "42.1 ms → 27.8 ms  (-34%)", 12, t["green"], weight="700", anchor="end"),
            text(512, 429, "before", 10, t["muted"]),
            f'<rect x="558" y="421" width="352" height="9" rx="4.5" fill="{t["bar_bg"]}"/>',
            f'<rect x="558" y="421" width="290" height="9" rx="4.5" fill="{t["purple"]}" opacity="0.75"/>',
            text(512, 444, "after", 10, t["muted"]),
            f'<rect x="558" y="436" width="352" height="9" rx="4.5" fill="{t["bar_bg"]}"/>',
            f'<g clip-path="url(#clip-p95)"><rect class="bar-p95" x="558" y="436" width="191" height="9" fill="{t["green"]}"/></g>',
            text(512, 460, "ok: true · dropped: 0 · quality: good", 10.5, t["muted"]),
        ]
    )

    # Bottom RSI loop bar — all 4 pills share uniform tinted fill + subtle border matching stages 1–4
    loop_y = 480
    parts.extend(
        [
            '<g class="p1">'
            + pill(88, loop_y, 186, 26, "1. Live profile (JSONL)", t["blue"], t["blue_soft"], stroke=t["blue"], stroke_opacity="0.35", size=11, cls="sans")
            + "</g>",
            text(286, loop_y + 17, "→", 14, t["muted"], cls="sans", anchor="middle"),
            '<g class="p2">'
            + pill(298, loop_y, 174, 26, "2. Slice & diagnose", t["amber"], t["amber_soft"], stroke=t["amber"], stroke_opacity="0.35", size=11, cls="sans")
            + "</g>",
            text(484, loop_y + 17, "→", 14, t["muted"], cls="sans", anchor="middle"),
            '<g class="p3">'
            + pill(496, loop_y, 152, 26, "3. Patch code", t["purple"], t["purple_soft"], stroke=t["purple"], stroke_opacity="0.35", size=11, cls="sans")
            + "</g>",
            text(660, loop_y + 17, "→", 14, t["muted"], cls="sans", anchor="middle"),
            '<g class="p4">'
            + pill(672, loop_y, 200, 26, "4. Re-verify & repeat ↻", t["green"], t["green_soft"], stroke=t["green"], stroke_opacity="0.35", size=11, cls="sans")
            + "</g>",
        ]
    )

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {HEIGHT}" '
        f'width="{WIDTH}" height="{HEIGHT}" role="img" '
        'aria-labelledby="title desc">'
        '<title id="title">xprobe: live CPU, Python, and CUDA profiling inside an RSI loop</title>'
        '<desc id="desc">Live xprobe captures align a 14.2 ms GPU idle bubble with Python GIL '
        'stacks on CLOCK_MONOTONIC, feed JSONL into an agent analysis script, and verify an '
        'illustrative RSI optimization that drops GPU idle share from 34% to 6% and step p95 '
        'from 42.1 ms to 27.8 ms.</desc>'
        f"<style>{style(t, animated, embed_fonts=embed_fonts)}</style>"
        + "".join(parts)
        + "</svg>\n"
    )


def social_card() -> str:
    """A 1280x640 repository social preview built from the static dark frame."""
    t = THEMES["dark"]
    flow = render("dark", animated=False, embed_fonts=False).split(">", 1)[1].rsplit("</svg>", 1)[0]
    flow = flow.replace(
        '<rect width="960" height="540" rx="14"',
        '<rect width="960" height="540" rx="14" opacity="0"',
        1,
    )
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 640" width="1280" height="640">'
        f'<rect width="1280" height="640" fill="{t["bg"]}"/>'
        f'<style>{font_face_css()}\n.mono {{ font-family: {FONT}; }} .sans {{ font-family: {SANS}; }} .scan {{ display: none; }}</style>'
        + text(64, 86, "xprobe", 54, t["text"], cls="sans", weight="700")
        + text(64, 128, "ML infra profiler built for AI agents and RSI loops.", 25, t["muted"], cls="sans")
        + f'<g transform="translate(226 154) scale(0.86)">{flow}</g>'
        + "</svg>\n"
    )


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: render-readme-art.py <output-directory>")
    output = pathlib.Path(sys.argv[1])
    output.mkdir(parents=True, exist_ok=True)
    for theme in THEMES:
        (output / f"xprobe-flow-{theme}.svg").write_text(render(theme))
    (output / "social-preview.svg").write_text(social_card())


if __name__ == "__main__":
    main()

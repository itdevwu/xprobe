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
        '<clipPath id="clip-idle"><rect x="558" y="387" width="352" height="9" rx="4.5"/></clipPath>'
        '<clipPath id="clip-p95"><rect x="558" y="445" width="352" height="9" rx="4.5"/></clipPath>'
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
        text(92, 39, "xprobe · live CPU + Python + CUDA profiling", 13, t["muted"], cls="sans", weight="500"),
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
        # Aligned Host/Python + GPU timeline card
        f'<rect class="s2-card" x="34" y="132" width="892" height="162" rx="8" fill="{t["card"]}" stroke="{t["border"]}"/>',
        text(50, 154, "1 · ALIGNED TIMELINE", 11, t["muted"], cls="sans", weight="700"),
    ]

    # Subtle vertical grid lines in timeline
    for gx in (140, 265, 390, 515, 640, 765, 890):
        parts.append(f'<line x1="{gx}" y1="166" x2="{gx}" y2="270" stroke="{t["grid"]}" stroke-width="1"/>')

    # Vertical bubble-alignment highlight spanning Host/Python + GPU lanes
    parts.extend(
        [
            '<g class="s2-band">',
            f'<rect x="{bx0}" y="166" width="{bx1 - bx0}" height="104" fill="{t["amber_soft"]}"/>',
            f'<line x1="{bx0}" y1="166" x2="{bx0}" y2="270" stroke="{t["amber"]}" stroke-width="1.4" stroke-dasharray="4 3"/>',
            f'<line x1="{bx1}" y1="166" x2="{bx1}" y2="270" stroke="{t["amber"]}" stroke-width="1.4" stroke-dasharray="4 3"/>',
            "</g>",
            # Host / Python lane
            text(48, 202, "HOST/PY", 11, t["purple"], weight="700"),
            f'<line x1="126" y1="198" x2="906" y2="198" stroke="{t["border"]}" stroke-width="1.5"/>',
            text(238, 179, "launch → kernel (exact)", 10.5, t["blue"], anchor="middle"),
            f'<rect x="{bx0 + 4}" y="185" width="{bx1 - bx0 - 8}" height="26" rx="5" fill="{t["purple_soft"]}" stroke="{t["purple"]}" stroke-width="1.6"/>',
            text(bmid, 202, "GIL: tokenize() · 68%", 11.5, t["purple"], weight="700", anchor="middle"),
            # Alignment connector between Python GIL stall and GPU idle bubble
            '<g class="s2-link">',
            f'<line x1="{bmid}" y1="212" x2="{bmid}" y2="234" stroke="{t["amber"]}" stroke-width="1.8" stroke-dasharray="3 2"/>',
            f'<circle cx="{bmid}" cy="213" r="3" fill="{t["purple"]}"/>',
            f'<circle cx="{bmid}" cy="234" r="3" fill="{t["amber"]}"/>',
            "</g>",
            # GPU lane
            text(48, 252, "GPU", 11, t["green"], weight="700"),
            f'<line x1="126" y1="248" x2="906" y2="248" stroke="{t["border"]}" stroke-width="1.5"/>',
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
            f'<path d="M{lx} 202 C{lx} 222, {kx} 214, {kx} 235" '
            f'fill="none" stroke="{t["blue"]}" stroke-width="1.5" stroke-dasharray="3 2.5" opacity="0.85"/>'
            f'<circle cx="{lx}" cy="198" r="3.8" fill="{t["blue"]}"/>'
            f'<rect x="{kx}" y="236" width="{kw}" height="24" rx="5" '
            f'fill="{t["green_soft"]}" stroke="{t["green"]}" stroke-width="1.2"/>'
            + text(kx + kw / 2, 252, klabel, 11, t["green"], weight="600", anchor="middle")
        )

    # GPU idle bubble block, animated live playhead, and timeline ticks
    parts.extend(
        [
            f'<rect x="{bx0 + 4}" y="236" width="{bx1 - bx0 - 8}" height="24" rx="5" '
            f'fill="{t["amber_soft"]}" stroke="{t["amber"]}" stroke-width="1.5" stroke-dasharray="5 3"/>',
            text(bmid, 252, "14.2 ms GPU idle bubble", 11.5, t["amber"], weight="700", anchor="middle"),
            '<g class="scan">',
            '<rect x="116" y="166" width="24" height="104" fill="url(#scan-grad)"/>',
            f'<line x1="140" y1="166" x2="140" y2="270" stroke="{t["blue"]}" stroke-width="2"/>',
            f'<circle cx="140" cy="166" r="3" fill="{t["blue"]}"/>',
            "</g>",
            text(140, 284, "0 ms", 10, t["muted"]),
            text(bx0, 284, "gap_start", 10, t["amber"], anchor="middle"),
            text(bx1, 284, "gap_end", 10, t["amber"], anchor="middle"),
            text(890, 284, "+50 ms", 10, t["muted"], anchor="end"),
        ]
    )

    # Bottom Left: Step 2 - Agent one-off script & patch
    parts.extend(
        [
            f'<rect class="s3" x="34" y="306" width="430" height="160" rx="8" fill="{t["card"]}" stroke="{t["border"]}"/>',
            text(50, 329, "2 · AGENT SCRIPT & PATCH", 11, t["purple"], cls="sans", weight="700"),
            f'<rect x="48" y="342" width="402" height="110" rx="6" fill="{t["code_bg"]}"/>',
            text(62, 372, "$ analyze_trace.py spikes/window-1.events.jsonl", 11.5, t["text"]),
            text(62, 400, "→ 14.2 ms idle · 68% GIL in tokenize()", 12, t["amber"]),
            text(62, 428, "→ patch: async HtoD + off-GIL tokenizer", 12, t["blue"], weight="600"),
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
            text(512, 329, "3 · RSI DIFF", 11, t["green"], cls="sans", weight="700"),
            pill(846, 315, 66, 20, "KEEP ✓", t["green"], t["green_soft"], stroke=t["green"], size=10.5),
            # Metric 1: GPU idle share
            text(512, 362, "GPU idle share", 12, t["text"], cls="sans", weight="600"),
            text(910, 362, "34% → 6%", 12, t["green"], weight="700", anchor="end"),
            text(512, 380, "before", 10, t["muted"]),
            f'<rect x="558" y="372" width="352" height="9" rx="4.5" fill="{t["bar_bg"]}"/>',
            f'<rect x="558" y="372" width="210" height="9" rx="4.5" fill="{t["amber"]}" opacity="0.8"/>',
            text(512, 395, "after", 10, t["muted"]),
            f'<rect x="558" y="387" width="352" height="9" rx="4.5" fill="{t["bar_bg"]}"/>',
            f'<g clip-path="url(#clip-idle)"><rect class="bar-idle" x="558" y="387" width="38" height="9" fill="{t["green"]}"/></g>',
            # Metric 2: Step latency p95
            text(512, 420, "Step latency p95", 12, t["text"], cls="sans", weight="600"),
            text(910, 420, "42.1 ms → 27.8 ms  (-34%)", 12, t["green"], weight="700", anchor="end"),
            text(512, 438, "before", 10, t["muted"]),
            f'<rect x="558" y="430" width="352" height="9" rx="4.5" fill="{t["bar_bg"]}"/>',
            f'<rect x="558" y="430" width="290" height="9" rx="4.5" fill="{t["purple"]}" opacity="0.75"/>',
            text(512, 453, "after", 10, t["muted"]),
            f'<rect x="558" y="445" width="352" height="9" rx="4.5" fill="{t["bar_bg"]}"/>',
            f'<g clip-path="url(#clip-p95)"><rect class="bar-p95" x="558" y="445" width="191" height="9" fill="{t["green"]}"/></g>',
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
        + text(64, 128, "ML infra profiler for AI agents — minimizing friction on the path to RSI.", 25, t["muted"], cls="sans")
        + f'<g transform="translate(226 154) scale(0.86)">{flow}</g>'
        + "</svg>\n"
    )


def render_benchmarks(theme_name: str) -> str:
    """Render measured profiling overhead from docs/benchmarks.md."""
    t = THEMES[theme_name]
    w, h = 960, 500
    x_base = 490.0
    px_per_unit = 1700.0  # 1% overhead = 17 px

    def x_of(ratio: float) -> float:
        return x_base + (ratio - 1.0) * px_per_unit

    sections = [
        (
            "PYTHON",
            t["purple"],
            108,
            [
                ("xprobe --python-sample", "3.12 · 2,000 Hz · 39 µs", 0.984, "0.984x", t["purple"], "solid"),
                ("xprobe --python-sample", "3.10 · 2,000 Hz · 68 µs", 0.991, "0.991x", t["purple"], "solid"),
                ("xprobe GC USDT", "3.12 · GC lifecycles", 1.020, "1.020x", t["purple"], "solid"),
                ("xprobe --cpu-sample", "3.12 -X perf · 199 Hz", 1.027, "1.027x", t["purple"], "solid"),
                ("py-spy record", "3.12 · 199 Hz · pauses", 1.184, "1.184x", t["muted"], "ref"),
            ],
        ),
        (
            "NATIVE CPU & EBPF",
            t["blue"],
            286,
            [
                ("perf record", "native · 199 Hz", 1.009, "1.009x", t["muted"], "ref"),
                ("xprobe --cpu-sample", "native · 199 Hz", 1.011, "1.011x", t["blue"], "solid"),
                ("xprobe uprobe", "entry+return · 1,300/s", 1.042, "1.042x", t["blue"], "solid"),
            ],
        ),
        (
            "CUDA / CUPTI",
            t["green"],
            404,
            [
                ("xprobe CUPTI", "paced · 6,800 ev/s", 1.0005, "1.0005x", t["green"], "solid"),
            ],
        ),
    ]

    parts = [
        f'<rect width="{w}" height="{h}" rx="14" fill="{t["bg"]}"/>',
        f'<rect x="16" y="16" width="{w - 32}" height="{h - 32}" rx="12" fill="{t["panel"]}" stroke="{t["border"]}"/>',
        '<circle cx="38" cy="35" r="4.5" fill="#ff5f57"/>',
        '<circle cx="54" cy="35" r="4.5" fill="#febc2e"/>',
        '<circle cx="70" cy="35" r="4.5" fill="#28c840"/>',
        text(92, 39, "xprobe · measured profiling overhead", 13, t["muted"], cls="sans", weight="500"),
        pill(816, 24, 108, 22, "xprobe v0.7", t["blue"], t["blue_soft"], stroke=t["border"], size=10.5),
        f'<line x1="16" y1="54" x2="{w - 16}" y2="54" stroke="{t["border"]}"/>',
        # Main chart card
        f'<rect x="34" y="68" width="892" height="382" rx="8" fill="{t["card"]}" stroke="{t["border"]}"/>',
        text(50, 88, "COLLECTOR & WORKLOAD", 10.5, t["muted"], cls="sans", weight="700"),
        text(910, 88, "RATIO", 10.5, t["muted"], cls="sans", weight="700", anchor="end"),
    ]

    # Axis ticks & vertical gridlines
    for ratio, label in ((1.00, "1.00x"), (1.05, "+5%"), (1.10, "+10%"), (1.15, "+15%"), (1.20, "+20%")):
        gx = x_of(ratio)
        is_base = ratio == 1.00
        stroke = t["muted"] if is_base else t["grid"]
        dash = ' stroke-dasharray="4 3"' if is_base else ""
        sw = "1.4" if is_base else "1"
        parts.append(
            text(gx, 88, label, 10.5, t["text"] if is_base else t["muted"], weight="700" if is_base else "400", anchor="middle")
            + f'<line x1="{gx:.1f}" y1="96" x2="{gx:.1f}" y2="438" stroke="{stroke}" stroke-width="{sw}"{dash}/>'
        )

    # Section dividers
    for dy in (268, 386):
        parts.append(f'<line x1="48" y1="{dy}" x2="912" y2="{dy}" stroke="{t["grid"]}" stroke-width="1"/>')

    # Rows
    for heading, heading_color, hy, rows in sections:
        parts.append(text(50, hy, heading, 10.5, heading_color, cls="sans", weight="700"))
        for idx, (name, meta, ratio, value_label, color, kind) in enumerate(rows):
            ry = hy + 20 + idx * 30
            bar_y = ry - 9
            bar_h = 12
            parts.append(
                text(50, ry, name, 11.5, t["muted"] if kind == "ref" else t["text"], weight="600" if kind != "ref" else "400")
                + text(438, ry, meta, 10.5, t["muted"], anchor="end")
                + f'<rect x="454" y="{bar_y}" width="388" height="{bar_h}" rx="4" fill="{t["bar_bg"]}" opacity="0.55"/>'
            )
            if ratio >= 1.0:
                bx = x_base
                bw = max(4.0, (ratio - 1.0) * px_per_unit)
            else:
                bw = max(4.0, (1.0 - ratio) * px_per_unit)
                bx = x_base - bw
            if kind == "ref":
                parts.append(
                    f'<rect x="{bx:.1f}" y="{bar_y}" width="{bw:.1f}" height="{bar_h}" rx="4" '
                    f'fill="{t["muted"]}" opacity="0.55"/>'
                )
            else:
                parts.append(
                    f'<rect x="{bx:.1f}" y="{bar_y}" width="{bw:.1f}" height="{bar_h}" rx="4" '
                    f'fill="{color}" opacity="0.9"/>'
                )
            val_color = t["muted"] if kind == "ref" else t["text"]
            parts.append(text(910, ry, value_label, 11.5, val_color, weight="700" if kind != "ref" else "600", anchor="end"))

    # Footer legend + note
    fy = 469
    parts.extend(
        [
            f'<rect x="36" y="{fy - 8}" width="10" height="10" rx="2.5" fill="{t["green"]}"/>',
            text(52, fy, "xprobe", 10.5, t["muted"], cls="sans"),
            f'<rect x="108" y="{fy - 8}" width="10" height="10" rx="2.5" fill="{t["muted"]}" opacity="0.55"/>',
            text(124, fy, "perf / py-spy", 10.5, t["muted"], cls="sans"),
            text(
                924,
                fy,
                "Ratio = throughput without / with profiling (2 s runs · lower is better · <1.00x is noise)",
                10.5,
                t["muted"],
                cls="sans",
                anchor="end",
            ),
        ]
    )

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" '
        f'width="{w}" height="{h}" role="img" aria-labelledby="title desc">'
        '<title id="title">xprobe: measured profiling overhead benchmarks</title>'
        '<desc id="desc">Throughput ratio without versus with profiling across Python '
        'external sampling, CPU sampling, uprobes, CUPTI, perf, and py-spy.</desc>'
        f'<style>{style(t, animated=False)}</style>'
        + "".join(parts)
        + "</svg>\n"
    )


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: render-readme-art.py <output-directory>")
    output = pathlib.Path(sys.argv[1])
    output.mkdir(parents=True, exist_ok=True)
    for theme in THEMES:
        (output / f"xprobe-flow-{theme}.svg").write_text(render(theme))
        (output / f"xprobe-bench-{theme}.svg").write_text(render_benchmarks(theme))
    (output / "social-preview.svg").write_text(social_card())


if __name__ == "__main__":
    main()

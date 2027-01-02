#!/usr/bin/env python3
"""Render high-resolution v2.3.1 dark-theme PNG assets for README and docs.

Generates:
  - assets/banner.png
  - assets/architecture.png
  - assets/demo.png

Uses Python Pillow only (zero network access).
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]

# Palette (clean dark terminal aesthetic)
BG = (9, 14, 26)
GRID_DOT = (24, 36, 58)
CARD_BG = (14, 22, 38)
CARD_ELEV = (18, 28, 48)
BORDER = (34, 49, 76)
BORDER_TEAL = (24, 92, 96)
TEXT = (232, 238, 248)
MUTED = (138, 154, 180)
DIM = (95, 112, 140)
TEAL = (45, 212, 191)
CYAN = (56, 189, 248)
BLUE = (96, 165, 250)
INDIGO = (129, 140, 248)
GREEN = (52, 211, 153)
YELLOW = (250, 204, 21)
ORANGE = (251, 146, 60)
RED = (248, 113, 113)
PINK = (244, 114, 182)


def _find_font(candidates: list[str], size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    win_fonts = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
    search_dirs = [
        win_fonts,
        Path("/usr/share/fonts/truetype/dejavu"),
        Path("/usr/share/fonts/truetype/liberation"),
        Path("/System/Library/Fonts"),
        Path("/Library/Fonts"),
    ]
    for name in candidates:
        for directory in search_dirs:
            candidate = directory / name
            if candidate.is_file():
                try:
                    return ImageFont.truetype(str(candidate), size)
                except OSError:
                    continue
        try:
            return ImageFont.truetype(name, size)
        except OSError:
            continue
    return ImageFont.load_default()


class Fonts:
    def __init__(self) -> None:
        sans = ["segoeui.ttf", "DejaVuSans.ttf", "LiberationSans-Regular.ttf", "Arial.ttf"]
        sans_b = ["segoeuib.ttf", "DejaVuSans-Bold.ttf", "LiberationSans-Bold.ttf", "Arialbd.ttf"]
        mono = ["consola.ttf", "DejaVuSansMono.ttf", "LiberationMono-Regular.ttf", "cour.ttf"]
        mono_b = ["consolab.ttf", "DejaVuSansMono-Bold.ttf", "LiberationMono-Bold.ttf", "courbd.ttf"]

        self.hero = _find_font(sans_b, 86)
        self.h1 = _find_font(sans_b, 44)
        self.h2 = _find_font(sans_b, 24)
        self.sub = _find_font(sans, 24)
        self.body = _find_font(sans, 19)
        self.body_b = _find_font(sans_b, 19)
        self.small = _find_font(sans, 16)
        self.small_b = _find_font(sans_b, 16)
        self.pill = _find_font(sans_b, 15)
        self.mono = _find_font(mono, 18)
        self.mono_b = _find_font(mono_b, 18)
        self.mono_sm = _find_font(mono, 15)
        self.mono_lg = _find_font(mono_b, 20)


def _new_canvas(w: int, h: int, *, top_bar: bool = True) -> tuple[Image.Image, ImageDraw.ImageDraw]:
    img = Image.new("RGB", (w, h), BG)
    draw = ImageDraw.Draw(img)
    for y in range(28, h, 32):
        for x in range(24, w, 32):
            draw.point((x, y), fill=GRID_DOT)
    if top_bar:
        for x in range(w):
            t = x / max(1, w - 1)
            r = int(TEAL[0] * (1 - t) + INDIGO[0] * t)
            g = int(TEAL[1] * (1 - t) + INDIGO[1] * t)
            b = int(TEAL[2] * (1 - t) + INDIGO[2] * t)
            draw.line([(x, 0), (x, 5)], fill=(r, g, b))
    return img, draw


def _text_size(draw: ImageDraw.ImageDraw, text: str, font: ImageFont.ImageFont) -> tuple[int, int]:
    bbox = draw.textbbox((0, 0), text, font=font)
    return int(bbox[2] - bbox[0]), int(bbox[3] - bbox[1])


def _draw_pill(
    draw: ImageDraw.ImageDraw,
    x: int,
    y: int,
    text: str,
    font: ImageFont.ImageFont,
    *,
    fill: tuple[int, int, int] = CARD_ELEV,
    outline: tuple[int, int, int] = BORDER,
    text_color: tuple[int, int, int] = TEXT,
    dot_color: tuple[int, int, int] | None = None,
    pad_x: int = 16,
    pad_y: int = 8,
) -> int:
    tw, th = _text_size(draw, text, font)
    dot_w = 16 if dot_color is not None else 0
    w = tw + pad_x * 2 + dot_w
    h = th + pad_y * 2 + 2
    draw.rounded_rectangle([x, y, x + w, y + h], radius=h // 2, fill=fill, outline=outline, width=2)
    tx = x + pad_x
    if dot_color is not None:
        cy = y + h // 2
        draw.ellipse([tx, cy - 4, tx + 8, cy + 4], fill=dot_color)
        tx += dot_w
    draw.text((tx, y + pad_y - 1), text, font=font, fill=text_color)
    return w


def _draw_wrapped(
    draw: ImageDraw.ImageDraw,
    x: int,
    y: int,
    text: str,
    font: ImageFont.ImageFont,
    max_w: int,
    fill: tuple[int, int, int],
    line_gap: int = 6,
) -> int:
    words = text.split()
    lines: list[str] = []
    cur = ""
    for word in words:
        candidate = f"{cur} {word}".strip()
        w, _ = _text_size(draw, candidate, font)
        if w <= max_w or not cur:
            cur = candidate
        else:
            lines.append(cur)
            cur = word
    if cur:
        lines.append(cur)
    cy = y
    for line in lines:
        draw.text((x, cy), line, font=font, fill=fill)
        _, lh = _text_size(draw, line, font)
        cy += lh + line_gap
    return cy


def _draw_traffic_lights(draw: ImageDraw.ImageDraw, x: int, y: int) -> None:
    for idx, col in enumerate(((239, 68, 68), (245, 158, 11), (34, 197, 94))):
        cx = x + idx * 22
        draw.ellipse([cx, y, cx + 12, y + 12], fill=col)


def render_banner(out_path: Path, fonts: Fonts) -> None:
    w, h = 1680, 500
    img, draw = _new_canvas(w, h)

    # Top badges
    bx, by = 64, 52
    for label, col, outl in (
        ("v2.3.1", TEAL, BORDER_TEAL),
        ("MIT", TEXT, BORDER),
        ("ZERO MANDATORY DEPS", TEXT, BORDER),
        ("OFFLINE FIRST", TEXT, BORDER),
    ):
        pw = _draw_pill(draw, bx, by, label, fonts.pill, text_color=col, outline=outl)
        bx += pw + 12

    # Hero brand wordmark
    draw.text((64, 116), "ctx", font=fonts.hero, fill=TEXT)
    ctx_w, _ = _text_size(draw, "ctx", fonts.hero)
    draw.text((64 + ctx_w, 116), "proof", font=fonts.hero, fill=TEAL)

    draw.text(
        (64, 224),
        "The Independent Verification Layer for Code Changes",
        font=fonts.sub,
        fill=TEXT,
    )

    # Sub-tagline with check icon
    draw.ellipse([64, 269, 86, 291], outline=GREEN, width=2)
    draw.line([(70, 280), (74, 285), (81, 275)], fill=GREEN, width=2)
    draw.text((96, 266), "Trust the evidence, not the claim.", font=fonts.body_b, fill=GREEN)

    # Two tidy rows of feature pills for exact v2.3.0 highlights
    row1 = [
        ("29 rules (incl. ROT001-004)", BLUE),
        ("Symbol Map + Exact Bytes", YELLOW),
        ("Tree-sitter + 16 lexers", INDIGO),
    ]
    row2 = [
        ("14 MCP tools", PINK),
        ("Claude Hook + NL Claims", TEAL),
        ("Doc Repair + Diff Format", GREEN),
    ]
    px = 64
    for label, dot in row1:
        px += _draw_pill(draw, px, 326, label, fonts.pill, dot_color=dot, pad_x=16, pad_y=9) + 12
    px = 64
    for label, dot in row2:
        px += _draw_pill(draw, px, 382, label, fonts.pill, dot_color=dot, pad_x=16, pad_y=9) + 12

    # Right terminal card
    tx, ty, tw, th = 970, 56, 650, 388
    draw.rounded_rectangle([tx, ty, tx + tw, ty + th], radius=16, fill=CARD_BG, outline=BORDER, width=2)
    draw.line([(tx, ty + 44), (tx + tw, ty + 44)], fill=BORDER, width=2)
    _draw_traffic_lights(draw, tx + 20, ty + 16)
    draw.text((tx + tw - 155, ty + 14), "ctxproof v2.3.1", font=fonts.mono_sm, fill=MUTED)

    draw.text((tx + 24, ty + 64), "$ ctxproof agent verify --contract task.toml --run-checks", font=fonts.mono_sm, fill=TEXT)

    claims = [
        ("C1  file_changed", "VERIFIED"),
        ("C2  symbol_defined", "VERIFIED"),
        ("C3  test_passes (14/14 unittest)", "VERIFIED"),
        ("C4  scope_respected", "VERIFIED"),
    ]
    cy = ty + 106
    for name, status in claims:
        draw.ellipse([tx + 24, cy + 2, tx + 42, cy + 20], fill=(16, 68, 56))
        draw.line([(tx + 29, cy + 11), (tx + 32, cy + 15), (tx + 38, cy + 7)], fill=GREEN, width=2)
        draw.text((tx + 54, cy), name, font=fonts.mono_sm, fill=TEXT)
        sw, _ = _text_size(draw, status, fonts.mono_sm)
        draw.text((tx + tw - 28 - sw, cy), status, font=fonts.mono_sm, fill=GREEN)
        cy += 34

    draw.line([(tx + 24, ty + 254), (tx + tw - 24, ty + 254)], fill=BORDER, width=1)
    draw.text((tx + 24, ty + 266), "VERIFICATION STATE", font=fonts.small_b, fill=MUTED)
    draw.text((tx + 24, ty + 290), "VERIFIED", font=fonts.h2, fill=TEAL)
    right_note = "4 / 4 required claims  ·  policy ok"
    rnw, _ = _text_size(draw, right_note, fonts.mono_sm)
    draw.text((tx + tw - 26 - rnw, ty + 294), right_note, font=fonts.mono_sm, fill=MUTED)

    draw.rounded_rectangle(
        [tx + 24, ty + 334, tx + tw - 24, ty + 370],
        radius=8,
        fill=(12, 34, 42),
        outline=BORDER_TEAL,
        width=1,
    )
    draw.text(
        (tx + 40, ty + 343),
        "bundle verify valid  ·  Ed25519 signature trusted  ·  state matches",
        font=fonts.mono_sm,
        fill=TEAL,
    )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    img.save(out_path, format="PNG")


def render_architecture(out_path: Path, fonts: Fonts) -> None:
    w, h = 1800, 940
    img, draw = _new_canvas(w, h)

    draw.text((56, 38), "How ctxproof works", font=fonts.h1, fill=TEXT)
    draw.text(
        (56, 94),
        "One read-only pass from a git diff to a deterministic, policy-checked, Ed25519-signed verdict",
        font=fonts.body,
        fill=MUTED,
    )
    _draw_pill(draw, w - 220, 44, "ctxproof v2.3.1", fonts.mono_sm, text_color=TEAL, outline=BORDER_TEAL)

    # Column headers
    col_specs = [
        (56, 310, "INPUTS"),
        (396, 460, "ANALYSIS PIPELINE"),
        (886, 460, "VERIFICATION & TRUST"),
        (1376, 368, "OUTPUTS & INTERFACES"),
    ]
    for cx, _, heading in col_specs:
        draw.text((cx, 152), heading, font=fonts.small_b, fill=DIM)

    # Col 1: Inputs
    inputs = [
        ("Working tree", "HEAD + untracked + submodules"),
        ("Staged index", "--staged"),
        ("Base / range", "--base REF, --range SPEC"),
        ("Task contract", "TOML schema 1 & 2 (15 claims)"),
        ("Operator policy", "--policy PATH + extends + sig"),
    ]
    iy = 186
    for title, sub in inputs:
        draw.rounded_rectangle([56, iy, 366, iy + 108], radius=12, fill=CARD_BG, outline=BORDER, width=2)
        draw.text((76, iy + 20), title, font=fonts.body_b, fill=TEXT)
        draw.text((76, iy + 54), sub, font=fonts.mono_sm, fill=MUTED)
        iy += 126

    # Col 2: Pipeline steps 1-3
    pipe_cards = [
        (
            "1",
            "Collect & Contain",
            "gitio · paths",
            "Isolated git env (fsmonitor=false, --no-ext-diff), submodule states, symlink & TOCTOU containment checks.",
        ),
        (
            "2",
            "Parse & Budget",
            "diffparse · budgets · cache",
            "Bounded diffs, XXE-safe XML, JSON depth caps, coverage tracking, and integrity-checked AST cache.",
        ),
        (
            "3",
            "Context & Rules",
            "treesitter · symbol_map · token_opt · 29 rules",
            "Python AST, optional Tree-sitter CST, 16 lexers, symbol map, token packer & ROT001-004 rot detection.",
        ),
    ]
    py = 186
    for num, title, mod, desc in pipe_cards:
        draw.rounded_rectangle([396, py, 856, py + 190], radius=12, fill=CARD_BG, outline=BORDER_TEAL, width=2)
        draw.ellipse([416, py + 18, 444, py + 46], fill=(16, 62, 68), outline=TEAL, width=2)
        draw.text((425, py + 22), num, font=fonts.small_b, fill=TEAL)
        draw.text((456, py + 20), title, font=fonts.body_b, fill=TEXT)
        draw.text((416, py + 54), mod, font=fonts.mono_sm, fill=DIM)
        _draw_wrapped(draw, 416, py + 84, desc, fonts.small, 418, MUTED)
        py += 212

    # Col 3: Trust steps 4-6
    trust_cards = [
        (
            "4",
            "Agent & Tests",
            "agent · execsec · test_evidence",
            "15 claim kinds, 7 verification states, JUnit/TAP/unittest/pytest collectors, env allowlist & sandbox guard.",
        ),
        (
            "5",
            "Policy & Ed25519 Bundles",
            "policy · evidence · archives",
            "Inheritance ceiling checks, schema 2 manifests, nonces, Ed25519 trust store & zip-slip-safe bundles.",
        ),
        (
            "6",
            "Risk Assessment",
            "assessment.py",
            "Six dimensions (ctxproof-risk-v1), coverage completeness tracking, sorted drivers & legacy 0-100 score.",
        ),
    ]
    ty = 186
    for num, title, mod, desc in trust_cards:
        draw.rounded_rectangle([886, ty, 1346, ty + 190], radius=12, fill=CARD_BG, outline=(52, 62, 108), width=2)
        draw.ellipse([906, ty + 18, 934, ty + 46], fill=(38, 42, 78), outline=INDIGO, width=2)
        draw.text((915, ty + 22), num, font=fonts.small_b, fill=INDIGO)
        draw.text((946, ty + 20), title, font=fonts.body_b, fill=TEXT)
        draw.text((906, ty + 54), mod, font=fonts.mono_sm, fill=DIM)
        _draw_wrapped(draw, 906, ty + 84, desc, fonts.small, 418, MUTED)
        ty += 212

    # Col 4: Outputs & Interfaces
    draw.rounded_rectangle([1376, 186, 1744, 356], radius=12, fill=CARD_BG, outline=BORDER, width=2)
    draw.text((1396, 206), "Report formats", font=fonts.body_b, fill=TEXT)
    fmt_x, fmt_y = 1396, 246
    for idx, fmt in enumerate(("text", "json", "markdown", "sarif", "html", "junit")):
        if idx == 3:
            fmt_x = 1396
            fmt_y += 46
        bw = 100
        draw.rounded_rectangle([fmt_x, fmt_y, fmt_x + bw, fmt_y + 34], radius=8, fill=CARD_ELEV, outline=BORDER_TEAL, width=1)
        tw, _ = _text_size(draw, fmt, fonts.mono_sm)
        draw.text((fmt_x + (bw - tw) // 2, fmt_y + 8), fmt, font=fonts.mono_sm, fill=CYAN)
        fmt_x += bw + 12

    draw.rounded_rectangle([1376, 376, 1744, 628], radius=12, fill=CARD_BG, outline=BORDER, width=2)
    draw.text((1396, 396), "Commands & exit codes", font=fonts.body_b, fill=TEXT)
    cmds = [
        "ctxproof check --policy pol.toml",
        "ctxproof agent verify --run-checks",
        "ctxproof evidence verify --trust-store",
    ]
    cy = 434
    for c in cmds:
        draw.text((1396, cy), c, font=fonts.mono_sm, fill=TEAL)
        cy += 28
    _draw_pill(draw, 1396, 532, "0 pass / verified", fonts.mono_sm, fill=(14, 46, 38), outline=GREEN, text_color=GREEN, pad_x=12, pad_y=6)
    _draw_pill(draw, 1564, 532, "1 failed", fonts.mono_sm, fill=(52, 42, 16), outline=YELLOW, text_color=YELLOW, pad_x=12, pad_y=6)
    _draw_pill(draw, 1396, 578, "2 error / stale", fonts.mono_sm, fill=(54, 22, 26), outline=RED, text_color=RED, pad_x=12, pad_y=6)

    draw.rounded_rectangle([1376, 648, 1744, 800], radius=12, fill=CARD_BG, outline=BORDER, width=2)
    draw.text((1396, 668), "Interfaces", font=fonts.body_b, fill=TEXT)
    draw.text((1396, 706), "Bounded MCP server (14 read-only tools)", font=fonts.small, fill=MUTED)
    draw.text((1396, 734), "Claude Stop Hook · Native binary · CycloneDX", font=fonts.small, fill=MUTED)

    # Bottom Guarantees Strip
    draw.rounded_rectangle([56, 830, w - 56, 898], radius=12, fill=CARD_BG, outline=BORDER, width=2)
    draw.text((78, 855), "GUARANTEES", font=fonts.small_b, fill=DIM)
    gx = 220
    for pill in (
        "Offline by design",
        "Zero mandatory deps",
        "Policy precedence",
        "Secrets redacted",
        "Ed25519 bundles",
        "Sandbox & resource guards",
    ):
        gx += _draw_pill(draw, gx, 845, pill, fonts.small, pad_x=14, pad_y=6) + 12
    right_lbl = "python 3.11+ · mit"
    rw, _ = _text_size(draw, right_lbl, fonts.mono_sm)
    draw.text((w - 78 - rw, 855), right_lbl, font=fonts.mono_sm, fill=DIM)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    img.save(out_path, format="PNG")


def render_demo(out_path: Path, fonts: Fonts) -> None:
    w, h = 1360, 940
    img, draw = _new_canvas(w, h, top_bar=False)

    # Outer terminal frame
    mx, my, mw, mh = 36, 32, w - 72, h - 64
    draw.rounded_rectangle([mx, my, mx + mw, my + mh], radius=18, fill=CARD_BG, outline=BORDER, width=2)
    draw.line([(mx, my + 52), (mx + mw, my + 52)], fill=BORDER, width=2)
    _draw_traffic_lights(draw, mx + 24, my + 20)
    title_str = "ctxproof check — demo"
    tw, _ = _text_size(draw, title_str, fonts.mono_sm)
    draw.text((mx + (mw - tw) // 2, my + 18), title_str, font=fonts.mono_sm, fill=MUTED)
    mode_str = "offline · read-only · schema 2"
    mdw, _ = _text_size(draw, mode_str, fonts.mono_sm)
    draw.text((mx + mw - 24 - mdw, my + 18), mode_str, font=fonts.mono_sm, fill=DIM)

    lx = mx + 44
    y = my + 80
    draw.text((lx, y), "ctxproof", font=fonts.mono_lg, fill=CYAN)
    cw, _ = _text_size(draw, "ctxproof", fonts.mono_lg)
    draw.text((lx + cw + 12, y + 1), "v2.3.1 · independent verification", font=fonts.mono, fill=MUTED)
    y += 50

    for k, v in (
        ("Repository", "demo"),
        ("Diff", "working tree vs HEAD"),
        ("Changes", "3 files, +9 -1"),
    ):
        draw.text((lx + 16, y), k.ljust(12), font=fonts.mono, fill=DIM)
        draw.text((lx + 170, y), v, font=fonts.mono, fill=TEXT)
        y += 30
    y += 22

    findings = [
        (
            "ERROR",
            RED,
            "SP001",
            "Hardcoded secret in added line",
            "src/orders.py:3",
            "possible API key added (value hidden)",
            "Remove the credential from the change and load it from the environment.",
        ),
        (
            "WARN ",
            YELLOW,
            "AST003",
            "Silent broad or bare exception handler",
            "src/orders.py:8",
            "broad 'except Exception:' silently discards errors",
            "Catch specific exceptions and handle, log, or re-raise cleanly.",
        ),
        (
            "WARN ",
            YELLOW,
            "AST004",
            "Unreachable statement after control-flow exit",
            "src/refunds.py:12",
            "unreachable statement after 'return' on line 11",
            "Remove dead code or fix control flow so all statements are reachable.",
        ),
        (
            "WARN ",
            YELLOW,
            "TST004",
            "Tautological or vacuous test assertion",
            "tests/test_orders.py:5",
            "assert True is always true",
            "Replace vacuous assertions with behavioral assertions checking real outputs.",
        ),
    ]

    for sev, sev_col, rule_id, heading, loc, msg, fix in findings:
        draw.text((lx + 16, y), sev, font=fonts.mono_b, fill=sev_col)
        draw.text((lx + 100, y), rule_id.ljust(7), font=fonts.mono, fill=DIM)
        draw.text((lx + 190, y), heading, font=fonts.mono_b, fill=TEXT)
        y += 30
        draw.text((lx + 38, y), loc, font=fonts.mono, fill=CYAN)
        draw.text((lx + 320, y), msg, font=fonts.mono, fill=TEXT)
        y += 28
        draw.text((lx + 38, y), "fix", font=fonts.mono, fill=DIM)
        draw.text((lx + 88, y), fix, font=fonts.mono, fill=MUTED)
        y += 46

    y += 10
    draw.line([(lx + 16, y), (mx + mw - 56, y)], fill=BORDER, width=2)
    y += 24
    draw.text((lx + 16, y), "Summary", font=fonts.mono_b, fill=TEXT)
    draw.text((lx + 148, y), "1 error · 3 warnings · 0 info", font=fonts.mono, fill=TEXT)
    y += 34
    draw.text((lx + 16, y), "Risk", font=fonts.mono_b, fill=TEXT)
    draw.text((lx + 148, y), "high", font=fonts.mono_b, fill=ORANGE)
    draw.text((lx + 206, y), "55/100 — driven by security (1 error), correctness (2 warnings), tests (1 warning)", font=fonts.mono, fill=MUTED)
    y += 34
    draw.text((lx + 16, y), "Score", font=fonts.mono_b, fill=TEXT)
    draw.text((lx + 148, y), "70/100 (C)", font=fonts.mono_b, fill=YELLOW)
    draw.text((lx + 286, y), "Result", font=fonts.mono_b, fill=TEXT)
    draw.text((lx + 372, y), "FAIL", font=fonts.mono_b, fill=RED)
    draw.text((lx + 428, y), "(fail-on: error)", font=fonts.mono, fill=DIM)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    img.save(out_path, format="PNG")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render v2.3.1 PNG visual assets for ctxproof.")
    parser.add_argument("--out-dir", default=str(ROOT / "assets"), help="Output directory for PNG assets.")
    args = parser.parse_args(argv)

    out_dir = Path(args.out_dir)
    fonts = Fonts()
    targets = (
        ("banner.png", render_banner),
        ("architecture.png", render_architecture),
        ("demo.png", render_demo),
    )
    for filename, fn in targets:
        target = out_dir / filename
        fn(target, fonts)
        with Image.open(target) as im:
            print(f"wrote {target} ({im.width}x{im.height})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

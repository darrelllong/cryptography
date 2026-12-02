#!/usr/bin/env python3
"""Kiviat (radar) chart generator for any number of platforms.

Reads a CSV whose first column is the axis label and whose remaining columns
are one platform each:

    label,<platform>,<platform>,…

…and emits an SVG radar plot with one curve per platform on a log-radial
axis. An empty cell is an axis that platform did not measure: the curve skips
it rather than drawing it at the bottom of the scale.

Usage:

    python3 generate_platform_radar.py \
        --csv path/to/data.csv --out path/to/out.svg \
        --title "..." --units "MB/s" \
        [--min 1 --max 1024]

If `--min`/`--max` are omitted, log-radial bounds are auto-fit to the data
(rounded out to the nearest power of two).
"""

from __future__ import annotations

import argparse
import csv
import math
import sys
from pathlib import Path

# `radar_label_layout` lives in assets/ alongside the other radar helpers.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "assets"))
from radar_label_layout import default_offset_y, spread_label_positions  # noqa: E402


# One colour per curve, in the order the CSV lists its platforms. The set is
# distinguishable in print and to the common forms of colour blindness; a
# chart with more platforms than colours cycles and is hard to read, which the
# generator says rather than drawing.
CURVE_COLORS = [
    "#0f766e",  # teal
    "#1d4ed8",  # blue
    "#b91c1c",  # red
    "#b45309",  # amber
    "#6d28d9",  # violet
    "#155e75",  # cyan
]
BG_COLOR = "#fbf8f1"
GRID_COLOR = "#c9c2b7"
AXIS_COLOR = "#a79d90"
TEXT_COLOR = "#342f29"
SUBTEXT_COLOR = "#6b6257"

WIDTH = 720
HEIGHT = 760
CX = 360.0
CY = 295.0
RADIUS = 220.0


def polar(radius: float, angle: float) -> tuple[float, float]:
    return (CX + radius * math.cos(angle), CY + radius * math.sin(angle))


def fmt_points(points: list[tuple[float, float]]) -> str:
    return " ".join(f"{x:.1f},{y:.1f}" for x, y in points)


def label_anchor(x: float) -> str:
    if x < CX - 20:
        return "end"
    if x > CX + 20:
        return "start"
    return "middle"


def auto_log2_bounds(values: list[float]) -> tuple[float, float]:
    finite = [v for v in values if v and v > 0 and math.isfinite(v)]
    if not finite:
        return (1.0, 1024.0)
    lo = min(finite)
    hi = max(finite)
    lo_pow = 2 ** math.floor(math.log2(lo))
    hi_pow = 2 ** math.ceil(math.log2(hi))
    if lo_pow == hi_pow:
        hi_pow *= 2
    return (lo_pow, hi_pow)


def xml_escape(text: str) -> str:
    return (
        text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
    )


def value_radius(value: float, lo: float, hi: float) -> float:
    if value is None or not math.isfinite(value) or value <= 0:
        return 0.0
    clamped = min(max(value, lo), hi)
    span = math.log2(hi / lo)
    if span <= 0:
        return 0.0
    return RADIUS * math.log2(clamped / lo) / span


def scale_labels(lo: float, hi: float) -> list[float]:
    out = []
    v = lo
    while v <= hi + 1e-9:
        out.append(v)
        v *= 2
    return out


def parse_csv(path: Path) -> tuple[list[str], list[str], list[list[float]]]:
    """Return (platform_names, axis_labels, per-platform value columns).

    The header is ``label`` followed by one column per platform, and the
    platform names are returned so a legend can come from the CSV itself.
    """
    labels: list[str] = []
    columns: list[list[float]] = []
    with path.open(newline="") as fh:
        reader = csv.reader(fh)
        header = [h.strip() for h in next(reader)]
        if len(header) < 2 or header[0].lower() != "label":
            raise SystemExit(f"expected header label,<platform>,…; got {header}")
        platforms = header[1:]
        columns = [[] for _ in platforms]
        for row in reader:
            if not row or not row[0].strip():
                continue
            labels.append(row[0].strip())
            for index, _ in enumerate(platforms):
                cell = row[index + 1].strip() if index + 1 < len(row) else ""
                columns[index].append(float(cell) if cell else float("nan"))
    return platforms, labels, columns


def generate_svg(args) -> str:
    platforms, labels, columns = parse_csv(Path(args.csv))
    n = len(labels)
    if n < 3:
        raise SystemExit("need >=3 axes for a radar")
    if len(platforms) > len(CURVE_COLORS):
        raise SystemExit(
            f"{len(platforms)} platforms but {len(CURVE_COLORS)} curve colours: "
            "a chart this crowded is not readable, so split it"
        )

    if args.min is not None and args.max is not None:
        lo, hi = args.min, args.max
    else:
        lo, hi = auto_log2_bounds([v for column in columns for v in column])

    angles = [(-math.pi / 2) + (2 * math.pi * i / n) for i in range(n)]
    rings = scale_labels(lo, hi)

    # Concentric rings.
    grid_polygons: list[str] = []
    for v in rings:
        r = value_radius(v, lo, hi)
        grid_polygons.append(fmt_points([polar(r, a) for a in angles]))

    spokes: list[tuple[float, float]] = [polar(RADIUS, a) for a in angles]

    # Curves.
    def curve(values: list[float]) -> list[tuple[float, float] | None]:
        # An unmeasured axis (NaN in the CSV) is left out of the polygon and
        # gets no marker, rather than being drawn at the bottom of the scale.
        return [
            None if math.isnan(v) else polar(value_radius(v, lo, hi), a)
            for v, a in zip(values, angles)
        ]

    curves = [curve(column) for column in columns]

    # Axis labels.
    label_entries: list[dict[str, float | str]] = []
    for label, ang in zip(labels, angles):
        x, y = polar(RADIUS + 22, ang)
        anchor = label_anchor(x)
        label_entries.append(
            {"label": label, "x": x, "y": default_offset_y(y, CY, RADIUS), "anchor": anchor}
        )
    spread_label_positions(label_entries, min_gap=14, min_y=CY - RADIUS - 30, max_y=CY + RADIUS + 60)

    # Build SVG.
    parts: list[str] = []
    parts.append(
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {HEIGHT}" '
        f'width="{WIDTH}" height="{HEIGHT}" font-family="Inter, system-ui, sans-serif">'
    )
    parts.append(f'<rect width="{WIDTH}" height="{HEIGHT}" fill="{BG_COLOR}"/>')

    if args.title:
        parts.append(
            f'<text x="{CX}" y="36" text-anchor="middle" font-size="20" '
            f'fill="{TEXT_COLOR}" font-weight="600">{xml_escape(args.title)}</text>'
        )
    if args.units:
        parts.append(
            f'<text x="{CX}" y="58" text-anchor="middle" font-size="13" '
            f'fill="{SUBTEXT_COLOR}">log₂ radial axis ({xml_escape(args.units)})</text>'
        )

    # Rings.
    for poly in grid_polygons:
        parts.append(
            f'<polygon points="{poly}" fill="none" stroke="{GRID_COLOR}" '
            f'stroke-width="0.7" stroke-dasharray="2,3"/>'
        )

    # Spokes.
    for sx, sy in spokes:
        parts.append(
            f'<line x1="{CX}" y1="{CY}" x2="{sx:.1f}" y2="{sy:.1f}" '
            f'stroke="{AXIS_COLOR}" stroke-width="0.6"/>'
        )

    # Ring scale labels (along the top spoke).
    top_angle = -math.pi / 2
    for v in rings:
        r = value_radius(v, lo, hi)
        x, y = polar(r, top_angle)
        parts.append(
            f'<text x="{x:.1f}" y="{y - 3:.1f}" font-size="9" '
            f'fill="{SUBTEXT_COLOR}" text-anchor="middle">{v:g}</text>'
        )

    # Curves: draw fills first, then outlines on top.
    for pts, color in zip(curves, CURVE_COLORS):
        measured = [pt for pt in pts if pt is not None]
        if len(measured) < len(pts):
            print(f"  warning: {len(pts) - len(measured)} unmeasured axes left as gaps", file=sys.stderr)
        poly = fmt_points(measured)
        parts.append(
            f'<polygon points="{poly}" fill="{color}" fill-opacity="0.10" '
            f'stroke="{color}" stroke-width="2.0" stroke-linejoin="round"/>'
        )
        for x, y in measured:
            parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.0" fill="{color}"/>')

    # Axis labels.
    for entry in label_entries:
        parts.append(
            f'<text x="{float(entry["x"]):.1f}" y="{float(entry["y"]):.1f}" '
            f'font-size="12" fill="{TEXT_COLOR}" text-anchor="{entry["anchor"]}">'
            f'{xml_escape(str(entry["label"]))}</text>'
        )

    # Legend: --legend overrides, otherwise the CSV's own column names.
    if args.legend:
        legend_texts = [t.strip() for t in args.legend.split(";")]
        if len(legend_texts) != len(platforms):
            raise SystemExit(
                f"--legend has {len(legend_texts)} entries for {len(platforms)} platforms"
            )
    else:
        legend_texts = platforms

    legend_y = HEIGHT - 60 - 18 * (len(legend_texts) - 3)
    for i, (text, color) in enumerate(zip(legend_texts, CURVE_COLORS)):
        ly = legend_y + i * 18
        parts.append(
            f'<rect x="40" y="{ly - 10}" width="14" height="14" fill="{color}" '
            f'fill-opacity="0.30" stroke="{color}" stroke-width="1.5"/>'
        )
        parts.append(
            f'<text x="62" y="{ly + 1}" font-size="12" fill="{TEXT_COLOR}">{xml_escape(text)}</text>'
        )

    parts.append("</svg>")
    return "".join(parts)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--csv", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--title", default="")
    p.add_argument("--units", default="MB/s")
    p.add_argument("--min", type=float, default=None)
    p.add_argument("--max", type=float, default=None)
    p.add_argument(
        "--legend",
        default="",
        help="';'-separated legend entries, one per platform "
        "(default: the CSV's column names)",
    )
    args = p.parse_args()

    svg = generate_svg(args)
    Path(args.out).write_text(svg, encoding="utf-8")


if __name__ == "__main__":
    main()

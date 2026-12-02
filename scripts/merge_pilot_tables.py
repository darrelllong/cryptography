#!/usr/bin/env python3
"""Merge Pilot markdown tables into one side-by-side platform table.

Modes:
- sym  : 3-column key (cipher, block, key); 3 metric columns (MB/s, CI width, Runs)
- hash : 2-column key (hash, out);          3 metric columns (MB/s, CI width, Runs)
- pk   : 1-column key (operation);          3 metric columns (ms/op, CI width, Runs)

The CI column is the full width of the confidence interval, which is what
pilot-bench prints. Tables written before 2026-09-28 label the same number
"±CI" and prefix it with "±"; both forms are read, and the merged table
carries the number without the sign under "CI width".

Each input file is the raw stdout of bench_all{,_hash,_pk_full}.sh. Any
number of platforms may be given, each as ``--input LABEL=PATH``; the column
order follows the order of those flags, and a row missing from one platform
reads "n/a" there rather than dropping out of the table.
"""

from __future__ import annotations

import argparse
import re
from collections import OrderedDict
from pathlib import Path
from typing import Iterable


# Each mode's key columns, which identify a row across platforms, and the
# unit of its reading.
MODES = {
    "sym": (["Cipher", "Block", "Key"], "MB/s"),
    "hash": (["Hash", "Out"], "MB/s"),
    "pk": (["Operation"], "ms/op"),
}
# A table's header row is the one that opens with a mode's first key column.
HEADER_OPENINGS = tuple(f"| {key_cols[0]}" for key_cols, _ in MODES.values())
# Per platform: the reading, the width of its interval, and the rounds
# pilot-bench needed to reach it.
METRICS_PER_PLATFORM = 3

# The confidence percent printed in an input table header, e.g. "CI width (95%)"
# or, in tables written before 2026-09-28, "±CI (95%)".
CI_HEADER = re.compile(r"(?:±CI|CI width) \((\d+)%\)")


def confidence_percent(percents: Iterable[str], requested: int | None) -> int:
    """The one confidence percent every input header carries.

    Headers that disagree with each other, or with ``--confidence-pct`` when
    it is given, are an error: the merged header must not relabel intervals
    it did not compute.
    """
    seen = set(percents)
    if requested is not None:
        seen.add(str(requested))
    if len(seen) != 1:
        raise SystemExit(f"confidence percents disagree across inputs and flags: {sorted(seen)}")
    return int(seen.pop())


def parse_sections(path: Path) -> tuple[OrderedDict[str, list[list[str]]], list[str]]:
    """One input file: {section_title: [row_cells, ...]} in file order, and the
    confidence percent of each table header that names one."""
    lines = path.read_text(encoding="utf-8").splitlines()
    sections: OrderedDict[str, list[list[str]]] = OrderedDict()
    percents: list[str] = []
    section: str | None = None
    in_table = False

    for line in lines:
        if line.startswith("### "):
            section = line[4:].strip()
            sections.setdefault(section, [])
            in_table = False
            continue

        if line.startswith("|") and any(opening in line for opening in HEADER_OPENINGS):
            in_table = True
            ci = CI_HEADER.search(line)
            if ci is not None:
                percents.append(ci.group(1))
            continue

        if in_table and line.startswith("|---"):
            continue

        if in_table and line.startswith("|"):
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if section is None:
                section = "Ungrouped"
                sections.setdefault(section, [])
            sections[section].append(cells)
            continue

        if in_table and not line.strip():
            in_table = False

    return sections, percents


def merge_rows(
    per_platform: list[list[list[str]]],
    key_len: int,
) -> list[tuple[tuple[str, ...], list[list[str] | None]]]:
    """Rows keyed across platforms, in the order the first platform lists them.

    A key the first platform does not have is appended when a later one
    introduces it, so a platform that measured something the others did not
    still appears.
    """
    maps = [{tuple(r[:key_len]): r for r in rows} for rows in per_platform]
    keys: list[tuple[str, ...]] = []
    seen: set[tuple[str, ...]] = set()
    for table in maps:
        for key in table:
            if key not in seen:
                seen.add(key)
                keys.append(key)
    return [(key, [table.get(key) for table in maps]) for key in keys]


def metric_cells(row: list[str] | None, key_len: int) -> tuple[str, str, str]:
    if row is None:
        return ("n/a", "n/a", "n/a")
    base = row[key_len:]
    while len(base) < METRICS_PER_PLATFORM:
        base = base + ["n/a"]
    return (base[0], base[1].lstrip("±"), base[2])


def emit_table(
    sections: Iterable[tuple[str, list[tuple[tuple[str, ...], list[list[str] | None]]]]],
    labels: list[str],
    mode: str,
    confidence_pct: int,
) -> str:
    out: list[str] = []
    key_cols, unit = MODES[mode]
    ci_lbl = f"CI width ({confidence_pct}%)"

    for section, rows in sections:
        out.append(f"### {section}")
        out.append("")
        head = (
            "| "
            + " | ".join(key_cols)
            + " | "
            + " | ".join(
                f"{lbl} {col}" for lbl in labels for col in (unit, ci_lbl, "Runs")
            )
            + " |"
        )
        out.append(head)
        columns = len(key_cols) + METRICS_PER_PLATFORM * len(labels)
        out.append("|" + "|".join(["---"] * columns) + "|")
        for key, per_platform in rows:
            cells = list(key)
            for row in per_platform:
                cells.extend(metric_cells(row, len(key_cols)))
            out.append("| " + " | ".join(cells) + " |")
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def platform(spec: str) -> tuple[str, Path]:
    """Parse ``LABEL=PATH``. The label heads the platform's columns."""
    label, separator, path = spec.partition("=")
    if not separator or not label or not path:
        raise argparse.ArgumentTypeError(f"expected LABEL=PATH, got {spec!r}")
    return label, Path(path)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--input",
        required=True,
        action="append",
        type=platform,
        metavar="LABEL=PATH",
        help="a platform's raw bench output and the label its columns carry; "
        "repeat once per platform, in the column order wanted",
    )
    parser.add_argument("--mode", choices=list(MODES), required=True)
    parser.add_argument(
        "--confidence-pct",
        type=int,
        default=None,
        help="confidence percent the inputs must carry in their headers "
        "(default: read from the inputs, which must agree)",
    )
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()

    labels = [label for label, _ in args.input]
    if len(set(labels)) != len(labels):
        raise SystemExit(f"platform labels repeat: {labels}")
    parsed = [parse_sections(path) for _, path in args.input]
    tables = [sections for sections, _ in parsed]
    confidence_pct = confidence_percent(
        (pct for _, percents in parsed for pct in percents), args.confidence_pct
    )

    section_names: list[str] = []
    for table in tables:
        for name in table:
            if name not in section_names:
                section_names.append(name)

    key_len = len(MODES[args.mode][0])
    merged = [
        (name, merge_rows([table.get(name, []) for table in tables], key_len))
        for name in section_names
    ]

    args.out.write_text(
        emit_table(merged, labels, args.mode, confidence_pct), encoding="utf-8"
    )


if __name__ == "__main__":
    main()

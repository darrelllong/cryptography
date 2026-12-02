#!/usr/bin/env python3
"""Compare two releases case by case from Pilot sweep tables.

    compare_pilot_sweeps.py --before <dir> [--before <dir> ...] --after <dir>
        --before-label 0.8.1 --after-label 0.8.2 --title "..." --out comparison.md

Each directory holds symmetric.md, hash.md and pk.md as the bench drivers
print them. Several `--before` directories are runs of the same build: the
ratio printed for a case is the after reading over the mean of the before
readings, and the summary on standard output gives how far those runs differ
from each other, which is the scale a ratio has to be read against.
"""
import argparse
from pathlib import Path

# Per file: how many leading cells name the case, and the unit of the reading.
TABLES = {
    "symmetric.md": (3, "Symmetric (MB/s)"),
    "hash.md": (2, "Hash (MB/s)"),
    "pk.md": (1, "Public key (ms/op)"),
}


def rows(path: Path, key_len: int) -> tuple[dict, list]:
    """{case: (reading, interval width)} and the cases in file order."""
    out, order = {}, []
    for line in path.read_text().splitlines():
        if not line.startswith("|") or set(line) <= set("|- "):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        try:
            # Tables before 2026-09-28 print the width with a sign in front.
            reading, width = float(cells[key_len]), float(cells[key_len + 1].lstrip("±"))
        except (ValueError, IndexError):
            continue  # a header row
        key = tuple(cells[:key_len])
        out[key] = (reading, width)
        order.append(key)
    return out, order


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--before", action="append", required=True, type=Path)
    parser.add_argument("--after", required=True, type=Path)
    parser.add_argument("--before-label", default="before")
    parser.add_argument("--after-label", default="after")
    parser.add_argument("--title", default="Comparison")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()

    labels = [args.before_label] + [f"{args.before_label} again"] * (len(args.before) - 1)
    out = [f"# {args.title}", ""]
    for name, (key_len, heading) in TABLES.items():
        befores = [rows(d / name, key_len) for d in args.before]
        after, _ = rows(args.after / name, key_len)
        order = befores[0][1]
        out += [f"## {heading}", "",
                "| Case | " + " | ".join(labels) + f" | {args.after_label} | {args.after_label} / {args.before_label} |",
                "|---|" + "---:|" * (len(labels) + 2)]
        ratios, spread = [], []
        for key in order:
            readings = [table[key][0] for table, _ in befores]
            mean = sum(readings) / len(readings)
            ratio = after[key][0] / mean
            ratios.append(ratio)
            spread.append(max(readings) / min(readings) - 1)
            label = " ".join(cell for cell in key if cell)
            out.append(f"| `{label}` | " + " | ".join(f"{r:g}" for r in readings)
                       + f" | {after[key][0]:g} | {ratio:.3f} |")
        out.append("")
        ratios.sort()
        spread.sort()
        n = len(ratios)
        print(f"{name}: {n} cases; before runs differ by a median {100 * spread[n // 2]:.2f}%, "
              f"at most {100 * spread[-1]:.2f}%; ratio min {ratios[0]:.3f}, median {ratios[n // 2]:.3f}, "
              f"max {ratios[-1]:.3f}; {sum(1 for r in ratios if abs(r - 1) <= 0.02)} within 2%")
    args.out.write_text("\n".join(out))


if __name__ == "__main__":
    main()

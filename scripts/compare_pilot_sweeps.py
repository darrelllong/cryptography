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


def readings(path, key_len):
    """{case: reading} of one table file, in file order."""
    out = {}
    for line in path.read_text().splitlines():
        cells = [cell.strip() for cell in line.strip("| ").split("|")]
        try:
            out[tuple(cells[:key_len])] = float(cells[key_len])
        except (ValueError, IndexError):
            pass  # not a data row
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--before", action="append", required=True, type=Path)
    parser.add_argument("--after", required=True, type=Path)
    parser.add_argument("--before-label", required=True)
    parser.add_argument("--after-label", required=True)
    parser.add_argument("--title", required=True)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()

    labels = [args.before_label] + [f"{args.before_label} again"] * (len(args.before) - 1)
    out = [f"# {args.title}", ""]
    for name, (key_len, heading) in TABLES.items():
        befores = [readings(d / name, key_len) for d in args.before]
        after = readings(args.after / name, key_len)
        out += [f"## {heading}", "",
                "| Case | " + " | ".join(labels) + f" | {args.after_label} | {args.after_label} / {args.before_label} |",
                "|---|" + "---:|" * (len(labels) + 2)]
        ratios, spread = [], []
        for case in befores[0]:
            before = [table[case] for table in befores]
            ratio = after[case] / (sum(before) / len(before))
            ratios.append(ratio)
            spread.append(max(before) / min(before) - 1)
            label = " ".join(cell for cell in case if cell)
            out.append(f"| `{label}` | " + " | ".join(f"{r:g}" for r in before)
                       + f" | {after[case]:g} | {ratio:.3f} |")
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

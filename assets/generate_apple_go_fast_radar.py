#!/usr/bin/env python3
"""Generate the Apple go-fast throughput radar SVG."""
from pathlib import Path
from go_fast_radar import generate_svg as render

OUTPUT = Path(__file__).with_name("apple-go-fast-radar.svg")

DATA = [
    ("AES-128", "MiB/s", 11735.99, 546.04),
    ("AES-256", "MiB/s", 8730.42, 379.15),
    ("SHA-256", "MiB/s", 2664.87, 364.65),
    ("GHASH", "Mops/s", 367.08, 10.01),
]

def generate_svg() -> str:
    return render(DATA, Path(__file__).name, "Apple", "Apple-Silicon")


def main() -> None:
    OUTPUT.write_text(generate_svg(), encoding="utf-8")


if __name__ == "__main__":
    main()

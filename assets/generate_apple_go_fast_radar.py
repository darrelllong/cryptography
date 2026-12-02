#!/usr/bin/env python3
"""Generate the Apple go-fast throughput radar SVG."""
from pathlib import Path
from go_fast_radar import generate_svg as render

OUTPUT = Path(__file__).with_name("apple-go-fast-radar.svg")

DATA = [
    ("AES-128", "MiB/s", 11363.64, 528.90),
    ("AES-256", "MiB/s", 8179.96, 374.18),
    ("SHA-256", "MiB/s", 2751.60, 371.34),
    ("GHASH", "Mops/s", 401.33, 10.31),
]

def generate_svg() -> str:
    return render(DATA, Path(__file__).name, "Apple", "Apple-Silicon")


def main() -> None:
    OUTPUT.write_text(generate_svg(), encoding="utf-8")


if __name__ == "__main__":
    main()

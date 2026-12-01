#!/usr/bin/env python3
"""Generate the Apple go-fast throughput radar SVG."""
from pathlib import Path
from go_fast_radar import generate_svg as render

OUTPUT = Path(__file__).with_name("apple-go-fast-radar.svg")

DATA = [
    ("AES-128", "MiB/s", 9803.92, 502.88),
    ("AES-256", "MiB/s", 6040.76, 264.80),
    ("SHA-256", "MiB/s", 2417.54, 364.57),
    ("GHASH", "Mops/s", 117.79, 9.23),
]

def generate_svg() -> str:
    return render(DATA, Path(__file__).name, "Apple", "Apple-Silicon")


def main() -> None:
    OUTPUT.write_text(generate_svg(), encoding="utf-8")


if __name__ == "__main__":
    main()

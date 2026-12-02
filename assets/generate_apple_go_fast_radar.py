#!/usr/bin/env python3
"""Generate the Apple go-fast throughput radar SVG."""
from pathlib import Path
from go_fast_radar import generate_svg as render

OUTPUT = Path(__file__).with_name("apple-go-fast-radar.svg")

DATA = [
    ("AES-128", "MiB/s", 11065.01, 570.27),
    ("AES-256", "MiB/s", 8692.48, 389.74),
    ("SHA-256", "MiB/s", 2749.22, 391.89),
    ("GHASH", "Mops/s", 428.88, 10.69),
]

def generate_svg() -> str:
    return render(DATA, Path(__file__).name, "Apple", "Apple-Silicon")


def main() -> None:
    OUTPUT.write_text(generate_svg(), encoding="utf-8")


if __name__ == "__main__":
    main()

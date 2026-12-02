#!/usr/bin/env python3
"""Generate the x86 go-fast throughput radar SVG."""
from pathlib import Path
from go_fast_radar import generate_svg as render

OUTPUT = Path(__file__).with_name("x86-go-fast-radar.svg")

DATA = [
    ("AES-128", "MiB/s", 14564.73, 511.89),
    ("AES-256", "MiB/s", 9469.07, 379.01),
    ("GHASH", "Mops/s", 100.61, 7.68),
]

def generate_svg() -> str:
    return render(DATA, Path(__file__).name, "x86", "x86")


def main() -> None:
    OUTPUT.write_text(generate_svg(), encoding="utf-8")


if __name__ == "__main__":
    main()

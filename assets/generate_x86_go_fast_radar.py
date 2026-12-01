#!/usr/bin/env python3
"""Generate the x86 go-fast throughput radar SVG."""
from pathlib import Path
from go_fast_radar import generate_svg as render

OUTPUT = Path(__file__).with_name("x86-go-fast-radar.svg")

DATA = [
    ("AES-128", "MiB/s", 2557.36, 248.95),
    ("AES-256", "MiB/s", 2043.97, 185.42),
    ("GHASH", "Mops/s", 42.39, 2.54),
]

def generate_svg() -> str:
    return render(DATA, Path(__file__).name, "x86", "x86")


def main() -> None:
    OUTPUT.write_text(generate_svg(), encoding="utf-8")


if __name__ == "__main__":
    main()

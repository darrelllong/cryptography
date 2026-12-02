#!/usr/bin/env python3
"""Summarise the benchmark core's frequency log of one sweep.

    frequency_summary.py <run-directory>

freq.log holds `<unix seconds> <kHz>` samples; suites.txt the start time of
each suite and <suite>.time its duration. For each suite: the samples taken
while it ran, their lowest, first-percentile, median and highest readings,
and how many of them are more than 3% from the median.
"""
import sys
from pathlib import Path

NEAR_MEDIAN = 0.03

run = Path(sys.argv[1])
# A line cut short when the sampler was stopped has one field and is skipped.
samples = [(float(fields[0]), int(fields[1]))
           for fields in map(str.split, (run / "freq.log").read_text().splitlines())
           if len(fields) == 2]
print(f"{len(samples)} samples over {samples[-1][0] - samples[0][0]:.1f} s")
for line in (run / "suites.txt").read_text().splitlines():
    name, start = line.split()
    start = float(start)
    seconds = float((run / f"{name}.time").read_text().split()[0])
    window = sorted(khz for t, khz in samples if start <= t <= start + seconds)
    median = window[len(window) // 2]
    near = sum(1 for khz in window if abs(khz - median) <= NEAR_MEDIAN * median)
    print(f"{name}: {seconds:.2f} s, {len(window)} samples, "
          f"min {window[0] / 1e6:.3f} GHz, 1st percentile {window[len(window) // 100] / 1e6:.3f} GHz, "
          f"median {median / 1e6:.3f} GHz, max {window[-1] / 1e6:.3f} GHz, "
          f"{len(window) - near} more than 3% from the median")

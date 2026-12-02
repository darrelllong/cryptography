#!/usr/bin/env python3
"""Replace the benchmark tables of a document with those of merged files.

    splice_pilot_tables.py <document.md> <merged.md>... [--rename "Merged title=Document title"]

A merged file is what scripts/merge_pilot_tables.py writes: `### <title>`
headings, each followed by one table. Under a heading of the same title in
the document, the table whose header has a `CI width` column is replaced by
the merged one. `--rename` gives a merged title the name the document uses.
Titles the document does not have are reported.
"""
import argparse
from pathlib import Path


def tables(path):
    """{title: [table lines]} of a merged file."""
    out, title = {}, None
    for line in path.read_text().splitlines():
        if line.startswith("### "):
            title = line[4:].strip()
            out[title] = []
        elif line.startswith("|"):
            out[title].append(line)
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("document", type=Path)
    parser.add_argument("merged", type=Path, nargs="+")
    parser.add_argument("--rename", action="append", default=[], metavar="MERGED=DOCUMENT")
    args = parser.parse_args()
    rename = dict(pair.split("=", 1) for pair in args.rename)
    merged = {rename.get(title, title): rows
              for path in args.merged for title, rows in tables(path).items()}

    out, replaced = [], set()
    title, in_old_table = None, False
    for line in args.document.read_text().splitlines():
        if not line.startswith("|"):
            in_old_table = False
            if line.startswith("#"):
                title = line.lstrip("#").strip()
        elif in_old_table:
            continue
        elif title in merged and "CI width" in line:
            out.extend(merged[title])
            replaced.add(title)
            in_old_table = True
            continue
        out.append(line)
    args.document.write_text("\n".join(out) + "\n")
    missing = sorted(set(merged) - replaced)
    print(f"{args.document}: replaced {len(replaced)} tables"
          + (f"; not in the document: {missing}" if missing else ""))


if __name__ == "__main__":
    main()

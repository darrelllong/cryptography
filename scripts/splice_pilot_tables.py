#!/usr/bin/env python3
"""Replace the benchmark tables of a document with those of merged files.

    splice_pilot_tables.py <document.md> <merged.md> [<merged.md> ...]
        [--only "Title;Title"] [--rename "Merged title=Document title"]

A merged file is what scripts/merge_pilot_tables.py writes: `### <title>`
headings, each followed by one table. In the document, the first table after
the heading of the same title is replaced by the merged file's table for it.
A title the document does not have is skipped and reported; `--only` limits
the splice to the titles it lists (as the document names them), and
`--rename` gives a merged file's title the name the document uses.
"""
import sys
from pathlib import Path


def tables(path):
    """{title: [table lines]} of a merged file."""
    out, title = {}, None
    for line in Path(path).read_text().splitlines():
        if line.startswith("### "):
            title = line[4:].strip()
            out[title] = []
        elif line.startswith("|") and title is not None:
            out[title].append(line)
    return {t: rows for t, rows in out.items() if rows}


def main():
    args = sys.argv[1:]
    only = None
    if "--only" in args:
        i = args.index("--only")
        only = set(args[i + 1].split(";"))
        del args[i:i + 2]
    rename = {}
    while "--rename" in args:
        i = args.index("--rename")
        old_title, new_title = args[i + 1].split("=", 1)
        rename[old_title] = new_title
        del args[i:i + 2]
    doc_path, merged_paths = Path(args[0]), args[1:]
    merged = {}
    for p in merged_paths:
        merged.update(tables(p))
    merged = {rename.get(t, t): r for t, r in merged.items()}
    if only is not None:
        merged = {t: r for t, r in merged.items() if t in only}

    lines = doc_path.read_text().splitlines()
    out, i, done = [], 0, set()
    while i < len(lines):
        line = lines[i]
        out.append(line)
        i += 1
        if line.startswith("### ") and line[4:].strip() in merged and line[4:].strip() not in done:
            title = line[4:].strip()
            # Copy what lies between the heading and its table, stopping at
            # the next heading if the section has no table.
            while i < len(lines) and not lines[i].startswith("|") and not lines[i].startswith("#"):
                out.append(lines[i])
                i += 1
            if i < len(lines) and lines[i].startswith("|"):
                while i < len(lines) and lines[i].startswith("|"):
                    i += 1
                out.extend(merged[title])
                done.add(title)
    doc_path.write_text("\n".join(out) + "\n")
    skipped = sorted(set(merged) - done)
    print(f"{doc_path}: replaced {len(done)} tables" + (f"; not in the document: {skipped}" if skipped else ""))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Check maintained Markdown paths/anchors, bibliography and exact test names.

No network is used. Historical bench/review archives are not rewritten or
recursively audited; links from maintained guides into them are checked.
Run from any directory with Python 3.9 or newer.
"""
from pathlib import Path
import re
import sys
import unicodedata
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parent.parent
GUIDES = [
    'README.md', 'MANUAL.md', 'ANALYSIS.md', 'SPECIFICATIONS.md',
    'VALIDATION.md', 'BIBLIOGRAPHY.md', 'SYMMETRIC.md', 'ASYMMETRIC.md',
    'POSTQUANTUM.md', 'BENCHMARKING.md', 'TODO.md', 'AUDIT.md', 'SUGGESTIONS.md',
    'CHANGELOG.md', 'R-REPORT.md', 'bench/sweep-2026-12-01/README.md',
    'src/bin/README.md', 'src/ciphers/README.md', 'src/cprng/README.md',
    'src/hash/README.md', 'src/modes/README.md', 'src/public_key/README.md',
    'kat/README.md', 'capi/README.md', 'rustls/README.md', 'fast/x86/README.md', 'fast/x86/x86-alt/README.md',
    'fast/Apple-Silicon/README.md', 'fast/Apple-Silicon/aarch64-alt/README.md',
]


def prose_lines(text):
    """Ignore fenced examples (which may themselves contain Markdown)."""
    fence = None
    for number, line in enumerate(text.splitlines(), 1):
        marker = re.match(r'^\s*(`{3,}|~{3,})', line)
        if marker:
            run = marker.group(1)
            if fence is None:
                fence = run
            elif run[0] == fence[0] and len(run) >= len(fence):
                fence = None
            continue
        if fence is None:
            yield number, line


def anchors(path):
    """GitHub-style heading IDs, including duplicate suffixes and HTML IDs."""
    text = path.read_text()
    result = set(re.findall(r'\b(?:id|name)=[\"\']([^\"\']+)[\"\']', text))
    counts = {}
    for _, line in prose_lines(text):
        match = re.match(r'^#{1,6}\s+(.+?)(?:\s+#+\s*)?$', line)
        if not match:
            continue
        title = re.sub(r'<[^>]+>', '', match.group(1)).lower()
        title = re.sub(r'\[([^]]+)\]\([^)]*\)', r'\1', title)
        title = ''.join(c for c in title if c in '-_ ' or
                        unicodedata.category(c)[0] in 'LN')
        slug = title.replace(' ', '-')
        count = counts.get(slug, 0)
        counts[slug] = count + 1
        result.add(slug if count == 0 else f'{slug}-{count}')
    return result


def main():
    errors = []
    link_count = 0
    cache = {}
    for guide in GUIDES:
        path = ROOT / guide
        text = path.read_text()
        # Inline Markdown, reference-link definitions, and local HTML assets.
        for number, line in prose_lines(text):
            targets = re.findall(r'!?\[[^\]]*\]\(<?([^\s)>]+)>?(?:\s+[\"\'][^)]*)?\)', line)
            ref = re.match(r'^\s*\[[^\]]+\]:\s*<?([^\s>]+)>?', line)
            if ref:
                targets.append(ref.group(1))
            targets.extend(re.findall(r'\b(?:src|href)=[\"\']([^\"\']+)[\"\']', line))
            for target in targets:
                url = urlsplit(target)
                if url.scheme or url.netloc:
                    continue
                link_count += 1
                dest = (path.parent / unquote(url.path)).resolve() if url.path else path
                if not dest.exists():
                    errors.append(f'{guide}:{number}: missing link target {target}')
                elif url.fragment and dest.suffix.lower() == '.md':
                    if dest not in cache:
                        cache[dest] = anchors(dest)
                    if unquote(url.fragment) not in cache[dest]:
                        errors.append(f'{guide}:{number}: missing heading {target}')
    bib = (ROOT / 'BIBLIOGRAPHY.md').read_text()
    listed = set(re.findall(r'\]\((pubs/[^)]+)\)', bib))
    present = {p.relative_to(ROOT).as_posix() for p in (ROOT / 'pubs').rglob('*') if p.is_file()}
    for missing in sorted(present - listed):
        errors.append(f'BIBLIOGRAPHY.md: local source absent from inventory: {missing}')

    # Exact identifiers in the operation/test table must still exist. Ranges,
    # ellipses and patterns are prose and deliberately not claimed as checked.
    definitions = set()
    for directory in ('src', 'tests'):
        for path in (ROOT / directory).rglob('*.rs'):
            definitions.update(re.findall(r'\bfn\s+([a-zA-Z_]\w*)\s*\(', path.read_text()))
    spec = (ROOT / 'SPECIFICATIONS.md').read_text()
    table = spec.split('### Which test checks which public-key operation', 1)[1].split('## Key encodings', 1)[0]
    names = set()
    for line in table.splitlines():
        if not line.startswith('|'):
            continue
        for name in re.findall(r'`([a-z][a-z0-9_]*)`', line.split('|')[-2]):
            names.add(name)
    for name in sorted(names - definitions):
        errors.append(f'SPECIFICATIONS.md: named test function not found: {name}')
    if errors:
        print('\n'.join(errors), file=sys.stderr)
        return 1
    print(f'Checked {len(GUIDES)} guides, {link_count} local links, {len(present)} bibliography files, '
          f'and {len(names)} exact function references.')
    print('External URLs, abbreviated test ranges and historical archive contents were not checked.')
    return 0


if __name__ == '__main__':
    sys.exit(main())

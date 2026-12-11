#!/usr/bin/env python3
"""Check relative Markdown links and their #anchors in tracked documentation.

Covers repository Markdown, including DocC catalog articles, which GitHub also
renders. Anchors use GitHub's heading slugs. DocC's own `<doc:>` and symbol
links are checked by `scripts/docs.py`, not here.
"""
import argparse
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote

# The enclosing Git checkout: the monorepo now, the package alone once split.
ROOT = Path(subprocess.run(['git', 'rev-parse', '--show-toplevel'], cwd=Path(__file__).resolve().parent,
                           check=True, capture_output=True, text=True).stdout.strip())
LINK = re.compile(r'(?<!!)\[[^\]]*\]\(([^)\s]+)\)')
HEADING = re.compile(r'^(#{1,6})\s+(.*?)\s*#*\s*$')
FENCE = re.compile(r'^\s*(```|~~~)')


def slug(heading):
    text = re.sub(r'`|\*', '', heading).strip().lower()
    text = re.sub(r'\[([^\]]*)\]\([^)]*\)', r'\1', text)
    return re.sub(r'[^\w\- ]', '', text).replace(' ', '-')


def lines_outside_fences(text):
    fenced = False
    for line in text.splitlines():
        if FENCE.match(line):
            fenced = not fenced
            continue
        if not fenced:
            yield line


def anchors(path, cache={}):
    if path not in cache:
        seen = {}
        for line in lines_outside_fences(path.read_text(errors='replace')):
            match = HEADING.match(line)
            if match:
                base = slug(match.group(2))
                count = seen.get(base, 0)
                seen[base] = count + 1
                seen.setdefault(base if count == 0 else f'{base}-{count}', 1)
        cache[path] = set(seen)
    return cache[path]


def tracked_markdown(root=ROOT):
    listing = subprocess.run(['git', 'ls-files', '-zco', '--exclude-standard', '*.md'], cwd=root,
                             check=True, capture_output=True, text=True).stdout.split('\0')
    return [root / name for name in listing if name and (root / name).is_file()]


def check(files, root=ROOT):
    failures = []
    # Compare resolved paths: link targets resolve symlinks, and a checkout under a
    # symlinked directory (macOS's /var/folders is /private/var/folders) must not
    # put every target "outside" it.
    root = Path(root).resolve()
    for source in (Path(file).resolve() for file in files):
        for number, line in enumerate(lines_outside_fences(source.read_text(errors='replace')), 1):
            for target in LINK.findall(re.sub(r'`[^`]*`', '', line)):
                if re.match(r'^[a-z][a-z0-9+.-]*:', target) or target.startswith('<'):
                    continue
                path_part, _, anchor = target.partition('#')
                resolved = (source.parent / unquote(path_part)).resolve() if path_part else source
                where = f'{source.relative_to(root)}: {target}'
                if not resolved.is_relative_to(root):
                    failures.append(f'outside checkout  {where}')
                elif not resolved.exists():
                    failures.append(f'missing target  {where}')
                elif anchor and resolved.suffix == '.md' and unquote(anchor).lower() not in anchors(resolved):
                    failures.append(f'missing anchor  {where}')
    return failures


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT, help='Git checkout to validate')
    parser.add_argument('files', type=Path, nargs='*')
    args = parser.parse_args()
    root = args.root.resolve()
    files = [file.resolve() for file in args.files] or tracked_markdown(root)
    failures = check(files, root)
    print('\n'.join(failures) or f'Checked links in {len(files)} Markdown files')
    sys.exit(1 if failures else 0)

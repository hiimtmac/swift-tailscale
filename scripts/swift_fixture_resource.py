#!/usr/bin/env python3
"""Store large generated test fixtures as text resources instead of Swift literals.

Generators still render the fixture as Swift with multiline string literals;
`emit` turns that rendering into a small Swift loader plus one `.txt` resource
per literal under `Tests/<Target>/Resources/<FixtureName>/`. The loader keeps
the original member names and types, so tests are unchanged, and the compiler
no longer type-checks megabytes of literal text.

A literal assigned to `let name` or an argument label `name:` is stored as
`name.txt` (`name.N.txt` when the name repeats). An array of literals joined
with a newline becomes one resource; an unjoined array stores one resource per
element (`name.N.txt`). Each resource holds the literal's exact value plus one
final newline, which `FixtureResource.text` removes.

Run directly on existing Swift fixtures to convert them in place:
    python3 scripts/swift_fixture_resource.py Tests/WireTests/Fixtures/IPv4ReferenceCases.swift
"""
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
OBSOLETE_COMMENTS = ("Chunked under 512 KiB", "scripts/swift_fixture_literal.py")


def _literal_value(lines, closing):
    indent = closing[: len(closing) - len(closing.lstrip())]
    values = []
    for line in lines:
        if not line.strip():
            values.append('')
        elif line.startswith(indent):
            values.append(line[len(indent):])
        else:
            raise ValueError(f'literal line is not indented like its delimiter: {line[:60]!r}')
    value = '\n'.join(values)
    if '\\' in value:
        raise ValueError('escape sequences in fixture literals are not supported')
    return value


def convert(path, swift_text):
    """Return (loader Swift text, {resource path: content}) for a rendered fixture."""
    path = Path(path).resolve()
    relative = path.relative_to(ROOT)
    if relative.parts[0] != 'Tests' or len(relative.parts) < 3:
        raise ValueError(f'{relative} is not inside a test target')
    target = ROOT / 'Tests' / relative.parts[1]
    stem = path.stem
    lines = [line for line in swift_text.split('\n') if not any(c in line for c in OBSOLETE_COMMENTS)]
    resources, counts, output = {}, {}, []

    def resource(name, value):
        counts[name] = counts.get(name, 0) + 1
        resources[name] = resources.get(name, []) + [value]
        return name

    index = 0
    pending = []  # (name, value) for literals awaiting their final file name
    while index < len(lines):
        line = lines[index]
        opening = re.match(r'^(\s*)(.*?)\b(?:let|var)\s+(\w+)(\s*(?::\s*[^=]+)?=\s*)\[\s*$', line)
        if opening and index + 1 < len(lines) and lines[index + 1].strip() == '"""':
            # Array of literals: `name = [ """...""", ... ]` with optional join.
            name = opening.group(3)
            values, cursor = [], index + 1
            while lines[cursor].strip() == '"""':
                end = cursor + 1
                while not lines[end].lstrip().startswith('"""'):
                    end += 1
                values.append(_literal_value(lines[cursor + 1:end], lines[end].split('"""')[0]))
                if lines[end].strip() not in ('""",', '"""'):
                    raise ValueError(f'unexpected array element suffix: {lines[end]!r}')
                cursor = end + 1
            closing = lines[cursor].strip()
            prefix = line[: line.rindex('[')]
            if closing == '].joined(separator: "\\n")':
                pending.append((name, '\n'.join(values)))
                output.append(f'{prefix}FixtureResource.text(@@{len(pending) - 1}@@)')
            elif closing == ']':
                calls = []
                for value in values:
                    pending.append((name, value))
                    calls.append(f'FixtureResource.text(@@{len(pending) - 1}@@)')
                output.append(prefix + '[' + ', '.join(calls) + ']')
            else:
                raise ValueError(f'unsupported literal array ending: {closing!r}')
            index = cursor + 1
            continue
        if line.rstrip().endswith('"""') and line.strip() != '"""':
            named = re.search(r'\b(?:let|var)\s+(\w+)[^=]*=\s*"""\s*$', line) or re.search(r'\b(\w+):\s*"""\s*$', line)
            if not named:
                raise ValueError(f'cannot name literal: {line!r}')
            end = index + 1
            while not lines[end].lstrip().startswith('"""'):
                end += 1
            value = _literal_value(lines[index + 1:end], lines[end].split('"""')[0])
            suffix = lines[end].lstrip()[3:]
            pending.append((named.group(1), value))
            output.append(line[: line.rstrip().rindex('"""')] + f'FixtureResource.text(@@{len(pending) - 1}@@)' + suffix)
            index = end + 1
            continue
        if '"""' in line:
            raise ValueError(f'unsupported literal form: {line!r}')
        output.append(line)
        index += 1

    totals = {}
    for name, _ in pending:
        totals[name] = totals.get(name, 0) + 1
    seen, files, keys = {}, {}, []
    for name, value in pending:
        number = seen.get(name, 0)
        seen[name] = number + 1
        file = name if totals[name] == 1 else f'{name}.{number}'
        keys.append(f'{stem}/{file}')
        files[target / 'Resources' / stem / f'{file}.txt'] = value + '\n'
    text = re.sub(r'@@(\d+)@@', lambda m: '"' + keys[int(m.group(1))] + '"', '\n'.join(output))
    formatted = subprocess.run(
        ['swift', 'format', 'format', '--configuration', str(ROOT / '.swift-format'), '-'],
        input=text, text=True, stdout=subprocess.PIPE, check=True).stdout
    return formatted, files


def format_swift(swift_text):
    """Apply the repository's swift-format configuration to rendered fixture Swift."""
    return subprocess.run(['swift', 'format', 'format', '--configuration', str(ROOT / '.swift-format'), '-'],
                          input=swift_text, text=True, stdout=subprocess.PIPE, check=True).stdout


def emit(path, swift_text, check=False):
    """Write (or with check=True, verify) the loader and resources for a rendered fixture."""
    path = Path(path).resolve()
    loader, files = convert(path, swift_text)
    directory = ROOT / 'Tests' / path.relative_to(ROOT).parts[1] / 'Resources' / path.stem
    existing = set(directory.glob('*.txt')) if directory.exists() else set()
    if check:
        stale = sorted(str(p.relative_to(ROOT)) for p in existing - set(files))
        changed = [str(p.relative_to(ROOT)) for p, content in files.items()
                   if not p.exists() or p.read_text() != content]
        if path.read_text() != loader:
            changed.append(str(path.relative_to(ROOT)))
        if stale or changed:
            raise AssertionError(f'fixture differs from generated output: {changed + stale}')
        return
    directory.mkdir(parents=True, exist_ok=True)
    for stale in existing - set(files):
        stale.unlink()
    for file, content in files.items():
        file.write_text(content)
    path.write_text(loader)


def fixture_literals(path):
    """[(member name, text)] for each resource of a converted Swift fixture, in source order."""
    path = Path(path).resolve()
    names = re.findall(r'FixtureResource\.text\("([^"]+)"\)', path.read_text())
    resources = ROOT / 'Tests' / path.relative_to(ROOT).parts[1] / 'Resources'
    return [(re.sub(r'\.\d+$', '', name.split('/', 1)[1]), (resources / f'{name}.txt').read_text()[:-1])
            for name in names]


def fixture_text(path):
    """Text of a Swift fixture as tools read it: its resources in source order, or the Swift file itself."""
    path = Path(path).resolve()
    source = path.read_text()
    literals = fixture_literals(path)
    return '\n'.join(text for _, text in literals) + '\n' if literals else source


if __name__ == '__main__':
    for argument in sys.argv[1:]:
        source = Path(argument)
        emit(source, source.read_text())
        print(f'converted {argument}')

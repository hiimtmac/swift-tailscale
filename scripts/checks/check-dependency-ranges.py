#!/usr/bin/env python3
"""Check the root manifest's version ranges against the reviewed lockfiles.

Unforked dependencies use `from:` (or `.upToNextMinor(from:)` for 0.x) lower
bounds so applications can share packages; forks and prereleases stay pinned by
revision or exact version. The core and its development packages keep reviewed
lockfiles. Adapters keep none (a library's lockfile never reaches its consumers);
their validation and benchmark applications record the adapter-only pins.

Offline (default): every ranged dependency's reviewed pin must satisfy its range,
and the report shows whether the reviewed resolution is also the minimum one.
`--minimum-lockfile PATH` (network) writes a copy of the reviewed lockfile of
`--package-path` (default: the root; an adapter starts from the core's) with each
dependency that package's manifest ranges moved to its floor tag, for a
lowest-version build.
`--latest` (network) lists newer releases inside each range.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
CORE_LOCKFILES = [ROOT / 'Package.resolved',
                  ROOT / 'Benchmarks/Package.resolved', ROOT / 'Validation/Interop/Package.resolved',
                  ROOT / 'Validation/Fuzzing/Package.resolved']


def lockfiles(adapters):
    """The core's reviewed lockfiles, then each adapter's validation and benchmark ones,
    which record its own pins; browser consumers keep their reviewed WASI provider graph."""
    return [*CORE_LOCKFILES, *sorted(
        lockfile for adapter in adapters
        for lockfile in [*adapter.glob('Validation/*/Package.resolved'), adapter / 'Benchmarks/Package.resolved']
        if lockfile.is_file())]
DECLARATION = re.compile(
    r'\.package\(\s*url:\s*"(?P<url>[^"]+)",\s*(?:(?P<kind>from|exact|revision):\s*"(?P<value>[^"]+)"'
    r'|\.upToNextMinor\(\s*from:\s*"(?P<minor>[^"]+)"\))')
SEMVER = re.compile(r'^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$')

# This package and its adapters, which are required from each other's tagged releases.
OWN = re.compile(r'https://github\.com/hiimtmac/swift-tailscale(-[\w-]+)?\.git$')


def identity(url):
    return url.rstrip('/').rsplit('/', 1)[-1].removesuffix('.git').lower()


def version(text):
    match = SEMVER.match(text)
    if not match:
        return None
    major, minor, patch, prerelease = match.groups()
    # A prerelease sorts before its release; plain numeric comparison suffices here.
    return (int(major), int(minor), int(patch), prerelease is None, prerelease or '')


def declarations(manifest):
    for match in DECLARATION.finditer(manifest.read_text()):
        if match['minor']:
            yield identity(match['url']), match['url'], 'upToNextMinor', match['minor']
        else:
            yield identity(match['url']), match['url'], match['kind'], match['value']


def upper_bound(kind, floor):
    major, minor = floor[0], floor[1]
    return (major, minor + 1, 0, False, '') if kind == 'upToNextMinor' else (major + 1, 0, 0, False, '')


def reviewed_pins(adapters=()):
    pins = {}
    for lockfile in lockfiles(adapters):
        for pin in json.loads(lockfile.read_text())['pins']:
            pins.setdefault(pin['identity'], pin)
    return pins


def remote_tags(url):
    output = subprocess.check_output(['git', 'ls-remote', '--tags', url], text=True, timeout=120)
    tags = {}
    for line in output.splitlines():
        revision, reference = line.split('\t')
        name = reference.removeprefix('refs/tags/')
        # Annotated tags list the tag object and then its peeled commit.
        if name.endswith('^{}'):
            tags[name[:-3]] = revision
        else:
            tags.setdefault(name, revision)
    return tags


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--minimum-lockfile', type=Path, help='Write a floor-version lockfile (network)')
    parser.add_argument('--package-path', type=Path, default=ROOT,
                        help='Package whose manifest floors and lockfile --minimum-lockfile uses (default: root)')
    parser.add_argument('--latest', action='store_true', help='List newer releases inside each range (network)')
    parser.add_argument('--adapter', action='append', default=[], type=Path,
                        help="Also check an adapter's manifest ranges against the reviewed pins (a workspace passes each)")
    args = parser.parse_args()
    adapters = [adapter.resolve() for adapter in args.adapter]
    pins = reviewed_pins(adapters)
    problems = []
    ranged = []
    for name, url, kind, value in (declaration for manifest in [ROOT / 'Package.swift', *(adapter / 'Package.swift' for adapter in adapters)] for declaration in declarations(manifest)):
        if OWN.match(url):
            # Our own releases have no lockfile pin: local builds use the checkouts beside this one.
            print(f'{name}: {kind} {value} (own package)')
            continue
        if kind in {'exact', 'revision'}:
            print(f'{name}: {kind} {value} (pinned)')
            continue
        floor = version(value)
        pin = pins.get(name)
        if floor is None:
            problems.append(f'{name}: unparseable lower bound {value}')
            continue
        if pin is None:
            problems.append(f'{name}: no reviewed pin in any lockfile')
            continue
        pinned = version(pin['state'].get('version', ''))
        if pinned is None or not floor <= pinned < upper_bound(kind, floor):
            problems.append(f'{name}: reviewed {pin["state"]} is outside {kind} {value}')
            continue
        minimum = 'minimum' if pinned == floor else f'above the {value} floor'
        print(f'{name}: {kind} {value}; reviewed {pin["state"]["version"]} ({minimum})')
        ranged.append((name, url, kind, value, floor))
    if args.minimum_lockfile or args.latest:
        package = args.package_path.resolve()
        lockfile = package / 'Package.resolved'
        root = json.loads((lockfile if package == ROOT or lockfile.is_file() else ROOT / 'Package.resolved').read_text())
        # Floors come from the selected manifest; another package may declare a different one.
        own = {name: value for name, _, kind, value in declarations(package / 'Package.swift')
               if kind not in {'exact', 'revision'}}
        for name, url, kind, value, floor in ranged:
            if args.minimum_lockfile and not args.latest and own.get(name) != value:
                continue
            tags = remote_tags(url)
            if args.latest:
                newer = sorted((version(tag), tag) for tag in tags if version(tag) and version(tag)[3]
                               and floor < version(tag) < upper_bound(kind, floor))
                print(f'{name}: newest in range {newer[-1][1] if newer else value}')
            if args.minimum_lockfile:
                tag = next((tag for tag in tags if version(tag) == floor), None)
                if tag is None:
                    problems.append(f'{name}: no remote tag for floor {value}')
                    continue
                if own.get(name) != value:
                    continue
                for pin in root['pins']:
                    if pin['identity'] == name:
                        pin['state'] = {'revision': tags[tag], 'version': value}
        if args.minimum_lockfile:
            root.pop('originHash', None)
            args.minimum_lockfile.write_text(json.dumps(root, indent=2) + '\n')
            print(f'Wrote {args.minimum_lockfile}')
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())

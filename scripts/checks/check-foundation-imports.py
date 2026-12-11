#!/usr/bin/env python3
"""Check that sources choose Foundation and the C library only through the shims.

`Sources/PlatformFoundation` re-exports FoundationEssentials where the SDK has
it and Foundation otherwise; `Sources/PlatformLibc` re-exports Darwin, Glibc,
Musl, Android or WASILibc. Both are public products, so the core package and
its sibling packages import them rather than choosing a module themselves: the
selection lives in one file each, no target picks up full Foundation by
accident, and no importer can forget a C library
(docs/CODING.md#foundation-and-dependencies). The exceptions below
need APIs that only full Foundation provides. A workspace adds sibling packages
with --package (the monorepo's scripts/check-workspace.py). Examples, Validation consumers and benchmarks
are not checked: those that depend on swift-tailscale import PlatformFoundation
too, but whether one needs full Foundation is the consumer's choice.
"""
import argparse
from fnmatch import fnmatch
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
SHIMS = {
    'swift-tailscale/Sources/PlatformFoundation/PlatformFoundation.swift',
    'swift-tailscale/Sources/PlatformLibc/PlatformLibc.swift',
}
# Path pattern relative to the workspace, then why that file needs Foundation itself.
EXCEPTIONS = [
    ('swift-tailscale/Sources/TailscaleHTTPS/CertificateTrust.swift', 'toll-free CFData/CFDate bridging for Security'),
    ('swift-tailscale/Sources/TailscaleURLSession/*.swift', 'URLSession and its FoundationNetworking counterpart'),
    ('swift-tailscale/Tests/TailscaleURLSessionTests/*.swift', 'URLSession and its FoundationNetworking counterpart'),
    ('swift-tailscale/Tests/*/FixtureResource.swift', 'Bundle.module (scripts/swift_fixture_resource.py)'),
    ('swift-tailscale-*/Tests/*/Example*Fixture.swift', 'Bundle.module for the bundled example application'),
    ('swift-tailscale-*/Tests/*/*ExampleParityTests.swift', 'Bundle.module for the bundled example application'),
]
FOUNDATION = re.compile(
    r'^\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:(?:public|package|internal|fileprivate|private)\s+)?'
    r'import\s+(?:(?:struct|class|enum|protocol|typealias|func|var|let)\s+)?(Foundation|FoundationEssentials)\b')
LIBC = re.compile(
    r'^\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:(?:public|package|internal|fileprivate|private)\s+)?'
    r'import\s+(?:(?:struct|class|enum|protocol|typealias|func|var|let)\s+)?(Darwin|Glibc|Musl|Android|WASILibc)\b')


def problems(packages):
    for package in packages:
        files = subprocess.run(['git', '-C', str(package), 'ls-files', '--cached', '--others', '--exclude-standard',
                                'Sources/*.swift', 'Tests/*.swift'],
                               check=True, capture_output=True, text=True).stdout.split()
        for name in files:
            path = f'{package.name}/{name}'
            if path in SHIMS or not (package / name).is_file():
                continue
            excepted = any(fnmatch(path, pattern) for pattern, _ in EXCEPTIONS)
            for number, line in enumerate((package / name).read_text().splitlines(), 1):
                if LIBC.match(line):
                    yield f'{path}:{number}: import PlatformLibc instead of {LIBC.match(line)[1]}'
                elif excepted:
                    continue
                elif FOUNDATION.match(line):
                    yield f'{path}:{number}: import PlatformFoundation instead of {FOUNDATION.match(line)[1]}'
                elif 'canImport(FoundationEssentials)' in line:
                    yield f'{path}:{number}: the Foundation module choice belongs to PlatformFoundation'


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--package', action='append', default=[], type=Path,
                        help='Also check a sibling library package')
    args = parser.parse_args()
    found = list(problems([ROOT, *(package.resolve() for package in args.package)]))
    for problem in found:
        print(problem, file=sys.stderr)
    if found:
        return 1
    print(f'Foundation and C library imports go through PlatformFoundation and PlatformLibc '
          f'({len(EXCEPTIONS)} documented Foundation exceptions).')
    return 0


if __name__ == '__main__':
    sys.exit(main())

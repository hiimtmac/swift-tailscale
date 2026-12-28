#!/usr/bin/env python3
"""Check or refresh the root manifest copies in the development packages.

swift-tailscale's Benchmarks/, Validation/Interop/ and Validation/Fuzzing/ each
compile the core modules through `Sources` and `Tests` symlinks, so their executables share the
root's `package` access without products or SPI. Each manifest starts with an
exact copy of the root Package.swift between the markers below and then appends
its own targets. An adapter's copy stops before its local-development block,
because the nested package needs its own relative paths. Each also carries its owner's mirror configuration when present. `--write`
refreshes the copied manifest region, mirror configuration and canonical shared
fixture copies; the ordinary check fails if any of these drift.
"""
import argparse
import os
import re
from pathlib import Path
import sys

# Fixture copies cross package boundaries, so paths are relative to the monorepo workspace.
ROOT = Path(__file__).resolve().parents[3]
CORE = 'swift-tailscale'
# The core's own copies. A workspace adds its adapters' copies and packages with
# --copy and --adapter (the monorepo's scripts/check-workspace.py).
COPIES = {f'{CORE}/Benchmarks': CORE, f'{CORE}/Validation/Interop': CORE, f'{CORE}/Validation/Fuzzing': CORE}
LINKS = ['Sources', 'Tests']
MIRRORS = Path('.swiftpm/configuration/mirrors.json')
BEGIN = '// MARK: - BEGIN exact copy of the root Package.swift (scripts/checks/check-package-copies.py)\n'
END = '// MARK: - END exact copy of the root Package.swift\n'
# Starts an adapter manifest's local path substitutions, which its copy leaves out.
LOCAL = '\n// Local development only: build these packages from neighboring checkouts.\n'


def fixture_copies(adapter_packages=()):
    """Canonical fixture copies: core tests into the shared test-support module, and
    each Hello package's parity routes into its adapter's tests."""
    for name, source in [
        ('CertificateClock.swift', ROOT / CORE / 'Tests/TailscaleHTTPSTests/CertificateClock.swift'),
        ('FixtureAuthority.swift', ROOT / CORE / 'Tests/TailscaleHTTPSTests/FixtureAuthority.swift'),
        ('ACMECoding.swift', ROOT / CORE / 'Sources/TailscaleHTTPS/ACMECoding.swift'),
        ('TLSFixtures.swift', ROOT / CORE / 'Tests/DERPTests/Fixtures/TLSFixtures.swift'),
        ('IntegrationProbeError.swift', ROOT / CORE / 'Tests/TailscaleNIOTests/IntegrationProbeError.swift'),
    ]:
        child = ROOT / CORE / 'Tests/TailscaleTestSupport' / name
        if child.is_file():
            yield source, child
    # Adapters import the shared bridge, TLS and probe fixtures from _TailscaleTestSupport.
    # Lazy, so pruning `directories` below still stops the walk descending.
    walked = ((package, directory, directories, files) for package in adapter_packages
              for directory, directories, files in os.walk(ROOT / package, followlinks=False))
    for package, directory, directories, files in walked:
        # Validation consumers keep their own fixture links, as before the packages moved.
        directories[:] = [name for name in directories if name not in ('.build', '.git')
                          and not (Path(directory) / name).is_symlink()
                          and not (name == 'Validation' and Path(directory).parent == ROOT)]
        for name in files:
            child = Path(directory) / name
            source = None
            if name in ('ExampleRoutes.swift', 'ExampleCounter.swift', 'ExampleMethodPolicy.swift'):
                # The adapter's own Hello example application holds the canonical routes.
                sources = sorted((ROOT / package).glob(f'Validation/*Hello/Sources/Hello/{name}'))
                if len(sources) == 1:
                    source = sources[0]
            if source and child != source:
                yield source, child


def with_sorted_import(content, statement):
    """Insert an import into the first import block in the order SwiftFormat's sortImports keeps."""
    lines = content.split(b'\n')
    imports = [index for index, line in enumerate(lines) if line.startswith(b'import ')]
    if not imports:
        raise ValueError('expected an import block')
    position = next((index for index in imports if lines[index].lower() > statement.lower()), imports[-1] + 1)
    return b'\n'.join(lines[:position] + [statement] + lines[position:])


def fixture_bytes(source, child):
    """Keep shared helper bodies identical while adapting their module imports."""
    content = source.read_bytes()
    if child.parent == ROOT / CORE / 'Tests/TailscaleTestSupport':
        if child.name == 'FixtureAuthority.swift':
            content = content.replace(b'@testable import ', b'import ')
        elif child.name == 'ACMECoding.swift':
            content = with_sorted_import(content, b'import TailscaleHTTPS')
        elif child.name == 'TLSFixtures.swift':
            content = re.sub(rb'(?m)^enum TLSFixtures', b'public enum TLSFixtures', content)
            content = re.sub(rb'(?m)^\tstatic let ', b'\tpublic static let ', content)
        elif child.name == 'IntegrationProbeError.swift':
            content = re.sub(rb'(?m)^enum IntegrationProbeError', b'public enum IntegrationProbeError', content)
    return content


def expected(root_text, child_text, adapter=False):
    begin = BEGIN.replace("the root", "the adapter") if adapter else BEGIN
    end = END.replace("the root", "the adapter") if adapter else END
    tools, separator, body = root_text.partition('\n')
    if not tools.startswith('// swift-tools-version:') or not separator:
        raise ValueError('Owner Package.swift must start with its tools version')
    if adapter:
        body, separator, _ = body.partition(LOCAL)
        if not separator:
            raise ValueError('owner Package.swift has no local development block')
    if begin not in child_text or end not in child_text:
        raise ValueError('missing copy markers')
    appended = child_text.split(end, 1)[1]
    return f'{tools}\n{begin}{body}{end}{appended}'


def check_links(directory, owner=None):
    owner = ROOT / CORE if owner is None else owner
    problems = []
    depth = len(directory.relative_to(owner).parts)
    for name in LINKS:
        link = directory / name
        target = Path(*(['..'] * depth), name)
        if not link.is_symlink() or link.readlink() != target:
            problems.append(f'{link.relative_to(ROOT)} must be a symlink to {target}')
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true', help='Refresh the copied regions in place')
    parser.add_argument('--copy', action='append', default=[], metavar='CHILD=OWNER',
                        help="Also check a package copy of another owner's manifest (paths within the workspace)")
    parser.add_argument('--adapter', action='append', default=[], metavar='PACKAGE',
                        help='Also check the fixture copies inside an adapter package')
    args = parser.parse_args()
    copies = dict(COPIES, **dict(copy.split('=', 1) for copy in args.copy))
    problems = []
    for relative, source in copies.items():
        # The core's own repository has no adapters beside it; check what is present.
        if not (ROOT / source).is_dir():
            continue
        directory = ROOT / relative
        manifest = directory / 'Package.swift'
        current = manifest.read_text()
        try:
            owner = ROOT / source
            refreshed = expected((owner / "Package.swift").read_text(), current, source != CORE)
        except ValueError as error:
            problems.append(f'{relative}/Package.swift: {error}')
            continue
        if refreshed != current:
            if args.write:
                manifest.write_text(refreshed)
                print(f'Refreshed {relative}/Package.swift')
            else:
                problems.append(f'{relative}/Package.swift differs from its owner manifest; run with --write')
        problems.extend(check_links(directory, ROOT / source))
        owner_mirrors = ROOT / source / MIRRORS
        mirrors = owner_mirrors.read_bytes() if owner_mirrors.exists() else None
        child_mirrors = directory / MIRRORS
        current_mirrors = child_mirrors.read_bytes() if child_mirrors.exists() else None
        if current_mirrors != mirrors:
            if args.write:
                if mirrors is None:
                    child_mirrors.unlink()
                else:
                    child_mirrors.parent.mkdir(parents=True, exist_ok=True)
                    child_mirrors.write_bytes(mirrors)
                print(f'Refreshed {relative}/{MIRRORS}')
            else:
                problems.append(f'{relative}/{MIRRORS} differs from its owner mirrors; run with --write')
    for source, child in fixture_copies(args.adapter):
        canonical = fixture_bytes(source, child)
        if child.read_bytes() != canonical:
            if args.write:
                child.write_bytes(canonical)
                print(f'Refreshed {child.relative_to(ROOT)}')
            else:
                problems.append(f'{child.relative_to(ROOT)} differs from {source.relative_to(ROOT)}; run with --write')
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())

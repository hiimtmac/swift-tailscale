#!/usr/bin/env python3
"""Compile the ownership and lifetime probes in scripts/ownership/AREA/.

    check-ownership.py --all | AREA ... [--list]

Each `*.swift` probe either must compile, or carries a
`// expect-error: REGEX` line and must be rejected with a diagnostic matching
REGEX, at every optimization mode of its area. The table below holds what
differs per area (the module to build first, extra sources, flags). Logs go to
.build/ownership/AREA/. Run after (or instead of) the debug build, inside the
repository's bounded scope; compilations are serial.
"""
import argparse
from dataclasses import dataclass, field
import glob
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import build_jobs  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
PROBES = ROOT / 'scripts/ownership'
OUTPUT = ROOT / '.build/ownership'
UPCOMING = ('ExistentialAny', 'InternalImportsByDefault', 'MemberImportVisibility', 'ImmutableWeakCaptures',
            'NonisolatedNonsendingByDefault', 'InferIsolatedConformances')
EXPECT = re.compile(r'^// expect-error: (.+)$', re.M)


@dataclass(frozen=True)
class Area:
    summary: str
    # Core target built before compiling (None: use the existing build products).
    target: str | None = None
    configuration: str = 'debug'
    modes: tuple = ('Onone', 'O')
    module_name: str | None = None
    # Library sources compiled together with each probe (globs, root-relative).
    sources: tuple = ()
    flags: tuple = ()
    # Load the C module maps of NIO and the other dependency modules.
    module_maps: bool = False
    # A probe-independent file prepended to every probe.
    prelude: str | None = None
    package_name: str = 'swift_tailscale'
    lifetimes: bool = True
    # (path, regex, must_match) source assertions checked once per area.
    source_checks: tuple = field(default=())


AREAS = {
    'bart': Area('scoped table mutation compiles; escaping references/paths, overlapping mutation and '
                 'borrowed-value consumption are rejected', target='BART'),
    'bits': Area('scoped slot reads/edits compile; local escape and mutation while borrowed are rejected',
                 target='Bits'),
    'core-api': Area('external public-API consumers compile; identity copy/reuse and socket escape are rejected',
                     target=None, module_name='Application', module_maps=True, package_name='external_application',
                     lifetimes=False),
    'crypto': Area('borrowing compiles; implicit HMAC/HKDF/cipher copies and repeated finalization are rejected',
                   target='CryptoPrimitives', configuration='release', modes=(None,), module_name='CryptoPrimitives',
                   sources=('Sources/CryptoPrimitives/*.swift',), flags=('-wmo',)),
    'derp': Area('handshake mutation and packet borrowing compile; owner copies and escaping payloads are rejected',
                 target='DERPNative', modes=(None,), module_name='DERPOwnershipProbe', module_maps=True),
    'disco': Area('reborrows and owned values compile; local escape, mutation while borrowed and stored views '
                  'are rejected', target='Disco'),
    'disco-crypto': Area(
        'borrowed and cached keys compile; wrong key purpose, escaping plaintext, SharedKey copies and secret reads '
        'are rejected', target='Disco', configuration='release',
        # DX3 caches only the existing erasing SharedSecret owner, never exported bytes.
        source_checks=(('Sources/Disco/SharedKey.swift', r'^\s+let secret: SharedSecret$', True),
                       ('Sources/Disco/SharedKey.swift', r'InlineArray<32, UInt8>|\[UInt8\]', False),
                       ('Sources/Disco/SharedKey.swift', r'struct SharedKey: ~Copyable, Sendable', True))),
    'network-monitor': Area('consuming socket transfer compiles; copying is rejected', target='TransportNative',
                            modes=(None,), module_name='NetworkMonitorProbe', flags=('-emit-sil',),
                            sources=('Sources/TransportNative/NetworkMonitorError.swift',
                                     'Sources/TransportNative/NativeNetworkSocket.swift',
                                     'Sources/TransportNative/NativeNetworkSystem.swift',
                                     'Sources/TransportNative/NativeNetlinkAddress.swift')),
    'store': Area('valid use compiles; transaction copy/escape/suspension and index/snapshot writes are rejected',
                  target='Store', prelude='ProbeSchema.swift'),
    'tunnel': Area('valid use compiles; ten owner copies and a duplicate response are rejected', target='Tunnel',
                   modes=(None,), module_name='TunnelOwnershipProbe', module_maps=True),
    'wire': Area('reborrows and owned addresses compile; escaping headers/bytes/options, mutation while borrowed '
                 'and escaping storage are rejected', target='Wire'),
}


class ProbeFailure(Exception):
    pass


def validation(*arguments, capture=False):
    command = [sys.executable, str(ROOT / 'scripts/validation-swift.py'), 'build', *build_jobs.swift_flag(), *arguments]
    if capture:
        return subprocess.run(command, cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True).stdout.strip()
    subprocess.run(command, cwd=ROOT, check=True)


def module_maps(bin_path):
    """C module maps for the build's system and dependency modules (NIO, Crypto, System)."""
    scratch = subprocess.run([sys.executable, str(ROOT / 'scripts/validation_cache.py'), 'packages', 'build'],
                             cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True).stdout.strip()
    # Swift 6.4.4 also loads the module maps of C targets that dependencies
    # import internally, such as swift-serialization's `_SerializationCShims`.
    patterns = [f'{bin_path}/C*.build/module.modulemap', f'{bin_path}/_*CShims.build/module.modulemap',
                f'{scratch}/out/Intermediates.noindex/GeneratedModuleMaps*/C*.modulemap',
                *(f'{scratch}/checkouts/{package}/Sources/*/include/module.modulemap'
                  for package in ('swift-atomics', 'swift-nio', 'swift-nio-ssl', 'swift-crypto', 'swift-system')),
                f'{scratch}/checkouts/swift-system/Sources/*/module.modulemap']
    maps = sorted({path for pattern in patterns for path in glob.glob(pattern) if '-tool.build/' not in path})
    return [flag for path in maps for flag in ('-Xcc', f'-fmodule-map-file={path}')]


def language(area):
    flags = ['-swift-version', '6', '-strict-concurrency=complete', '-strict-memory-safety']
    if area.lifetimes:
        flags += ['-enable-experimental-feature', 'Lifetimes']
    for feature in UPCOMING:
        flags += ['-enable-upcoming-feature', feature]
    return flags + ['-package-name', area.package_name, '-parse-as-library']


def probes(name, area):
    """(probe path, expected-error regex or None) for every probe in the area."""
    result = []
    for path in sorted((PROBES / name).glob('*.swift')):
        if path.name == area.prelude:
            continue
        match = EXPECT.search(path.read_text())
        result.append((path, match[1] if match else None))
    if not result:
        raise ProbeFailure(f'{name}: no probes')
    return result


def check(name):
    area = AREAS[name]
    output = OUTPUT / name
    output.mkdir(parents=True, exist_ok=True)
    flags = language(area)
    configuration = ['-c', area.configuration]
    if area.target:
        validation(*configuration, '--target', area.target)
    bin_path = validation(*configuration, '--show-bin-path', capture=True)
    flags += ['-I', f'{bin_path}/Modules']
    if area.module_maps:
        flags += module_maps(bin_path)
    if area.module_name:
        flags += ['-module-name', area.module_name]
    flags += list(area.flags)
    sources = [path for pattern in area.sources for path in sorted(glob.glob(str(ROOT / pattern)))]
    for path, regex, must_match in area.source_checks:
        if bool(re.search(regex, (ROOT / path).read_text(), re.M)) != must_match:
            raise ProbeFailure(f'{name}: {path} {"lacks" if must_match else "contains"} {regex!r}')
    count = 0
    for mode in area.modes:
        suffix = f'-{mode}' if mode else ''
        for probe, expected in probes(name, area):
            source = probe
            if area.prelude:
                source = output / probe.name
                source.write_text((PROBES / name / area.prelude).read_text() + probe.read_text())
            sil = '-emit-sil' in flags
            emit = [] if sil else ['-c', '-o', str(output / f'{probe.stem}{suffix}.o')]
            command = ['swiftc', *flags, *([f'-{mode}'] if mode else []), *emit, *sources, str(source)]
            result = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE if sil else subprocess.STDOUT, text=True)
            if sil:
                # SIL goes to standard output; diagnostics to standard error.
                (output / f'{probe.stem}{suffix}.sil').write_text(result.stdout)
                result.stdout = result.stderr
            (output / f'{probe.stem}{suffix}.log').write_text(result.stdout)
            label = f'{name}/{probe.name}{f" (-{mode})" if mode else ""}'
            if expected is None and result.returncode != 0:
                raise ProbeFailure(f'{label} must compile:\n{result.stdout}')
            if expected is not None and result.returncode == 0:
                raise ProbeFailure(f'{label} was unexpectedly accepted')
            if expected is not None and not re.search(expected, result.stdout):
                raise ProbeFailure(f'{label} was rejected without a diagnostic matching {expected!r}:\n{result.stdout}')
            count += 1
    print(f'{name}: {count} compilations; {area.summary}.', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('areas', nargs='*', metavar='AREA', help=', '.join(sorted(AREAS)))
    parser.add_argument('--all', action='store_true', help='Check every area')
    parser.add_argument('--list', action='store_true', help='List the areas and their probes')
    args = parser.parse_args()
    selected = sorted(AREAS) if args.all or (args.list and not args.areas) else args.areas
    unknown = set(selected) - set(AREAS)
    if unknown:
        parser.error(f'unknown area: {", ".join(sorted(unknown))}')
    if not selected:
        parser.error('name an area or pass --all')
    if args.list:
        for name in selected:
            expected = probes(name, AREAS[name])
            print(f'{name:16} {len(expected)} probes ({sum(e is None for _, e in expected)} must compile)')
        return 0
    try:
        for name in selected:
            check(name)
    except (ProbeFailure, subprocess.CalledProcessError) as error:
        print(f'FAILED: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())

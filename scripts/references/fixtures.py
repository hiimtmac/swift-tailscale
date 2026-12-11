#!/usr/bin/env python3
"""Regenerate or verify the committed reference fixtures.

    python3 scripts/references/fixtures.py list
    python3 scripts/references/fixtures.py check [FAMILY ...]   # default: every family; never writes
    python3 scripts/references/fixtures.py write FAMILY ...

A family is one function that runs its pinned Rust or Go reference and returns
the fixtures it owns. `check` compares them byte for byte with the committed
files (loader and text resources for `emit` fixtures) and `write` replaces
them. Independent oracles (Python BLAKE2s, Rust == Go, row counts) are asserted
in both modes, and evidence under .build is rewritten in both modes.

Run serially. Cargo stays offline and locked;
Go builds use GOMAXPROCS=1 and SWIFT_TAILSCALE_JOBS (build_jobs.py). Single-reference families live here,
Go-and-Rust oracle families in fixture_oracles.py and smoltcp native-std
transcripts in fixture_netstack.py.
"""
import argparse
import dataclasses
import difflib
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

# Direct execution also needs the shared modules in scripts/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import build_jobs  # noqa: E402
from go_toolchain import go_tool  # noqa: E402
from rust_reference import prepare_reference, prepare_reference_revision  # noqa: E402
from swift_fixture_resource import ROOT, emit, format_swift  # noqa: E402

RUST_MANIFEST = 'Benchmarks/RustReference/Cargo.toml'
GO_DERP = ROOT / 'Validation/Interop/GoDERP'
# GoDERP's historical module graph (historical.mod) selects Go 1.25.3; the current one the pinned compiler.
HISTORICAL_GO = {'GOMAXPROCS': '1', 'GOTOOLCHAIN': 'go1.25.3', 'GOEXPERIMENT': '', 'GOWORK': 'off'}
CURRENT_GO = {**HISTORICAL_GO, 'GOTOOLCHAIN': 'local'}


@dataclass(frozen=True)
class Fixture:
    """A generated fixture: Swift stored as a loader plus text resources, or with `resources=False` a plain file."""
    path: str  # relative to the package root
    text: str
    resources: bool = True


@dataclass(frozen=True)
class Family:
    function: object
    summary: str


FAMILIES = {}


def family(name, summary):
    def register(function):
        FAMILIES[name] = Family(function, summary)
        return function
    return register


# The repository's source header, which every committed Swift fixture carries.
HEADER = '// Copyright (c) Tailscale Inc & AUTHORS\n// SPDX-License-Identifier: BSD-3-Clause\n\n'


def store(fixture, check):
    path = ROOT / fixture.path
    if path.suffix == '.swift' and not fixture.text.startswith(HEADER):
        fixture = dataclasses.replace(fixture, text=HEADER + fixture.text)
    if path.suffix == '.swift' and not fixture.resources:
        # Plain Swift fixtures are committed in the repository's format (tabs).
        fixture = dataclasses.replace(fixture, text=format_swift(fixture.text))
    if fixture.resources:
        emit(path, fixture.text, check=check)
    elif check:
        if not path.exists() or path.read_text() != fixture.text:
            generated = ROOT / '.build/fixture-diffs' / fixture.path
            generated.parent.mkdir(parents=True, exist_ok=True)
            generated.write_text(fixture.text)
            committed = path.read_text().splitlines() if path.exists() else []
            diff = list(difflib.unified_diff(committed, fixture.text.splitlines(), str(fixture.path),
                                             str(generated.relative_to(ROOT)), lineterm='', n=1))
            raise AssertionError(f'fixture differs from generated output: {fixture.path}\n' + '\n'.join(diff[:20]))
    else:
        path.write_text(fixture.text)


# Helpers ---------------------------------------------------------------------

def run(command, *, environment=None, input=None, **options):
    """Run `command` (from the package root unless `cwd` is given) and return its standard output."""
    return subprocess.run([str(part) for part in command], env={**os.environ, **(environment or {})},
                          input=None if input is None else input.encode(), stdout=subprocess.PIPE,
                          check=True, **options).stdout.decode()


def cargo(command, *arguments, environment=None):
    """Cargo on the Rust benchmark package, offline, locked and single-job."""
    return run(['cargo', command, *build_jobs.cargo_flag(), '--offline', '--locked', '--manifest-path', RUST_MANIFEST,
                *arguments], environment={**build_jobs.cargo_environment(), **(environment or {})})


def cargo_executable(command, target, *arguments):
    """Build with Cargo (`build` or `bench --no-run`) and return the one executable of `target`."""
    records = [json.loads(line) for line in cargo(command, *arguments, '--message-format=json').splitlines()]
    paths = [record['executable'] for record in records
             if record.get('reason') == 'compiler-artifact' and record.get('executable')
             and record['target']['name'] == target]
    assert len(paths) == 1, f'expected exactly one {target} executable'
    return paths[0]


def build_reference(target, historical=True):
    """Build a standalone Rust consumer (and its Go peer, for stun) under .build with build-reference.py."""
    run([sys.executable, 'scripts/references/build-reference.py', target, *(['--historical'] if historical else [])])


def oracle(binary, lines):
    """One output line per request line from a line-oriented reference executable."""
    result = run([binary], input='\n'.join(lines) + '\n').splitlines()
    assert len(result) == len(lines)
    return result


def text_enum(comments, name, rows, member='text'):
    """Swift for an enum `name` whose `member` is a multiline literal of `rows`, below header comments."""
    return '\n'.join([*comments, f'enum {name} {{', f'  static let {member} = """',
                      *('    ' + row for row in rows), '    """', '}', ''])


# Rust benchmark package ------------------------------------------------------

@family('bart', 'BART routing-table transcripts (Rust example bart_fixtures, selected pin)')
def bart():
    revision = prepare_reference_revision()
    source = cargo('run', '--quiet', '--example', 'bart_fixtures', environment={'TAILSCALE_RS_REVISION': revision})
    return [Fixture('Tests/BARTTests/Fixtures/BARTReferenceCases.swift', format_swift(source))]


@family('filter', 'Packet filter evaluator transcripts (Rust example filter_fixtures, selected pin)')
def packet_filter():
    revision = prepare_reference_revision()
    source = cargo('run', '--quiet', '--example', 'filter_fixtures', environment={'TAILSCALE_RS_REVISION': revision})
    return [Fixture('Tests/PacketFilterTests/Fixtures/FilterReferenceCases.swift', format_swift(source))]


@family('cookie', 'WireGuard cookie vectors (Rust example); BLAKE2s MACs cross-checked with Python')
def cookie():
    prepare_reference()
    generated = format_swift(cargo('run', '--release', '--example', 'cookie_fixtures'))
    count = 0
    for fields in map(str.split, generated.splitlines()):
        if fields and fields[0] == 'mac':
            message = b'' if fields[2] == '-' else bytes.fromhex(fields[2])
            assert hashlib.blake2s(message, key=bytes.fromhex(fields[1]), digest_size=16).hexdigest() == fields[3]
            count += 1
    assert count == 30
    print('All 30 BLAKE2s MAC cases independently match Python.')
    return [Fixture('Tests/TunnelTests/Fixtures/CookieVectors.swift', generated, resources=False)]


@family('transport-session', 'WireGuard transport packets and replay decisions (Rust example transport_reference)')
def transport_session():
    prepare_reference()
    output = cargo('run', '--release', '--example', 'transport_reference', '--', '--fixtures')
    return [Fixture('Tests/TunnelTests/Fixtures/TransportVectors.swift', format_swift(output))]


@family('derp', 'DERP frame cases (Rust example derp_reference)')
def derp():
    prepare_reference()
    binary = cargo_executable('build', 'derp_reference', '--release', '--example', 'derp_reference')
    return [Fixture('Tests/DERPTests/Fixtures/DERPReferenceCases.swift', format_swift(run([binary, '--fixtures'])))]


@family('message', 'WireGuard message formats (Rust bench messages)')
def message():
    prepare_reference()
    binary = cargo_executable('build', 'messages', '--release', '--bench', 'messages')
    return [Fixture('Tests/TunnelTests/Fixtures/MessageReferenceCases.swift',
                    format_swift(run([binary, '--fixtures'])))]


def wire(bench, name):
    prepare_reference()
    source = run([cargo_executable('bench', bench, '--bench', bench, '--no-run'), '--fixtures'])
    return [Fixture(f'Tests/WireTests/Fixtures/{name}.swift', format_swift(source))]


# Each Wire family's Rust benchmark prints its fixture Swift with --fixtures.
for _name, _bench, _fixture in [
        ('checksum', 'checksum', 'ChecksumReferenceCases'),
        ('icmp', 'icmp', 'ICMPReferenceCases'),
        ('ipv4', 'ipv4', 'IPv4ReferenceCases'),
        ('ipv6', 'ipv6', 'IPv6ReferenceCases'),
        ('packet-builder', 'packet_builder', 'PacketBuilderReferenceCases'),
        ('tcp-option', 'tcp_options', 'TCPOptionReferenceCases'),
        ('transport', 'transport', 'TransportReferenceCases')]:
    family(f'wire-{_name}', f'Wire {_fixture} (Rust bench {_bench})')(
        lambda bench=_bench, fixture=_fixture: wire(bench, fixture))


# Standalone Rust consumers (build-reference.py) ------------------------------

@family('dataplane', 'Inbound inspection policy (standalone dataplane reference, b44db0d)')
def dataplane():
    build_reference('dataplane')
    rows = run(['.build/dataplane-reference/reference', '--fixtures']).splitlines()
    print(f'{len(rows)} pinned Rust inspection fixtures.')
    return [Fixture('Tests/DataplaneTests/Fixtures/DataplaneInspectionFixtures.swift', format_swift(text_enum([
        '// Rust b44db0da2dc2 / etherparse 0.19.0, ts_dataplane inbound inspection policy.',
        '// Reproduce: scripts/references/fixtures.py write dataplane.',
        "// Columns: bytes(hex), length, source(hex), destination(hex), protocol, destination port; '-' rejects."],
        'DataplaneInspectionFixtures', rows)))]


@family('peer', 'PeerDb operation transcripts (standalone peer reference, b44db0d)')
def peer():
    build_reference('peer')
    rows = run(['.build/peer-reference/reference', '--fixtures']).splitlines()
    print(f'{len(rows)} peer database operations.')
    return [Fixture('Tests/DataplaneTests/Fixtures/PeerIndexFixtures.swift', format_swift(text_enum([
        '// Generated from ts_runtime::peer_tracker::peer_db at b44db0da2dc2.',
        '// Inputs/operations: Benchmarks/RustReference/standalone/peer_reference.rs.'],
        'PeerIndexFixtures', rows)))]


@family('routing', 'Router destination extraction, 2,304 vectors (standalone routing reference, b44db0d)')
def routing():
    build_reference('routing')
    rows = run(['.build/routing-reference/reference', '--destination-vectors']).splitlines()
    assert len(rows) == 256 * 9
    return [Fixture('Tests/DataplaneTests/Fixtures/RouterDestinationFixtures.swift', format_swift(text_enum([
        '// Generated from ts_packet::PacketMut::get_dst_addr at b44db0da2dc2cc4becd58d1337e81267cf426e17.',
        '// Reproduce with scripts/references/fixtures.py write routing.',
        '// Columns: first byte, packet length, destination bytes in network order (or -).'],
        'RouterDestinationFixtures', rows)), resources=False)]


@family('control-noise', 'Control Noise transport records (standalone control-noise reference)')
def control_noise():
    build_reference('control-noise', historical=False)
    source = run(['.build/control-noise-reference/reference', '--fixtures'])
    return [Fixture('Tests/NoiseTests/Fixtures/ControlNoiseRustRecords.swift', format_swift(source), resources=False)]


# Go references ---------------------------------------------------------------

@family('control-go', 'Go control-model encodings, immutable historical oracle (GoDERP historical.mod)')
def control_go():
    source = run([go_tool(), 'run', *build_jobs.go_flag(), '-mod=readonly', '-modfile=historical.mod', './control'],
                 cwd=GO_DERP, environment=HISTORICAL_GO)
    return [Fixture('Tests/ControlTests/Fixtures/ControlGoFixtures.swift', format_swift(source), resources=False)]


@family('control-go-current', 'Go control-model encodings at the current GoDERP module graph')
def control_go_current():
    source = run([go_tool(), 'run', *build_jobs.go_flag(), '-mod=readonly', './control'], cwd=GO_DERP, environment=CURRENT_GO)
    source = re.sub(r'^enum ControlGoFixtures \{', 'enum CurrentControlGoFixtures {', source, flags=re.M)
    return [Fixture('Tests/ControlTests/Fixtures/CurrentControlGoFixtures.swift', format_swift(source),
                    resources=False)]


TAILCAT_SECTIONS = {'addr': 'addressCases', 'keys': 'keyCases', 'meow': 'meowCases',
                    'psk-text': 'presharedKeyTextCases', 'identity': 'identityCases'}


@family('tailcat', 'Go Tailcat address, key, meow, PSK and identity behavior (TailcatReference)')
def tailcat():
    # The Tailcat pin (v0.8.0, b9491c1) requires tailscale.com 6a92f86aceb2, which may assert a newer
    # Tailscale Go fork revision than the pinned compiler. Upstream Tailcat builds with stock Go,
    # where that assertion is inactive, hence TS_PERMIT_TOOLCHAIN_MISMATCH; both are go1.27.4.
    from tailnet_fixture import go_build_environment
    output = ROOT / '.build/tailcat-reference'
    output.mkdir(parents=True, exist_ok=True)
    environment = go_build_environment()
    run([go_tool(), 'build', *build_jobs.go_flag(), '-mod=readonly', '-o', output / 'tailcat-reference', '.'],
        cwd=ROOT / 'Validation/Interop/TailcatReference', environment=environment)
    text = run([output / 'tailcat-reference'], environment=dict(environment, TS_PERMIT_TOOLCHAIN_MISMATCH='1'),
               stderr=subprocess.DEVNULL)
    sections, current = {}, None
    for line in text.splitlines():
        if line.startswith('# '):
            current = line[2:].split(':', 1)[0]
            sections[current] = (line[2:], [])
        else:
            sections[current][1].append(line)
    assert set(sections) == set(TAILCAT_SECTIONS), f'unexpected sections: {sorted(sections)}'
    lines = ['// Generated by scripts/references/fixtures.py write tailcat.',
             '// Go Tailcat v0.8.0 b9491c13c63925af4119aca70bd21b1691ff3d5b (tailscale.com 6a92f86aceb2,',
             '// fxamacker/cbor v2.9.3). Rows are pipe-separated; text columns are hex.']
    for key, name in TAILCAT_SECTIONS.items():
        header, rows = sections[key]
        lines += [f'// {header}', f'let {name} = """', *(f'  {row}' for row in rows), '  """']
    print(', '.join(f'{len(rows)} {key}' for key, (_, rows) in sections.items()))
    return [Fixture('Tests/TailcatTests/Fixtures/ReferenceCases.swift', '\n'.join(lines) + '\n')]


# The family modules register through this module by name, also when it runs as a script.
sys.modules.setdefault('fixtures', sys.modules[__name__])
import fixture_netstack  # noqa: E402, F401
import fixture_oracles  # noqa: E402, F401


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('list', help='list the families')
    commands.add_parser('check', help='verify the committed fixtures; never writes them').add_argument(
        'families', nargs='*', metavar='FAMILY', help='default: every family')
    commands.add_parser('write', help='regenerate the committed fixtures').add_argument(
        'families', nargs='+', metavar='FAMILY')
    args = parser.parse_args()
    if args.command == 'list':
        width = max(map(len, FAMILIES))
        for name in sorted(FAMILIES):
            print(f'{name:{width}}  {FAMILIES[name].summary}')
        return
    if unknown := [name for name in args.families if name not in FAMILIES]:
        parser.error(f'unknown family: {", ".join(unknown)} (see list)')
    check = args.command == 'check'
    os.chdir(ROOT)
    failures = []
    for name in args.families or sorted(FAMILIES):
        print(f'== {name}', flush=True)
        try:
            for fixture in FAMILIES[name].function():
                store(fixture, check)
                print(f'{fixture.path}: {"reproduces exactly" if check else "written"}', flush=True)
        except AssertionError as error:
            failures.append(name)
            print(f'{name}: {error}', file=sys.stderr, flush=True)
    if failures:
        sys.exit(f'Failed: {", ".join(failures)}')


if __name__ == '__main__':
    main()

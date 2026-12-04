#!/usr/bin/env python3
"""Verify development package copies and boundaries, shared pins and built CLI contracts.

Run after scripts/interop/build-interop.sh inside the usual bounded validation scope.
"""
import sys
import argparse
import json
from pathlib import Path
import subprocess
import tempfile


# Direct execution also needs the shared modules in scripts/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from adapter_packages import ADAPTERS, adapter_path
from validation_cache import ROOT, cache_path
import build_jobs

COPIES = ['.', 'Benchmarks', 'Validation/Interop', 'Validation/Fuzzing']
INTEROP = {
    'TunnelInterop', 'DERPInterop', 'ControlNoiseInterop',
    'ControlRegistrationInterop', 'ControlMapInterop',
    'DiscoCryptoInterop', 'NetstackDeviceInterop', 'TailcatInterop',
}


def manifest(path):
    return json.loads(subprocess.check_output(
        ['swift', 'package', '--package-path', str(path), 'dump-package'], text=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root-scratch-path', type=Path, help='Reuse an existing root debug build')
    parser.add_argument('--interop-scratch-path', type=Path, help='Reuse an existing interop debug build')
    args = parser.parse_args()
    core, benchmarks, interop, fuzz = (manifest(ROOT / path) for path in COPIES)
    assert subprocess.run([sys.executable, str(ROOT / 'scripts/checks/check-package-copies.py')]).returncode == 0
    assert not core['traits'], 'core consumers must not resolve integration traits'
    core_targets = {target['name']: target for target in core['targets']}
    # Development executables and their support live only in the copied packages.
    assert not INTEROP.intersection(core_targets) and 'WireViews' not in core_targets
    assert not {'Benchmarks', '_InteropSupport'} & core_targets.keys()
    for child, extra in [(benchmarks, {'Benchmarks'}), (interop, INTEROP | {'_InteropSupport'}), (fuzz, {'WireViews'})]:
        child_targets = {target['name']: target for target in child['targets']}
        assert child_targets.keys() == core_targets.keys() | extra, child_targets.keys() ^ (core_targets.keys() | extra)
        assert not any('fileSystem' in dependency for dependency in child['dependencies'])
        assert child['swiftLanguageVersions'] == core['swiftLanguageVersions']
        for name in extra - {'Benchmarks'}:
            settings = [setting for setting in child_targets[name]['settings'] if setting['tool'] == 'swift']
            assert settings == core_targets['Wire']['settings'], name
    assert not {'ReferenceDynamicBits', 'ReferenceDynamicBitsTests', 'UDPBenchmarkSupport'} & core_targets.keys()
    assert 'Scaffold' not in core_targets
    assert not {'BrowserHost', 'NetworkCore'} & core_targets.keys()
    assert {'ControlNative', 'DERPNative', 'DataplaneNative', 'TransportNative'} <= core_targets.keys()
    assert 'TailscaleBrowserSupport' in core_targets
    assert 'JavaScriptKit' not in str(core['dependencies'])
    assert not any(path.is_symlink() for path in (ROOT / 'Sources').rglob('*'))
    for module in ['Control', 'DERP', 'Dataplane', 'Transport']:
        dependencies = str(core_targets[module]['dependencies'])
        assert all(name not in dependencies for name in ['NIOPosix', 'NIOSSL', 'Native'])
    netstack_dependencies = str(core_targets['Netstack']['dependencies'])
    assert all(name not in netstack_dependencies for name in ['Native', 'Control', 'DERP'])
    products = {product['name']: product['targets'] for product in core['products']}
    assert products['_TailscaleBrowserSupport'] == ['TailscaleBrowserSupport']
    assert products['_TailscaleTestSupport'] == ['TailscaleTestSupport']
    assert not any('WireFuzzSupport' in targets for targets in products.values())
    for name in ADAPTERS:
        adapter = manifest(adapter_path(name))
        module = 'Tailscale' + name
        assert not adapter['traits'], module
        assert any(product['name'] == module for product in adapter['products'])
        target = next(target for target in adapter['targets'] if target['name'] == module)
        assert not any(dependency.get('product', [None, None, None, None])[-1] for dependency in target['dependencies']), module
    lifecycle = manifest(adapter_path('ServiceLifecycle'))
    assert not any('hummingbird' in str(dependency).lower() or 'async-http-client' in str(dependency) for dependency in lifecycle['dependencies'])
    benchmark_target = next(target for target in benchmarks['targets'] if target['name'] == 'Benchmarks')
    benchmark = [dependency['product'] for dependency in benchmark_target['dependencies']
                 if dependency.get('product', [None])[0] == 'Benchmark']
    assert benchmark == [['Benchmark', 'benchmark', None, None]], benchmark
    settings = benchmark_target['settings']
    assert settings[:-1] == core_targets['Wire']['settings']
    assert settings[-1]['kind']['unsafeFlags']['_0'] == [
        '-enable-cmo-everything', '-package-cmo', '-whole-module-optimization']
    assert settings[-1]['condition'] == {'config': 'release', 'platformNames': []}
    for source in (ROOT / 'Sources').rglob('*.swift'):
        assert '@_spi(Benchmarks)' not in source.read_text(), source
    for target in core_targets.values():
        for name in ['Benchmarks', "'Benchmark'", '_InteropSupport']:
            assert name not in str(target['dependencies']), target['name']
    reviewed = {}
    ordinary_pins = {pin['identity'] for pin in json.loads((ROOT / 'Package.resolved').read_text())['pins']}
    assert not {'benchmark', 'swift-argument-parser', 'swift-fuzz'} & ordinary_pins
    snapshots = [adapter_path(name) / 'Package.resolved' for name in sorted(ADAPTERS)]
    for lockfile in [*(ROOT / path / 'Package.resolved' for path in COPIES), *snapshots]:
        for pin in json.loads(lockfile.read_text())['pins']:
            selection = (pin['location'].removesuffix('.git'), pin['state'])
            if lockfile.parent.name == 'swift-tailscale-browser' and pin['identity'] == 'swift-syntax':
                # JavaScriptKit 0.63 requires <604; preserve the reviewed WASI pin.
                browser_pin = next(item for item in json.loads((adapter_path('Browser') / 'Validation/WasmBrowser/Package.resolved').read_text())['pins'] if item['identity'] == 'swift-syntax')
                assert pin['state'] == browser_pin['state']
                continue
            previous = reviewed.setdefault(pin['identity'], selection)
            assert selection == previous, f"Conflicting reviewed pin: {pin['identity']} in {lockfile}"
    text = (ROOT / 'Package.swift').read_text()
    assert 'ProcessInfo' not in text and 'environment' not in text
    assert 'isFuzzing' not in text and 'SWIFT_TAILSCALE_FUZZING' not in text
    assert 'ordo-one/benchmark' not in text and 'benchmarkReleaseSettings' not in text
    assert 'swift-fuzz' not in text and 'swift-argument-parser' not in text
    assert 'benchmarkReleaseSettings' in (ROOT / 'Benchmarks/Package.swift').read_text()
    build = (args.interop_scratch_path or cache_path('interop', 'build')).resolve()
    directory = Path(subprocess.check_output([
        'swift', 'build', '--package-path', str(ROOT / 'Validation' / 'Interop'),
        '--scratch-path', str(build), *build_jobs.swift_flag(), '--show-bin-path'], text=True).strip())
    core_build = (args.root_scratch_path or cache_path('packages', 'build')).resolve()
    core_directory = Path(subprocess.check_output([
        'swift', 'build', '--build-system', 'native', '--scratch-path', str(core_build), *build_jobs.swift_flag(), '--show-bin-path'
    ], text=True).strip())
    # A real external compiler client cannot reach package declarations; the same
    # source compiled with the root's package name is the positive control.
    settings = [
        'swiftc', '-typecheck', '-swift-version', '6', '-strict-concurrency=complete',
        '-strict-memory-safety', '-enable-experimental-feature', 'Lifetimes',
        '-package-name', 'validation_access_probe', '-I', str(core_directory / 'Modules'),
    ]
    # Keep host-only ICU maps out of Swift module lookup. Supply runtime C maps
    # explicitly; host-tool copies have the same names as their runtime modules.
    maps = [path for path in core_directory.glob('C*.build/module.modulemap')
            if not path.parent.name.endswith('-tool.build')]
    maps.extend(core_build.glob('out/Intermediates.noindex/GeneratedModuleMaps*/C*.modulemap'))
    for package in ['swift-atomics', 'swift-nio', 'swift-nio-ssl', 'swift-crypto', 'swift-system']:
        maps.extend((core_build / 'checkouts' / package).glob('Sources/*/include/module.modulemap'))
    for module_map in sorted(maps):
        settings.extend(['-Xcc', '-fmodule-map-file=' + str(module_map)])
    for feature in ['ExistentialAny', 'InternalImportsByDefault', 'MemberImportVisibility',
                    'ImmutableWeakCaptures', 'NonisolatedNonsendingByDefault',
                    'InferIsolatedConformances']:
        settings.extend(['-enable-upcoming-feature', feature])
    with tempfile.TemporaryDirectory(prefix='swift-tailscale-spi-') as temporary:
        source = Path(temporary) / 'Access.swift'
        bitset = 'func probe() -> Int { var bits = Bitset256(); bits.set(7); return bits.countOnes }\n'
        source.write_text('import Bits\n' + bitset)
        same_package = settings.copy()
        same_package[same_package.index('-package-name') + 1] = ROOT.name.replace('-', '_')
        subprocess.run([*same_package, str(source)], check=True)
        for module, type_name, expression in [
            ('Bits', 'Bitset256', 'Bitset256()'),
            ('Bits', 'Bitset', 'Bitset<4>()'),
            ('Bits', 'Array256', 'Array256<Int>()'),
            ('BART', 'IPAddress', 'IPAddress.v4([127, 0, 0, 1])'),
            ('Wire', 'IPv4HeaderView', 'try? IPv4HeaderView(bytes)'),
            ('Wire', 'PacketBuilder',
             'PacketBuilder(ip: .ipv4(.init(source: [1, 2, 3, 4], destination: [5, 6, 7, 8])), '
             'transport: .raw(protocolNumber: 200))'),
            ('Keys', 'PublicKey', 'PublicKey<Disco>(bytes: .init(repeating: 0))'),
            ('Disco', 'Header',
             'Header(senderPublicKey: .init(bytes: .init(repeating: 0)), nonce: .init(repeating: 0))'),
            ('Disco', 'Endpoint', 'Endpoint(address: .v4([127, 0, 0, 1]), port: 1234)'),
            ('PacketFilter', 'BartFilter', 'BartFilter()'),
            ('Tunnel', 'Message', 'try? Message(bytes)'),
            ('Transport', 'PeerID', 'PeerID(7)'),
        ]:
            body = f'func probe(_ bytes: Span<UInt8>) {{ _ = {expression} }}\n'
            # MemberImportVisibility requires the defining module at each call site.
            supporting_imports = {
                ('Disco', 'Header'): 'import Keys\n',
                ('Disco', 'Endpoint'): 'import BART\n',
            }.get((module, type_name), '')
            source.write_text(f'import {module}\n' + supporting_imports + body)
            subprocess.run([*same_package, str(source)], check=True)
            for attribute in ['', '@_spi(Benchmarks) ']:
                source.write_text(f'{attribute}import {module}\n' + supporting_imports + body)
                hidden = subprocess.run([*settings, str(source)], capture_output=True, text=True)
                assert hidden.returncode != 0 and f"cannot find '{type_name}'" in hidden.stderr, hidden.stderr
    for name in sorted(INTEROP):
        binary = directory / name
        help_result = subprocess.run([str(binary), '--help'], capture_output=True, text=True, timeout=10)
        assert help_result.returncode == 0 and 'USAGE:' in help_result.stdout, name
        invalid = subprocess.run([str(binary), '--not-a-valid-option'], capture_output=True, text=True, timeout=10)
        assert invalid.returncode != 0 and 'Error:' in invalid.stderr and 'Usage:' in invalid.stderr, name
    print('Verified manifest copies, package boundaries, settings, shared pins, package access isolation and all eight interop CLIs.')


if __name__ == '__main__':
    main()

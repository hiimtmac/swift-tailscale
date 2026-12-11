#!/usr/bin/env python3
"""Generate one DocC archive per library in the selected Swift package.

`consumer` documents the public surface of every published library product.
`contributor` adds the internal module targets and includes `package` symbols,
which those modules use for their cross-module surface. Both builds treat
DocC warnings as errors, so an unresolved link fails the build. Consumer
articles therefore never link into an internal module's catalog.
"""
import argparse
import json
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile

from validation_cache import ROOT, cache_path, resolution_flags
import build_jobs

# The browser module compiles only for WASI; on a host toolchain it is empty.
WASI_TARGET = 'TailscaleBrowser'
HOST_EXCLUDED_TARGETS = {WASI_TARGET}
# The WASI gate builds it through a generated consumer that requires the browser
# consumers' provider overrides, at the pins of the combined browser consumer and
# with its mirrors: SwiftNIO 2.105.3 or later (the WASI guard) and the
# swift-nio-ssl fork. Other pins come from the browser package's lockfile.
# The documented package's own combined browser consumer, within that package.
WASI_PROVIDERS = Path('Validation/WasmBrowser')
WASI_OVERRIDES = ('swift-nio', 'swift-nio-ssl')
WASI_SDK = 'swift-6.4.3-RELEASE_wasm'
# Test-only support modules are omitted from both documentation audiences.
TEST_SUPPORT_TARGETS = {'WireFuzzSupport', 'TailscaleTestSupport'}

def published_targets(manifest):
    """Regular targets of library products, excluding underscored support products."""
    return sorted({target for product in manifest['products']
                   if 'library' in product['type'] and not product['name'].startswith('_')
                   for target in product['targets']} - HOST_EXCLUDED_TARGETS)


def module_targets(manifest):
    """Regular source targets, excluding underscored support products and test support."""
    support = {target for product in manifest['products'] if product['name'].startswith('_')
               for target in product['targets']}
    return sorted({target['name'] for target in manifest['targets'] if target['type'] == 'regular'}
                  - support - HOST_EXCLUDED_TARGETS - TEST_SUPPORT_TARGETS)


def selected_targets(audience, manifest, only=()):
    targets = published_targets(manifest) if audience == 'consumer' else module_targets(manifest)
    unknown = set(only) - set(targets)
    if unknown:
        raise ValueError(f'Not documented in the {audience} archive: {", ".join(sorted(unknown))}')
    return [target for target in targets if not only or target in only]


def command(audience, manifest, output, extra=(), only=(), package=ROOT, dependencies=()):
    targets = selected_targets(audience, manifest, only)
    access = [] if audience == 'consumer' else ['--symbol-graph-minimum-access-level', 'package']
    # The standalone extractor loses declarations referring to another module's
    # package types. Emit contributor graphs in the compiler's package context.
    emission = [] if audience == 'consumer' else [
        '-Xswiftc', '-emit-symbol-graph',
        '-Xswiftc', '-emit-symbol-graph-dir',
        '-Xswiftc', str(cache_path('packages', 'docs') / 'compiler-symbols'),
        '-Xswiftc', '-symbol-graph-minimum-access-level', '-Xswiftc', 'package',
    ]
    return ['swift', 'package', *build_jobs.swift_flag(), '--scratch-path', str(cache_path('packages', 'docs')),
            '--package-path', str(package), '--build-system', 'native',
            '--disable-build-manifest-caching', *resolution_flags(package),
            '--disable-sandbox', *emission, 'generate-documentation',
            *(argument for target in targets for argument in ('--target', target)),
            *access,
            '--warnings-as-errors', '--enable-experimental-external-link-support',
            *(argument for dependency in dependencies for argument in ('--dependency', str(dependency))),
            '--output-path', str(output), *extra]


def invoke_docc(arguments):
    """Supply package-aware graphs through the plugin's supported DOCC_EXEC hook."""
    executable = os.environ['TAILSCALE_DOCC_EXECUTABLE']
    if not arguments or arguments[0] != 'convert':
        return subprocess.run([executable, *arguments]).returncode
    target = arguments[arguments.index('--fallback-display-name') + 1]
    graph_option = arguments.index('--additional-symbol-graph-dir') + 1
    emitted = Path(os.environ['TAILSCALE_DOCC_SYMBOL_GRAPHS'])
    primary = emitted / f'{target}.symbols.json'
    if not primary.is_file():
        sys.exit(f'No compiler-emitted symbol graph for {target}: {primary}')
    with tempfile.TemporaryDirectory(prefix='tailscale-docc-symbols-') as directory:
        graphs = Path(directory) / 'graphs'
        shutil.copytree(arguments[graph_option], graphs)
        for existing in graphs.rglob('*.symbols.json'):
            if existing.name == primary.name or existing.name.startswith(target + '@'):
                existing.unlink()
        for graph in emitted.glob('*.symbols.json'):
            if graph.name == primary.name or graph.name.startswith(target + '@'):
                shutil.copy2(graph, graphs / graph.name)
        arguments[graph_option] = str(graphs)
        return subprocess.run([executable, *arguments]).returncode


def documentation_environment(audience):
    environment = os.environ.copy()
    if audience == 'contributor':
        scratch = cache_path('packages', 'docs')
        graphs = scratch / 'compiler-symbols'
        graphs.mkdir(parents=True, exist_ok=True)
        shim = scratch / 'invoke-docc'
        shim.write_text('#!/bin/sh\nexec ' + shlex.join([
            sys.executable, str(Path(__file__).resolve()), '--invoke-docc',
        ]) + ' "$@"\n')
        shim.chmod(0o755)
        executable = environment.get('DOCC_EXEC') or docc_executable()
        environment['TAILSCALE_DOCC_EXECUTABLE'] = executable
        environment['TAILSCALE_DOCC_SYMBOL_GRAPHS'] = str(graphs)
        environment['DOCC_EXEC'] = str(shim)
    return environment


def docc_executable():
    # Resolve the selected toolchain before entering the SwiftPM plugin;
    # calling a Swiftly proxy from inside its child rejects recursion.
    info = subprocess.run(['swiftc', '-print-target-info'], check=True,
                          capture_output=True, text=True)
    resources = Path(json.loads(info.stdout)['paths']['runtimeResourcePath'])
    return str(resources.parent.parent / 'bin/docc')


def wasi_consumer(directory, package, providers=None):
    """Write a consumer of `package` that requires the browser provider overrides at their reviewed pins."""
    providers = package / WASI_PROVIDERS if providers is None else providers
    forks = {pin['identity']: pin for pin in json.loads((providers / 'Package.resolved').read_text())['pins']
             if pin['identity'] in WASI_OVERRIDES}
    if set(forks) != set(WASI_OVERRIDES):
        raise ValueError(f'{providers} does not pin {", ".join(WASI_OVERRIDES)}')
    # The package's reviewed pins: its lockfile, which the monorepo seeds for an
    # adapter; a package without one resolves it first.
    lockfile = package / 'Package.resolved'
    if not lockfile.is_file():
        subprocess.run(['swift', 'package', '--package-path', str(package), 'resolve'], check=True)
    resolved = json.loads(lockfile.read_text())
    resolved.pop('originHash', None)
    resolved['pins'] = [forks.get(pin['identity'], pin) for pin in resolved['pins']]
    product = json.loads(subprocess.run(['swift', 'package', '--package-path', str(package), 'dump-package'],
                                        check=True, capture_output=True, text=True).stdout)['name']
    # A released provider is required at its exact version, a fork at its revision.
    dependencies = ''.join(
        f'\t\t.package(url: "{fork["location"]}", exact: "{fork["state"]["version"]}"),\n'
        if 'version' in fork['state'] else
        f'\t\t.package(url: "{fork["location"]}", revision: "{fork["state"]["revision"]}"),\n'
        for fork in forks.values())
    shutil.rmtree(directory, ignore_errors=True)
    (directory / 'Sources/Consumer').mkdir(parents=True)
    (directory / '.swiftpm/configuration').mkdir(parents=True)
    shutil.copy2(providers / '.swiftpm/configuration/mirrors.json', directory / '.swiftpm/configuration')
    (directory / 'Package.resolved').write_text(json.dumps(resolved, indent=2) + '\n')
    (directory / 'Sources/Consumer/Consumer.swift').write_text('')
    (directory / 'Package.swift').write_text(f"""// swift-tools-version: 6.4
import PackageDescription
let package = Package(
\tname: "WASIDocumentation",
\tdependencies: [
\t\t.package(path: "{package}"),
{dependencies}\t],
\ttargets: [
\t\t.target(name: "Consumer", dependencies: [.product(name: "{WASI_TARGET}", package: "{product}")])
\t]
)
""")


def wasi_commands(audience, consumer, scratch, graphs, catalog, output, docc, sdks):
    """Compiler-emitted graphs, because the Wasm toolset's flags break swift-symbolgraph-extract."""
    access = [] if audience == 'consumer' else ['-Xswiftc', '-symbol-graph-minimum-access-level', '-Xswiftc', 'package']
    build = ['swift', 'build', *build_jobs.swift_flag(), '--package-path', str(consumer), '--scratch-path', str(scratch),
             '--build-system', 'native', '--swift-sdks-path', str(sdks), '--swift-sdk', WASI_SDK,
             # Seeded pins are preferences: an adapter's lockfile lacks its sibling and
             # own pins outside local mode. The manifest requires the overrides exactly.
             '--disable-experimental-prebuilts', '--target', WASI_TARGET,
             '-Xswiftc', '-emit-symbol-graph', '-Xswiftc', '-emit-symbol-graph-dir', '-Xswiftc', str(graphs),
             *access]
    convert = [docc, 'convert', str(catalog), '--additional-symbol-graph-dir', str(graphs / WASI_TARGET),
               '--fallback-display-name', WASI_TARGET, '--fallback-bundle-identifier', WASI_TARGET,
               '--output-path', str(output), '--warnings-as-errors']
    return build, convert


def invalidate_target(build_directory, target):
    """Remove one module's compiled outputs, so an incremental build recompiles it.

    Its symbol graph is emitted only when the compiler runs for it; a no-op build
    would otherwise leave the freshly cleared graph directory without it.
    """
    for triple in Path(build_directory).glob('*/*'):
        shutil.rmtree(triple / f'{target}.build', ignore_errors=True)
        for module in (triple / 'Modules').glob(f'{target}.*'):
            if module.is_dir():
                shutil.rmtree(module, ignore_errors=True)
            else:
                module.unlink(missing_ok=True)


def wasi_documentation(audience, package, output):
    scratch = cache_path('packages', 'docs-wasi')
    consumer, graphs = scratch / 'consumer', scratch / 'symbols'
    wasi_consumer(consumer, package)
    shutil.rmtree(graphs, ignore_errors=True)
    graphs.mkdir(parents=True)
    sdks = Path(os.environ.get('SWIFT_WASM_SDKS_PATH', ROOT / '.build/embedded-sdk'))
    archive = output / f'{WASI_TARGET}.doccarchive'
    shutil.rmtree(archive, ignore_errors=True)
    build, convert = wasi_commands(audience, consumer, scratch / 'build', graphs,
                                   package / f'Sources/{WASI_TARGET}/{WASI_TARGET}.docc', archive,
                                   docc_executable(), sdks)
    invalidate_target(scratch / 'build', WASI_TARGET)
    status = subprocess.run(build, cwd=ROOT).returncode
    if status:
        return status
    # Every module emits into the same directory; convert only the browser graphs.
    selected = graphs / WASI_TARGET
    selected.mkdir()
    for graph in graphs.glob('*.symbols.json'):
        if graph.name == f'{WASI_TARGET}.symbols.json' or graph.name.startswith(WASI_TARGET + '@'):
            shutil.copy2(graph, selected / graph.name)
    status = subprocess.run(convert, cwd=ROOT).returncode
    if not status and not (archive / 'data/documentation').is_dir():
        sys.exit(f'No documentation archive was written to {archive}')
    return status


def stop(signum, _frame):
    # Stop serial generation cleanly when the host terminates the run.
    raise SystemExit(128 + signum)


def ordered_targets(manifest, selected):
    """Document local dependencies before their consumers."""
    pending = set(selected)
    dependencies = {target['name']: {
        value[0] for dependency in target.get('dependencies', [])
        for kind, value in dependency.items() if kind in ('target', 'byName')
    } for target in manifest['targets']}
    result = []
    while pending:
        ready = sorted(name for name in pending if not dependencies[name] & pending)
        if not ready:
            raise ValueError(f'Cyclic documentation dependencies: {sorted(pending)}')
        result.extend(ready)
        pending.difference_update(ready)
    return result


def documentation_owners(packages, include_dependencies=True):
    """Read selected packages and their local package dependencies in order."""
    owners, visited = [], set()
    def visit(package):
        package = package.resolve()
        if package in visited:
            return
        visited.add(package)
        dump = subprocess.run(['swift', 'package', '--package-path', str(package), 'dump-package'],
                              check=True, capture_output=True, text=True)
        manifest = json.loads(dump.stdout)
        if include_dependencies:
            for dependency in manifest['dependencies']:
                for local in dependency.get('fileSystem', []):
                    visit(Path(local['path']))
        owners.append((package, manifest))
    for package in packages:
        visit(package)
    return owners


def main():
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGHUP, stop)
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('audience', choices=['consumer', 'contributor'])
    parser.add_argument('--package-path', default=str(ROOT), help='Owning package (default: core)')
    parser.add_argument('--output', help="Selected package's archive directory (default: <package>/.build/docs/<audience>)")
    parser.add_argument('--dependency', action='append', default=[], help='An existing module archive for external links')
    parser.add_argument('--no-dependency-build', action='store_true', help='Use supplied archives instead of building local dependencies')
    parser.add_argument('--target', action='append', default=[], dest='targets', help='Document only this owned module (repeatable)')
    parser.add_argument('--print-targets', action='store_true', help='List selected owned targets and exit')
    parser.add_argument('--wasi', action='store_true', help=f'Document {WASI_TARGET} for WASI with the reviewed provider forks')
    args, extra = parser.parse_known_args()
    requested = Path(args.package_path).resolve()
    if args.wasi:
        output = Path(args.output).resolve() if args.output else requested / '.build/docs' / args.audience
        output.mkdir(parents=True, exist_ok=True)
        return wasi_documentation(args.audience, requested, output)
    packages = [requested]
    owners = documentation_owners(packages, not args.no_dependency_build)
    selected_packages = {package.resolve() for package in packages}
    if args.print_targets:
        for package, manifest in owners:
            if package in selected_packages:
                print('\n'.join(selected_targets(args.audience, manifest, args.targets)))
        return 0
    archives = [Path(path).resolve() for path in args.dependency]
    environment = documentation_environment(args.audience)
    for package, manifest in owners:
        only = args.targets if package in selected_packages else []
        targets = ordered_targets(manifest, selected_targets(args.audience, manifest, only))
        if not targets:
            sys.exit(f'No host-documentable modules in {package}; document TailscaleBrowser with --wasi')
        output = (Path(args.output).resolve() if args.output and package == requested
                  else package / '.build/docs' / args.audience)
        output.mkdir(parents=True, exist_ok=True)
        for target in targets:
            archive = output / f'{target}.doccarchive'
            shutil.rmtree(archive, ignore_errors=True)
            status = subprocess.run(command(args.audience, manifest, archive, extra, [target],
                                            package=package, dependencies=archives), cwd=ROOT,
                                    env=environment).returncode
            if status:
                return status
            if not (archive / 'data/documentation').is_dir():
                sys.exit(f'No documentation archive was written to {archive}')
            archives.append(archive)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(invoke_docc(sys.argv[2:]) if sys.argv[1:2] == ['--invoke-docc'] else main())
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))

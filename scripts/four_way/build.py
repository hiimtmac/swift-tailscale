#!/usr/bin/env python3
"""Serial optimized public-API drivers; invoked inside the bounded parent runner."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
from go_toolchain import go_tool
import build_jobs
import gvisor_reference

BASE = ROOT / 'Benchmarks/FourWay'
OUT = ROOT / '.build/four-way'
PROFILE = 'upstream'
PINS = json.loads((BASE / 'references.json').read_text())


def source_hashes(candidate):
    common=[BASE/'references.json', Path(__file__), ROOT/'scripts/go_toolchain.py',
            ROOT/'scripts/gvisor_reference.py', gvisor_reference.PIN,
            ROOT/gvisor_reference.identity()['patch'],
            ROOT/'Validation/Interop/GoDERP/toolchain.json', ROOT/'Validation/Interop/GoDERP/go.mod', ROOT/'Validation/Interop/GoDERP/go.sum']
    if candidate=='go':files=[*(BASE/'Go').glob('*')]
    elif candidate=='rust':files=[BASE/'Rust/main.rs',ROOT/'tailscale-rs/Cargo.lock']
    elif candidate=='swift-tailscale':
        # Only declared targets are compiled; directories not yet in the manifest
        # (for example, work in progress) must not invalidate a measured build.
        manifest=(ROOT/'Package.swift').read_text()
        targets=[d for d in sorted((ROOT/'Sources').iterdir()) if d.is_dir() and f'name: "{d.name}"' in manifest]
        files=[*(BASE/'Swift/Sources').rglob('*.swift'),BASE/'Swift/Package.swift',BASE/'Swift/Package.resolved',
               *(p for d in targets for p in d.rglob('*.swift')),ROOT/'Package.swift',ROOT/'Package.resolved',
               *(BASE/'Support/Sources').rglob('*.swift'),BASE/'Support/Package.swift']
    else:
        files=[*(BASE/'Kit/Sources').rglob('*.swift'),BASE/'Kit/Package.swift',BASE/'Kit/Package.resolved',BASE/'Kit/go.mod',BASE/'Kit/go.sum',
               *(BASE/'Support/Sources').rglob('*.swift'),BASE/'Support/Package.swift']
    return {str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in [*common,*files] if p.is_file()}


def run(args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def configure(profile):
    global PROFILE, OUT
    if profile not in ('upstream', 'recovery'):
        raise ValueError('Unknown reference profile')
    PROFILE = profile
    OUT = ROOT / ('.build/four-way' if profile == 'upstream' else '.build/four-way-recovery')
    return OUT


def reference_modfile(go, module):
    return gvisor_reference.modfile(go, module) if PROFILE == 'recovery' else None


def kit_modfile():
    """Keep the reviewed binding source clean and its native graph aligned."""
    native = (BASE / 'Go/go.mod').read_text()
    if not native.startswith('module swift-tailscale.dev/fourway\n'):
        raise RuntimeError('review the native Go module identity')
    expected = native.replace('module swift-tailscale.dev/fourway\n', 'module github.com/tailscale/libtailscale\n', 1)
    overlay = BASE / 'Kit/go.mod'
    if overlay.read_text() != expected or (BASE / 'Kit/go.sum').read_bytes() != (BASE / 'Go/go.sum').read_bytes():
        raise RuntimeError('native Go and Kit module graphs/checksums differ; review and align before building')
    return overlay


def reference_provenance(go, env):
    pin = json.loads((ROOT / 'Validation/Interop/GoDERP/toolchain.json').read_text())
    if PINS['go_toolchain'] != pin['revision'] or PINS['go_module'] != 'tailscale.com ' + pin['tailscale_version']:
        raise RuntimeError('benchmark and interop Go selections differ')
    version = subprocess.check_output([go, 'version'], env=env, text=True).strip()
    if version.split()[2] != pin['go_version']:
        raise RuntimeError('selected Go compiler version differs from the reviewed pin')
    override = reference_modfile(go, BASE / 'Go')
    graph = subprocess.check_output([go, 'list', '-mod=readonly', *(['-modfile=' + str(override)] if override else []), '-m', '-f',
        '{{if not .Main}}{{.Path}} {{.Version}}{{with .Replace}} => {{.Path}} {{.Version}}{{end}}{{end}}',
        'all'], cwd=BASE / 'Go', env=env, text=True).splitlines()
    graph = sorted(line for line in graph if line)
    if PINS['go_module'] not in graph:
        raise RuntimeError('native Go graph does not select the reviewed Tailscale version')
    return {'profile': PROFILE, 'gvisor_recovery': gvisor_reference.provenance(go) if PROFILE == 'recovery' else None,
            'compiler_version': version, 'compiler_sha256': hashlib.sha256(Path(go).read_bytes()).hexdigest(),
            'compiler_pin': pin, 'native_module_graph': graph,
            'binding_swift_revision': PINS['libtailscale'],
            'binding_native_revision': PINS['libtailscale_upstream'],
            'kit_modfile': str(kit_modfile().relative_to(ROOT)),
            'kit_modfile_sha256': hashlib.sha256(kit_modfile().read_bytes()).hexdigest(),
            'kit_sum_sha256': hashlib.sha256((BASE / 'Kit/go.sum').read_bytes()).hexdigest()}


def build(selected):
    OUT.mkdir(exist_ok=True)
    requested=list(dict.fromkeys(['go',*(c for c in selected if c!='swift-tailscale-profiled')]))
    before={candidate:source_hashes(candidate) for candidate in requested}
    env = dict(os.environ, GOMAXPROCS='2', GOTOOLCHAIN='local',
               **build_jobs.cargo_environment(), GOWORK='off')
    go = go_tool()
    env['PATH'] = str(Path(go).parent) + os.pathsep + env['PATH']
    reference = reference_provenance(go, env)
    for name, cwd, target in [('go', BASE / 'Go', '.'), ('derper', ROOT / 'Validation/Interop/GoDERP', 'tailscale.com/cmd/derper')]:
        override = reference_modfile(go, cwd) if name == 'go' else None
        with (OUT / f'{name}-build.log').open('w') as log:
            run([go, 'build', '-mod=readonly', *(['-modfile=' + str(override)] if override else []), *build_jobs.go_flag(), '-o', str(OUT / name), target], cwd=cwd, env=env, stdout=log, stderr=log)
    if 'swift-tailscale' in selected:
        swift_build('Swift', 'FourWaySwift', 'swift-tailscale', env)
    if 'swift-tailscale-profiled' in selected:
        # Recorder-mode diagnostics only; never a headline binary.
        swift_build('Swift', 'FourWaySwift', 'swift-tailscale-profiled', env, traits=['ProfileRecorder'])
    if 'kit' in selected:
        binding = ROOT / '.build/four-way-libtailscale'
        pinned_checkout(binding, 'https://github.com/hiimtmac/libtailscale.git', PINS['libtailscale'], 'binding')
        # The fork owns Swift packaging; the native archive comes from the
        # independently reviewed official fix. Never patch either checkout.
        native_binding = ROOT / '.build/four-way-libtailscale-native'
        pinned_checkout(native_binding, 'https://github.com/tailscale/libtailscale.git', PINS['libtailscale_upstream'],
                        'native binding')
        if (binding / 'tailscale.h').read_bytes() != (native_binding / 'tailscale.h').read_bytes():
            raise RuntimeError('review Swift/native binding ABI before building: C headers differ')
        # Build just the native archive; retain upstream SE-0482 bundle layout.
        arch = {'aarch64':'arm64', 'x86_64':'amd64', 'arm64':'arm64'}[platform.machine()]
        system = platform.system().lower()
        triple = ('arm64' if arch == 'arm64' else 'x86_64') + '-apple-macosx' if system == 'darwin' else ('aarch64' if arch == 'arm64' else 'x86_64') + '-unknown-linux-gnu'
        bundle = binding / 'swift/build/TailscaleKit.artifactbundle'
        variant = bundle / ('libtailscale-' + triple)
        (variant / 'include').mkdir(parents=True, exist_ok=True)
        overlay = kit_modfile()
        if PROFILE == 'recovery':
            overlay = gvisor_reference.modfile(go, overlay.parent)
        with (OUT / 'kit-archive-build.log').open('w') as log:
            run([go, 'build', '-mod=readonly', '-modfile=' + str(overlay), *build_jobs.go_flag(), '-buildvcs=false', '-buildmode=c-archive', '-o', str(variant / 'libtailscale.a'), '.'], cwd=native_binding, env=dict(env, CGO_ENABLED='1'), stdout=log, stderr=log)
        shutil.copyfile(native_binding / 'tailscale.h', variant / 'include/tailscale.h')
        (variant / 'include/module.modulemap').write_text('module CTailscale [system] { header "tailscale.h" export * }\n')
        (bundle / 'info.json').write_text(json.dumps({'schemaVersion':'1.0', 'artifacts':{'libtailscale':{'type':'staticLibrary','version':'1.0.0','variants':[{'path':variant.name+'/libtailscale.a','supportedTriples':[triple],'staticLibraryMetadata':{'headerPaths':[variant.name+'/include'],'moduleMapPath':variant.name+'/include/module.modulemap'}}]}}}))
        swift_build('Kit', 'FourWayKit', 'kit', env)
    if 'rust' in selected:
        rust_build(env)
    artifacts = [OUT / name for name in ['go', 'derper', 'swift-tailscale', 'swift-tailscale-profiled', 'rust', 'kit'] if (OUT / name).is_file()]
    (OUT / 'binaries.json').write_text(json.dumps({p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in artifacts}, indent=2)+'\n')
    if any(source_hashes(c)!=before[c] for c in requested):
        raise RuntimeError('driver sources changed during build; rebuild before measuring')
    record=OUT/'built-sources.json'
    provenance=json.loads(record.read_text()) if record.exists() else {}
    provenance.update(before)
    record.write_text(json.dumps(provenance,indent=2)+'\n')
    (OUT / 'go-reference.json').write_text(json.dumps(reference, indent=2)+'\n')


def pinned_checkout(path, url, revision, label):
    """Clone `url` at `revision`, or move a clean cached checkout to a changed pin; never patch it."""
    if not path.exists():
        run(['git', 'clone', '--no-checkout', url, str(path)])
        run(['git', '-C', str(path), 'checkout', '--detach', revision])
    if subprocess.check_output(['git', '-C', str(path), 'status', '--porcelain'], text=True).strip():
        raise RuntimeError(f'{label} checkout modified')
    if subprocess.check_output(['git', '-C', str(path), 'rev-parse', 'HEAD'], text=True).strip() != revision:
        run(['git', '-C', str(path), 'fetch', 'origin', revision])
        run(['git', '-C', str(path), 'checkout', '--detach', revision])
    if subprocess.check_output(['git', '-C', str(path), 'rev-parse', 'HEAD'], text=True).strip() != revision:
        raise RuntimeError(f'{label} revision mismatch')


def swift_build(directory, product, output, env, traits=()):
    # `directory` is relative to Benchmarks/FourWay, or an absolute sibling package path.
    # A trait build uses its own scratch so it never replaces the measured binary's products.
    scratch = ['--scratch-path', str(OUT / f'{output}-scratch')] if traits else []
    selection = ['--traits', ','.join(traits)] if traits else []
    # Resolve from the reviewed lockfile without rewriting it: trait-disabled
    # dependencies keep their pins for the trait build.
    command = ['swift', 'build', '--package-path', str(BASE / directory), *scratch, *selection, '--force-resolved-versions', '-c', 'release', *build_jobs.swift_flag(), '--product', product]
    with (OUT / f'{output}-build.log').open('w') as log:
        run(command, env=env, stdout=log, stderr=log)
    path = subprocess.check_output(['swift','build','--package-path',str(BASE/directory),*scratch,*selection,'-c','release','--show-bin-path'], text=True).strip()
    shutil.copyfile(Path(path) / product, OUT / output)
    (OUT / output).chmod(0o755)


def rust_build(env):
    checkout = ROOT / '.build/four-way-rust'
    if not checkout.exists():
        run(['git','clone','--no-checkout','--no-hardlinks',str(ROOT/'tailscale-rs'),str(checkout)])
        run(['git','-C',str(checkout),'checkout','--detach',PINS['rust']])
    if subprocess.check_output(['git','-C',str(checkout),'rev-parse','HEAD'],text=True).strip()!=PINS['rust']:
        raise RuntimeError('Rust revision mismatch')
    relative = 'crates/utils/ts_tls_util/src/lib.rs'
    source = subprocess.check_output(['git','-C',str(checkout),'show','HEAD:'+relative],text=True)
    original = '''    Arc::new(RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.into(),
    })'''
    replacement = '''    let mut store = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.into() };
    if let Ok(path) = std::env::var("SWIFT_TAILSCALE_BENCHMARK_CA_DER") {
        store.add(tokio_rustls::rustls::pki_types::CertificateDer::from(
            std::fs::read(path).expect("benchmark CA file"))).expect("benchmark CA");
    }
    Arc::new(store)'''
    if source.count(original)!=1:
        raise RuntimeError('Rust fixture trust patch no longer matches')
    patched = source.replace(original,replacement)
    current = (checkout/relative).read_text()
    if current not in (source,patched):
        raise RuntimeError('unreviewed Rust trust edits')
    if current != patched:(checkout/relative).write_text(patched)
    diff = subprocess.check_output(['git','-C',str(checkout),'diff'],text=True)
    (OUT/'rust-fixture-trust.patch').write_text(diff)
    with (OUT/'rust-build.jsonl').open('w') as log, (OUT/'rust-build.log').open('w') as errors:
        # tailscale-rs's own [profile.release] optimizes for size (opt-level = "s").
        # A profile applies only to the workspace being built, so an application
        # depending on the crate compiles it at its own release default, opt-level 3;
        # measure the library as an application would build it.
        cargo_env=dict(env,CARGO_PROFILE_RELEASE_OPT_LEVEL='3')
        run(['cargo','build','--locked','--release',*build_jobs.cargo_flag(),'-p','tailscale','--message-format=json'],cwd=checkout,env=cargo_env,stdout=log,stderr=errors)
    artifacts={}
    for line in (OUT/'rust-build.jsonl').read_text().splitlines():
        item=json.loads(line)
        if item.get('reason')=='compiler-artifact':
            for filename in item['filenames']:
                if filename.endswith('.rlib'): artifacts[item['target']['name']]=filename
    command=['rustc','--edition=2024','-C','opt-level=3','-C','lto=true','-F','unsafe-code','-L',f'dependency={checkout}/target/release/deps',str(BASE/'Rust/main.rs'),'-o',str(OUT/'rust')]
    for crate in ('tailscale','tokio','serde_json'):command+=['--extern',f'{crate}={artifacts[crate]}']
    with (OUT/'rust-driver-build.log').open('w') as log:
        run(command,cwd=checkout,env=env,stdout=log,stderr=log)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference-profile', choices=['upstream', 'recovery'], default='upstream')
    parser.add_argument('candidates', nargs='*', choices=['swift-tailscale', 'swift-tailscale-profiled', 'go', 'rust', 'kit'])
    args = parser.parse_args()
    configure(args.reference_profile)
    build(args.candidates or ['swift-tailscale','go','rust','kit'])

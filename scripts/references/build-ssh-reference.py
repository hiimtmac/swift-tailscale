#!/usr/bin/env python3
"""Build the pinned SSH reference in isolation; run in the bounded serial scope."""
import sys
import hashlib
import json
import os
from pathlib import Path
import subprocess


# Direct execution also needs the shared modules in scripts/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import build_jobs  # noqa: E402

from rust_reference import prepare_reference, git
from validation_cache import ROOT


FEATURES = 'ssh,russh/cipher-aes-gcm'


def main():
    reference = prepare_reference()
    revision = git(reference, 'rev-parse', 'HEAD')
    checkout = ROOT / '.build/ssh-rust-reference'
    output = ROOT / '.build/ssh/reference'
    output.mkdir(parents=True, exist_ok=True)
    if not checkout.exists():
        subprocess.run(['git', 'clone', '--no-hardlinks', str(reference), str(checkout)], check=True)
    if git(checkout, 'rev-parse', 'HEAD') != revision:
        raise RuntimeError('SSH reference revision mismatch')
    relative = 'crates/utils/ts_tls_util/src/lib.rs'
    original = subprocess.check_output(['git', '-C', str(checkout), 'show', 'HEAD:' + relative], text=True)
    needle = '''    Arc::new(RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.into(),
    })'''
    replacement = '''    let mut store = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.into() };
    if let Ok(path) = std::env::var("SWIFT_TAILSCALE_BENCHMARK_CA_DER") {
        store.add(tokio_rustls::rustls::pki_types::CertificateDer::from(
            std::fs::read(path).expect("benchmark CA file"))).expect("benchmark CA");
    }
    Arc::new(store)'''
    assert original.count(needle) == 1
    patched = original.replace(needle, replacement)
    assert (checkout / relative).read_text() in (original, patched)
    assert git(checkout, 'diff', '--name-only') in ('', relative)
    if (checkout / relative).read_text() != patched:
        (checkout / relative).write_text(patched)
    (output / 'fixture-trust.patch').write_text(git(checkout, 'diff') + '\n')
    # Cargo hashes features into artifacts; reuse the existing serial reference
    # cache while retaining this checkout's exact manifest and lockfile.
    target = ROOT / '.build/four-way-rust/target'
    env = dict(os.environ, **build_jobs.cargo_environment(), CARGO_TARGET_DIR=str(target))
    with (output / 'build.jsonl').open('w') as log:
        # russh 0.66 (tailscale-rs from 850e4b7) compiles AES-GCM only with its `cipher-aes-gcm`
        # feature, which the reference's `default-features = false` drops; the fixture pins
        # aes256-gcm@openssh.com, the cipher NIOSSH and the Swift server share. Build configuration
        # only: no reference source changes.
        subprocess.run(['cargo', 'build', '--locked', '--release', *build_jobs.cargo_flag(), '-p', 'tailscale',
                        '--features', FEATURES, '--message-format=json'], cwd=checkout, env=env, stdout=log, check=True)
    artifacts = {}
    for line in (output / 'build.jsonl').read_text().splitlines():
        item = json.loads(line)
        if item.get('reason') == 'compiler-artifact':
            for filename in item['filenames']:
                if filename.endswith('.rlib'): artifacts[item['target']['name']] = filename
    source = ROOT / 'Validation/Interop/SSHReference/main.rs'
    command = ['rustc', '--edition=2024', '-C', 'opt-level=3', '-C', 'lto=true', '-F', 'unsafe-code', '-L', f'dependency={target}/release/deps',
               str(source), '-o', str(output / 'ssh-reference')]
    for name in ['tailscale', 'tokio', 'serde_json']:
        command += ['--extern', f'{name}={artifacts[name]}']
    subprocess.run(command, cwd=checkout, env=env, check=True)
    (output / 'provenance.json').write_text(json.dumps({
        'revision': revision, 'features': FEATURES, 'rustc': subprocess.check_output(['rustc', '--version'], cwd=checkout, text=True).strip(),
        'sha256': {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                   for p in [source, Path(__file__), checkout / 'Cargo.lock', output / 'fixture-trust.patch', output / 'ssh-reference']},
    }, indent=2) + '\n')


if __name__ == '__main__':
    main()

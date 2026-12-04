#!/usr/bin/env python3
"""Materialize the exact reviewed recovery reference without editing Go's cache.

The upstream module plus a content-pinned patch is a project reference, never a
stock-upstream performance result. Every source file is checked against the
module zip; only the two reviewed sender files may differ.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent.parent
PIN = ROOT / 'Validation/Interop/GoConnectivity/gvisor-reference.json'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def identity():
    pin = json.loads(PIN.read_text())
    if digest(ROOT / pin['patch']) != pin['patch_sha256']:
        raise RuntimeError('Unreviewed gVisor recovery patch')
    return pin


def verify_tree(source, expected):
    files = {str(p.relative_to(source)): p for p in source.rglob('*') if p.is_file()}
    if files.keys() != expected.keys():
        raise RuntimeError('Recovery reference source inventory changed')
    for name, sha in expected.items():
        if files[name].is_symlink() or digest(files[name]) != sha:
            raise RuntimeError(f'Unreviewed recovery reference source: {name}')


def prepare(go):
    pin = identity()
    env = dict(os.environ, GOTOOLCHAIN='local', GOWORK='off', GOMAXPROCS='1')
    module = json.loads(subprocess.check_output(
        [go, 'mod', 'download', '-json', pin['module'] + '@' + pin['version']],
        cwd=ROOT / 'Validation/Interop/GoConnectivity', env=env, text=True))
    if module.get('Sum') != pin['sum'] or module.get('Version') != pin['version']:
        raise RuntimeError('Recovery reference module identity differs from review')
    prefix = pin['module'] + '@' + pin['version'] + '/'
    expected = {}
    with zipfile.ZipFile(module['Zip']) as archive:
        for item in archive.infolist():
            if item.is_dir():
                continue
            if not item.filename.startswith(prefix):
                raise RuntimeError('Unexpected module archive path')
            name = item.filename[len(prefix):]
            if Path(name).is_absolute() or '..' in Path(name).parts:
                raise RuntimeError('Invalid module archive path')
            expected[name] = hashlib.sha256(archive.read(item)).hexdigest()
    for name, hashes in pin['files'].items():
        if expected.get(name) != hashes['original']:
            raise RuntimeError('Upstream sender source differs from review')
    patched = dict(expected)
    patched.update({name: hashes['candidate'] for name, hashes in pin['files'].items()})
    cache = ROOT / '.build/gvisor-reference' / hashlib.sha256(PIN.read_bytes()).hexdigest()[:20]
    source = cache / 'source'
    cache.mkdir(parents=True, exist_ok=True)
    if not source.exists():
        with tempfile.TemporaryDirectory(dir=cache) as temporary:
            stage = Path(temporary) / 'source'
            # Zip contents, not a mutable module-cache checkout, are the input.
            with zipfile.ZipFile(module['Zip']) as archive:
                for name in expected:
                    path = stage / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(archive.read(prefix + name))
            subprocess.run(['patch', '--batch', '--fuzz=0', '-p1', '-i', str(ROOT / pin['patch'])],
                           cwd=stage / 'pkg/tcpip/transport/tcp', check=True, stdout=subprocess.DEVNULL)
            verify_tree(stage, patched)
            stage.rename(source)
    verify_tree(source, patched)
    (cache / 'source-manifest.json').write_text(json.dumps(patched, sort_keys=True, indent=2) + '\n')
    return source


def modfile(go, module):
    """Return an explicit override for one project-owned Go module."""
    module = module.resolve()
    source = prepare(go)
    original = module / 'go.mod'
    text = original.read_text()
    if 'replace gvisor.dev/gvisor' in text:
        raise RuntimeError('Review the existing gVisor replacement before applying recovery')
    target = source.parent / 'modules' / module.relative_to(ROOT)
    target.mkdir(parents=True, exist_ok=True)
    result = target / 'go.mod'
    result.write_text(text.rstrip() + '\n\nreplace gvisor.dev/gvisor => ' + json.dumps(str(source)) + '\n')
    shutil.copyfile(module / 'go.sum', target / 'go.sum')
    return result


def provenance(go):
    source = prepare(go)
    return {'profile': 'recovery', 'pin': identity(), 'source': str(source.relative_to(ROOT)),
            'source_manifest_sha256': digest(source.parent / 'source-manifest.json'),
            'headline_performance_eligible': False}

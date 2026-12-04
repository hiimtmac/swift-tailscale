#!/usr/bin/env python3
"""Select the pinned local Go validation compiler; --install downloads it explicitly."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tarfile
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
PIN = ROOT / 'Validation/Interop/GoDERP/toolchain.json'


def go_tool():
    if override := os.environ.get('SWIFT_TAILSCALE_GO'):
        return override
    pin = json.loads(PIN.read_text())
    binary = ROOT / '.build/tailscale-go' / pin['revision'] / 'go/bin/go'
    if not binary.is_file():
        raise SystemExit('Install the pinned validation compiler with python3 scripts/go_toolchain.py --install, '
                         'or explicitly select a compatible compiler with SWIFT_TAILSCALE_GO.')
    return str(binary)


def install():
    pin = json.loads(PIN.read_text())
    architecture = {'aarch64': 'arm64', 'x86_64': 'amd64'}.get(platform.machine(), platform.machine())
    host = platform.system().lower() + '-' + architecture
    if host not in pin['archives']:
        raise SystemExit(f'No reviewed Go archive for {host}; set SWIFT_TAILSCALE_GO to a compatible compiler.')
    archive_pin = pin['archives'][host]
    cache = ROOT / '.build/tailscale-go'
    cache.mkdir(parents=True, exist_ok=True)
    archive = cache / (pin['revision'] + '-' + host + '.tar.gz')
    if not archive.exists():
        temporary = archive.with_suffix('.download')
        urllib.request.urlretrieve(archive_pin['url'], temporary)
        if hashlib.sha256(temporary.read_bytes()).hexdigest() != archive_pin['sha256']:
            raise SystemExit(f'Go archive checksum mismatch: {temporary}')
        temporary.rename(archive)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != archive_pin['sha256']:
        raise SystemExit(f'Go archive checksum mismatch: {archive}')
    destination = cache / pin['revision']
    if not (destination / 'go/bin/go').exists():
        with tarfile.open(archive) as source:
            source.extractall(destination, filter='data')
    binary = destination / 'go/bin/go'
    version = subprocess.check_output([str(binary), 'version'], text=True,
                                     env=dict(os.environ, GOTOOLCHAIN='local'))
    if version.split()[2] != pin['go_version']:
        raise SystemExit(f'Unexpected installed Go version: {version}')
    print(binary)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--install', action='store_true')
    args = parser.parse_args()
    if args.install:
        install()
    else:
        print(go_tool())

"""Shared pieces of the disposable Headscale/DERP fixtures used by live runners.

`scripts/interop/interop-control-map.sh` creates the control server, CA and
auth key, then re-invokes the selected runner with `--fixture DIRECTORY
--control-port PORT`; these helpers cover the setup each runner repeats there:
process readiness and cleanup, the derper command line and certificates, the
linux trust-store wrapper and the offline Go build environment.
"""
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time

import gvisor_reference
import build_jobs

ROOT = Path(__file__).resolve().parent.parent
CONTROL_MAP = ROOT / 'scripts/interop/interop-control-map.sh'
LINUX_TRUST = ROOT / 'scripts/four_way/linux_trust.py'


def free_port():
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        return listener.getsockname()[1]


def port_open(port, host='127.0.0.1'):
    try:
        with socket.create_connection((host, port), timeout=.1):
            return True
    except OSError:
        return False


def stop(process):
    """Terminate, then kill after five seconds; `None` and exited processes are ignored."""
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def wait_for(condition, processes, timeout=30, what='fixture readiness', interval=.02):
    """Poll until `condition()` is truthy and return it; fail if a process exits first."""
    deadline = time.monotonic() + timeout
    while not (value := condition()):
        for process in processes:
            if process.poll() is not None:
                raise RuntimeError(f'{what}: fixture process exited with {process.returncode}')
        if time.monotonic() >= deadline:
            raise RuntimeError(f'{what}: timed out after {timeout}s')
        time.sleep(interval)
    return value


def output_directory(parser, path, prefix=None):
    """A new or empty --output inside .build; a fresh temporary one when omitted and `prefix` is given."""
    if path is None and prefix is None:
        parser.error('--output is required; retain each attempt')
    output = Path(path).resolve() if path else Path(tempfile.mkdtemp(prefix=prefix, dir=ROOT / '.build'))
    if not output.is_relative_to(ROOT / '.build'):
        parser.error('--output must be inside .build')
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        parser.error('--output must be empty; retain earlier attempts')
    return output


def fixture_directory(path, parent=ROOT / '.build'):
    """The control fixture's work directory, which must stay inside `parent`."""
    work = Path(path).resolve()
    if not work.is_relative_to(Path(parent).resolve()):
        raise RuntimeError(f'fixture must be inside {parent}')
    return work


def install_relay_certificate(work):
    """derper's manual certificate mode reads <hostname>.crt/.key from its certificate directory."""
    work = Path(work)
    shutil.copyfile(work / 'server.pem', work / 'localhost.crt')
    shutil.copyfile(work / 'server.key', work / 'localhost.key')


def relay_environment(work, scenario, **extra):
    """Fixture-CA trust, one Go thread, and forced DERP for the `relay` scenario."""
    return dict(os.environ, SSL_CERT_FILE=str(Path(work) / 'ca.pem'), GOMAXPROCS='1',
                TS_DEBUG_ALWAYS_USE_DERP='true' if scenario == 'relay' else 'false', **extra)


def derper_command(binary, address, certdir, config, stun_port=None):
    stun = ['-stun=true', '-stun-port', str(stun_port)] if stun_port else ['-stun=false']
    return [str(binary), '-a', address, '-http-port', '-1', *stun, '-certmode', 'manual',
            '-certdir', str(certdir), '-hostname', 'localhost', '-c', str(config)]


def issue_certificate(work, directory, name, log):
    """A fixture-CA leaf for `name` as directory/proxy.{key,pem}."""
    work, directory = Path(work), Path(directory)
    extensions = directory / 'extensions.cnf'
    extensions.write_text(f'subjectAltName=DNS:{name}\n')
    subprocess.run(['openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(directory / 'proxy.key'),
                    '-out', str(directory / 'proxy.csr'), '-subj', f'/CN={name}'], check=True, stdout=log, stderr=log)
    subprocess.run(['openssl', 'x509', '-req', '-in', str(directory / 'proxy.csr'), '-CA', str(work / 'ca.pem'),
                    '-CAkey', str(work / 'ca.key'), '-CAcreateserial', '-out', str(directory / 'proxy.pem'),
                    '-days', '2', '-extfile', str(extensions)], check=True, stdout=log, stderr=log)


def write_ca_der(ca, destination):
    """The DER CA file read by the Rust reference's control trust."""
    subprocess.run(['openssl', 'x509', '-in', str(ca), '-outform', 'DER', '-out', str(destination)], check=True)
    return destination


def linux_trust_command(config, ca, command, environment):
    """Run `command` with `ca` as the platform trust store, in a private mount namespace.

    NIOSSL's Linux default trust reads the platform CA bundle directly and ignores
    SSL_CERT_FILE. The helper verifies namespace isolation and drops root before
    exec; only `environment` reaches the command.
    """
    config = Path(config)
    config.touch(mode=0o600, exist_ok=False)
    config.write_text(json.dumps({'ca': str(ca), 'uid': os.getuid(), 'gid': os.getgid(),
                                  'command': command, 'environment': environment}))
    return ['sudo', '-n', 'unshare', '--mount', '--propagation', 'private', sys.executable,
            str(LINUX_TRUST), os.readlink('/proc/self/ns/mnt'), str(config)]


def go_build_environment():
    """Serial, offline builds with the selected Go toolchain and the reviewed module graph."""
    return dict(os.environ, GOMAXPROCS='1', GOTOOLCHAIN='local', GOEXPERIMENT='',
                GOWORK='off', GOPROXY='off', GOSUMDB='off')


def build_peer_and_relay(go, output, peer, command, env):
    """Build the GoConnectivity `command` as `peer`, with the checked recovery reference, and derper."""
    for name, module, target in [(peer, 'GoConnectivity', f'./cmd/{command}'), ('derper', 'GoDERP', 'tailscale.com/cmd/derper')]:
        directory = ROOT / 'Validation/Interop' / module
        override = ['-modfile=' + str(gvisor_reference.modfile(go, directory))] if module == 'GoConnectivity' else []
        with (Path(output) / f'{name}-build.log').open('w') as log:
            subprocess.run([go, 'build', *build_jobs.go_flag(), '-mod=readonly', *override, '-o', str(Path(output) / name), target],
                           cwd=directory, env=env, stdout=log, stderr=log, check=True)


def run_control_map(env, log):
    """Start Headscale and re-invoke the runner named by the fixture environment."""
    subprocess.run(['bash', str(CONTROL_MAP)], cwd=ROOT, env=env, stdout=log, stderr=log, check=True)


def private_directory(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    metadata = path.lstat()
    if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.getuid()
            or stat.S_IMODE(metadata.st_mode) & 0o077):
        raise ValueError('State and output directories must be owned by this user and private')


def private_file(path):
    metadata = path.lstat()
    if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid()
            or stat.S_IMODE(metadata.st_mode) & 0o077):
        raise ValueError('Credential and identity files must be owned by this user and private')

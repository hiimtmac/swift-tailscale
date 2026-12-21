"""Shared pieces of the live interoperability scenarios run by live.py.

A scenario is one function taking a `Run`. `run.call` and `run.start` print
each command before running it; `run.live()` marks the end of the build phase,
which is where `--dry-run` stops. Everything a scenario repeats lives here:
free ports, readiness waits, the Swift test command and runner for a profile,
the Go build environment, the interop executables, a local CA, derper and a
served DERP map. The Headscale fixture itself stays in interop-control-map.sh,
which re-invokes live.py with `--fixture DIRECTORY --control-port PORT`.
"""
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shlex
import socket
import subprocess
import sys
import tempfile
import time

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
from go_toolchain import go_tool  # noqa: E402
import build_jobs  # noqa: E402
import tailnet_fixture  # noqa: E402
from validation_cache import ROOT, cache_path, compiler_key  # noqa: E402

LIVE = Path(__file__).resolve().with_name('live.py')
INTEROP = ROOT / 'Validation/Interop'
CONTROL_MAP = tailnet_fixture.CONTROL_MAP
# Names the scenario whose fixture callback interop-control-map.sh re-invokes.
CALLBACK = 'SWIFT_TAILSCALE_LIVE_CALLBACK'
PROFILES = ('debug', 'release', 'asan', 'tsan')
# Serial Go builds with the selected compiler (the local-peer runners never set
# GOPROXY/GOSUMDB; the tailnet runners use tailnet_fixture.go_build_environment).
GO_ENVIRONMENT = {'GOMAXPROCS': '1', 'GOTOOLCHAIN': 'local', 'GOEXPERIMENT': '', 'GOWORK': 'off'}


# Registry ----------------------------------------------------------------------

@dataclass(frozen=True)
class Scenario:
    function: object
    summary: str
    requires: tuple
    profiles: tuple
    default_profile: object
    skip_build: bool
    options: tuple
    check: object
    replaces: str | None


SCENARIOS = {}
CALLBACKS = {}
INTERNAL = {}


def option(*names, **keywords):
    """An argparse option declared next to its scenario."""
    return names, keywords


def scenario(name, summary, *, replaces=None, requires=(), profiles=(), default_profile='debug', skip_build=False,
             options=(), check=None):
    """Register a scenario. `check(args, error)` validates options before anything runs."""
    def register(function):
        SCENARIOS[name] = Scenario(function, summary, tuple(requires), tuple(profiles), default_profile,
                                   skip_build, tuple(options), check, replaces)
        return function
    return register


def callback(name):
    """The scenario's half that runs inside the Headscale fixture: function(fixture, control_port)."""
    def register(function):
        CALLBACKS[name] = function
        return function
    return register


def internal(name):
    """A hidden entry point re-executed by a scenario (for example as root in a namespace)."""
    def register(function):
        INTERNAL[name] = function
        return function
    return register


def internal_command(name, *arguments):
    """`live.py internal NAME ...`; -B keeps root re-executions from writing bytecode into the checkout."""
    return [sys.executable, '-B', str(LIVE), 'internal', name, *(str(argument) for argument in arguments)]


# One run ----------------------------------------------------------------------------

class DryRun(Exception):
    """Raised by `Run.live()` under --dry-run: the build phase is complete."""


class Run:
    def __init__(self, name, args, dry_run=False, error=None):
        self.name, self.args, self.dry_run = name, args, dry_run
        self.error = error  # argparse usage error (exit 2)
        self.processes = []
        self.temporary = []

    @property
    def profile(self):
        return getattr(self.args, 'profile', None)

    def live(self, what='the live phase'):
        if self.dry_run:
            raise DryRun(what)

    def call(self, command, *, cwd=ROOT, check=True, capture=False, **keywords):
        """subprocess.run, printed first; under --dry-run only printed (captured output is empty)."""
        command = [str(part) for part in command]
        print('+ ' + shlex.join(command), flush=True)
        if self.dry_run:
            return subprocess.CompletedProcess(command, 0, '' if capture else None, None)
        if capture:
            keywords.update(stdout=subprocess.PIPE, text=True)
        return subprocess.run(command, cwd=cwd, check=check, **keywords)

    def start(self, command, *, stop='terminate', **keywords):
        """subprocess.Popen, printed first; stopped by `close` (terminate, or kill) unless already stopped."""
        self.live(f'starting {Path(str(command[0])).name}')
        command = [str(part) for part in command]
        print('+ ' + shlex.join(command) + ' &', flush=True)
        process = subprocess.Popen(command, **keywords)
        self.processes.append((process, stop))
        return process

    def stop(self, process):
        for item in self.processes:
            if item[0] is process:
                self._stop(*item)

    @staticmethod
    def _stop(process, mode):
        if mode == 'kill':
            if process.poll() is None:
                process.kill()
            process.wait()
        else:
            tailnet_fixture.stop(process)

    def close(self):
        """Stop every started process, newest first (idempotent)."""
        while self.processes:
            self._stop(*self.processes.pop())
        while self.temporary:
            self.temporary.pop().cleanup()

    def work(self, prefix, parent=ROOT / '.build'):
        """A new artifact directory (a disposable /tmp directory under --dry-run)."""
        if self.dry_run:
            directory = tempfile.TemporaryDirectory(prefix='dry-run-' + prefix)
            self.temporary.append(directory)
            return Path(directory.name)
        Path(parent).mkdir(parents=True, exist_ok=True)
        return Path(tempfile.mkdtemp(prefix=prefix, dir=parent))

    def go(self):
        """The pinned Go compiler (scripts/go_toolchain.py)."""
        try:
            return go_tool()
        except SystemExit:
            if self.dry_run:
                return '<pinned go>'
            raise

    def go_build(self, go, module, target, output, env, *, extra=(), log=None):
        """One serial, read-only-module Go build in Validation/Interop/MODULE."""
        streams = {'stdout': log, 'stderr': log} if log is not None else {}
        self.call([go, 'build', *build_jobs.go_flag(), '-mod=readonly', *extra, '-o', output, target], cwd=INTEROP / module,
                  env=env, **streams)

    def interop_environment(self):
        """build-interop.sh's environment; --profile, when given, selects its configuration and sanitizer."""
        env = dict(os.environ)
        if self.profile is not None:
            env['SWIFT_TAILSCALE_INTEROP_CONFIGURATION'] = 'release' if self.profile == 'release' else 'debug'
            sanitizer = {'asan': 'address', 'tsan': 'thread'}.get(self.profile)
            if sanitizer:
                env['SWIFT_TAILSCALE_INTEROP_SANITIZER'] = sanitizer
            else:
                env.pop('SWIFT_TAILSCALE_INTEROP_SANITIZER', None)
        return env

    def interop_binary(self, product):
        """Build one Validation/Interop executable (build-interop.sh PRODUCT) and return its path."""
        path = self.call([ROOT / 'scripts/interop/build-interop.sh', product], env=self.interop_environment(),
                         capture=True).stdout.strip()
        return Path(path or f'<{product}>')

    def peer_and_relay(self, go, output, peer, command, env):
        """tailnet_fixture.build_peer_and_relay: the GoConnectivity `command` as `peer`, and derper."""
        if self.dry_run:
            print(f'+ go build GoConnectivity ./cmd/{command} -> {output / peer} (gVisor recovery modfile), '
                  f'GoDERP derper -> {output / "derper"}', flush=True)
            return
        tailnet_fixture.build_peer_and_relay(go, output, peer, command, env)

    def output(self, path, prefix=None):
        """tailnet_fixture.output_directory: a new or empty --output inside .build (a /tmp one under --dry-run)."""
        if self.dry_run:
            if path is None and prefix is None:
                self.error('--output is required; retain each attempt')
            return self.work(prefix or 'output-')
        return tailnet_fixture.output_directory(self, path, prefix)

    def local_ca(self, work, common_name, **keywords):
        if self.dry_run:
            print(f'+ openssl: CA {common_name} and a leaf certificate in {work}', flush=True)
            return
        local_ca(work, common_name, **keywords)

    def test_runner(self, what, *, profile='debug', per_target=None):
        if self.dry_run:
            return Path(f'<{what} test runner>')
        return package_test_runner(what, profile=profile, per_target=per_target)


# Swift tests -------------------------------------------------------------------------

def swift_test(profile, *, package_path=False):
    """The core test command for a profile, without --filter (append --skip-build for an already built run)."""
    location = ['--package-path', str(ROOT)] if package_path else []
    if profile == 'tsan':
        return [sys.executable, str(ROOT / 'scripts/test-tsan.py'), *location]
    command = [sys.executable, str(ROOT / 'scripts/validation-swift.py'), 'test', *location, *build_jobs.swift_flag(),
               '--no-parallel']
    if profile == 'release':
        command += ['-c', 'release']
    elif profile == 'asan':
        command += ['--disable-xctest', '--sanitize', 'address']
    return command


def package_test_runner(what, *, profile='debug', per_target=None):
    """The single built core test executable for a profile (after a swift_test build)."""
    if profile == 'tsan':
        cache = ROOT / '.build/tsan-basiccontainers' / compiler_key() / 'root'
        runners = [path for path in cache.glob('**/*.xctest') if path.is_file() and not path.is_symlink()]
    else:
        build, configuration = {'debug': ('build', 'debug'), 'release': ('test', 'release'),
                                'asan': ('asan', 'debug')}[profile]
        cache = cache_path('packages', build, configuration)
        runners = list(cache.glob(f'**/{per_target}-test-runner')) if per_target else []
        if not runners:
            # The native build system (validation-swift.py since the adapter package
            # split) links one package test executable instead of per-target runners.
            runners = [path for path in cache.glob('*/debug/swift-tailscalePackageTests.xctest') if path.is_file()]
    if len(runners) != 1:
        raise RuntimeError(f'expected one {what} runner in {cache}: {runners}')
    if not runners[0].is_file():
        raise RuntimeError(f'missing test runner: {runners[0]}')
    return runners[0]


def one_test_passed(report):
    """The live suites' common acceptance: exactly one enabled test, passing."""
    return 'with 1 test ' in report and 'passed' in report and 'skipped' not in report


# Ports and readiness -------------------------------------------------------------------

def free_port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def listening(port):
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=.2):
            return True
    except OSError:
        return False


def wait_until(predicate, seconds, what):
    """Poll every 50 ms; exits with `what within N seconds` (the Tailcat runners' contract)."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(.05)
    raise SystemExit(f'{what} within {seconds} seconds')


def wait_listening(process, port, what, seconds=10):
    """Wait for a TCP listener on loopback; fail if `process` exits first."""
    end = time.monotonic() + seconds
    while True:
        if process.poll() is not None:
            raise RuntimeError(f'{what} exited before listening')
        if listening(port):
            return
        if time.monotonic() > end:
            raise RuntimeError(f'{what} did not listen within {seconds} seconds')
        time.sleep(.05)


def wait_file(path, seconds, what, processes=(), size=None):
    """Wait for `path` (with exactly `size` bytes when given); fail if a process exits first."""
    end = time.monotonic() + seconds
    while not (path.exists() and (size is None or path.stat().st_size == size)):
        if any(process.poll() is not None for process in processes) or time.monotonic() > end:
            raise RuntimeError(what)
        time.sleep(.05)


def parse_values(text):
    """key=value lines, as the Go Tailcat peer and the Swift live tests print them."""
    return dict(line.split('=', 1) for line in text.splitlines() if '=' in line)


# Certificates, derper and DERP maps ----------------------------------------------------------

def local_ca(work, common_name, *, host='localhost', stem='localhost', csr='server.csr', log='certs.log'):
    """A one-day P-256 CA (ca.key, ca.crt) and a serverAuth leaf STEM.{key,crt} for `host`, in `work`."""
    work = Path(work)
    with (work / log).open('w') as output:
        def openssl(*arguments):
            subprocess.run(['openssl', *arguments], cwd=work, stdout=output, stderr=output, check=True)
        openssl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
                '-keyout', 'ca.key', '-out', 'ca.crt', '-days', '1', '-subj', f'/CN={common_name}',
                '-addext', 'basicConstraints=critical,CA:TRUE')
        openssl('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
                '-keyout', f'{stem}.key', '-out', csr, '-subj', f'/CN={host}')
        (work / 'extensions').write_text(f'subjectAltName=DNS:{host}\nbasicConstraints=critical,CA:FALSE\n'
                                         'keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n')
        openssl('x509', '-req', '-in', csr, '-CA', 'ca.crt', '-CAkey', 'ca.key',
                '-CAcreateserial', '-out', f'{stem}.crt', '-days', '1', '-extfile', 'extensions')


def start_derper(run, binary, port, certdir, config, log, *, stun_port=None, env=None, stop='terminate'):
    """Stock derper on 127.0.0.1:PORT with manual localhost certificates; returns once it listens."""
    process = run.start(tailnet_fixture.derper_command(binary, f'127.0.0.1:{port}', certdir, config, stun_port),
                        stdout=log, stderr=subprocess.STDOUT, env=env, stop=stop)
    wait_listening(process, port, 'derper')
    return process


def tailcat_region(derp_port, stun_port, host='localhost'):
    """The one-node local region 900 the Go Tailcat peer and the Swift tests share."""
    return {'RegionID': 900, 'RegionCode': 'local', 'RegionName': 'Local', 'Nodes': [{
        'Name': '900a', 'RegionID': 900, 'HostName': host, 'IPv4': '127.0.0.1', 'IPv6': 'none',
        'STUNPort': stun_port, 'DERPPort': derp_port, 'InsecureForTests': True}]}


def serve_derp_map(run, work, region, port):
    """region.json plus map/derpmap.json served on 127.0.0.1:PORT, as https://tailcat.dev/derpmap.json is."""
    (work / 'region.json').write_text(json.dumps(region))
    (work / 'map').mkdir()
    (work / 'map' / 'derpmap.json').write_text(json.dumps({'Regions': {'900': region}}))
    return run.start([sys.executable, '-m', 'http.server', str(port), '--bind', '127.0.0.1'], cwd=work / 'map',
                     stdout=(work / 'map.log').open('w'), stderr=subprocess.STDOUT, stop='kill')


# Headscale ----------------------------------------------------------------------------------

def headscale_image():
    """The reviewed Headscale image digest, read from interop-control-map.sh so it is pinned once."""
    return re.search(r"^image='([^']+)'$", CONTROL_MAP.read_text(), re.MULTILINE)[1]


def docker_command():
    """`docker`, or `sudo -n docker` when the user cannot reach the daemon (as interop-control-map.sh does)."""
    command = ['docker']
    try:
        direct = subprocess.run(['docker', 'info'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
    except FileNotFoundError:
        direct = 127
    if direct:
        command = ['sudo', '-n', 'docker']
    subprocess.run([*command, 'info'], stdout=subprocess.DEVNULL, check=True)
    return command


def hash_runner_libraries(runner, suffixes=('.so', '.dylib')):
    """A SwiftPM `X-test-runner` launcher's sibling X.so/X.dylib holding the tests and linked code."""
    module = runner.name.removesuffix('-test-runner')
    return [runner.parent / (module + suffix) for suffix in suffixes if (runner.parent / (module + suffix)).exists()]

"""Scenarios on a disposable, pinned Headscale tailnet (Docker, or SWIFT_TAILSCALE_HEADSCALE_BINARY).

interop-control-map.sh hosts the fixture: it creates the control server, CA
and reusable auth key, then re-invokes live.py with `--fixture DIRECTORY
--control-port PORT` through one of its runner hooks; SWIFT_TAILSCALE_LIVE_CALLBACK
names the callback below. No host TUN, routing, DNS or firewall changes.
Packages that depend on this one define the scenarios that run their own
applications with this fixture and register them through live.py's
SWIFT_TAILSCALE_INTEROP_SCENARIOS hook.
"""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time
import urllib.request

from harness import (CALLBACK, CONTROL_MAP, LIVE, PROFILES, ROOT, callback, docker_command, free_port,
                     hash_runner_libraries, headscale_image, one_test_passed, option, scenario, swift_test)
import gvisor_reference
from process_observation import run_observed
from proxy_fixture import Proxy
import tailnet_fixture as fixture
import tcp_bridge_capture

# The provenance of runners that hash their own source (formerly the one runner script).
SOURCES = [Path(__file__).resolve(), Path(__file__).resolve().with_name('harness.py')]


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def go_build_info(go, output, names, env):
    return {name: subprocess.check_output([go, 'version', '-m', str(output / name)], env=env, text=True)
            for name in names}


def fixture_environment(env, name, hook='SWIFT_TAILSCALE_FOUR_WAY_RUNNER', runner=LIVE, **values):
    """The environment that makes interop-control-map.sh call back into `runner` for `name`.

    `runner` is live.py, or a workspace entry point that registers more scenarios
    and then runs live.py's main."""
    return dict(env, **{hook: str(runner), CALLBACK: name}, **values)


# Headscale fixture runs ------------------------------------------------------------------

@scenario('control-map', 'ControlMapInterop map polling against the pinned Headscale fixture (adds, removals, '
          'DERP map reload, policy, reconnect)', replaces='interop-control-map.sh (direct run)',
          requires=('docker or sudo -n docker (or SWIFT_TAILSCALE_HEADSCALE_BINARY)', 'openssl', 'curl',
                    'sudo -n ss -K'), profiles=PROFILES, default_profile=None)
def control_map(run):
    """Runs interop-control-map.sh itself, which builds ControlMapInterop and drives three clients."""
    run.call([CONTROL_MAP], env=run.interop_environment())


@scenario('control-registration', 'ControlRegistrationInterop registration, re-registration and rejections on '
          'pinned Headscale', replaces='interop-control-registration.sh',
          requires=('docker or sudo -n docker', 'openssl', 'curl'), profiles=PROFILES, default_profile=None)
def control_registration(run):
    os.umask(0o077)
    image = headscale_image()
    docker = ['docker'] if run.dry_run else docker_command()
    binary = run.interop_binary('ControlRegistrationInterop')
    work = run.work('control-registration-interop.')
    run.live()
    container = None
    try:
        (work / 'state').mkdir()
        port = free_port()
        with (work / 'openssl.log').open('w') as log:
            def openssl(*arguments):
                subprocess.run(['openssl', *arguments], stdout=log, stderr=log, check=True)
            openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-subj', '/CN=swift-tailscale-registration-test-ca', '-keyout', work / 'ca.key',
                    '-out', work / 'ca.pem')
            openssl('req', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=localhost',
                    '-keyout', work / 'server.key', '-out', work / 'server.csr')
            (work / 'server.ext').write_text('subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1\n'
                                             'basicConstraints=critical,CA:FALSE\n'
                                             'keyUsage=critical,digitalSignature,keyEncipherment\n'
                                             'extendedKeyUsage=serverAuth\n')
            openssl('x509', '-req', '-days', '1', '-in', work / 'server.csr', '-CA', work / 'ca.pem',
                    '-CAkey', work / 'ca.key', '-CAcreateserial', '-extfile', work / 'server.ext',
                    '-out', work / 'server.pem')
        (work / 'derp.yaml').write_text(REGISTRATION_DERP)
        (work / 'config.yaml').write_text(REGISTRATION_CONFIG.format(port=port))
        container = run.call([*docker, 'run', '-d', '--memory=256m', '--memory-swap=256m', '--cpus=1',
                              '--user', f'{os.getuid()}:{os.getgid()}', '-p', f'127.0.0.1:{port}:8443',
                              '-v', f'{work}:/etc/headscale:ro', '-v', f'{work / "state"}:/var/lib/headscale:rw',
                              image, '--config', '/etc/headscale/config.yaml', 'serve'], capture=True).stdout.strip()
        for _ in range(150):
            if subprocess.run(['curl', '--silent', '--fail', '--cacert', str(work / 'ca.pem'),
                               f'https://localhost:{port}/key?v=130'], stdout=subprocess.DEVNULL).returncode == 0:
                break
            time.sleep(.1)
        else:
            raise RuntimeError(f'Headscale did not start; diagnostics: {work}')

        def headscale(*arguments, output):
            with (work / output).open('w') as file:
                subprocess.run([*docker, 'exec', container, '/ko-app/headscale', '--config',
                                '/etc/headscale/config.yaml', *arguments], stdout=file, check=True)
            return json.loads((work / output).read_text())

        user = headscale('users', 'create', 'swift-registration', '--output', 'json', output='user.json')
        key = headscale('preauthkeys', 'create', '--user', str(user['id']), '--reusable', '--tags',
                        'tag:swift-registration', '--output', 'json', output='key.json')
        assert not key.get('ephemeral', False)
        (work / 'auth.key').write_text(key['key'])
        with (work / 'swift.json').open('w') as output:
            run.call(['timeout', '75s', binary, f'https://localhost:{port}/', work / 'ca.pem', work / 'auth.key',
                      'swift-interop-registration'], stdout=output)
        nodes = headscale('nodes', 'list', '--output', 'json', output='nodes.json')
        swift = json.loads((work / 'swift.json').read_text())
        assert len(nodes) == 1, 're-registration must retain one node'
        node = nodes[0]
        assert node['name'] == swift['hostname'] == 'swift-interop-registration'
        assert node['node_key'] == swift['nodeKey'].removeprefix('nodekey:') or node['node_key'] == swift['nodeKey']
        assert (node['machine_key'] == swift['machineKey'].removeprefix('mkey:')
                or node['machine_key'] == swift['machineKey'])
        # Headscale 0.29 replaces forced/valid/invalid tag fields with the effective tags.
        # Exact equality rejects extra tags; the client requests none, so the key's tag applies.
        assert node['tags'] == ['tag:swift-registration']
        assert not node['pre_auth_key'].get('ephemeral', False)
        assert swift['ephemeral'] is False and swift['untrustedTLSRejected'] is True
        assert swift['registrations'] == 2
        assert swift['interactiveAuthRequired'] is True
        assert swift['keyRejected'] is True
        summary = {'headscale': '0.29.8', 'registrations': 2, 'nodes': 1, 'hostname': node['name'],
                   'tags': node['tags'], 'ephemeral': False, 'untrustedTLSRejected': True,
                   'interactiveAuthRequired': True, 'keyRejected': True}
        (work / 'result.json').write_text(json.dumps(summary, indent=2) + '\n')
        print(json.dumps(summary))
        print(f'Registration interop artifacts: {work}')
    finally:
        if container:
            with (work / 'headscale.log').open('w') as log:
                subprocess.run([*docker, 'logs', container], stdout=log, stderr=log)
            subprocess.run([*docker, 'rm', '-f', container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        # Node/key JSON and SQLite include credentials. Keep only public summaries,
        # certificates, configuration and the error-level server log for diagnosis.
        for name in ('auth.key', 'key.json', 'nodes.json', 'server.key', 'ca.key'):
            (work / name).unlink(missing_ok=True)
        shutil.rmtree(work / 'state', ignore_errors=True)


# Headscale v0.29.8, source 5aeae67c551d681f79e14be45eddac093c604de8 (image digest in interop-control-map.sh).
REGISTRATION_DERP = '''regions:
  999:
    regionid: 999
    regioncode: local
    regionname: Unused registration-test relay
    nodes:
      - name: 999a
        regionid: 999
        hostname: localhost
        ipv4: 127.0.0.1
        derpport: 1
'''
REGISTRATION_CONFIG = '''server_url: https://localhost:{port}
listen_addr: 0.0.0.0:8443
metrics_listen_addr: 127.0.0.1:9090
grpc_listen_addr: 127.0.0.1:50443
noise:
  private_key_path: /var/lib/headscale/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
derp:
  server:
    enabled: false
  urls: []
  paths: [/etc/headscale/derp.yaml]
  auto_update_enabled: false
disable_check_updates: true
ephemeral_node_inactivity_timeout: 30m
database:
  type: sqlite
  sqlite:
    path: /var/lib/headscale/db.sqlite
    write_ahead_log: true
unix_socket: /var/lib/headscale/headscale.sock
unix_socket_permission: "0600"
tls_cert_path: /etc/headscale/server.pem
tls_key_path: /etc/headscale/server.key
policy:
  mode: file
  path: ""
dns:
  magic_dns: false
  base_domain: registration.test
  override_local_dns: false
  nameservers:
    global: []
log:
  level: error
  format: text
'''


# Core API -------------------------------------------------------------------------------------

PROXY_USER, PROXY_PASSWORD = 'node', 'p@ss word'


@scenario('core-api', 'Public node/TCP/UDP API against Go tsnet peers, direct, relay and a one-way grant',
          replaces='interop-core-api.py', requires=('docker or sudo -n docker', 'openssl', 'curl'), skip_build=True,
          options=[option('--runner', type=Path, help='an already built sanitizer or release TailscaleTests runner'),
                   option('--scenario', action='append', choices=['direct', 'relay', 'one-way'],
                          help='repeatable; default: direct, relay'),
                   option('--proxy', choices=['socks'],
                          help='run the Swift node through a counting SOCKS5 proxy (ALL_PROXY)')])
def core_api(run):
    """Every scenario has disposable Headscale/tsnet identities.

    The one-way scenario installs a policy that grants only destination ports
    4000 and 8000, so replies to Swift's connections pass without a grant
    toward Swift. `--proxy socks` gives only the Swift process
    ALL_PROXY, a counting SOCKS5 proxy with credentials, and requires that its
    control and DERP connections went through it, as Go's node does with
    feature/useproxy. An HTTP proxy cannot be checked here: Go's rules never
    proxy localhost or loopback, where the fixture's control and relay listen.
    """
    args = run.args
    work = run.work('core-api-13-')
    print(f'Public API artifacts: {work}', flush=True)
    if not args.skip_build and args.runner is None:
        run.call([*swift_test('debug', package_path=True), '--filter', 'NodeNativeTests|NodeOneWayGrantTests'])
    if args.runner:
        runner = args.runner.resolve()
        if not runner.is_file():
            raise RuntimeError(f'missing test runner: {runner}')
    else:
        runner = run.test_runner('TailscaleTests', per_target='TailscaleTests')
    go = run.go()
    env = fixture.go_build_environment()
    run.peer_and_relay(go, work, 'peer', 'core-api', env)
    run.peer_and_relay(go, work, 'one-way', 'one-way', env)
    run.live()
    # Swift's dynamic test runner is a launcher; the sibling library contains
    # the tests and linked project code. Hash both so provenance detects edits.
    artifacts = [runner, work / 'peer', work / 'one-way', work / 'derper']
    artifacts += [runner.parent / ('TailscaleTests' + suffix) for suffix in ('.so', '.dylib')
                  if (runner.parent / ('TailscaleTests' + suffix)).is_file()]
    (work / 'provenance.json').write_text(json.dumps({
        'sha256': {str(path): sha256(path) for path in artifacts},
        'go_build_info': go_build_info(go, work, ('peer', 'one-way', 'derper'), env),
        'go_compiler_sha256': sha256(go),
        'go_toolchain': json.loads((ROOT / 'Validation/Interop/GoDERP/toolchain.json').read_text()),
        'gvisor_recovery': gvisor_reference.provenance(go),
    }, indent=2) + '\n')
    for name in args.scenario or ['direct', 'relay']:
        environment = fixture_environment(env, 'core-api', 'SWIFT_TAILSCALE_FIXTURE_RUNNER',
                                          SWIFT_TAILSCALE_CORE_API_TEST_RUNNER=str(runner),
                                          SWIFT_TAILSCALE_CORE_API_BINARIES=str(work),
                                          SWIFT_TAILSCALE_CORE_API_SCENARIO=name,
                                          SWIFT_TAILSCALE_CORE_API_RELAY_PORT=str(free_port()))
        if args.proxy:
            environment['SWIFT_TAILSCALE_CORE_API_PROXY'] = args.proxy
        if name == 'one-way':
            policy = work / 'one-way-policy.json'
            policy.write_text(json.dumps({'acls': [{'action': 'accept', 'src': ['*'], 'dst': ['*:4000', '*:8000']}]}))
            environment['SWIFT_TAILSCALE_FIXTURE_POLICY'] = str(policy)
        with (work / f'{name}-fixture.log').open('w') as log:
            fixture.run_control_map(environment, log)
        print((work / f'{name}-fixture.log').read_text(), flush=True)


@callback('core-api')
def core_api_fixture(fixture_path, control_port):
    work = fixture.fixture_directory(fixture_path)
    binaries = Path(os.environ['SWIFT_TAILSCALE_CORE_API_BINARIES'])
    name = os.environ['SWIFT_TAILSCALE_CORE_API_SCENARIO']
    port = int(os.environ['SWIFT_TAILSCALE_CORE_API_RELAY_PORT'])
    scenario_work = work / name
    scenario_work.mkdir()
    fixture.install_relay_certificate(work)
    env = fixture.relay_environment(work, name)
    control = f'https://localhost:{control_port}/'
    processes = []
    proxy = None
    if os.environ.get('SWIFT_TAILSCALE_CORE_API_PROXY') == 'socks':
        proxy = Proxy('socks', PROXY_USER, PROXY_PASSWORD)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
    try:
        with (scenario_work / 'derper.log').open('w') as relay_log, (scenario_work / 'go.log').open('w') as go_log:
            relay = subprocess.Popen(fixture.derper_command(binaries / 'derper', f'127.0.0.1:{port}', work,
                                                            scenario_work / 'derper.json'),
                                     env=env, stdout=relay_log, stderr=relay_log)
            processes.append(relay)
            fixture.wait_for(lambda: fixture.port_open(port), processes)
            one_way = name == 'one-way'
            peer = subprocess.Popen([str(binaries / ('one-way' if one_way else 'peer')), str(scenario_work), control,
                                     str(work / 'auth.key'), name], env=env, stdout=go_log, stderr=go_log)
            processes.append(peer)
            fixture.wait_for(lambda: (scenario_work / 'go-ready.json').exists(), processes)
            env.update({'SWIFT_TAILSCALE_ONE_WAY_DIR' if one_way else 'SWIFT_TAILSCALE_CORE_API_DIR': str(scenario_work)},
                       SWIFT_TAILSCALE_CORE_API_CONTROL=control, SWIFT_TAILSCALE_CORE_API_CA=str(work / 'ca.pem'),
                       SWIFT_TAILSCALE_CORE_API_AUTH=str(work / 'auth.key'))
            suite = 'NodeOneWayGrantTests' if one_way else 'NodeNativeTests'
            swift_env = dict(env)
            if proxy:
                secret = PROXY_PASSWORD.replace('@', '%40').replace(' ', '%20')
                swift_env['ALL_PROXY'] = f'socks5://{PROXY_USER}:{secret}@127.0.0.1:{proxy.server_address[1]}'
            with (scenario_work / 'swift.log').open('w') as swift_log:
                subprocess.run([os.environ['SWIFT_TAILSCALE_CORE_API_TEST_RUNNER'], '--testing-library',
                                'swift-testing', '--filter', f'TailscaleTests.{suite}', '--no-parallel'],
                               env=swift_env, stdout=swift_log, stderr=swift_log, timeout=115, check=True)
            peer.wait(timeout=10)
            if peer.returncode != 0:
                raise RuntimeError(f'Go fixture exited {peer.returncode}')
        if not one_test_passed((scenario_work / 'swift.log').read_text()):
            raise RuntimeError('expected exactly one enabled passing native API test')
        result = json.loads((scenario_work / 'go-result.json').read_text())
        expected = ({'families': 2, 'inbound': 'dropped'} if one_way
                    else {'path': name, 'families': 2, 'udp': True, 'tcp': True})
        if result != expected:
            raise RuntimeError(f'incomplete Go acceptance: {result}')
        summary = {'scenario': name, 'result': result, 'artifacts': str(scenario_work)}
        if proxy:
            with proxy.lock:
                events = list(proxy.events)
            (scenario_work / 'proxy-events.json').write_text(json.dumps(events, indent=2) + '\n')
            # Both control requests (key fetch and Noise upgrade) and the relay.
            reached = {event.rsplit(':', 1)[1] for event in events if event.startswith('SOCKS 1 ')}
            missing = {str(control_port), str(port)} - reached
            if missing or any(not event.startswith('SOCKS 1 ') for event in events):
                raise RuntimeError(f'Swift did not reach control and DERP only through the proxy: {events}')
            summary['proxy'] = {'connections': len(events), 'ports': sorted(reached)}
        print(json.dumps(summary), flush=True)
    finally:
        if proxy:
            proxy.shutdown()
            proxy.server_close()
        for process in reversed(processes):
            fixture.stop(process)
        shutil.rmtree(scenario_work / 'go-state', ignore_errors=True)
        for secret in (work / 'localhost.key', scenario_work / 'derper.json', scenario_work / 'swift-identity.json'):
            secret.unlink(missing_ok=True)


# Node key expiry ------------------------------------------------------------------------------------

KEY_EXPIRY_NODES = ('swift-key-expiry', 'go-key-expiry')


class ControlCut:
    """A TCP relay in front of control that the test can cut, so control is unreachable.

    Cutting closes the open connections and refuses new ones until restored;
    Headscale itself keeps running for the Go peer and the CLI.
    """

    def __init__(self, control_port):
        self.control_port = control_port
        self.server = socket.create_server(('127.0.0.1', 0))
        self.port = self.server.getsockname()[1]
        self.lock = threading.Lock()
        self.cut = False
        self.open = set()

    def serve_forever(self):
        while True:
            try:
                client, _ = self.server.accept()
            except OSError:
                return
            with self.lock:
                if self.cut:
                    client.close()
                    continue
            try:
                upstream = socket.create_connection(('127.0.0.1', self.control_port))
            except OSError:
                client.close()
                continue
            with self.lock:
                self.open.update((client, upstream))
            for source, destination in ((client, upstream), (upstream, client)):
                threading.Thread(target=self.pump, args=(source, destination), daemon=True).start()

    def pump(self, source, destination):
        try:
            while data := source.recv(65536):
                destination.sendall(data)
        except OSError:
            pass
        finally:
            for end in (source, destination):
                self.close(end)

    def close(self, end):
        with self.lock:
            self.open.discard(end)
        try:
            end.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        end.close()

    def set_cut(self, cut):
        with self.lock:
            self.cut = cut
            ends = list(self.open) if cut else []
        for end in ends:
            self.close(end)

    def shutdown(self):
        self.set_cut(True)
        self.server.close()


@scenario('key-expiry', 'Node key expiry and extension at Headscale against a Go tsnet peer, with restarts',
          requires=('docker or sudo -n docker', 'openssl', 'curl'), skip_build=True,
          options=[option('--runner', type=Path, help='an already built sanitizer or release TailscaleTests runner')])
def key_expiry(run):
    """Headscale's `nodes expire` against a live Swift node and Go peer.

    The Swift test asks the fixture, through request files, to expire or extend
    either node's key and to cut its control connection, then restarts with the
    expired key persisted, with and without an auth key.
    """
    args = run.args
    work = run.work('key-expiry-')
    print(f'Key expiry artifacts: {work}', flush=True)
    if not args.skip_build and args.runner is None:
        run.call([*swift_test('debug', package_path=True), '--filter', 'NodeKeyExpiryLiveTests'])
    if args.runner:
        runner = args.runner.resolve()
        if not runner.is_file():
            raise RuntimeError(f'missing test runner: {runner}')
    else:
        runner = run.test_runner('TailscaleTests', per_target='TailscaleTests')
    go = run.go()
    env = fixture.go_build_environment()
    run.peer_and_relay(go, work, 'peer', 'key-expiry', env)
    run.live()
    artifacts = [runner, work / 'peer', work / 'derper']
    artifacts += [runner.parent / ('TailscaleTests' + suffix) for suffix in ('.so', '.dylib')
                  if (runner.parent / ('TailscaleTests' + suffix)).is_file()]
    (work / 'provenance.json').write_text(json.dumps({
        'sha256': {str(path): sha256(path) for path in artifacts},
        'go_build_info': go_build_info(go, work, ('peer', 'derper'), env),
        'go_compiler_sha256': sha256(go),
        'go_toolchain': json.loads((ROOT / 'Validation/Interop/GoDERP/toolchain.json').read_text()),
        'gvisor_recovery': gvisor_reference.provenance(go),
    }, indent=2) + '\n')
    environment = fixture_environment(env, 'key-expiry', 'SWIFT_TAILSCALE_FIXTURE_RUNNER',
                                      SWIFT_TAILSCALE_KEY_EXPIRY_TEST_RUNNER=str(runner),
                                      SWIFT_TAILSCALE_KEY_EXPIRY_BINARIES=str(work),
                                      SWIFT_TAILSCALE_CORE_API_RELAY_PORT=str(free_port()))
    try:
        with (work / 'fixture.log').open('w') as log:
            fixture.run_control_map(environment, log)
    finally:
        print((work / 'fixture.log').read_text(), flush=True)


@callback('key-expiry')
def key_expiry_fixture(fixture_path, control_port):
    work = fixture.fixture_directory(fixture_path)
    binaries = Path(os.environ['SWIFT_TAILSCALE_KEY_EXPIRY_BINARIES'])
    port = int(os.environ['SWIFT_TAILSCALE_CORE_API_RELAY_PORT'])
    scenario_work = work / 'key-expiry'
    requests = scenario_work / 'requests'
    requests.mkdir(parents=True)
    fixture.install_relay_certificate(work)
    env = fixture.relay_environment(work, 'key-expiry')
    headscale = json.loads((work / 'headscale-argv.json').read_text())
    cut = ControlCut(control_port)
    threading.Thread(target=cut.serve_forever, daemon=True).start()
    actions = []

    def node_id(name):
        nodes = json.loads(subprocess.check_output([*headscale, 'nodes', 'list', '--output', 'json'], text=True))
        return next(str(node['id']) for node in nodes if name in (node['given_name'], node['name']))

    def act(body):
        action = body['action']
        if action in ('cut', 'restore'):
            cut.set_cut(action == 'cut')
            return
        if body.get('node') not in KEY_EXPIRY_NODES:
            raise RuntimeError(f'unknown node {body.get("node")}')
        command = [*headscale, 'nodes', 'expire', '--identifier', node_id(body['node'])]
        if action == 'extend' or body.get('seconds'):
            at = time.time() + (3600 if action == 'extend' else int(body['seconds']))
            command += ['--expiry', time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(at))]
        elif action != 'expire':
            raise RuntimeError(f'unknown action {action}')
        subprocess.run(command, check=True, capture_output=True)

    stop_event = threading.Event()

    def serve():
        while not stop_event.is_set():
            for request in sorted(requests.glob('*.json')):
                done = request.with_suffix('.done')
                if done.exists():
                    continue
                body = json.loads(request.read_text())
                try:
                    act(body)
                    result = {'ok': True}
                except Exception as error:
                    result = {'ok': False, 'error': str(error)}
                actions.append({'request': body, 'result': result, 'at': time.time()})
                done.write_text(json.dumps(result))
            time.sleep(.05)

    processes = []
    try:
        with (scenario_work / 'derper.log').open('w') as relay_log, (scenario_work / 'go.log').open('w') as go_log:
            relay = subprocess.Popen(fixture.derper_command(binaries / 'derper', f'127.0.0.1:{port}', work,
                                                            scenario_work / 'derper.json'),
                                     env=env, stdout=relay_log, stderr=relay_log)
            processes.append(relay)
            fixture.wait_for(lambda: fixture.port_open(port), processes)
            control = f'https://localhost:{control_port}/'
            peer = subprocess.Popen([str(binaries / 'peer'), str(scenario_work), control, str(work / 'auth.key'),
                                     'key-expiry'], env=env, stdout=go_log, stderr=go_log)
            processes.append(peer)
            fixture.wait_for(lambda: (scenario_work / 'go-ready.json').exists(), processes)
            threading.Thread(target=serve, daemon=True).start()
            env.update(SWIFT_TAILSCALE_KEY_EXPIRY_DIR=str(scenario_work),
                       SWIFT_TAILSCALE_KEY_EXPIRY_CONTROL=f'https://localhost:{cut.port}/',
                       SWIFT_TAILSCALE_KEY_EXPIRY_CA=str(work / 'ca.pem'),
                       SWIFT_TAILSCALE_KEY_EXPIRY_AUTH=str(work / 'auth.key'))
            with (scenario_work / 'swift.log').open('w') as swift_log:
                subprocess.run([os.environ['SWIFT_TAILSCALE_KEY_EXPIRY_TEST_RUNNER'], '--testing-library',
                                'swift-testing', '--filter', 'TailscaleTests.NodeKeyExpiryLiveTests', '--no-parallel'],
                               env=env, stdout=swift_log, stderr=swift_log, timeout=200, check=True)
            peer.wait(timeout=10)
            if peer.returncode != 0:
                raise RuntimeError(f'Go fixture exited {peer.returncode}')
        if not one_test_passed((scenario_work / 'swift.log').read_text()):
            raise RuntimeError('expected exactly one enabled passing key expiry test')
        if any(not entry['result']['ok'] for entry in actions):
            raise RuntimeError(f'failed fixture actions: {actions}')
        print(json.dumps({'scenario': 'key-expiry', 'actions': [entry['request'] for entry in actions],
                          'artifacts': str(scenario_work)}), flush=True)
    finally:
        stop_event.set()
        cut.shutdown()
        (scenario_work / 'actions.json').write_text(json.dumps(actions, indent=2) + '\n')
        for process in reversed(processes):
            fixture.stop(process)
        shutil.rmtree(scenario_work / 'go-state', ignore_errors=True)
        for secret in (work / 'localhost.key', scenario_work / 'derper.json', scenario_work / 'swift-identity.json'):
            secret.unlink(missing_ok=True)


# OpenSSH ----------------------------------------------------------------------------------------------

@scenario('ssh', 'OpenSSH client against the Swift SSH server (or the Rust reference) over direct and DERP paths',
          replaces='interop-ssh.py', requires=('docker or sudo -n docker', 'openssl', 'curl', 'ssh', 'ssh-keygen'),
          options=[option('--runner', type=Path, help='the built SSH test runner (or, with --reference, the Rust '
                          'reference executable)'),
                   option('--reference', action='store_true', help='--runner is the pinned Rust reference executable'),
                   option('--samples', type=int, default=3),
                   option('--ssh-debug', action='store_true', help='retain verbose OpenSSH failure diagnostics'),
                   option('--output', type=Path, help='a new or empty directory inside .build'),
                   option('--scenario', action='append', choices=['direct', 'relay'],
                          help='repeatable; default: direct, relay')],
          check=lambda args, error: (
              (args.samples >= 1 or error('--samples must be positive'))
              and (args.runner is not None and args.runner.is_file() or error('--runner must name the built SSH test runner'))))
def ssh(run):
    """Go forwards local client streams through tsnet; production Swift never invokes Go."""
    args = run.args
    output = run.output(args.output, 'ssh-')
    print(f'SSH artifacts: {output}', flush=True)
    go = run.go()
    env = fixture.go_build_environment()
    run.peer_and_relay(go, output, 'ssh-forward', 'ssh-forward', env)
    run.live()
    artifacts = [*SOURCES, ROOT / 'Validation/Interop/GoConnectivity/cmd/ssh-forward/main.go',
                 args.runner.resolve(), output / 'ssh-forward', output / 'derper']
    if not args.reference:
        artifacts += hash_runner_libraries(args.runner)
    (output / 'provenance.json').write_text(json.dumps({
        'sha256': {str(path): sha256(path) for path in artifacts},
        'swift': subprocess.check_output(['swift', '--version'], text=True),
        'openssh': subprocess.run(['ssh', '-V'], capture_output=True, text=True, check=True).stderr,
        'gvisor_recovery': gvisor_reference.provenance(go),
    }, indent=2) + '\n')
    for name in args.scenario or ['direct', 'relay']:
        environment = fixture_environment(env, 'ssh', SWIFT_TAILSCALE_SSH_RUNNER=str(args.runner.resolve()),
                                          SWIFT_TAILSCALE_SSH_OUTPUT=str(output),
                                          SWIFT_TAILSCALE_SSH_REFERENCE='1' if args.reference else '0',
                                          SWIFT_TAILSCALE_SSH_SAMPLES=str(args.samples),
                                          SWIFT_TAILSCALE_SSH_DEBUG='1' if args.ssh_debug else '0',
                                          SWIFT_TAILSCALE_SSH_SCENARIO=name,
                                          SWIFT_TAILSCALE_CORE_API_RELAY_PORT=str(free_port()))
        with (output / f'{name}-fixture.log').open('w') as log:
            fixture.run_control_map(environment, log)
        print((output / f'{name}-result.json').read_text(), flush=True)


@callback('ssh')
def ssh_fixture(fixture_path, control_port):
    work = fixture.fixture_directory(fixture_path)
    output = Path(os.environ['SWIFT_TAILSCALE_SSH_OUTPUT'])
    name = os.environ['SWIFT_TAILSCALE_SSH_SCENARIO']
    reference = os.environ.get('SWIFT_TAILSCALE_SSH_REFERENCE') == '1'
    samples = int(os.environ.get('SWIFT_TAILSCALE_SSH_SAMPLES', '3'))
    port = os.environ['SWIFT_TAILSCALE_CORE_API_RELAY_PORT']
    directory = work / 'ssh'
    directory.mkdir()
    fixture.install_relay_certificate(work)
    env = fixture.relay_environment(
        work, name, SWIFT_TAILSCALE_SSH_DIR=str(directory), SWIFT_TAILSCALE_SSH_CONTROL=f'https://localhost:{control_port}/',
        SWIFT_TAILSCALE_SSH_CA=str(work / 'ca.pem'), SWIFT_TAILSCALE_SSH_AUTH=str(work / 'auth.key'))
    if reference:
        env['SWIFT_TAILSCALE_BENCHMARK_CA_DER'] = str(fixture.write_ca_der(work / 'ca.pem', directory / 'ca.der'))
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(directory / 'host-key')], check=True)
    processes = []
    logs = []
    try:
        def start(label, command):
            log = (output / f'{name}-{label}.log').open('w')
            logs.append(log)
            process = subprocess.Popen(command, env=env, stdout=log, stderr=log)
            processes.append(process)
            return process

        start('relay', fixture.derper_command(output / 'derper', f'127.0.0.1:{port}', work, directory / 'derper.json'))
        peer = start('go', [str(output / 'ssh-forward'), str(directory), env['SWIFT_TAILSCALE_SSH_CONTROL'],
                            str(work / 'auth.key'), name])
        fixture.wait_for(lambda: (directory / 'go-ready').exists(), processes)
        command = [os.environ['SWIFT_TAILSCALE_SSH_RUNNER']]
        if not reference:
            command += ['--testing-library', 'swift-testing', '--filter', 'SSHNativeTests', '--no-parallel']
        swift = start('swift', command)
        fixture.wait_for(lambda: (directory / 'forward-ready').exists(), processes)
        ready = json.loads((directory / 'swift-ready.json').read_text())
        address, local_port = (directory / 'forward-ready').read_text().rsplit(':', 1)
        known = directory / 'known_hosts'
        known.write_text('swift-tailscale-fixture ' + ready['hostKey'] + '\n')
        base = ['ssh', '-F', '/dev/null', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
                '-o', f'UserKnownHostsFile={known}', '-o', 'GlobalKnownHostsFile=/dev/null',
                '-o', 'HostKeyAlias=swift-tailscale-fixture', '-o', 'ConnectTimeout=10',
                '-o', 'PreferredAuthentications=none',
                '-o', 'Ciphers=aes256-gcm@openssh.com', '-o', 'KexAlgorithms=curve25519-sha256',
                '-o', 'HostKeyAlgorithms=ssh-ed25519',
                '-o', 'LogLevel=' + ('DEBUG3' if os.environ.get('SWIFT_TAILSCALE_SSH_DEBUG') == '1' else 'ERROR'),
                '-p', local_port, '-l', 'test']
        results = []

        def exchange(label, payload, options=(), command='echo'):
            start_time = time.monotonic_ns()
            try:
                completed = subprocess.run([*base, *options, address, *([command] if command is not None else [])],
                                           input=payload, capture_output=True, timeout=35)
            except subprocess.TimeoutExpired as error:
                (output / f'{name}-{label}-timeout.json').write_text(json.dumps({
                    'sent': len(payload), 'received': len(error.stdout or b''),
                    'stderr': (error.stderr or b'').decode(errors='replace'),
                }, indent=2) + '\n')
                raise
            elapsed = time.monotonic_ns() - start_time
            if completed.returncode or completed.stdout != payload:
                (output / f'{name}-{label}-stderr.txt').write_bytes(completed.stderr)
                raise RuntimeError(f'{label}: exit {completed.returncode}, received {len(completed.stdout)}/'
                                   f'{len(payload)} bytes')
            results.append({'name': label, 'bytes': len(payload), 'nanoseconds': elapsed})
            (output / f'{name}-exchanges.json').write_text(json.dumps(results, indent=2) + '\n')
            if os.environ.get('SWIFT_TAILSCALE_SSH_DEBUG') == '1':
                (output / f'{name}-{label}-stderr.txt').write_bytes(completed.stderr)

        deadline = time.monotonic() + 30
        while True:
            exchange('path-warmup', b'path\n')
            if (directory / 'path-ready').exists():
                break
            if time.monotonic() >= deadline:
                raise RuntimeError('requested path did not become observable')
            time.sleep(.1)
        # One authenticated connection carries several separately opened channels.
        control = directory / 'cm'
        exchange('pty', b'terminal\n', ['-tt'])
        exchange('shell', b'shell\n', ['-T'], command=None)
        rejected = subprocess.run([*base, address, 'unsupported'], input=b'', capture_output=True, timeout=10)
        (output / f'{name}-unsupported-stderr.txt').write_bytes(rejected.stderr)
        if rejected.returncode == 0 or b'exec request failed' not in rejected.stderr:
            raise RuntimeError('Expected an explicit SSH rejection of the unsupported exec request')
        for index in range(samples):
            exchange(f'setup-{index}', bytes(range(256)) * 16)
        master = start('master', [*base, '-M', '-N', '-S', str(control), address])
        fixture.wait_for(control.exists, processes)
        for index in range(samples):
            exchange(f'multiplex-{index}', bytes(range(256)) * 16, ['-S', str(control)])
        for index in range(samples):
            exchange(f'bulk-{index}', bytes(range(256)) * 4096, ['-S', str(control)])
        subprocess.run([*base, '-S', str(control), '-O', 'exit', address], check=True, capture_output=True, timeout=10)
        master.wait(timeout=10)
        processes.remove(master)
        (directory / 'openssh-done').write_text('complete')
        swift.wait(timeout=30)
        if swift.returncode:
            raise RuntimeError(f'Swift runner exited {swift.returncode}')
        peer.wait(timeout=15)
        if peer.returncode:
            raise RuntimeError(f'Go forwarder exited {peer.returncode}')
        report = (output / f'{name}-swift.log').read_text()
        if reference and 'SSH_REFERENCE complete' not in report:
            raise RuntimeError('Reference completion evidence missing')
        if not reference and not one_test_passed(report):
            raise RuntimeError('Expected one enabled passing SSH native test')
        observed = json.loads((directory / 'go-result.json').read_text())
        if observed != {'path': name, 'joined': True}:
            raise RuntimeError(f'Incomplete path/cleanup evidence: {observed}')
        (output / f'{name}-result.json').write_text(json.dumps({
            **observed, 'implementation': 'rust' if reference else 'swift', 'unsupported_exec_rejected': True,
            'openssh': results}, indent=2) + '\n')
    finally:
        observation = directory / 'path-observation'
        if observation.exists():
            shutil.copyfile(observation, output / f'{name}-path-observation.txt')
        for process in reversed(processes):
            fixture.stop(process)
        for log in logs:
            log.close()
        shutil.rmtree(directory / 'go-state', ignore_errors=True)
        for path in [directory / 'derper.json', directory / 'host-key', work / 'localhost.key']:
            path.unlink(missing_ok=True)

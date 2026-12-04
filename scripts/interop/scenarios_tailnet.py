"""Scenarios on a disposable, pinned Headscale tailnet (Docker, or SWIFT_TAILSCALE_HEADSCALE_BINARY).

interop-control-map.sh hosts the fixture: it creates the control server, CA
and reusable auth key, then re-invokes live.py with `--fixture DIRECTORY
--control-port PORT` through one of its runner hooks; SWIFT_TAILSCALE_LIVE_CALLBACK
names the callback below. No host TUN, routing, DNS or firewall changes;
http-examples and the tcp-bridge application mode use a private mount
namespace (sudo -n unshare) for the fixture CA trust store.
"""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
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


def fixture_environment(env, name, hook='SWIFT_TAILSCALE_FOUR_WAY_RUNNER', **values):
    """The environment that makes interop-control-map.sh call back into live.py for `name`."""
    return dict(env, **{hook: str(LIVE), CALLBACK: name}, **values)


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


# Managed proxy and the HTTP examples ---------------------------------------------------------------

@scenario('managed-proxy', 'Managed proxy with AsyncHTTPClient (ProxyNativeTests) against a Go HTTP/HTTPS peer',
          replaces='interop-managed-proxy.py', requires=('docker or sudo -n docker', 'openssl', 'curl'),
          options=[option('--runner', type=Path, required=True, help='the built ClientExampleTests runner'),
                   option('--output', type=Path, help='a new or empty directory inside .build'),
                   option('--scenario', action='append', choices=['direct', 'relay'],
                          help='repeatable; default: direct, relay')],
          check=lambda args, error: (args.runner.is_file() or
                                     error('--runner must name the built ClientExampleTests runner')))
def managed_proxy(run):
    args = run.args
    output = run.output(args.output, 'managed-proxy-')
    print(f'Proxy artifacts: {output}', flush=True)
    go = run.go()
    env = fixture.go_build_environment()
    run.peer_and_relay(go, output, 'proxy-http', 'proxy-http', env)
    run.live()
    runner = args.runner.resolve()
    artifacts = [runner, output / 'proxy-http', output / 'derper', *hash_runner_libraries(args.runner)]
    (output / 'provenance.json').write_text(json.dumps({
        'sha256': {str(path): sha256(path) for path in artifacts},
        'swift_toolchain': subprocess.check_output(['swift', '--version'], text=True),
        'resolved_sha256': {os.path.relpath(path, ROOT): sha256(path) for path in [
            ROOT / 'Package.resolved',
            ROOT.parent / 'swift-tailscale-async-http-client/Validation/AsyncHTTPClientFetch/Package.resolved']},
        'gvisor_recovery': gvisor_reference.provenance(go),
        'go_build_info': go_build_info(go, output, ['proxy-http', 'derper'], env),
    }, indent=2) + '\n')
    for name in args.scenario or ['direct', 'relay']:
        environment = fixture_environment(env, 'managed-proxy', SWIFT_TAILSCALE_PROXY_RUNNER=str(runner),
                                          SWIFT_TAILSCALE_PROXY_OUTPUT=str(output),
                                          SWIFT_TAILSCALE_PROXY_SCENARIO=name,
                                          SWIFT_TAILSCALE_CORE_API_RELAY_PORT=str(free_port()))
        with (output / f'{name}-fixture.log').open('w') as log:
            fixture.run_control_map(environment, log)
        print((output / f'{name}-result.json').read_text(), flush=True)


@callback('managed-proxy')
def managed_proxy_fixture(fixture_path, control_port):
    work = fixture.fixture_directory(fixture_path)
    output = Path(os.environ['SWIFT_TAILSCALE_PROXY_OUTPUT'])
    name = os.environ['SWIFT_TAILSCALE_PROXY_SCENARIO']
    port = os.environ['SWIFT_TAILSCALE_CORE_API_RELAY_PORT']
    directory = work / 'proxy'
    directory.mkdir()
    fixture.install_relay_certificate(work)
    with (output / f'{name}-certificate.log').open('w') as log:
        fixture.issue_certificate(work, directory, 'go-proxy.registration.test', log)
    env = fixture.relay_environment(work, name)
    processes = []
    try:
        with (output / f'{name}-relay.log').open('w') as relay_log, (output / f'{name}-go.log').open('w') as go_log:
            relay = subprocess.Popen(fixture.derper_command(output / 'derper', f'127.0.0.1:{port}', work,
                                                            directory / 'derper.json'),
                                     env=env, stdout=relay_log, stderr=relay_log)
            processes.append(relay)
            peer = subprocess.Popen([str(output / 'proxy-http'), str(directory), f'https://localhost:{control_port}/',
                                     str(work / 'auth.key'), name], env=env, stdout=go_log, stderr=go_log)
            processes.append(peer)
            fixture.wait_for(lambda: (directory / 'go-ready.json').exists(), processes)
            env.update(SWIFT_TAILSCALE_PROXY_DIR=str(directory),
                       SWIFT_TAILSCALE_PROXY_CONTROL=f'https://localhost:{control_port}/',
                       SWIFT_TAILSCALE_PROXY_CA=str(work / 'ca.pem'), SWIFT_TAILSCALE_PROXY_AUTH=str(work / 'auth.key'))
            with (output / f'{name}-swift.log').open('w') as log:
                subprocess.run([os.environ['SWIFT_TAILSCALE_PROXY_RUNNER'], '--testing-library', 'swift-testing',
                                '--filter', 'ProxyNativeTests', '--no-parallel'],
                               env=env, stdout=log, stderr=log, check=True, timeout=175)
            if not one_test_passed((output / f'{name}-swift.log').read_text()):
                raise RuntimeError('Expected one enabled passing native proxy test')
            peer.wait(timeout=10)
            if peer.returncode:
                raise RuntimeError(f'Go peer exited {peer.returncode}')
            result = json.loads((directory / 'go-result.json').read_text())
            if result != {'path': name, 'families': 2, 'http': True, 'https': True}:
                raise RuntimeError(f'Incomplete acceptance: {result}')
            (output / f'{name}-result.json').write_text(json.dumps(result, indent=2) + '\n')
    finally:
        for process in reversed(processes):
            fixture.stop(process)
        shutil.rmtree(directory / 'go-state', ignore_errors=True)
        for secret in [directory / 'proxy.key', directory / 'derper.json', work / 'localhost.key']:
            secret.unlink(missing_ok=True)


def check_http_examples(args, error):
    if platform.system() != 'Linux':
        error('The disposable trust-store fixture requires Linux; run the examples normally against a trusted '
              'control service on other hosts')
    if args.server is None or not args.server.is_file() or args.client is None or not args.client.is_file():
        error('--server and --client must name the built public example executables')


@scenario('http-examples', 'Public Hummingbird Hello server and AHC fetch client on disposable nodes',
          replaces='interop-http-examples.py', requires=('Linux', 'docker or sudo -n docker', 'openssl', 'curl',
                                                         'sudo -n unshare (trust-store mount)'),
          options=[option('--server', type=Path, help='the built Hello example executable'),
                   option('--client', type=Path, help='the built AsyncHTTPClientFetch executable'),
                   option('--output', type=Path, help='a new or empty directory inside .build (required)'),
                   option('--workloads', action='store_true',
                          help='compare bounded small/large request batches with an OS-loopback control')],
          check=check_http_examples)
def http_examples(run):
    """A public-API setup/payload/cleanup check; Go-peer tests establish the observed paths separately."""
    args = run.args
    output = run.output(args.output)
    go = run.go()
    env = fixture.go_build_environment()
    with (output / 'relay-build.log').open('w') as log:
        run.go_build(go, 'GoDERP', 'tailscale.com/cmd/derper', output / 'derper', env, log=log)
    run.live()
    artifacts = [args.server.resolve(), args.client.resolve(), output / 'derper']
    locks = ['Package.resolved', '../swift-tailscale-hummingbird/Validation/HummingbirdHello/Package.resolved',
             '../swift-tailscale-async-http-client/Validation/AsyncHTTPClientFetch/Package.resolved']
    (output / 'provenance.json').write_text(json.dumps({
        'sha256': {str(path): sha256(path) for path in artifacts},
        'resolved_sha256': {name: sha256(ROOT / name) for name in locks},
        'swift_toolchain': subprocess.check_output(['swift', '--version'], text=True),
        'control_trust': 'existing linux_trust.py private mount namespace; root dropped before examples execute',
        'relay_build': subprocess.check_output([go, 'version', '-m', str(output / 'derper')], env=env, text=True),
    }, indent=2) + '\n')
    env = fixture_environment(env, 'http-examples', SWIFT_TAILSCALE_HTTP_EXAMPLES_WORKLOADS='1' if args.workloads else '0',
                              SWIFT_TAILSCALE_HTTP_EXAMPLES_SERVER=str(args.server.resolve()),
                              SWIFT_TAILSCALE_HTTP_EXAMPLES_CLIENT=str(args.client.resolve()),
                              SWIFT_TAILSCALE_HTTP_EXAMPLES_OUTPUT=str(output),
                              SWIFT_TAILSCALE_CORE_API_RELAY_PORT=str(free_port()))
    with (output / 'fixture.log').open('w') as log:
        fixture.run_control_map(env, log)
    print((output / 'result.json').read_text())


@callback('http-examples')
def http_examples_fixture(fixture_path, control_port):
    work = fixture.fixture_directory(fixture_path)
    output = Path(os.environ['SWIFT_TAILSCALE_HTTP_EXAMPLES_OUTPUT'])
    fixture.install_relay_certificate(work)
    env = dict(os.environ, SSL_CERT_FILE=str(work / 'ca.pem'),
               TS_CONTROL_URL=f'https://localhost:{control_port}/',
               TS_AUTHKEY=(work / 'auth.key').read_text(), GOMAXPROCS='1')
    client_enrollment = ['--control-url', env['TS_CONTROL_URL'], '--auth-key-file', str(work / 'auth.key')]
    processes = []
    measurements = []

    def public_command(name, command):
        # Only the server enrolls from the environment; clients take flags.
        keys = {'PATH', 'HOME', 'USER', 'LANG', 'LD_LIBRARY_PATH', 'TS_CONTROL_URL',
                'TS_AUTHKEY', 'GOMAXPROCS', 'ASAN_OPTIONS', 'TSAN_OPTIONS'}
        if name != 'server':
            keys -= {'TS_CONTROL_URL', 'TS_AUTHKEY'}
        return fixture.linux_trust_command(work / f'example-trust-{name}.json', work / 'ca.pem', command,
                                           {k: v for k, v in env.items() if k in keys})

    try:
        with (output / 'relay.log').open('w') as relay_log, (output / 'server.log').open('w') as server_log:
            relay = subprocess.Popen(fixture.derper_command(output / 'derper',
                                                            '127.0.0.1:' + env['SWIFT_TAILSCALE_CORE_API_RELAY_PORT'],
                                                            work, work / 'example-derper.json'),
                                     env=env, stdout=relay_log, stderr=relay_log)
            processes.append(relay)
            server = subprocess.Popen(public_command('server', ['stdbuf', '-oL', env['SWIFT_TAILSCALE_HTTP_EXAMPLES_SERVER']]),
                                      env=env, stdout=server_log, stderr=server_log)
            processes.append(server)
            fixture.wait_for(lambda: 'Serving http://' in (output / 'server.log').read_text(), processes)
            match = re.search(r'Serving (http://[^\s]+)', (output / 'server.log').read_text())
            if match is None:
                raise RuntimeError('missing public server address')
            urls = [match[1], 'http://hummingbird-example.registration.test:8080/index.html']
            results = []
            for index, url in enumerate(urls):
                with (output / f'client-{index}.log').open('w') as client_log:
                    subprocess.run(public_command(f'client-{index}', [
                        'stdbuf', '-oL', env['SWIFT_TAILSCALE_HTTP_EXAMPLES_CLIENT'], 'tailnet', *client_enrollment, url,
                    ]), env=env, stdout=client_log, stderr=client_log, check=True, timeout=60)
                report = (output / f'client-{index}.log').read_text()
                expected = (ROOT.parent / 'swift-tailscale-hummingbird/Validation/HummingbirdHello/Sources/Hello/www/'
                            'index.html').read_text()
                if expected not in report:
                    raise RuntimeError('missing exact bundled example response')
                results.append({'url': url, 'client_exit': 0, 'bundled_index': True})
            failure_url = urls[1].removesuffix('index.html') + 'missing-fetch-route'
            with (output / 'client-http-failure.log').open('w') as client_log:
                failure = subprocess.run(public_command('client-http-failure', [
                    'stdbuf', '-oL', env['SWIFT_TAILSCALE_HTTP_EXAMPLES_CLIENT'], 'tailnet', *client_enrollment,
                    failure_url,
                ]), env=env, stdout=client_log, stderr=client_log, timeout=60)
            failure_report = (output / 'client-http-failure.log').read_text()
            if failure.returncode != 1 or 'httpStatus(404)' not in failure_report:
                raise RuntimeError('HTTP failure did not survive joined client/service cleanup')
            if env.get('SWIFT_TAILSCALE_HTTP_EXAMPLES_WORKLOADS') == '1':
                with (output / 'socket-server.log').open('w') as socket_log:
                    socket_server = subprocess.Popen(['stdbuf', '-oL', env['SWIFT_TAILSCALE_HTTP_EXAMPLES_SERVER'],
                                                      '--socket'], env=env, stdout=socket_log, stderr=socket_log)
                    processes.append(socket_server)
                    fixture.wait_for(lambda: 'Server started' in (output / 'socket-server.log').read_text(), processes)
                    for sample in range(3):
                        for size, count in [(256, 100), (1048576, 8)]:
                            for concurrency in [1, 4]:
                                for fresh in [False, True]:
                                    for direct in ([True, False] if sample % 2 == 0 else [False, True]):
                                        tag = f'{sample}-{size}-{concurrency}-{fresh}-{direct}'
                                        origin = 'http://127.0.0.1:8080/' if direct else urls[1].removesuffix('index.html')
                                        command = ['stdbuf', '-oL', env['SWIFT_TAILSCALE_HTTP_EXAMPLES_CLIENT'],
                                                   'direct' if direct else 'tailnet', '--requests', str(count),
                                                   '--concurrency', str(concurrency), '--bytes', str(size)]
                                        if fresh:
                                            command.append('--fresh')
                                        if not direct:
                                            command.extend(client_enrollment)
                                        command.append(origin + f'bytes/{size}')
                                        with (output / f'workload-{tag}.log').open('w') as log:
                                            subprocess.run(public_command(tag, command), env=env, stdout=log,
                                                           stderr=log, check=True, timeout=90)
                                        reports = [line for line in (output / f'workload-{tag}.log').read_text().splitlines()
                                                   if line.startswith('HTTP_FETCH ')]
                                        if len(reports) != 1:
                                            raise RuntimeError('Missing workload measurement: ' + tag)
                                        measurement = dict(field.split('=', 1) for field in reports[0].split()[1:])
                                        measurement.update(sample=sample, size=size, socket=direct,
                                                           path='OS loopback' if direct else 'not classified')
                                        measurements.append(measurement)
                                        (output / 'measurements.json').write_text(json.dumps(measurements, indent=2) + '\n')
            if server.poll() is not None:
                raise RuntimeError('server stopped unexpectedly')
            server.terminate()
            server.wait(timeout=30)
            if server.returncode != 0:
                raise RuntimeError(f'SIGTERM server cleanup failed: {server.returncode}')
            (output / 'result.json').write_text(json.dumps({
                'requests': results, 'path': 'not classified',
                'client_cleanup': 'normal exit after joined shutdown',
                'client_failure': {'url': failure_url, 'exit': failure.returncode,
                                   'original_http_status': 404, 'joined_shutdown': True},
                'server_cleanup': 'SIGTERM normal exit after joined listener/node shutdown',
                'server_exit': server.returncode,
            }, indent=2) + '\n')
    finally:
        for process in reversed(processes):
            fixture.stop(process)
        for name in ['localhost.key', 'example-derper.json']:
            (work / name).unlink(missing_ok=True)
        for config in work.glob('example-trust-*.json'):
            config.unlink()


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


# Hummingbird/native TCP bridge -------------------------------------------------------------------------

def check_tcp_bridge(args, error):
    if not 1 <= args.http_samples <= 256:
        error('--http-samples must be in 1...256')
    if (args.http_fast_only or args.perf or args.http_samples != 6) and not args.http_performance:
        error('HTTP diagnostic options require --http-performance')
    if args.application and (args.trace or args.http_performance):
        error('Application lifecycle acceptance is separate from timed diagnostics')
    if args.grpc_runner and not args.application:
        error('--grpc-runner requires --application')
    if args.grpc_runner is not None and not args.grpc_runner.is_file():
        error('--grpc-runner must name the built gRPC test runner')
    if args.runner is None or not args.runner.is_file():
        error('--runner must name the built TailscaleHummingbirdTests runner')


@scenario('tcp-bridge', 'Hummingbird/native TCP bridge (BridgeNativeTests) against a Go HTTP peer, direct and relay',
          replaces='interop-tcp-bridge.py', requires=('docker or sudo -n docker', 'openssl', 'curl',
                                                      'sudo -n unshare (--application)', 'sudo -n perf (--perf)'),
          options=[option('--runner', type=Path, help='the built TailscaleHummingbirdTests runner'),
                   option('--application', action='store_true',
                          help='validate shared example and lifecycle composition; separate from timed workloads'),
                   option('--grpc-runner', type=Path, help='also run the existing shared-node gRPC composition test'),
                   option('--output', type=Path, help='a new or empty directory inside .build'),
                   option('--scenario', action='append', choices=['direct', 'relay'],
                          help='repeatable; default: direct, relay'),
                   option('--trace', action='store_true',
                          help='capture synthetic peer packets and per-iteration echo times; diagnostic only'),
                   option('--http-performance', action='store_true', help='measure streamed HTTP with fast/slow readers'),
                   option('--http-samples', type=int, default=6, help='HTTP samples per reader mode, 1...256'),
                   option('--http-fast-only', action='store_true', help='sustained fast HTTP diagnostic'),
                   option('--perf', action='store_true',
                          help='attach perf to Swift; use request windows for attribution (was --profile)')],
          check=check_tcp_bridge)
def tcp_bridge(run):
    """The callback uses the shared fixture hook; no host TUN, DNS or routing changes."""
    args = run.args
    output = run.output(args.output, 'tcp-bridge-')
    print(f'Bridge artifacts: {output}', flush=True)
    go = run.go()
    env = fixture.go_build_environment()
    env.pop('SWIFT_TAILSCALE_BRIDGE_APPLICATION', None)
    env.pop('SWIFT_TAILSCALE_BRIDGE_GRPC_RUNNER', None)
    run.peer_and_relay(go, output, 'bridge-http', 'bridge-http', env)
    run.live()
    if args.application:
        env['SWIFT_TAILSCALE_BRIDGE_APPLICATION'] = '1'
    if args.grpc_runner:
        env['SWIFT_TAILSCALE_BRIDGE_GRPC_RUNNER'] = str(args.grpc_runner.resolve())
    artifacts = [args.runner.resolve(), output / 'bridge-http', output / 'derper']
    runners = [args.runner.resolve()]
    if args.grpc_runner:
        runners.append(args.grpc_runner.resolve())
        artifacts.append(args.grpc_runner.resolve())
    for runner in runners:
        artifacts += hash_runner_libraries(runner)
    (output / 'provenance.json').write_text(json.dumps({
        'diagnostics': {'application': args.application, 'grpc_composition': args.grpc_runner is not None,
                        'trace': args.trace, 'http_performance': args.http_performance,
                        'process_metrics': args.trace or args.http_performance,
                        'http_samples': args.http_samples, 'http_fast_only': args.http_fast_only,
                        'profile': args.perf},
        'diagnostic_sources_sha256': {
            str(path.relative_to(ROOT)): sha256(path)
            for path in [*SOURCES, ROOT / 'scripts/tcp_bridge_capture.py',
                         ROOT / 'scripts/process_observation.py',
                         ROOT / 'Validation/Interop/GoConnectivity/cmd/bridge-http/main.go',
                         ROOT / 'Validation/Interop/GoConnectivity/cmd/bridge-http/diagnostics.go',
                         ROOT / 'Validation/Interop/GoConnectivity/cmd/bridge-http/example.go']},
        'sha256': {str(path): sha256(path) for path in artifacts},
        'gvisor_recovery': gvisor_reference.provenance(go),
        'go_build_info': go_build_info(go, output, ['bridge-http', 'derper'], env),
    }, indent=2) + '\n')
    if args.trace or args.http_performance:
        env['SWIFT_TAILSCALE_BRIDGE_METRICS'] = '1'
    if args.trace:
        env['SWIFT_TAILSCALE_BRIDGE_TRACE'] = '1'
    if args.http_performance:
        env['SWIFT_TAILSCALE_BRIDGE_HTTP_PERFORMANCE'] = '1'
        env['SWIFT_TAILSCALE_BRIDGE_HTTP_SAMPLES'] = str(args.http_samples)
    if args.http_fast_only:
        env['SWIFT_TAILSCALE_BRIDGE_HTTP_FAST_ONLY'] = '1'
    if args.perf:
        env['SWIFT_TAILSCALE_BRIDGE_PROFILE'] = '1'
    for name in args.scenario or ['direct', 'relay']:
        environment = fixture_environment(env, 'tcp-bridge', SWIFT_TAILSCALE_BRIDGE_RUNNER=str(args.runner.resolve()),
                                          SWIFT_TAILSCALE_BRIDGE_OUTPUT=str(output),
                                          SWIFT_TAILSCALE_BRIDGE_SCENARIO=name,
                                          SWIFT_TAILSCALE_CORE_API_RELAY_PORT=str(free_port()))
        with (output / f'{name}-fixture.log').open('w') as log:
            fixture.run_control_map(environment, log)
        result = output / f'{name}-result.json'
        skipped = output / f'{name}-skipped.json'
        print((result if result.exists() else skipped).read_text(), flush=True)


def bridge_trusted_command(work, name, command, env):
    # The ordinary NodeService client trusts the fixture CA through the
    # public examples' private trust-store mount.
    keys = {'PATH', 'HOME', 'USER', 'LANG', 'LD_LIBRARY_PATH', 'GOMAXPROCS',
            'ASAN_OPTIONS', 'TSAN_OPTIONS', 'SSL_CERT_FILE'}
    environment = {key: value for key, value in env.items() if key in keys or key.startswith('SWIFT_TAILSCALE_BRIDGE_')}
    return fixture.linux_trust_command(work / f'bridge-trust-{name}.json', work / 'ca.pem', command, environment)


@callback('tcp-bridge')
def tcp_bridge_fixture(fixture_path, control_port):
    work = fixture.fixture_directory(fixture_path)
    output = Path(os.environ['SWIFT_TAILSCALE_BRIDGE_OUTPUT'])
    name = os.environ['SWIFT_TAILSCALE_BRIDGE_SCENARIO']
    port = os.environ['SWIFT_TAILSCALE_CORE_API_RELAY_PORT']
    control = f'https://localhost:{control_port}/'
    run_dir = work / 'bridge'
    run_dir.mkdir()
    fixture.install_relay_certificate(work)
    env = fixture.relay_environment(work, name, SWIFT_TAILSCALE_HTTP_ASSETS=str(
        ROOT.parent / 'swift-tailscale-hummingbird/Validation/HummingbirdHello/Sources/Hello/www'))
    processes = []
    try:
        with (output / f'{name}-derper.log').open('w') as relay_log, (output / f'{name}-go.log').open('w') as go_log:
            relay = subprocess.Popen(fixture.derper_command(output / 'derper', f'127.0.0.1:{port}', work,
                                                            run_dir / 'derper.json'),
                                     env=env, stdout=relay_log, stderr=relay_log)
            processes.append(relay)
            peer = subprocess.Popen([str(output / 'bridge-http'), str(run_dir), control, str(work / 'auth.key'), name],
                                    env=env, stdout=go_log, stderr=go_log)
            processes.append(peer)
            fixture.wait_for(lambda: (run_dir / 'go-ready').exists(), processes)
            env.update(SWIFT_TAILSCALE_BRIDGE_DIR=str(run_dir), SWIFT_TAILSCALE_BRIDGE_CONTROL=control,
                       SWIFT_TAILSCALE_BRIDGE_CA=str(work / 'ca.pem'), SWIFT_TAILSCALE_BRIDGE_AUTH=str(work / 'auth.key'),
                       SWIFT_TAILSCALE_BRIDGE_TLS_CERT=str(work / 'server.pem'),
                       SWIFT_TAILSCALE_BRIDGE_TLS_KEY=str(work / 'server.key'))
            with (output / f'{name}-swift.log').open('w') as swift_log:
                command = [os.environ['SWIFT_TAILSCALE_BRIDGE_RUNNER'], '--testing-library', 'swift-testing',
                           '--filter', 'BridgeNativeTests', '--no-parallel']
                if env.get('SWIFT_TAILSCALE_BRIDGE_APPLICATION') == '1':
                    command = bridge_trusted_command(work, 'http', command, env)
                if env.get('SWIFT_TAILSCALE_BRIDGE_METRICS') == '1':
                    run_observed(command, env, swift_log, output / f'{name}-process.json')
                else:
                    subprocess.run(command, env=env, stdout=swift_log, stderr=swift_log, check=True, timeout=175)
            report = (output / f'{name}-swift.log').read_text()
            if continuation_skip(report, name):
                (output / f'{name}-skipped.json').write_text(json.dumps({
                    'path': name, 'status': 'skipped', 'accepted': False,
                    'reason': 'swiftlang/swift#93179: live relay continuation-runtime exception',
                }, indent=2) + '\n')
                return
            peer.wait(timeout=10)
            if peer.returncode:
                raise RuntimeError(f'Go bridge peer exited {peer.returncode}')
            if grpc_runner := env.get('SWIFT_TAILSCALE_BRIDGE_GRPC_RUNNER'):
                with (output / f'{name}-grpc.log').open('w') as grpc_log:
                    subprocess.run(bridge_trusted_command(work, 'grpc', [
                        grpc_runner, '--testing-library', 'swift-testing', '--filter', 'OwnershipTests/sharedNode',
                        '--no-parallel'], env), env=env, stdout=grpc_log, stderr=grpc_log, check=True, timeout=120)
                grpc_report = (output / f'{name}-grpc.log').read_text()
                if 'with 1 test ' not in grpc_report or 'passed' not in grpc_report:
                    raise RuntimeError('expected one selected gRPC shared-node test')
                if 'skipped' in grpc_report:
                    if not grpc_provider_skip(grpc_report):
                        raise RuntimeError('unexpected gRPC execution skip')
                    grpc_result = {'status': 'skipped', 'accepted': False, 'reason': 'existing gRPC provider TSan exception'}
                else:
                    grpc_result = json.loads((run_dir / 'swift-grpc-composition.json').read_text())
                    if grpc_result != {'shared_clients': True, 'joined_server_shutdown': True, 'joined_node_shutdown': True}:
                        raise RuntimeError(f'incomplete gRPC composition: {grpc_result}')
                (output / f'{name}-grpc-result.json').write_text(json.dumps(grpc_result, indent=2) + '\n')
            if env.get('SWIFT_TAILSCALE_BRIDGE_METRICS') == '1':
                context = ssl.create_default_context(cafile=str(work / 'ca.pem'))
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                                     urllib.request.HTTPSHandler(context=context))
                with opener.open(f'https://localhost:{port}/debug/vars', timeout=5) as response:
                    metrics = json.load(response)
                with opener.open(f'https://localhost:{port}/debug/varz', timeout=5) as response:
                    prometheus = response.read().decode('utf-8')
                drops = [line for line in prometheus.splitlines()
                         if line.startswith(('derp_packets_dropped', 'derp_bytes_dropped'))]
                if not drops:
                    raise RuntimeError('relay drop metrics selection is empty')
                (output / f'{name}-relay-drops.txt').write_text('\n'.join(drops) + '\n')
                (output / f'{name}-relay-metrics.json').write_text(
                    json.dumps({key: value for key, value in metrics.items()
                                if key == 'derp' or key.startswith('derp_')}, indent=2) + '\n')
        report = (output / f'{name}-swift.log').read_text()
        if not bridge_test_passed(report):
            raise RuntimeError('expected exactly one enabled passing bridge test')
        result = json.loads((run_dir / 'go-result.json').read_text())
        if env.get('SWIFT_TAILSCALE_BRIDGE_APPLICATION') == '1':
            composition = json.loads((run_dir / 'swift-composition.json').read_text())
            if result.get('example_parity') is not True:
                raise RuntimeError('incomplete HTTP example parity')
            if composition != {'shared_clients': True, 'joined_node_shutdown': True} and not http_composition_skip(
                    composition, report):
                raise RuntimeError(f'incomplete HTTP example/lifecycle composition: {composition}')
            result['composition'] = composition
        if result['path'] != name or result['families'] != 2:
            raise RuntimeError(f'wrong path/family proof: {result}')
        for key in ['route', 'half_close', 'slow_reader', 'abort_recovery', 'configured_tls']:
            if result[key] is not True:
                raise RuntimeError(f'missing {key} acceptance')
        if env.get('SWIFT_TAILSCALE_BRIDGE_TRACE') == '1':
            summary = tcp_bridge_capture.summarize(run_dir / 'packets.pcap', result)
            summary['capture_stop'] = json.loads((run_dir / 'capture-stop.json').read_text())
            (output / f'{name}-capture-summary.json').write_text(json.dumps(summary, indent=2) + '\n')
        (output / f'{name}-result.json').write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps(result), flush=True)
    finally:
        for process in reversed(processes):
            fixture.stop(process)
        # Payload completion is not acceptance when Swift cleanup fails. Keep
        # the peer's evidence under an explicitly unaccepted name in that case.
        peer_result = run_dir / 'go-result.json'
        if peer_result.is_file() and not (output / f'{name}-result.json').exists():
            shutil.copyfile(peer_result, output / f'{name}-unaccepted-result.json')
        if (run_dir / 'packets.pcap').exists():
            shutil.copyfile(run_dir / 'packets.pcap', output / f'{name}-packets.pcap')
        if (run_dir / 'capture-stop.json').exists():
            shutil.copyfile(run_dir / 'capture-stop.json', output / f'{name}-capture-stop.json')
        shutil.rmtree(run_dir / 'go-state', ignore_errors=True)
        for config in work.glob('bridge-trust-*.json'):
            config.unlink()
        for secret in [work / 'localhost.key', run_dir / 'derper.json']:
            secret.unlink(missing_ok=True)


def continuation_skip(report, scenario):
    """Only the test-local, version-gated relay exception is an accepted skip."""
    return (scenario == 'relay' and 'with 1 test ' in report and 'skipped' in report
            and 'swiftlang/swift#93179: live relay continuation-runtime exception' in report
            and 'WARNING: ThreadSanitizer' not in report and '✘' not in report)


def bridge_test_passed(report):
    """A subscenario marker must not hide a skipped test or sanitizer failure."""
    return ('with 1 test ' in report and 'passed' in report
            and not any('Test ' in line and ' skipped' in line for line in report.splitlines())
            and 'WARNING: ThreadSanitizer' not in report and '✘' not in report)


def http_composition_skip(composition, report):
    """Recognize only the explicitly recorded live shared-client subscenario."""
    reason = 'Linux arm64 Swift 6.4.1-6.4.3 proxy Mutex TSan report'
    return (composition == {'status': 'skipped', 'accepted': False, 'reason': reason}
            and 'Shared HTTP clients skipped: ' + reason in report
            and 'WARNING: ThreadSanitizer' not in report and '✘' not in report)


def grpc_provider_skip(report):
    """Recognize only the existing shared-node definition's provider exception."""
    return ('with 1 test ' in report and 'skipped' in report
            and 'Independent gRPC clients share a running node and event-loop group' in report
            and 'gRPC provider state TSan reports on Linux arm64 Swift 6.4.1-6.4.3' in report
            and 'WARNING: ThreadSanitizer' not in report and '✘' not in report)


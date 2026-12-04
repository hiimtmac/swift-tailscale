"""Scenarios with local pinned Go peers on loopback: STUN, Disco, DERP, control Noise and Tailcat.

None needs a tailnet, credentials or host network changes (except the
tailcat-recovery kernel outages, which add one nftables table with sudo -n).
"""
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import socket
import subprocess
import threading
import time

from harness import (GO_ENVIRONMENT, PROFILES, ROOT, free_port, listening, option, parse_values,
                     scenario, serve_derp_map, start_derper, swift_test, tailcat_region, wait_file, wait_listening,
                     wait_until)
import gvisor_reference
from proxy_fixture import Proxy
from tailnet_fixture import derper_command, go_build_environment


def go_environment():
    return dict(os.environ, **GO_ENVIRONMENT)


# STUN and Disco --------------------------------------------------------------------

@scenario('stun', 'Production shared UDP socket against pinned Go STUN through NAT translation',
          replaces='interop-stun.py', requires=('loopback',), profiles=('debug', 'asan', 'tsan'), skip_build=True)
def stun(run):
    work = run.work('stun-interop-')
    test = swift_test(run.profile) + ['--filter', 'STUNLiveTests']
    if not run.args.skip_build:
        run.call(test)
    run.go_build(run.go(), 'GoDERP', './stun-exchange', work / 'peer', go_environment())
    run.live()
    with (work / 'peer.log').open('w') as log:
        peer = run.start([work / 'peer', work / 'ready'], stdout=log, stderr=subprocess.STDOUT)
        try:
            end = time.monotonic() + 10
            while True:
                try:
                    ready = json.loads((work / 'ready').read_text())
                    break
                except (FileNotFoundError, json.JSONDecodeError):
                    if peer.poll() is not None or time.monotonic() > end:
                        raise RuntimeError('Go STUN fixture did not start')
                    time.sleep(.05)
            live = dict(os.environ, SWIFT_TAILSCALE_STUN_PORT=str(ready['port']),
                        SWIFT_TAILSCALE_STUN_MAPPED=ready['mapped'])
            run.call([*test, '--skip-build'], env=live, timeout=55)
            if peer.wait(timeout=5) != 0:
                raise RuntimeError('Go STUN fixture assertions failed')
        finally:
            run.stop(peer)
            print(f'Interop artifacts: {work}', flush=True)
    print((work / 'peer.log').read_text())


def disco(run, discovery):
    work = run.work('disco-exchange-')
    test = swift_test(run.profile) + ['--filter', 'PathDiscoveryLiveTests' if discovery else 'DiscoExchangeLiveTests']
    if not run.args.skip_build:
        run.call(test)
    go, environment = run.go(), go_environment()
    run.call([go, 'test', '-p', '1', '-mod=readonly', './disco-exchange'], cwd=ROOT / 'Validation/Interop/GoDERP',
             env=environment)
    for name, source in [('derper', 'tailscale.com/cmd/derper'), ('peer', './disco-exchange')]:
        run.go_build(go, 'GoDERP', source, work / name, environment)
    run.local_ca(work, 'swift-tailscale-disco-ca')
    run.live()
    port = free_port()
    try:
        with (work / 'derper.log').open('w') as server_log, (work / 'peer.log').open('w') as peer_log:
            start_derper(run, work / 'derper', port, work, work / 'derper.json', server_log)
            peer = run.start([work / 'peer', port, work / 'ready', *(['discovery'] if discovery else [])],
                             env=dict(environment, SSL_CERT_FILE=str(work / 'ca.crt')),
                             stdout=peer_log, stderr=subprocess.STDOUT)
            wait_file(work / 'ready', 15, 'Go Disco peer did not start', [peer], size=64)
            live = dict(os.environ, SWIFT_TAILSCALE_DISCO_EXCHANGE_PORT=str(port),
                        SWIFT_TAILSCALE_DISCO_EXCHANGE_CA=str(work / 'ca.crt'),
                        SWIFT_TAILSCALE_DISCO_EXCHANGE_KEY=(work / 'ready').read_text())
            if discovery:
                live['SWIFT_TAILSCALE_DISCOVERY_ENDPOINT'] = (work / 'ready.endpoint').read_text()
            run.call([*test, '--skip-build'], env=live, timeout=55)
            if peer.wait(timeout=5) != 0:
                raise RuntimeError('Go peer failed its assertions')
        print((work / 'peer.log').read_text())
    finally:
        run.close()
        print(f'Interop artifacts: {work}', flush=True)


@scenario('disco-exchange', 'Disco Ping/Pong/CallMeMaybe with a local Go peer over UDP and DERP',
          replaces='interop-disco-exchange.py', requires=('loopback', 'openssl'), profiles=('debug', 'asan', 'tsan'),
          skip_build=True)
def disco_exchange(run):
    disco(run, discovery=False)


@scenario('path-discovery', 'Five-second direct path selection, loss and recovery with a local Go peer',
          replaces='interop-disco-exchange.py --discovery', requires=('loopback', 'openssl'),
          profiles=('debug', 'asan', 'tsan'), skip_build=True)
def path_discovery(run):
    disco(run, discovery=True)


@scenario('disco-crypto', 'Disco boxes against pinned Go DiscoShared and disco.Parse over pipes',
          replaces='interop-disco-crypto.py BINARY', requires=('.build/nacl-12-1/go-crypto-reference',),
          options=[option('--binary', type=Path, required=True,
                          help='a built DiscoCryptoInterop executable (ordinary or ASan)')])
def disco_crypto(run):
    swift = run.args.binary.resolve()
    go = ROOT / '.build/nacl-12-1/go-crypto-reference'
    secret = '01' * 32  # Public, deterministic test material only.
    run.live()
    peer = subprocess.Popen([str(go)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def request(line):
        peer.stdin.write(line + '\n')
        peer.stdin.flush()
        result = peer.stdout.readline().strip()
        assert result, 'Go peer exited without a response'
        return result

    def swift_box(*args):
        return subprocess.check_output([str(swift), *args], text=True).strip()

    try:
        public = request('live')
        assert len(public) == 64
        count = 0
        nonces = set()
        for line in (ROOT / 'Tests/DiscoTests/Fixtures/CryptoVectors.swift').read_text().splitlines():
            fields = line.strip().split('|')
            if fields[0] not in {'ping0', 'ping1200', 'pong4', 'pong6', 'cmm0', 'cmm3'}:
                continue
            message = fields[2]
            packet = swift_box('seal', secret, public, message)
            assert not packet.startswith('error:'), packet
            nonce = packet[76:124]
            assert nonce not in nonces
            nonces.add(nonce)
            reply = request('reply ' + packet)
            assert not reply.startswith('error:'), reply
            assert reply[12:76] == public
            assert swift_box('open', secret, reply) == message
            assert swift_box('open', '03' * 32, reply) == 'error:authenticationFailed'
            bad = bytearray.fromhex(packet)
            bad[62] ^= 1
            assert request('reply ' + bad.hex()) == 'error:authentication'
            bad = bytearray.fromhex(reply)
            bad[-1] ^= 1
            assert swift_box('open', secret, bad.hex()) == 'error:authenticationFailed'
            count += 1
        assert count == 6
        # Confirm the low-order reproducer reaches the actual Go DiscoShared path.
        fixture = (ROOT / 'Tests/DiscoTests/Fixtures/LowOrderReference.swift').read_text()
        low = re.search(r'let discoLowOrderPacket = """\s*([0-9a-f]+)', fixture)[1]
        assert not request('reply ' + low).startswith('error:')
        expected = '0100' + '07' * 44
        assert swift_box('open', '02' * 32, low) == expected
        print(f'{count} Swift → Go parse/reseal → Swift exchanges pass; both directions reject tampering/wrong keys.')
        print('Actual Go DiscoShared and Swift accept the retained low-order reproducer.')
    finally:
        peer.stdin.close()
        assert peer.wait(timeout=10) == 0


# DERP and control Noise ----------------------------------------------------------------

@scenario('derp', 'DERPInterop against stock pinned derper and a Go peer, then two regions with a restart',
          replaces='interop-derp.sh (+ interop-multiderp.py)', requires=('loopback', 'openssl', 'stdbuf'),
          profiles=PROFILES, default_profile=None,
          options=[option('--binary', type=Path,
                          help='an already built DERPInterop (default: $SWIFT_TAILSCALE_DERP_INTEROP_BIN, else build)')])
def derp(run):
    go = run.go()
    work = run.work('derp-interop.')
    # $SWIFT_TAILSCALE_DERP_INTEROP_BIN is relative to the package root, as it was for interop-derp.sh.
    preset = os.environ.get('SWIFT_TAILSCALE_DERP_INTEROP_BIN')
    binary = (run.args.binary.resolve() if run.args.binary else ROOT / preset if preset
              else run.interop_binary('DERPInterop'))
    environment = go_environment()
    run.go_build(go, 'GoDERP', 'tailscale.com/cmd/derper', work / 'derper', environment)
    run.go_build(go, 'GoDERP', './peer', work / 'peer', environment)
    run.local_ca(work, 'swift-tailscale-local-interop-ca')
    run.live()
    # An ephemeral loopback port. A racing bind fails the probe rather than connecting elsewhere.
    port = free_port()
    with (work / 'derper.log').open('w') as log:
        start_derper(run, work / 'derper', port, work, work / 'derper.json', log)
    run.call([binary, port, work / 'ca.crt', 'swift'])
    with (work / 'peer.log').open('w') as log:
        peer = run.start(['timeout', '45s', work / 'peer', port, work / 'peer-ready'], stdout=log,
                         stderr=subprocess.STDOUT, env=dict(os.environ, SSL_CERT_FILE=str(work / 'ca.crt')))
    wait_file(work / 'peer-ready', 15, 'Go peer did not authenticate within 15 seconds', [peer])
    run.call([binary, port, work / 'ca.crt', 'go'])
    if peer.wait():
        raise RuntimeError(f'Go peer exited {peer.returncode}')
    print((work / 'peer.log').read_text(), end='', flush=True)
    multi_region(binary, work)
    print(f'Interop artifacts: {work}')


def multi_region(binary, work):
    """Two local derper regions; the probe asks for region 1 to stop and restart on stdout."""
    servers, logs, probe = {}, [], None
    ports = {1: free_port(), 2: free_port()}
    assert ports[1] != ports[2]

    def start(region):
        log = (work / f'region-{region}.log').open('a')
        logs.append(log)
        servers[region] = subprocess.Popen(derper_command(work / 'derper', f'127.0.0.1:{ports[region]}', work,
                                                          work / f'region-{region}.json'),
                                           stdout=log, stderr=subprocess.STDOUT)
        wait_listening(servers[region], ports[region], f'region {region}')

    try:
        start(1)
        start(2)
        # Line-buffer the probe's stdout so stdin barriers never depend on pipe buffering.
        stdbuf = shutil.which('stdbuf')
        if not stdbuf:
            raise RuntimeError('multi-region driver requires stdbuf for its stdout/stdin barriers')
        probe = subprocess.Popen([stdbuf, '-oL', str(binary), str(ports[1]), str(ports[2]), str(work / 'ca.crt'),
                                  'multi'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 bufsize=0)
        selector = selectors.DefaultSelector()
        selector.register(probe.stdout, selectors.EVENT_READ)
        end = time.monotonic() + 75
        stopped = restarted = False
        buffered = b''
        while time.monotonic() < end:
            if not selector.select(timeout=1):
                continue
            chunk = os.read(probe.stdout.fileno(), 65536)
            if not chunk:
                break
            buffered += chunk
            while b'\n' in buffered:
                raw, buffered = buffered.split(b'\n', 1)
                line = raw.decode('utf-8', errors='replace')
                print(line, flush=True)
                if line.strip() == 'STOP_REGION_1':
                    servers[1].terminate()
                    servers[1].wait(timeout=5)
                    probe.stdin.write(b'stopped\n')
                    stopped = True
                elif line.strip() == 'RESTART_REGION_1':
                    assert stopped
                    start(1)
                    probe.stdin.write(b'restarted\n')
                    restarted = True
        else:
            raise TimeoutError('multi-region probe exceeded its deadline')
        code = probe.wait(timeout=5)
        if code != 0 or not restarted:
            raise RuntimeError(f'multi-region probe failed: exit={code}, restarted={restarted}')
    finally:
        if probe is not None and probe.poll() is None:
            probe.kill()
            probe.wait()
        for process in servers.values():
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        for log in logs:
            log.close()


@scenario('control-noise', 'ControlNoiseInterop against the pinned Go control Noise server',
          replaces='interop-control-noise.sh', requires=('loopback',), profiles=PROFILES, default_profile=None)
def control_noise(run):
    go = run.go()
    work = run.work('control-noise-interop.')
    binary = run.interop_binary('ControlNoiseInterop')
    run.go_build(go, 'GoDERP', './controlnoise', work / 'peer', go_environment())
    run.live()
    with (work / 'peer.log').open('w') as log:
        peer = run.start(['timeout', '40s', work / 'peer', work / 'ready'], stdout=log, stderr=subprocess.STDOUT)
    wait_file(work / 'ready', 10, 'Go peer did not listen', [peer])
    info = (work / 'ready').read_text().splitlines()
    run.call(['timeout', '30s', binary, info[0].rsplit(':', 1)[-1], info[1]])
    if peer.wait():
        raise RuntimeError(f'Go peer exited {peer.returncode}')
    print((work / 'peer.log').read_text(), end='')
    print(f'Interop artifacts: {work}')


# Tailcat -----------------------------------------------------------------------------------

TAILCAT_CA = 'swift-tailscale-tailcat-interop-ca'
TAILCAT_TESTS = 'TailcatTests.GoInteropLiveTests'


def tailcat_test(filter, env, log):
    """The Swift Tailcat live suite; without its environment it is disabled, so the first call only builds."""
    return subprocess.Popen([*swift_test('debug', package_path=True), '--filter', filter], cwd=ROOT, env=env,
                            stdout=log, stderr=subprocess.STDOUT)


def tailcat_fixture(run, work, filter, modfile=()):
    """derper and the Go Tailcat peer, the Swift tests built once, a CA, and derper with STUN plus a served map."""
    go, env = run.go(), go_build_environment()
    run.go_build(go, 'GoDERP', 'tailscale.com/cmd/derper', work / 'derper', env)
    run.go_build(go, 'TailcatReference', './peer', work / 'peer', env, extra=modfile)
    # Build the Swift tests once, so each mode's run measures only the exchange.
    run.call([*swift_test('debug', package_path=True), '--filter', filter],
             stdout=(work / 'swift-build.log').open('w'), stderr=subprocess.STDOUT)
    run.local_ca(work, TAILCAT_CA)
    run.live()
    derp_port, stun_port = free_port(socket.SOCK_STREAM), free_port(socket.SOCK_DGRAM)
    # A local DERP map, as https://tailcat.dev/derpmap.json serves the public one:
    # Swift clients resolve Go's short address and Swift servers pick a region from it.
    map_port = free_port(socket.SOCK_STREAM)
    serve_derp_map(run, work, tailcat_region(derp_port, stun_port), map_port)
    run.start(derper_command(work / 'derper', f'127.0.0.1:{derp_port}', work, work / 'derper.json', stun_port),
              stdout=(work / 'derper.log').open('w'), stderr=subprocess.STDOUT, stop='kill')
    wait_until(lambda: listening(derp_port), 10, 'derper did not listen')
    wait_until(lambda: listening(map_port), 10, 'DERP map server did not listen')
    return derp_port, stun_port, f'http://127.0.0.1:{map_port}/derpmap.json'


def tailcat_swift(mode, work, derp_port, stun_port, derp_only, log, map_url, hybrid=False):
    env = dict(os.environ, SWIFT_TAILCAT_INTEROP_DIR=str(work), SWIFT_TAILCAT_INTEROP_MODE=mode,
               SWIFT_TAILCAT_DERP_PORT=str(derp_port), SWIFT_TAILCAT_STUN_PORT=str(stun_port),
               SWIFT_TAILCAT_DERP_ONLY='1' if derp_only else '0', SWIFT_TAILCAT_DERP_MAP_URL=map_url,
               SWIFT_TAILCAT_HYBRID='1' if hybrid else '0')
    return tailcat_test(TAILCAT_TESTS, env, log)


def tailcat_mode(mode, work, binaries, derp_port, stun_port, map_url, hybrid=False):
    derp_only = mode == 'derp'
    case = work / mode
    case.mkdir()
    (case / 'ca.crt').write_bytes((work / 'ca.crt').read_bytes())
    # tailscale.com fb79793d asserts a newer Tailscale Go fork revision than the
    # pinned compiler; upstream Tailcat builds with stock Go, where it is inert.
    env = dict(os.environ, TS_PERMIT_TOOLCHAIN_MISMATCH='1')
    if derp_only:
        env['TS_DEBUG_ALWAYS_USE_DERP'] = '1'
    results = {}
    want_direct = [] if derp_only else ['-want-direct']

    server = subprocess.Popen([str(binaries / 'peer'), 'serve', '-region', str(work / 'region.json'),
                               '-address-file', str(case / 'go-address'), *(['-hybrid'] if hybrid else [])],
                              env=env, stdout=(case / 'go-server.log').open('w'), stderr=subprocess.STDOUT)
    try:
        wait_until(lambda: (case / 'go-address').exists(), 30, 'Go server did not report an address')
        address = (case / 'go-address').read_text()
        dial = subprocess.run([str(binaries / 'peer'), 'dial', '-address', address, '-payload', 'go', *want_direct],
                              env=env, capture_output=True, text=True, timeout=120)
        (case / 'go-go.log').write_text(dial.stderr + dial.stdout)
        results['go-go'] = parse_values(dial.stdout) if dial.returncode == 0 else {'error': dial.returncode}

        with (case / 'swift-client.log').open('w') as log:
            test = tailcat_swift('swift-client', case, derp_port, stun_port, derp_only, log, map_url, hybrid)
            code = test.wait(timeout=3600)
        result = case / 'swift-client-result'
        results['swift-go'] = parse_values(result.read_text()) if result.exists() else {}
        results['swift-go']['test'] = code
    finally:
        server.kill()
        server.wait()
    # The Go server logs its hybrid handshake count after each request: the
    # last is after the Swift client's, which follows the Go client's.
    counts = [int(line.rsplit(' ', 1)[1]) for line in (case / 'go-server.log').read_text().splitlines()
              if 'hybrid handshakes ' in line]
    results['go-server'] = {'hybrid': counts}

    with (case / 'swift-server.log').open('w') as log:
        test = tailcat_swift('swift-server', case, derp_port, stun_port, derp_only, log, map_url, hybrid)
        try:
            wait_until(lambda: (case / 'swift-address').exists() or test.poll() is not None, 3600,
                       'Swift server did not report an address')
            if (case / 'swift-address').exists():
                address = (case / 'swift-address').read_text()
                dial = subprocess.run([str(binaries / 'peer'), 'dial', '-address', address, '-payload', 'go',
                                       *want_direct], env=env, capture_output=True, text=True, timeout=120)
                (case / 'go-swift.log').write_text(dial.stderr + dial.stdout)
                results['go-swift'] = parse_values(dial.stdout) if dial.returncode == 0 else {'error': dial.returncode}
            (case / 'go-client-done').touch()
            code = test.wait(timeout=600)
        finally:
            if test.poll() is None:
                test.kill()
                test.wait()
    result = case / 'swift-server-result'
    results['swift-server'] = parse_values(result.read_text()) if result.exists() else {}
    results['swift-server']['test'] = code
    return results


def tailcat_check(mode, results, hybrid=False):
    expected_path = 'relay' if mode == 'derp' else 'direct'
    failures = []
    if hybrid:
        counts = results['go-server']['hybrid']
        # One more completed hybrid handshake with each client, Go's first.
        if len(counts) != 2 or not 0 < counts[0] < counts[1]:
            failures.append('Go server hybrid handshakes')
        if int(results['go-go'].get('hybrid', 0)) < 1 or int(results.get('go-swift', {}).get('hybrid', 0)) < 1:
            failures.append('Go client hybrid handshakes')
        if results['swift-go'].get('hybrid') != '1':
            failures.append('Swift client hybrid address')
    if results['go-go'].get('reply') != 'go got: go':
        failures.append('Go-to-Go reply')
    if not results['go-go'].get('path', '').startswith(expected_path):
        failures.append('Go-to-Go path')
    if results['swift-go'].get('reply') != 'go got: swift' or results['swift-go'].get('test') != 0:
        failures.append('Swift client to Go server')
    if results['swift-go'].get('path') != expected_path:
        failures.append('Swift client path')
    if results.get('go-swift', {}).get('reply') != 'swift got: go':
        failures.append('Go client to Swift server')
    if not results.get('go-swift', {}).get('path', '').startswith(expected_path):
        failures.append('Go client path to Swift server')
    if results['swift-server'].get('test') != 0 or results['swift-server'].get('path') != expected_path:
        failures.append('Swift server')
    return failures


def write_results(work, summary, failed):
    (work / 'results.json').write_text(json.dumps(summary, indent=2, sort_keys=True) + '\n')
    print(f'evidence: {work.relative_to(ROOT)}')
    return 1 if failed else 0


@scenario('tailcat', 'Go Tailcat (v0.8.0) and Swift both ways through a local derper with STUN, direct and DERP',
          replaces='interop-tailcat.py', requires=('loopback', 'openssl'),
          options=[option('--mode', choices=['direct', 'derp'], action='append',
                          help='path mode (repeatable; default: direct, then derp)'),
                   option('--hybrid', action='store_true',
                          help='every server uses the hybrid ML-KEM-768 handshake (Go Tailcat aaf4a7d)')])
def tailcat(run):
    """Go-to-Go baseline, Swift client to Go server and Go client to Swift server for each mode.

    Forced DERP sets TS_DEBUG_ALWAYS_USE_DERP=1 for Go and disables the Swift UDP
    socket. With --hybrid every Go peer's counters must show hybrid handshakes.
    """
    work = run.work('tailcat-interop.')
    derp_port, stun_port, map_url = tailcat_fixture(run, work, TAILCAT_TESTS)
    summary, failed = {}, False
    try:
        for mode in run.args.mode or ['direct', 'derp']:
            results = tailcat_mode(mode, work, work, derp_port, stun_port, map_url, run.args.hybrid)
            failures = tailcat_check(mode, results, run.args.hybrid)
            summary[mode] = {'results': results, 'failures': failures}
            failed = failed or bool(failures)
            print(f'{mode}: ' + ('pass' if not failures else 'FAIL ' + ', '.join(failures)))
            print(json.dumps(results, indent=2, sort_keys=True))
    finally:
        run.close()
    return write_results(work, summary, failed)


# Tailcat through proxies -------------------------------------------------------------------------

PROXY_NAMES = {'derp.test': '127.0.0.1', 'derpmap.test': '127.0.0.1'}
PROXY_USER, PROXY_PASSWORD = 'tailcat', 'p@ss word'


def proxy_environment(proxy, kind):
    secret = PROXY_PASSWORD.replace("@", "%40").replace(" ", "%20")
    if kind == 'connect':
        url = f'http://{PROXY_USER}:{secret}@127.0.0.1:{proxy.server_address[1]}'
        return {'HTTPS_PROXY': url, 'HTTP_PROXY': url}
    return {'ALL_PROXY': f'socks5h://{PROXY_USER}:{secret}@127.0.0.1:{proxy.server_address[1]}'}


def proxy_swift(mode, work, derp_port, map_url, environment, log):
    env = dict(os.environ, SWIFT_TAILCAT_INTEROP_DIR=str(work), SWIFT_TAILCAT_INTEROP_MODE=mode,
               SWIFT_TAILCAT_DERP_PORT=str(derp_port), SWIFT_TAILCAT_DERP_ONLY='1',
               SWIFT_TAILCAT_DERP_HOST='derp.test', **environment)
    if map_url:
        env['SWIFT_TAILCAT_DERP_MAP_URL'] = map_url
    return tailcat_test(TAILCAT_TESTS, env, log)


def proxy_mode(kind, work, binaries, derp_port, map_url):
    case = work / kind
    case.mkdir()
    (case / 'ca.crt').write_bytes((work / 'ca.crt').read_bytes())
    go_proxy, swift_proxy = (Proxy(kind, PROXY_USER, PROXY_PASSWORD, PROXY_NAMES),
                             Proxy(kind, PROXY_USER, PROXY_PASSWORD, PROXY_NAMES))
    for proxy in (go_proxy, swift_proxy):
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
    go_env = dict(os.environ, TS_PERMIT_TOOLCHAIN_MISMATCH='1', TS_DEBUG_ALWAYS_USE_DERP='1',
                  **proxy_environment(go_proxy, kind))
    swift_env = proxy_environment(swift_proxy, kind)
    # The DERP map (and so the short address) needs HTTP_PROXY: CONNECT mode only.
    swift_map = map_url if kind == 'connect' else None
    results = {}
    server = subprocess.Popen([str(binaries / 'peer'), 'serve', '-region', str(work / 'region.json'),
                               '-address-file', str(case / 'go-address')],
                              env=go_env, stdout=(case / 'go-server.log').open('w'), stderr=subprocess.STDOUT)
    try:
        wait_until(lambda: (case / 'go-address').exists(), 60, 'Go server did not report an address')
        with (case / 'swift-client.log').open('w') as log:
            code = proxy_swift('swift-client', case, derp_port, swift_map, swift_env, log).wait(timeout=3600)
        result = case / 'swift-client-result'
        results['swift-go'] = parse_values(result.read_text()) if result.exists() else {}
        results['swift-go']['test'] = code
    finally:
        server.kill()
        server.wait()
    with (case / 'swift-server.log').open('w') as log:
        test = proxy_swift('swift-server', case, derp_port, swift_map, swift_env, log)
        try:
            wait_until(lambda: (case / 'swift-address').exists() or test.poll() is not None, 3600,
                       'Swift server did not report an address')
            if (case / 'swift-address').exists():
                address = (case / 'swift-address').read_text()
                dial = subprocess.run([str(binaries / 'peer'), 'dial', '-address', address, '-payload', 'go'],
                                      env=go_env, capture_output=True, text=True, timeout=180)
                (case / 'go-swift.log').write_text(dial.stderr + dial.stdout)
                results['go-swift'] = parse_values(dial.stdout) if dial.returncode == 0 else {'error': dial.returncode}
            (case / 'go-client-done').touch()
            code = test.wait(timeout=600)
        finally:
            if test.poll() is None:
                test.kill()
                test.wait()
    result = case / 'swift-server-result'
    results['swift-server'] = parse_values(result.read_text()) if result.exists() else {}
    results['swift-server']['test'] = code
    results['go-proxy'] = go_proxy.events
    results['swift-proxy'] = swift_proxy.events
    for proxy in (go_proxy, swift_proxy):
        proxy.shutdown()
        proxy.server_close()
    return results


def proxy_check(kind, results, derper_log, derp_port):
    failures = []
    if results['swift-go'].get('reply') != 'go got: swift' or results['swift-go'].get('test') != 0:
        failures.append('Swift client to Go server')
    if results.get('go-swift', {}).get('reply') != 'swift got: go':
        failures.append('Go client to Swift server')
    if results['swift-server'].get('test') != 0:
        failures.append('Swift server')
    target = f'derp.test:{derp_port}' if kind == 'connect' else f'127.0.0.1:{derp_port}'
    for side in ('go-proxy', 'swift-proxy'):
        if not [event for event in results[side] if target in event and 'unauthorized' not in event]:
            failures.append(f'{side} carried no relay connection')
    if kind == 'connect' and not any(e.startswith('GET http://derpmap.test') for e in results['swift-proxy']):
        failures.append('Swift DERP map fetch did not use HTTP_PROXY')
    if 'upgrade derp blocked=true' not in derper_log:
        failures.append('derper refused no DERP upgrade')
    if derper_log.count('upgrade websocket protocol="derp"') < 4:
        failures.append('fewer than four WebSocket relay connections')
    return failures


@scenario('tailcat-proxy', 'Tailcat through counting CONNECT/SOCKS5 proxies with DERP over WebSocket, against Go',
          replaces='interop-tailcat-proxy.py', requires=('loopback', 'openssl'),
          options=[option('--proxy', choices=['connect', 'socks'], action='append',
                          help='proxy kind (repeatable; default: connect, then socks)')])
def tailcat_proxy(run):
    """Go Tailcat links feature/useproxy and feature/derpwebsocket (v0.8.0).

    A derper (GoDERP/blockingderper) at `derp.test`, a name only the proxies
    resolve, refuses `Upgrade: DERP` and serves WebSockets. The Go peers and
    the Swift tests each get their own counting proxy, HTTP CONNECT with Basic
    credentials (HTTPS_PROXY, plus HTTP_PROXY for the map at derpmap.test) or
    SOCKS5 with RFC 1929 credentials (ALL_PROXY); each side must reach the
    relay only through its proxy and fall back to a WebSocket, over DERP only.
    """
    work = run.work('tailcat-proxy-interop.')
    go, env = run.go(), go_build_environment()
    run.go_build(go, 'GoDERP', './blockingderper', work / 'blockingderper', env)
    run.go_build(go, 'TailcatReference', './peer', work / 'peer', env)
    run.call([*swift_test('debug', package_path=True), '--filter', TAILCAT_TESTS],
             stdout=(work / 'swift-build.log').open('w'), stderr=subprocess.STDOUT)
    run.local_ca(work, 'swift-tailscale-tailcat-proxy-ca', host='derp.test', stem='derp', csr='derp.csr')
    run.live()
    derp_port, map_port = free_port(), free_port()
    serve_derp_map(run, work, tailcat_region(derp_port, -1, host='derp.test'), map_port)
    run.start([work / 'blockingderper', '-listen', f'127.0.0.1:{derp_port}', '-block-derp',
               '-cert', work / 'derp.crt', '-key', work / 'derp.key'],
              stdout=(work / 'derper.log').open('w'), stderr=subprocess.STDOUT, stop='kill')
    summary, failed = {}, False
    try:
        wait_until(lambda: listening(derp_port), 10, 'derper did not listen')
        wait_until(lambda: listening(map_port), 10, 'DERP map server did not listen')
        for kind in run.args.proxy or ['connect', 'socks']:
            before = (work / 'derper.log').read_text()
            results = proxy_mode(kind, work, work, derp_port, f'http://derpmap.test:{map_port}/derpmap.json')
            log = (work / 'derper.log').read_text()[len(before):]
            failures = proxy_check(kind, results, log, derp_port)
            summary[kind] = {'results': results, 'failures': failures}
            failed = failed or bool(failures)
            print(f'{kind}: ' + ('pass' if not failures else 'FAIL ' + ', '.join(failures)))
            print(json.dumps(results, indent=2, sort_keys=True))
    finally:
        run.close()
    return write_results(work, summary, failed)


# Tailcat restarts and path changes ------------------------------------------------------------------

RECOVERY_TESTS = 'TailcatTests.GoRecoveryLiveTests'


class Case:
    """One recovery scenario in one path mode, with its own directory and environment."""

    def __init__(self, work, name, mode, ports):
        self.work, self.mode, self.ports = work, mode, ports
        self.case = work / f'{name}-{mode}'
        self.case.mkdir()
        (self.case / 'ca.crt').write_bytes((work / 'ca.crt').read_bytes())
        self.env = dict(os.environ, TS_PERMIT_TOOLCHAIN_MISMATCH='1')
        if mode == 'derp':
            self.env['TS_DEBUG_ALWAYS_USE_DERP'] = '1'
        self.processes = []

    def path(self, name):
        return self.case / name

    def go(self, log, *args):
        process = subprocess.Popen([str(self.work / 'peer'), *args], env=self.env,
                                   stdout=subprocess.PIPE, stderr=self.path(log).open('a'), text=True)
        self.processes.append(process)
        return process

    def go_server(self, log='go-server.log'):
        self.path('go-address').unlink(missing_ok=True)
        server = self.go(log, 'serve', '-region', str(self.work / 'region.json'),
                         '-address-file', str(self.path('go-address')), '-key-file', str(self.path('go-server.key')))
        wait_until(lambda: self.path('go-address').exists(), 30, 'Go server did not report an address')
        return server

    def swift(self, scenario, outage=None):
        derp_port, stun_port, map_url = self.ports
        env = dict(os.environ, SWIFT_TAILCAT_OUTAGE=outage or 'gate',
                   SWIFT_TAILCAT_INTEROP_DIR=str(self.case), SWIFT_TAILCAT_INTEROP_MODE=scenario,
                   SWIFT_TAILCAT_DERP_PORT=str(derp_port), SWIFT_TAILCAT_STUN_PORT=str(stun_port),
                   SWIFT_TAILCAT_DERP_ONLY='1' if self.mode == 'derp' else '0', SWIFT_TAILCAT_DERP_MAP_URL=map_url)
        process = tailcat_test(RECOVERY_TESTS, env, self.path(f'{scenario}.log').open('w'))
        self.processes.append(process)
        return process

    def result(self, process, timeout):
        """Waits for a Go command; its key=value output, or its exit status."""
        try:
            out, _ = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            out, _ = process.communicate()
            return {'error': 'timeout', **parse_values(out or '')}
        values = parse_values(out or '')
        return values if process.returncode == 0 else {'error': process.returncode, **values}

    def file_result(self, name):
        return parse_values(self.path(name).read_text()) if self.path(name).exists() else {}

    def close(self):
        for process in self.processes:
            if process.poll() is None:
                process.kill()
            process.wait()


def restart(case, server, log):
    """Kills the Go server mid-session and restarts it with its saved identity.

    Returns once the new server holds its home DERP connection: after the
    first acknowledgment a Go or Swift client's Ping sends a single meow, which
    the relay drops while the server is not connected (with forced DERP, Go's
    netcheck delays that connection by about three seconds).
    """
    address = case.path('go-address').read_text()
    server.kill()
    server.wait()
    time.sleep(1)
    server = case.go_server(log)
    assert case.path('go-address').read_text() == address, 'restarted Go server changed its address'
    wait_until(lambda: 'derp-900 connected' in case.path(log).read_text(), 30,
               'restarted Go server did not connect to DERP')
    return server


def server_restart(case):
    results = {}
    server = case.go_server()
    session = case.go('go-session.log', 'session', '-address', case.path('go-address').read_text(),
                      '-ready-file', str(case.path('go-ready')), '-resume-file', str(case.path('go-resume')))
    wait_until(lambda: case.path('go-ready').exists() or session.poll() is not None, 90, 'Go session not ready')
    server = restart(case, server, 'go-server-restarted.log')
    start = time.monotonic()
    case.path('go-resume').touch()
    results['go-go'] = case.result(session, 120)
    results['go-go']['wall'] = round(time.monotonic() - start, 1)

    test = case.swift('swift-client-restart')
    wait_until(lambda: case.path('swift-ready').exists() or test.poll() is not None, 3600, 'Swift client not ready')
    server = restart(case, server, 'go-server-restarted-swift.log')
    case.path('go-restarted').touch()
    results['swift-go'] = {'test': test.wait(timeout=600), **case.file_result('swift-client-result')}
    server.kill()
    failures = []
    if results['go-go'].get('second') != 'go got: after':
        failures.append('Go client across Go server restart')
    if results['swift-go'].get('test') != 0 or results['swift-go'].get('second') != 'go got: after':
        failures.append('Swift client across Go server restart')
    return results, failures


def client_restart_against(case, address, label):
    """A killed and restarted same-key stream, then a fresh-key exchange."""
    key = str(case.path(f'{label}-client.key'))
    progress = case.path(f'{label}-progress')
    first = case.go(f'{label}-stream1.log', 'stream', '-address', address, '-seconds', '20',
                    '-key-file', key, '-progress-file', str(progress))
    wait_until(lambda: progress.exists() or first.poll() is not None, 90, f'{label}: first stream started')
    time.sleep(3)
    first.kill()
    first.wait()
    start = time.monotonic()
    second = case.result(case.go(f'{label}-stream2.log', 'stream', '-address', address, '-seconds', '10',
                                 '-key-file', key), 180)
    second['wall'] = round(time.monotonic() - start, 1)
    fresh = case.result(case.go(f'{label}-fresh.log', 'dial', '-address', address, '-payload', 'fresh'), 120)
    return {'restarted': second, 'fresh': fresh}


def client_restart(case):
    results = {}
    server = case.go_server()
    results['go-go'] = client_restart_against(case, case.path('go-address').read_text(), 'go')
    server.kill()

    test = case.swift('swift-server-restart')
    wait_until(lambda: case.path('swift-address').exists() or test.poll() is not None, 3600,
               'Swift server did not report an address')
    if case.path('swift-address').exists():
        results['go-swift'] = client_restart_against(case, case.path('swift-address').read_text(), 'swift')
    case.path('go-client-done').touch()
    results['swift-server'] = {'test': test.wait(timeout=600), **case.file_result('swift-server-result')}
    failures = []
    for label, server_reply in (('go-go', 'go got: fresh'), ('go-swift', 'swift got: fresh')):
        outcome = results.get(label, {})
        restarted = outcome.get('restarted', {})
        if 'error' in restarted or restarted.get('verified') != restarted.get('bytes'):
            failures.append(f'{label}: restarted client stream')
        if outcome.get('fresh', {}).get('reply') != server_reply:
            failures.append(f'{label}: fresh client')
    if results['swift-server'].get('test') != 0:
        failures.append('Swift server test')
    return results, failures


def path_change(case):
    results = {}
    server = case.go_server()
    results['go-go'] = case.result(case.go('go-stream.log', 'stream', '-address', case.path('go-address').read_text(),
                                           '-seconds', '36'), 240)
    test = case.swift('swift-client-path')
    results['swift-go'] = {'test': test.wait(timeout=3600), **case.file_result('swift-client-result')}
    server.kill()

    test = case.swift('swift-server-path')
    wait_until(lambda: case.path('swift-address').exists() or test.poll() is not None, 3600,
               'Swift server did not report an address')
    if case.path('swift-address').exists():
        results['go-swift'] = case.result(case.go('go-swift-stream.log', 'stream', '-address',
                                                  case.path('swift-address').read_text(), '-seconds', '36'), 240)
    case.path('go-client-done').touch()
    results['swift-server'] = {'test': test.wait(timeout=600), **case.file_result('swift-server-result')}
    failures = []
    if 'error' in results['go-go']:
        failures.append('Go-to-Go stream')
    if results['swift-go'].get('test') != 0:
        failures.append('Swift client path change')
    if 'error' in results.get('go-swift', {'error': 'missing'}):
        failures.append('Go client stream to Swift server')
    if results['swift-server'].get('test') != 0:
        failures.append('Swift server path change')
    return results, failures


OUTAGE_TABLE = 'tailcat_recovery_outage'
GATE_CLOSE, GATE_OPEN = 8, 22  # GoRecoveryLiveTests.gateClose and gateOpen


def outage(active, stun_port, hook='input'):
    """Adds or removes the kernel rule that drops non-DNS, non-STUN UDP."""
    if active:
        keep = f'{{ 53, {stun_port} }}'
        rules = (f'table inet {OUTAGE_TABLE} {{\n  chain {hook} {{\n'
                 f'    type filter hook {hook} priority 0; policy accept;\n'
                 f'    udp dport != {keep} udp sport != {keep} counter drop\n  }}\n}}\n')
        subprocess.run(['sudo', '-n', 'nft', '-f', '-'], input=rules, text=True, check=True)
    else:
        subprocess.run(['sudo', '-n', 'nft', 'delete', 'table', 'inet', OUTAGE_TABLE],
                       stderr=subprocess.DEVNULL, check=False)


def scheduled_outage(marker, stun_port, hook, events, stop):
    """From the marker's appearance, drops UDP between GATE_CLOSE and GATE_OPEN."""
    while not marker.exists() and not stop.is_set():
        time.sleep(.02)
    start = time.monotonic()
    if stop.wait(GATE_CLOSE):
        return
    try:
        outage(True, stun_port, hook)
    except subprocess.CalledProcessError:
        return  # No events: the caller reports the missing outage.
    events.append(round(time.monotonic() - start, 2))
    stop.wait(GATE_OPEN - GATE_CLOSE)
    dropped = subprocess.run(['sudo', '-n', 'nft', 'list', 'table', 'inet', OUTAGE_TABLE],
                             capture_output=True, text=True).stdout
    outage(False, stun_port)
    events.append(round(time.monotonic() - start, 2))
    events.append(' '.join(dropped.split('counter', 1)[-1].split()[:4]))


def with_outage(case, marker, operation, hook):
    events, stop = [], threading.Event()
    thread = threading.Thread(target=scheduled_outage, args=(marker, case.ports[1], hook, events, stop))
    thread.start()
    try:
        return operation(), events
    finally:
        stop.set()
        thread.join()
        outage(False, case.ports[1])


def path_kernel(case, hook='input'):
    results = {}
    server = case.go_server()
    address = case.path('go-address').read_text()
    result, events = with_outage(case, case.path('go-progress'), lambda: case.result(case.go(
        'go-stream.log', 'stream', '-address', address, '-seconds', '36',
        '-progress-file', str(case.path('go-progress'))), 240), hook)
    results['go-go'] = {**result, 'outage': events}
    test = case.swift('swift-client-path', 'kernel')
    code, events = with_outage(case, case.path('transfer-started'), lambda: test.wait(timeout=3600), hook)
    results['swift-go'] = {'test': code, 'outage': events, **case.file_result('swift-client-result')}
    server.kill()
    case.path('transfer-started').unlink(missing_ok=True)

    test = case.swift('swift-server-path', 'kernel')
    wait_until(lambda: case.path('swift-address').exists() or test.poll() is not None, 3600,
               'Swift server did not report an address')
    if case.path('swift-address').exists():
        result, events = with_outage(case, case.path('go-swift-progress'), lambda: case.result(case.go(
            'go-swift-stream.log', 'stream', '-address', case.path('swift-address').read_text(), '-seconds', '36',
            '-progress-file', str(case.path('go-swift-progress'))), 240), hook)
        results['go-swift'] = {**result, 'outage': events}
    case.path('go-client-done').touch()
    results['swift-server'] = {'test': test.wait(timeout=600), **case.file_result('swift-server-result')}
    failures = [label for label in ('go-go', 'go-swift') if 'error' in results.get(label, {'error': 'missing'})]
    failures += [f'{label}: no outage' for label in ('go-go', 'swift-go', 'go-swift')
                 if len(results.get(label, {}).get('outage', [])) != 3]
    failures += [label for label in ('swift-go', 'swift-server') if results[label].get('test') != 0]
    return results, failures


RECOVERY = {'server-restart': server_restart, 'client-restart': client_restart, 'path': path_change,
            'path-kernel': path_kernel, 'path-eperm': lambda case: path_kernel(case, 'output')}


@scenario('tailcat-recovery', 'Go Tailcat peer restarts and path changes against Swift peers',
          replaces='interop-tailcat-recovery.py', requires=('loopback', 'openssl', 'sudo -n nft (path-kernel, path-eperm)'),
          options=[option('--scenario', choices=list(RECOVERY), action='append',
                          help='repeatable; default: all five'),
                   option('--mode', choices=['direct', 'derp'], action='append',
                          help='repeatable; default: direct, then derp (path scenarios run direct only)'),
                   option('--reference-profile', choices=['upstream', 'recovery'], default='upstream',
                          help='recovery builds the Go peer with the reviewed gVisor sender repair')])
def tailcat_recovery(run):
    """Uses the local derper, CA and DERP map of `tailcat`.

    server-restart (direct and forced DERP): the Go server is killed mid-session
    and restarted with its saved identity; a running Go client, then a running
    Swift client (GoRecoveryLiveTests.clientAcrossServerRestart) exchange again.
    client-restart (direct and forced DERP): a streaming Go client is killed and
    restarted with the same key, then a fresh-key client exchanges once; against
    a Go server, then a Swift server (serverAcrossClientRestart).
    path: a paced 36-second echo stream while the Swift peer's UDP sockets drop
    every datagram from 8 s to 22 s (Go's baseline is an unchanged path).
    path-kernel: the same outage as an nftables input rule (sudo -n nft) for Go
    and Swift alike; path-eperm: an output rule, so sends fail with EPERM.
    --reference-profile recovery separates the known stock-gVisor stall from
    Swift behavior (scripts/gvisor_reference.py).
    """
    work = run.work('tailcat-recovery.')
    modfile = []
    if run.args.reference_profile == 'recovery':
        reference = ROOT / 'Validation/Interop/TailcatReference'
        modfile = ['-modfile', str(gvisor_reference.modfile(run.go(), reference))] if not run.dry_run \
            else ['-modfile', '<gvisor recovery modfile>']
    ports = tailcat_fixture(run, work, RECOVERY_TESTS, modfile)
    summary, failed = {'reference_profile': run.args.reference_profile}, False
    try:
        for name in run.args.scenario or list(RECOVERY):
            for mode in run.args.mode or ['direct', 'derp']:
                if name.startswith('path') and mode == 'derp':
                    continue
                case = Case(work, name, mode, ports)
                try:
                    results, failures = RECOVERY[name](case)
                except (AssertionError, SystemExit, subprocess.TimeoutExpired) as error:
                    results, failures = {}, [f'aborted: {error}']
                finally:
                    case.close()
                summary[f'{name}-{mode}'] = {'results': results, 'failures': failures}
                failed = failed or bool(failures)
                print(f'{name} {mode}: ' + ('pass' if not failures else 'FAIL ' + ', '.join(failures)))
                print(json.dumps(results, indent=2, sort_keys=True), flush=True)
    finally:
        run.close()
    return write_results(work, summary, failed)


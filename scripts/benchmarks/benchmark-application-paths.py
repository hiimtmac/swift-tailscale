#!/usr/bin/env python3
"""Public application adapters over the four-way fixture: HTTP and gRPC paths.

Each sample starts a fresh disposable tailnet, a server process and a client
process in separate private network namespaces, as in benchmark-four-way.py.
The candidate is the process under measurement; the peer is either the pinned
Go tsnet driver (net/http) or the Swift application driver. `--role send` makes
the candidate the server (it sends response bytes); `--role receive` makes it
the client. Independent kernel counters classify every payload interval as
direct UDP or DERP. Linux: invoke in the repository's bounded scope. macOS (with
SWIFT_TAILSCALE_HEADSCALE_BINARY): Go-peer HTTP and raw TCP workloads without TLS,
NAT or impairment; the Go peer's path records classify each payload interval.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'scripts/four_way'), str(ROOT / 'scripts')]
import build_jobs  # noqa: E402
import build as four_way_build
from build import BASE, PINS, go_tool, reference_provenance, source_hashes
from measure import balanced_order, process_sample, publish, summarize
from runner import paths, read, run_fixture, write
import tailnet_fixture as fixture

OUT = ROOT / '.build/four-way'
# Cross-adapter consumer at the monorepo root; it depends on sibling adapters.
APPLICATIONS = ROOT.parent / 'Benchmarks/FourWay/Applications'
DOMAIN = 'registration.test'
WORKLOADS = ['http', 'http-requests', 'grpc', 'grpc-requests', 'tcp']
SHORT = {'http': 'h', 'http-requests': 'hr', 'grpc': 'g', 'grpc-requests': 'gr', 'tcp': 't'}
# Pinned binaries per implementation. The Swift candidate is the application
# driver, never the core four-way driver.
BINARIES = {'swift-tailscale': 'swift-tailscale-app', 'go': 'go', 'rust': 'rust-app'}
# The raw TCP workload pairs the unchanged core four-way drivers, so any two
# implementations can be compared on one path (for example across the NAT).
CORE_BINARIES = {'swift-tailscale': 'swift-tailscale', 'go': 'go', 'rust': 'rust'}


def counters():
    """Forwarded peer UDP and DERP TCP bytes at the private router; None without one (macOS)."""
    if platform.system() != 'Linux':
        return None
    rules = json.loads(subprocess.check_output(['sudo', '-n', 'nft', '-j', 'list', 'table', 'inet', 'four_way_traffic'], text=True))
    result = {}
    for item in rules['nftables']:
        rule = item.get('rule')
        if not rule:
            continue
        counter = next((e['counter'] for e in rule['expr'] if 'counter' in e), None)
        if counter is None:
            continue
        name = rule.get('comment') or ('udp-forward' if rule['chain'] == 'forward' else None)
        if name:
            result[name] = counter
    if set(result) != {'udp-forward', 'derp-in', 'derp-out'}:
        raise RuntimeError(f'missing independent kernel counters: {sorted(result)}')
    return result


def classify(before, after, payload):
    """direct: payload crossed as peer UDP with negligible DERP bytes; relay:
    no peer UDP; mixed: both carried a meaningful share of the payload.
    Negligible is 1% of the payload or 64 KiB of background relay traffic,
    whichever is larger, so small request batches are not misclassified."""
    udp = after['udp-forward']['bytes'] - before['udp-forward']['bytes']
    derp = sum(after[k]['bytes'] - before[k]['bytes'] for k in ('derp-in', 'derp-out'))
    negligible = max(payload // 100, 65536)
    if udp == 0 and derp >= payload:
        path = 'relay'
    elif udp >= payload and derp < negligible:
        path = 'direct'
    elif udp > 0 and derp >= negligible:
        path = 'mixed'
    else:
        path = 'unverified'
    return {'path': path, 'udp_bytes': udp, 'derp_bytes': derp, 'payload_bytes': payload}


def classify_go_paths(records, start_ns):
    """macOS: the Go peer's path records from the payload start; no kernel counter."""
    observed = {r['path'] for r in records if r['time_ns'] >= start_ns}
    path = observed.pop() if len(observed) == 1 else 'mixed' if observed else 'unobserved'
    return {'path': path, 'source': 'go peer path records', 'records': len([r for r in records if r['time_ns'] >= start_ns])}


def path_change(work, delay, duration, events):
    """Blackhole forwarded peer UDP during the payload, then restore it."""
    time.sleep(delay)
    added = subprocess.run(['sudo', '-n', 'nft', '--echo', '--handle', 'insert', 'rule', 'inet', 'four_way_path',
                            'forward', 'meta', 'l4proto', 'udp', 'counter', 'drop', 'comment', '"path-change"'],
                           capture_output=True, text=True)
    events.append({'time_ns': time.time_ns(), 'event': 'udp-blackhole', 'returncode': added.returncode, 'output': added.stdout + added.stderr})
    if added.returncode:
        return
    handle = added.stdout.split('# handle ')[-1].split()[0]
    time.sleep(duration)
    removed = subprocess.run(['sudo', '-n', 'nft', 'delete', 'rule', 'inet', 'four_way_path', 'forward', 'handle', handle],
                             capture_output=True, text=True)
    events.append({'time_ns': time.time_ns(), 'event': 'udp-restored', 'returncode': removed.returncode, 'output': removed.stdout + removed.stderr})


def certificates(work, control, hostname):
    """A fixture-CA server certificate for the MagicDNS name, and an untrusted chain."""
    names = {'name': f'{hostname}.{DOMAIN}'}
    (work / 'tls.ext').write_text(f'subjectAltName=DNS:{names["name"]}\nbasicConstraints=critical,CA:FALSE\n'
                                  'keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n')
    def run(*args):
        subprocess.run(['openssl', *args], check=True, capture_output=True)
    run('req', '-newkey', 'rsa:2048', '-nodes', '-subj', f'/CN={names["name"]}', '-keyout', str(work / 'tls.key'), '-out', str(work / 'tls.csr'))
    run('x509', '-req', '-days', '1', '-in', str(work / 'tls.csr'), '-CA', str(control / 'ca.pem'), '-CAkey', str(control / 'ca.key'),
        '-CAcreateserial', '-CAserial', str(work / 'ca.srl'), '-extfile', str(work / 'tls.ext'), '-out', str(work / 'tls.pem'))
    run('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=four-way-untrusted-ca',
        '-keyout', str(work / 'untrusted-ca.key'), '-out', str(work / 'untrusted-ca.pem'))
    run('req', '-newkey', 'rsa:2048', '-nodes', '-subj', f'/CN={names["name"]}', '-keyout', str(work / 'untrusted.key'), '-out', str(work / 'untrusted.csr'))
    run('x509', '-req', '-days', '1', '-in', str(work / 'untrusted.csr'), '-CA', str(work / 'untrusted-ca.pem'), '-CAkey', str(work / 'untrusted-ca.key'),
        '-CAcreateserial', '-CAserial', str(work / 'untrusted-ca.srl'), '-extfile', str(work / 'tls.ext'), '-out', str(work / 'untrusted.pem'))
    return {'Certificate': str(work / 'tls.pem'), 'PrivateKey': str(work / 'tls.key'),
            'UntrustedCertificate': str(work / 'untrusted.pem'), 'UntrustedPrivateKey': str(work / 'untrusted.key')}


def serve(args):
    global OUT
    work = Path(os.environ['FOUR_WAY_SAMPLE'])
    spec = read(work / 'spec.json')
    OUT = four_way_build.configure(spec['reference_profile'])
    control = args.fixture.resolve()
    ca = control / 'ca.pem'
    port = int(os.environ['SWIFT_TAILSCALE_CORE_API_RELAY_PORT'])
    env = dict(os.environ, GOMAXPROCS='2', GOGC='100', GOMEMLIMIT='off', FOUR_WAY_CPUS='2', SSL_CERT_FILE=str(ca),
               TS_DEBUG_ALWAYS_USE_DERP='true' if spec['scenario'] == 'relay' else 'false')
    env.pop('NIO_SINGLETON_GROUP_LOOP_COUNT', None)
    # The Rust reference's control trust reads this DER file (build.py fixture patch).
    env['SWIFT_TAILSCALE_BENCHMARK_CA_DER'] = str(fixture.write_ca_der(ca, work / 'ca.der'))
    fixture.install_relay_certificate(control)
    processes = []
    logs = []
    cpus = sorted(os.sched_getaffinity(0)) if hasattr(os, 'sched_getaffinity') else []
    keys = {'PATH', 'HOME', 'USER', 'LANG', 'LD_LIBRARY_PATH', 'SSL_CERT_FILE', 'GOMAXPROCS', 'GOGC', 'GOMEMLIMIT',
            'FOUR_WAY_CPUS', 'TS_DEBUG_ALWAYS_USE_DERP', 'SWIFT_TAILSCALE_BENCHMARK_CA_DER', 'ASAN_OPTIONS', 'TSAN_OPTIONS'}

    tcp = spec['workload'] == 'tcp'

    def launch(name, implementation, config_path):
        # Diagnostic environment applies to the candidate process only.
        extra = dict(spec.get('candidate_env') or {}) if name == 'candidate' else {}
        process_env = dict(env, **extra)
        process_keys = keys | set(extra)
        log = (work / (name + '.log')).open('w')
        logs.append(log)
        command = [str(OUT / (CORE_BINARIES if tcp else BINARIES)[implementation]), str(config_path)]
        if cpus:
            assigned = cpus[:2] if name == 'candidate' else cpus[2:] or cpus[:2]
            command = ['taskset', '-c', ','.join(map(str, assigned)), *command]
        if implementation == 'swift-tailscale' and platform.system() == 'Darwin':
            # The Swift drivers take the disposable CA as their only trust root;
            # the macOS keychain is never modified (Benchmarks/FourWay/README.md).
            process_env['SWIFT_TAILSCALE_FOUR_WAY_SWIFT_CA_DER'] = env['SWIFT_TAILSCALE_BENCHMARK_CA_DER']
        elif implementation == 'swift-tailscale':
            # NIOSSL's Linux default trust ignores SSL_CERT_FILE; reuse the
            # private trust-store mount used by the four-way Swift driver.
            trust = work / f'trust-{name}.json'
            write(trust, {'ca': str(ca), 'uid': os.getuid(), 'gid': os.getgid(), 'command': command,
                          'environment': {k: v for k, v in process_env.items() if k in process_keys}})
            command = ['sudo', '-n', 'unshare', '--mount', '--propagation', 'private', sys.executable,
                       str(ROOT / 'scripts/four_way/linux_trust.py'), os.readlink('/proc/self/ns/mnt'), str(trust)]
        namespace = os.environ.get('FOUR_WAY_CANDIDATE_NS' if name == 'candidate' else 'FOUR_WAY_PEER_NS')
        if namespace:
            command = ['sudo', '-n', 'nsenter', '-t', namespace, '-n', 'setpriv', '--reuid', str(os.getuid()),
                       '--regid', str(os.getgid()), '--clear-groups', 'env',
                       *[f'{k}={process_env[k]}' for k in sorted(process_keys) if k in process_env], *command]
        process = subprocess.Popen(command, env=process_env, stdout=log, stderr=log)
        processes.append(process)
        return process

    events = []
    try:
        relay = subprocess.Popen(fixture.derper_command(OUT / 'derper', f'0.0.0.0:{port}', control,
                                                        work / 'relay-secret.json', stun_port=3478),
                                 env=env, stdout=(work / 'derper.log').open('w'), stderr=subprocess.STDOUT)
        processes.append(relay)
        fixture.wait_for(lambda: fixture.port_open(port), processes)
        candidate_sends = spec['role'] == 'send'
        peer_role = 'peer-receive' if candidate_sends else 'peer-send'
        hostnames = {'candidate': f'four-way-app-{spec["role"]}', 'peer': f'four-way-app-{peer_role}'}
        server = 'candidate' if candidate_sends else 'peer'
        base = {'Control': f'https://{os.environ.get("FOUR_WAY_CONTROL_ADDRESS", "localhost")}:{args.control_port}/',
                'Auth': str(control / 'auth.key'), 'Bytes': spec['bytes'], 'Chunk': spec['chunk'],
                'Connections': spec['connections'], 'Warmup': spec['warmup_bytes'], 'Path': spec['scenario'],
                'FilterRules': 0, 'Workload': spec['workload'], 'Requests': spec['requests'], 'Fresh': spec['fresh'],
                'TLS': spec['tls'], 'Family': spec['family'], 'PeerName': f'{hostnames[server]}.{DOMAIN}',
                'ReaderDelayMicroseconds': spec['reader_delay_us'],
                'Certificate': '', 'PrivateKey': '', 'UntrustedCertificate': '', 'UntrustedPrivateKey': ''}
        if spec['tls']:
            base.update(certificates(work, control, hostnames[server]))
        directories = {}
        for name in ('peer', 'candidate'):
            directories[name] = work / name
            directories[name].mkdir()
        family_key = 'ip' if spec['family'] == 'ipv4' else 'ipv6'
        if tcp and spec['peer'] != 'go':
            # Core Swift/Rust drivers have no peer role: the receiver listens, and
            # the sender takes the receiver's address at launch.
            peer_role = 'receive' if candidate_sends else 'send'
        peer_config = dict(base, Directory=str(directories['peer']), Role=peer_role, Peer='', Hostname=hostnames['peer'])
        candidate_config = dict(base, Directory=str(directories['candidate']), Role=spec['role'],
                                Peer='', Hostname=hostnames['candidate'])

        def start(name, implementation, config):
            write(work / f'{name}-config.json', config)
            process = launch(name, implementation, work / f'{name}-config.json')
            fixture.wait_for(lambda: (directories[name] / 'ready.json').exists(), processes, timeout=60)
            return process, read(directories[name] / 'ready.json')

        born = time.monotonic_ns()
        if tcp and not candidate_sends and spec['peer'] != 'go':
            candidate, candidate_ready = start('candidate', spec['candidate'], candidate_config)
            ready_ns = time.monotonic_ns() - born
            peer, peer_ready = start('peer', spec['peer'], dict(peer_config, Peer=candidate_ready[family_key]))
        else:
            peer, peer_ready = start('peer', spec['peer'], peer_config)
            born = time.monotonic_ns()
            candidate, candidate_ready = start('candidate', spec['candidate'], dict(candidate_config, Peer=peer_ready[family_key]))
            ready_ns = time.monotonic_ns() - born
        candidate_pid, peer_pid = candidate_ready['pid'], peer_ready['pid']
        write(directories['peer'] / 'target.json', {'IP': candidate_ready[family_key]})
        idle = []
        deadline = time.monotonic() + spec['idle_seconds']
        while time.monotonic() < deadline:
            idle.append(process_sample(candidate_pid))
            time.sleep(.05)
        warmup_start = time.time_ns() + 200_000_000
        for directory in directories.values():
            publish(directory / 'start', str(warmup_start))
        fixture.wait_for(lambda: all((d / 'warm.json').exists() for d in directories.values()), processes, timeout=90)
        settling_start = time.time_ns()
        go_paths = directories['peer'] / 'paths.jsonl'
        if spec['peer'] == 'go':
            def path_ready():
                records = paths(go_paths)
                expected = 'direct' if spec['scenario'] == 'nat' else spec['scenario']
                return len(records) >= 3 and all(p['path'] == expected for p in records[-3:])
            try:
                fixture.wait_for(path_ready, processes, timeout=25)
            except RuntimeError:
                if spec['scenario'] != 'nat':
                    raise
        fixture.wait_for(lambda: time.time_ns() >= settling_start + spec['path_settling_seconds'] * 1_000_000_000,
                         processes, timeout=spec['path_settling_seconds'] + 10)
        kernel_before = counters()
        before, peer_before = process_sample(candidate_pid), process_sample(peer_pid)
        start_wall = time.time_ns() + 200_000_000
        start = time.monotonic_ns()
        for directory in directories.values():
            publish(directory / 'payload', str(start_wall))
        changer = None
        if spec['path_change']:
            changer = threading.Thread(target=path_change, args=(work, .2 + spec['path_change'][0], spec['path_change'][1], events))
            changer.start()
        loaded, peer_loaded = [], []
        deadline = time.monotonic() + spec['transfer_timeout_seconds']
        while not all((d / 'result.json').exists() for d in directories.values()):
            if any(p.poll() is not None for p in processes):
                raise RuntimeError('application process exited before completion')
            if time.monotonic() > deadline:
                raise TimeoutError('transfer timeout')
            if time.time_ns() >= start_wall:
                loaded.append(process_sample(candidate_pid))
                peer_loaded.append(process_sample(peer_pid))
            time.sleep(.01)
        elapsed = time.monotonic_ns() - start
        after, peer_after = process_sample(candidate_pid), process_sample(peer_pid)
        kernel_after = counters()
        if changer:
            changer.join()
        results = {name: read(d / 'result.json') for name, d in directories.items()}
        payload = spec['bytes'] * spec['connections'] * (spec['requests'] if spec['workload'].endswith('-requests') else 1)
        for name, result in results.items():
            if result['bytes'] != payload or result['payload_elapsed_ns'] <= 0:
                raise RuntimeError(f'incomplete {name} work: {result}')
        client = 'peer' if candidate_sends else 'candidate'
        functional = {} if tcp else read(directories[client] / 'functional.json')
        if kernel_before is None:
            fixture.wait_for(lambda: paths(go_paths) and paths(go_paths)[-1]['time_ns'] >= time.time_ns() - 1_000_000_000
                             and len([r for r in paths(go_paths) if r['time_ns'] >= start_wall]) >= 2, processes, timeout=15)
            path = classify_go_paths(paths(go_paths), start_wall)
        else:
            path = classify(kernel_before, kernel_after, payload)
        expected = {'direct' if spec['scenario'] in ('direct', 'nat') else 'relay'}
        if spec['path_change']:
            # The outage can fall after a fast sender has already delivered
            # nearly everything; completion through the change is the check.
            expected = {'mixed', 'direct'}
        if path['path'] not in expected:
            raise RuntimeError(f'path {path} differs from expected {expected}')
        if spec['path_change'] and not (len(events) == 2 and all(e['returncode'] == 0 for e in events)):
            raise RuntimeError(f'path change was not applied and restored: {events}')
        connection_times = [read(directories['candidate'] / f'connection-{i}.json')['elapsed_ns'] for i in range(spec['connections'])]
        receiver = results[client]
        payload_ns = receiver['payload_elapsed_ns']
        result = {'spec': spec, 'status': 'passed', 'candidate': results['candidate'], 'peer': results['peer'],
                  'functional': functional, 'kernel_path': path, 'path_change_events': events,
                  'go_paths': [p for p in paths(go_paths) if p['time_ns'] >= start_wall] if spec['peer'] == 'go' else None,
                  'observed_path': 'direct' if path['path'] == 'direct' else path['path'],
                  'receiver_elapsed_ns': payload_ns, 'orchestrator_elapsed_ns': elapsed,
                  'throughput_mib_s': payload / (1024 ** 2) / (payload_ns / 1e9),
                  'requests_per_second': receiver.get('requests', spec['connections']) / (payload_ns / 1e9),
                  'latency_ns': receiver.get('latency_ns'),
                  'process_ready_ns': ready_ns, 'startup': candidate_ready, 'connection_ns': connection_times,
                  'idle': idle, 'loaded': loaded, 'peer_loaded': peer_loaded, 'before': before, 'after': after,
                  'cpu_seconds': after['cpu_seconds'] - before['cpu_seconds'],
                  'peer_cpu_seconds': peer_after['cpu_seconds'] - peer_before['cpu_seconds'],
                  'peak_rss_bytes': max([s['rss_bytes'] for s in loaded] or [after['rss_bytes']]),
                  'cpu_affinity': {'candidate': cpus[:2], 'support': cpus[2:]},
                  'kernel_window': {'before': kernel_before, 'after': kernel_after}}
        for directory in directories.values():
            (directory / 'stop').touch()
        for name, process in (('candidate', candidate), ('peer', peer)):
            if process.wait(timeout=30) != 0:
                raise RuntimeError(f'{name} cleanup failed')
        result['cleanup'] = 'joined'
        write(work / 'result.json', result)
    except Exception as error:
        write(work / 'failure.json', {'spec': spec, 'status': 'failed', 'error': str(error), 'path_change_events': events})
        raise
    finally:
        for process in reversed(processes):
            fixture.stop(process)
        for log in logs:
            log.close()
        for name in ('candidate', 'peer'):
            shutil.rmtree(work / name / 'state', ignore_errors=True)
        for secret in [work / 'relay-secret.json', *work.glob('trust-*.json'), *work.glob('*.key'), control / 'localhost.key']:
            secret.unlink(missing_ok=True)


def build_rust_application():
    """The pinned Rust checkout with the crate's own axum feature, as build.py does for the core driver."""
    checkout = ROOT / '.build/four-way-rust'
    env = dict(os.environ, **build_jobs.cargo_environment())
    if not checkout.exists():
        four_way_build.rust_build(env)
    if subprocess.check_output(['git', '-C', str(checkout), 'rev-parse', 'HEAD'], text=True).strip() != PINS['rust']:
        raise RuntimeError('Rust revision mismatch')
    with (OUT / 'rust-app-build.jsonl').open('w') as log, (OUT / 'rust-app-build.log').open('w') as errors:
        subprocess.run(['cargo', 'build', '--locked', '--release', *build_jobs.cargo_flag(), '-p', 'tailscale', '--features', 'axum',
                        '--message-format=json'], cwd=checkout, env=env, stdout=log, stderr=errors, check=True)
    artifacts = {}
    for line in (OUT / 'rust-app-build.jsonl').read_text().splitlines():
        item = json.loads(line)
        if item.get('reason') == 'compiler-artifact':
            for filename in item['filenames']:
                if filename.endswith('.rlib'):
                    artifacts[item['target']['name']] = filename
    command = ['rustc', '--edition=2024', '-C', 'opt-level=3', '-C', 'lto=true', '-F', 'unsafe-code',
               '-L', f'dependency={checkout}/target/release/deps', str(BASE / 'Rust/applications.rs'), '-o', str(OUT / 'rust-app')]
    for crate in ('tailscale', 'tokio', 'serde_json', 'axum', 'bytes', 'futures_util'):
        command += ['--extern', f'{crate}={artifacts[crate]}']
    with (OUT / 'rust-app-driver-build.log').open('w') as log:
        subprocess.run(command, cwd=checkout, env=env, stdout=log, stderr=log, check=True)
    write(OUT / 'rust-app.json', {'sources': rust_hashes(), 'sha256': hashlib.sha256((OUT / 'rust-app').read_bytes()).hexdigest()})


def rust_hashes():
    files = [BASE / 'Rust/applications.rs', ROOT / '.build/four-way-rust/Cargo.lock', ROOT / '.build/four-way-rust/crates/utils/ts_tls_util/src/lib.rs']
    return {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}


def application_hashes():
    manifest = (ROOT / 'Package.swift').read_text()
    targets = [d for d in sorted((ROOT / 'Sources').iterdir()) if d.is_dir() and f'name: "{d.name}"' in manifest]
    files = [*(APPLICATIONS / 'Sources').rglob('*.swift'), APPLICATIONS / 'Package.swift', ROOT / 'Package.swift',
             ROOT / 'Package.resolved', *(p for d in targets for p in d.rglob('*.swift'))]
    if (APPLICATIONS / 'Package.resolved').exists():
        files.append(APPLICATIONS / 'Package.resolved')
    return {os.path.relpath(p, ROOT): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}


def report(captures):
    """Markdown tables of every selection, keeping failures and paths visible."""
    groups = {}
    failures = []
    for capture in captures:
        for item in read(capture / 'results.json'):
            s = item['spec']
            condition = [s['workload'], s['scenario'], s['family']]
            if s['tls']:
                condition.append('TLS')
            if s['fresh']:
                condition.append('fresh')
            if s.get('loss_percent'):
                condition.append(f'{s["loss_percent"]:g}% loss')
            if s.get('path_change'):
                condition.append('UDP outage {:g}s at +{:g}s'.format(s['path_change'][1], s['path_change'][0]))
            if s.get('reader_delay_us'):
                condition.append(f'reader +{s["reader_delay_us"]} µs/chunk')
            if s.get('reference_profile', 'upstream') != 'upstream':
                condition.append('repaired Go sender')
            if s.get('candidate_env'):
                condition.append(' '.join(f'{k}={v}' for k, v in s['candidate_env'].items()))
            if s.get('path_settling_seconds', 6) != 6:
                condition.append(f'{s["path_settling_seconds"]} s settling')
            size = f'{s["requests"]} × {s["bytes"]} B' if s['workload'].endswith('-requests') else f'{s["bytes"] // 1048576} MiB'
            key = (' / '.join(condition), s['role'], s['connections'], size, s['candidate'], s['peer'])
            groups.setdefault(key, []).append(item)
            if item['status'] != 'passed':
                failures.append(f'- {key[0]}, candidate {key[4]} as {"server" if key[1] == "send" else "client"} '
                                f'against {key[5]}, sample {s["sample"]}: {item["error"]}')
    lines = ['| Condition | Candidate role | Conns | Each | Candidate | Peer | Result | MiB/s | req/s | p50 / p99 ms | CPU s | Peak RSS MiB | Kernel paths |',
             '| --- | --- | ---: | --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |']
    def middle(values, digits=2):
        if not values:
            return '–'
        m = summarize(values)
        return f'{m["median"]:.{digits}f} ({m["min"]:.{digits}f}–{m["max"]:.{digits}f})'
    for key in sorted(groups):
        items = groups[key]
        passed = [x for x in items if x['status'] == 'passed']
        latency = [x['latency_ns'] for x in passed if x.get('latency_ns') and x['latency_ns']['n'] > 1]
        lines.append('| ' + ' | '.join([
            key[0], 'server' if key[1] == 'send' else 'client', str(key[2]), key[3], key[4], key[5],
            f'{len(passed)}/{len(items)}',
            middle([x['throughput_mib_s'] for x in passed]),
            middle([x['requests_per_second'] for x in passed], 0) if key[0].split(' / ')[0].endswith('-requests') else '–',
            ('{:.2f} / {:.2f}'.format(summarize([l['p50'] / 1e6 for l in latency])['median'],
                                     summarize([l['p99'] / 1e6 for l in latency])['median']) if latency else '–'),
            middle([x['cpu_seconds'] for x in passed], 3),
            middle([x['peak_rss_bytes'] / 1048576 for x in passed], 1),
            ', '.join(sorted({x['kernel_path']['path'] for x in passed})) or '–',
        ]) + ' |')
    return '\n'.join(lines) + '\n\nFailures:\n\n' + ('\n'.join(failures) or 'none') + '\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--skip-build', action='store_true')
    parser.add_argument('--reference-profile', choices=['upstream', 'recovery'], default='upstream',
                        help='recovery: the content-pinned gVisor sender repair in the Go peer; never a headline comparison')
    parser.add_argument('--candidate', action='append', choices=['swift-tailscale', 'go', 'rust'],
                        help='rust: the reference axum server (send role, plain HTTP only)')
    parser.add_argument('--peer', choices=['go', 'swift-tailscale', 'rust'], default='go',
                        help='fixed counterpart; gRPC requires swift-tailscale (no Go gRPC dependency)')
    parser.add_argument('--workload', choices=WORKLOADS, default='http')
    parser.add_argument('--scenario', action='append', choices=['direct', 'relay', 'nat'])
    parser.add_argument('--role', action='append', choices=['send', 'receive'], help='send: candidate is the server')
    parser.add_argument('--connections', type=int, action='append')
    parser.add_argument('--samples', type=int, default=4)
    parser.add_argument('--bytes', type=int, help='per streamed response, or per small response for request workloads')
    parser.add_argument('--requests', type=int, default=100, help='requests per connection in request workloads')
    parser.add_argument('--chunk-bytes', type=int, default=PINS['chunk_bytes'])
    parser.add_argument('--warmup-bytes', type=int, default=262144)
    parser.add_argument('--fresh', action='store_true', help='one request per HTTP connection')
    parser.add_argument('--tls', action='store_true', help='HTTPS with MagicDNS names plus rejection checks')
    parser.add_argument('--family', choices=['ipv4', 'ipv6'], default='ipv4')
    parser.add_argument('--reader-delay-us', type=int, default=0, help='client pause per received chunk (backpressure)')
    parser.add_argument('--path-change', type=float, nargs=2, metavar=('DELAY', 'DURATION'),
                        help='blackhole peer UDP DELAY seconds into the payload for DURATION seconds; direct only')
    parser.add_argument('--loss-percent', type=float, default=0)
    parser.add_argument('--reorder-percent', type=float, default=0)
    parser.add_argument('--path-settling-seconds', type=int, default=6)
    parser.add_argument('--transfer-timeout-seconds', type=int, default=60)
    parser.add_argument('--candidate-env', action='append', default=[], metavar='KEY=VALUE',
                        help='diagnostic environment for the candidate process only (for example GLIBC_TUNABLES)')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--report', type=Path, nargs='+', metavar='CAPTURE', help='render retained captures as Markdown')
    parser.add_argument('--fixture', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--control-port', type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.report:
        print(report(args.report), end='')
        return
    if args.fixture:
        serve(args)
        return
    global OUT
    OUT = four_way_build.configure(args.reference_profile)
    selected = args.candidate or ['swift-tailscale', 'go']
    if platform.system() != 'Linux':
        if platform.system() != 'Darwin' or not os.environ.get('SWIFT_TAILSCALE_HEADSCALE_BINARY'):
            parser.error('the application-path fixture requires Linux namespaces or macOS with SWIFT_TAILSCALE_HEADSCALE_BINARY')
        if (args.peer != 'go' or args.workload.startswith('grpc') or args.tls or args.path_change or args.loss_percent
                or args.reorder_percent or 'nat' in (args.scenario or [])):
            parser.error('macOS supports Go-peer HTTP and TCP workloads over direct/relay without TLS or impairment: '
                         'the Go peer\'s path records are the only independent path evidence')
    grpc = args.workload.startswith('grpc')
    if grpc and (args.peer != 'swift-tailscale' or selected != ['swift-tailscale']):
        parser.error('gRPC workloads compare Swift client and server only: --candidate swift-tailscale --peer swift-tailscale')
    if grpc and (args.tls or args.fresh):
        parser.error('--tls/--fresh apply to HTTP workloads')
    tcp = args.workload == 'tcp'
    if tcp and (args.tls or args.fresh or args.family != 'ipv4' or args.reader_delay_us):
        parser.error('the raw TCP workload uses the core drivers: IPv4 bulk only')
    if args.peer == 'rust' and not tcp:
        parser.error('a Rust peer is available only for --workload tcp')
    if not tcp and 'rust' in selected and (grpc or args.tls or (args.role or ['send', 'receive']) != ['send']):
        parser.error('the Rust reference is a plain-HTTP server: select --role send without --tls')
    if args.tls and args.family == 'ipv6':
        parser.error('TLS certificates name the MagicDNS host; select --family ipv4')
    if args.path_change and (args.scenario or ['direct']) != ['direct']:
        parser.error('--path-change requires --scenario direct')
    if args.bytes is None:
        args.bytes = 256 if args.workload.endswith('-requests') else 64 * 1024 * 1024
    if min(args.samples, args.bytes, args.requests, args.chunk_bytes) < 1 or args.warmup_bytes < 0 or args.reader_delay_us < 0:
        parser.error('selections must be positive')
    if tcp:
        # Core drivers: build and verify them exactly as benchmark-four-way.py does.
        core = sorted(set(selected) | {args.peer})
        if not args.skip_build:
            four_way_build.build([c for c in core if c != 'go'])
        stamps, recorded = read(OUT / 'built-sources.json'), read(OUT / 'binaries.json')
        for implementation in core:
            if stamps.get(implementation) != source_hashes(implementation):
                raise RuntimeError(f'{implementation} core driver sources changed; rebuild before measuring')
            if recorded.get(implementation) != hashlib.sha256((OUT / implementation).read_bytes()).hexdigest():
                raise RuntimeError(f'{implementation} core driver binary changed since its build record')
    elif not args.skip_build:
        four_way_build.build([])
        if 'swift-tailscale' in selected or args.peer == 'swift-tailscale':
            four_way_build.swift_build(APPLICATIONS, 'FourWayApplications', 'swift-tailscale-app', dict(os.environ))
            write(OUT / 'swift-tailscale-app.json', {'sources': application_hashes(),
                  'sha256': hashlib.sha256((OUT / 'swift-tailscale-app').read_bytes()).hexdigest()})
        if 'rust' in selected and not tcp:
            build_rust_application()
    stamps = read(OUT / 'built-sources.json')
    if stamps.get('go') != source_hashes('go'):
        raise RuntimeError('Go driver sources changed; rebuild before measuring')
    if not tcp and ('swift-tailscale' in selected or args.peer == 'swift-tailscale'):
        record = read(OUT / 'swift-tailscale-app.json')
        if record['sources'] != application_hashes():
            raise RuntimeError('Swift application driver sources changed; rebuild before measuring')
        if record['sha256'] != hashlib.sha256((OUT / 'swift-tailscale-app').read_bytes()).hexdigest():
            raise RuntimeError('Swift application driver binary changed since its build record')
    if not tcp and 'rust' in selected:
        record = read(OUT / 'rust-app.json')
        if record['sources'] != rust_hashes() or record['sha256'] != hashlib.sha256((OUT / 'rust-app').read_bytes()).hexdigest():
            raise RuntimeError('Rust application driver changed since its build record; rebuild before measuring')
    output = args.output.resolve() if args.output else Path(tempfile.mkdtemp(prefix='application-paths-', dir=ROOT / '.build'))
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        parser.error('--output must be new or empty; preserve previous attempts')
    binaries = {name: hashlib.sha256((OUT / binary).read_bytes()).hexdigest()
                for name, binary in [('go', 'go'), ('derper', 'derper'), ('swift-tailscale', 'swift-tailscale'), ('rust', 'rust'), ('swift-tailscale-app', 'swift-tailscale-app'), ('rust-app', 'rust-app')] if (OUT / binary).exists()}
    write(output / 'provenance.json', {
        'command': sys.argv, 'git': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
        'git_status': subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT, text=True),
        'binaries': binaries, 'go_reference': reference_provenance(go_tool(), dict(os.environ, GOTOOLCHAIN='local', GOWORK='off')),
        'swift': subprocess.check_output(['swift', '--version'], text=True), 'platform': platform.platform(),
        'cpu': json.loads(subprocess.check_output(['lscpu', '-J'], text=True)) if platform.system() == 'Linux' else
               subprocess.check_output(['sysctl', '-n', 'machdep.cpu.brand_string', 'hw.ncpu', 'hw.memsize'], text=True).split('\n'),
        'reference_profile': args.reference_profile,
        'headline_performance_eligible': args.reference_profile == 'upstream' and not (args.candidate_env or args.loss_percent or args.reorder_percent or args.path_change or args.reader_delay_us),
        'fixture': 'disposable Headscale 0.29.8, local DERP and STUN, private namespaces; HTTP/1.1 throughout' if platform.system() == 'Linux' else
                   'disposable native Headscale 0.29.8, local DERP and STUN on the shared macOS host network; Go peer path records; HTTP/1.1 throughout',
        'memory': '8 GiB / 4 GiB swap parent scope required'})
    print(f'Application path captures: {output}', flush=True)
    outcomes = []
    for scenario in args.scenario or ['direct', 'relay']:
        for role in args.role or ['send', 'receive']:
            for connections in args.connections or [1, 8]:
                for sample in range(args.samples):
                    for candidate in balanced_order(selected, sample):
                        name = f'{SHORT[args.workload]}-{scenario}-{role}-c{connections}-{sample}-{candidate}-{args.peer}'
                        work = output / name
                        # The fixture binds a Unix socket inside the sample directory.
                        if len(str(work / 'control.sock')) > 107:
                            parser.error('--output path is too long for the fixture control socket')
                        work.mkdir()
                        config = {'candidate': candidate, 'peer': args.peer, 'workload': args.workload, 'scenario': scenario,
                                  'role': role, 'connections': connections, 'sample': sample, 'bytes': args.bytes,
                                  'requests': args.requests, 'warmup_bytes': args.warmup_bytes, 'chunk': args.chunk_bytes,
                                  'fresh': args.fresh, 'tls': args.tls, 'family': args.family,
                                  'reader_delay_us': args.reader_delay_us, 'path_change': args.path_change,
                                  'idle_seconds': PINS['idle_seconds'], 'path_settling_seconds': args.path_settling_seconds,
                                  'transfer_timeout_seconds': args.transfer_timeout_seconds,
                                  'loss_percent': args.loss_percent, 'reorder_percent': args.reorder_percent,
                                  'reference_profile': args.reference_profile,
                                  'candidate_env': dict(item.split('=', 1) for item in args.candidate_env)}
                        write(work / 'spec.json', config)
                        env = dict(os.environ, SWIFT_TAILSCALE_FOUR_WAY_RUNNER=str(Path(__file__).resolve()), FOUR_WAY_SAMPLE=str(work),
                                   SWIFT_TAILSCALE_CORE_API_RELAY_PORT=str(fixture.free_port()))
                        if platform.system() == 'Linux':
                            env['SWIFT_TAILSCALE_FOUR_WAY_KERNEL'] = '1'
                        if scenario == 'nat':
                            env['SWIFT_TAILSCALE_FOUR_WAY_NAT'] = '1'
                        with (work / 'fixture.log').open('w') as log:
                            returncode = run_fixture(['bash', str(fixture.CONTROL_MAP)], env, log, work)
                        result = read(work / 'result.json') if returncode == 0 and (work / 'result.json').exists() else {
                            'status': 'failed', 'spec': config, 'artifacts': str(work),
                            'error': read(work / 'failure.json').get('error') if (work / 'failure.json').exists() else f'fixture exit {returncode}'}
                        outcomes.append(result)
                        write(output / 'results.json', outcomes)
                        if result['status'] == 'passed':
                            detail = f' {result["throughput_mib_s"]:.2f} MiB/s {result["requests_per_second"]:.1f} req/s'
                        else:
                            detail = f' ({result["error"]}) {work}'
                        print(f'{name}: {result["status"]}{detail}', flush=True)
    groups = {}
    for item in outcomes:
        s = item['spec']
        key = f'{s["workload"]}/{s["scenario"]}/{s["role"]}/c{s["connections"]}/{s["candidate"]}-vs-{s["peer"]}'
        groups.setdefault(key, []).append(item)
    write(output / 'summary.json', {key: {
        'passed': sum(x['status'] == 'passed' for x in values), 'failed': sum(x['status'] != 'passed' for x in values),
        'throughput_mib_s': summarize([x['throughput_mib_s'] for x in values if x['status'] == 'passed']) if any(x['status'] == 'passed' for x in values) else None,
        'requests_per_second': summarize([x['requests_per_second'] for x in values if x['status'] == 'passed']) if any(x['status'] == 'passed' for x in values) else None,
        'cpu_seconds': summarize([x['cpu_seconds'] for x in values if x['status'] == 'passed']) if any(x['status'] == 'passed' for x in values) else None,
        'latency_p50_ms': summarize([x['latency_ns']['p50'] / 1e6 for x in values if x['status'] == 'passed' and x.get('latency_ns')]) if any(x['status'] == 'passed' and x.get('latency_ns') for x in values) else None,
        'latency_p99_ms': summarize([x['latency_ns']['p99'] / 1e6 for x in values if x['status'] == 'passed' and x.get('latency_ns')]) if any(x['status'] == 'passed' and x.get('latency_ns') for x in values) else None,
    } for key, values in groups.items()})
    if any(x['status'] != 'passed' for x in outcomes):
        raise SystemExit('Some cases failed; captures retained.')


if __name__ == '__main__':
    main()

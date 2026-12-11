#!/usr/bin/env python3
"""Release-build Tailcat bulk TCP throughput: Swift and pinned Go Tailcat (v0.8.0, b9491c1).

Pairs are client-server: go-go (the baseline), swift-go, go-swift and
swift-swift. Each sample starts a fresh client against a long-lived server of
the pair, sends one 2-byte warmup exchange, waits for the expected path, then
times one transfer of --bytes counter bytes (verified byte-for-byte by the
receiver) to the server (send) or from it (receive). Direct paths run over the
VM's own interfaces; derp sets TS_DEBUG_ALWAYS_USE_DERP=1 for Go and disables
the Swift UDP sockets, through a local derper on loopback.

Timing and CPU are each process's own: wall time from connect to the
receiver's verified EOF, and user/system ticks from /proc/self/stat over the
same interval (10 ms resolution, background work included). Clients run on
CPUs 0-1 and servers on 2-3, with GOMAXPROCS=2, as the four-way method pins
its processes. Rounds rotate the pair order.

--allocations runs separate, untimed samples: bpftrace counts libc
malloc/calloc/realloc calls and over-aligned posix_memalign/aligned_alloc calls
(glibc serves smaller alignments through malloc) and requested bytes
in the Swift processes from the client's ready marker until it exits. Go
processes report runtime.MemStats Mallocs/TotalAlloc deltas over the transfer;
these are Go heap counters, not comparable to the libc counts.
--allocation-stacks also aggregates allocator call stacks per Swift process
(frame-pointer unwinding, 16 frames) for attribution, saving each process's
/proc/<pid>/maps beside the raw addresses for offline symbolization; its uprobe overhead makes
those samples unsuitable for timing.

Usage:
    python3 scripts/benchmarks/benchmark-tailcat.py [--samples 3] [--bytes 67108864] \\
        [--pair go-go] [--scenario direct] [--role send] [--allocations]
Results are written to <work>/results.json under .build/.
"""
import argparse
import json
import os
from pathlib import Path
import platform
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
from go_toolchain import go_tool  # noqa: E402
import build_jobs  # noqa: E402
from tailnet_fixture import derper_command, go_build_environment  # noqa: E402

sys.path.insert(0, str(ROOT / 'scripts/interop'))
import harness  # noqa: E402  (the live interop runner's shared helpers)

PAIRS = ['go-go', 'swift-go', 'go-swift', 'swift-swift']
LIBC = '/lib/aarch64-linux-gnu/libc.so.6' if platform.machine() == 'aarch64' else '/lib/x86_64-linux-gnu/libc.so.6'
CLIENT_CPUS, SERVER_CPUS = '0,1', '2,3'


def pinned(cpus, command):
    return ['taskset', '-c', cpus, *command] if len(os.sched_getaffinity(0)) >= 4 else command


class Fixture:
    def __init__(self, work, peer, swift, derp_port, stun_port):
        self.work, self.peer, self.swift = work, peer, swift
        self.derp_port, self.stun_port = derp_port, stun_port

    def environment(self, scenario):
        env = dict(os.environ, TS_PERMIT_TOOLCHAIN_MISMATCH='1', GOMAXPROCS='2', GOGC='100')
        env.pop('NIO_SINGLETON_GROUP_LOOP_COUNT', None)
        if scenario == 'derp':
            env['TS_DEBUG_ALWAYS_USE_DERP'] = '1'
        return env

    def server(self, kind, scenario, case):
        address, report = case / 'address', case / 'report'
        address.unlink(missing_ok=True)
        if kind == 'go':
            command = [str(self.peer), 'serve', '-region', str(self.work / 'region.json'),
                       '-address-file', str(address), '-report-file', str(report)]
        else:
            command = [str(self.swift), 'serve', '--derp-port', str(self.derp_port),
                       '--stun-port', str(self.stun_port), '--trust-roots', str(self.work / 'ca.crt'),
                       '--address-file', str(address), '--report-file', str(report)]
            if scenario == 'derp':
                command.append('--derp-only')
        process = subprocess.Popen(pinned(SERVER_CPUS, command), env=self.environment(scenario),
                                   stdout=(case / 'server.log').open('a'), stderr=subprocess.STDOUT)
        harness.wait_until(lambda: address.exists() or process.poll() is not None, 60, 'server did not report an address')
        if process.poll() is not None:
            raise RuntimeError(f'{kind} server exited: see {case / "server.log"}')
        return process, address.read_text(), report

    def client(self, kind, scenario, address, role, total, hold):
        if kind == 'go':
            command = [str(self.peer), 'bulk', '-address', address, '-bytes', str(total), '-role', role]
            if scenario == 'direct':
                command.append('-want-direct')
            if hold:
                command += ['-hold-file', str(hold)]
        else:
            command = [str(self.swift), 'bulk', '--address', address, '--bytes', str(total), '--role', role,
                       '--trust-roots', str(self.work / 'ca.crt')]
            if scenario == 'derp':
                command.append('--derp-only')
            if hold:
                command += ['--hold-file', str(hold)]
        return pinned(CLIENT_CPUS, command)


def count_allocations(pids, output, stacks=False):
    """Starts bpftrace on the Swift processes; returns it once probes attach."""
    predicate = ' || '.join(f'pid == {pid}' for pid in pids)
    # glibc's posix_memalign and aligned_alloc call malloc themselves for
    # alignments up to MALLOC_ALIGNMENT (16 on arm64 and x86_64), which Swift's
    # allocator requests for every buffer; count those only once, as malloc.
    probes = [('malloc', '', 'arg0'), ('calloc', '', 'arg0 * arg1'), ('realloc', '', 'arg1'),
              ('posix_memalign', ' && arg1 > 16', 'arg2'), ('aligned_alloc', ' && arg0 > 16', 'arg1')]
    program = ''.join(
        f'uprobe:{LIBC}:{name} /({predicate}){aligned}/ {{ @stacks_{name}[pid, ustack(perf, 16)] = count(); }}\n'
        for name, aligned, _ in probes) if stacks else ''
    program += ''.join(
        f'uprobe:{LIBC}:{name} /({predicate}){aligned}/ {{ @calls[pid, "{name}"] = count(); @bytes[pid] = sum({size}); }}\n'
        for name, aligned, size in probes)
    tracer = subprocess.Popen(['sudo', '-n', 'bpftrace', '-f', 'json', '-e', program],
                              stdout=output.open('w'), stderr=subprocess.STDOUT)
    harness.wait_until(lambda: 'attached_probes' in output.read_text() or tracer.poll() is not None, 60,
                  'bpftrace did not attach')
    if stacks:
        # Clients exit before bpftrace symbolizes; keep the mappings for offline symbolization.
        for pid in pids:
            (output.parent / f'maps-{pid}.txt').write_text(Path(f'/proc/{pid}/maps').read_text())
    time.sleep(1)
    return tracer


def parse_allocations(output, pids):
    totals = {pid: {'calls': 0, 'bytes': 0} for pid in pids}
    for line in output.read_text().splitlines():
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if record.get('type') != 'map':
            continue
        for name, values in record['data'].items():
            if name not in ('@calls', '@bytes'):  # @stacks_* maps are for offline attribution
                continue
            for key, value in values.items():
                pid = int(key.split(',')[0])
                if pid in totals:
                    totals[pid]['calls' if name == '@calls' else 'bytes'] += value
    return totals


def sample(fixture, pair, scenario, role, total, case, server, allocations, stacks=False):
    client_kind, server_kind = pair.split('-')
    process, address, report = server
    report.unlink(missing_ok=True)
    hold = case / 'hold' if allocations else None
    if hold:
        hold.unlink(missing_ok=True)
        Path(str(hold) + '.go').unlink(missing_ok=True)
    command = fixture.client(client_kind, scenario, address, role, total, hold)
    log = (case / 'client.log').open('a')
    client = subprocess.Popen(command, env=fixture.environment(scenario), stdout=subprocess.PIPE, stderr=log, text=True)
    tracer = None
    if hold:
        harness.wait_until(lambda: hold.exists() or client.poll() is not None, 120, 'client did not become ready')
        pids = ([client.pid] if client_kind == 'swift' else []) + ([process.pid] if server_kind == 'swift' else [])
        if pids:
            tracer = count_allocations(pids, case / 'bpftrace.json', stacks)
        Path(str(hold) + '.go').touch()
    try:
        out, _ = client.communicate(timeout=600)
    finally:
        if tracer:
            # sudo relays the interrupt; bpftrace prints its maps and exits.
            tracer.send_signal(signal.SIGINT)
            tracer.wait(timeout=60)
    if client.returncode != 0:
        return {'error': client.returncode}
    result = {'client': harness.parse_values(out)}
    harness.wait_until(lambda: report.exists(), 30, 'server did not report the transfer')
    result['server'] = harness.parse_values(report.read_text())
    if tracer:
        counts = parse_allocations(case / 'bpftrace.json', pids)
        if client_kind == 'swift':
            result['client'].update(swift_allocations=counts[client.pid])
        if server_kind == 'swift':
            result['server'].update(swift_allocations=counts[process.pid])
    return result


def valid(result, scenario, total):
    client, server = result.get('client', {}), result.get('server', {})
    moved = server.get('received') or server.get('sent')
    return ('error' not in result and client.get('path') == ('relay' if scenario == 'derp' else 'direct')
            and int(client.get('bytes', 0)) == total and moved is not None and int(moved) == total)


def summarize(samples, total):
    good = [s for s in samples if s['valid']]
    if not good:
        return {'valid': 0, 'samples': len(samples)}

    def median(side, field):
        values = [float(s['result'][side][field]) for s in good if field in s['result'][side]]
        return statistics.median(values) if values else None
    seconds = median('client', 'seconds')
    summary = {'valid': len(good), 'samples': len(samples),
               'mbit_per_second': [round(total * 8 / float(s['result']['client']['seconds']) / 1e6, 1) for s in good],
               'median_mbit_per_second': round(total * 8 / seconds / 1e6, 1)}
    for side in ('client', 'server'):
        user, system = median(side, 'user'), median(side, 'system')
        if user is not None:
            # CPU seconds per GiB moved, over each side's own interval.
            summary[f'{side}_cpu_seconds_per_gib'] = round((user + system) * (1 << 30) / total, 3)
        mallocs = median(side, 'mallocs')
        if mallocs is not None:
            summary[f'{side}_go_mallocs_per_mib'] = round(mallocs * (1 << 20) / total, 1)
        calls = [s['result'][side]['swift_allocations']['calls'] for s in good
                 if 'swift_allocations' in s['result'][side]]
        if calls:
            summary[f'{side}_swift_mallocs_per_mib'] = round(statistics.median(calls) * (1 << 20) / total, 1)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--pair', choices=PAIRS, action='append')
    parser.add_argument('--scenario', choices=['direct', 'derp'], action='append')
    parser.add_argument('--role', choices=['send', 'receive'], action='append')
    parser.add_argument('--samples', type=int, default=3)
    parser.add_argument('--bytes', type=int, default=64 << 20)
    parser.add_argument('--allocations', action='store_true')
    parser.add_argument('--allocation-stacks', action='store_true', help='With --allocations, also record malloc stacks')
    parser.add_argument('--skip-build', type=Path, help='Reuse binaries from this earlier work directory')
    args = parser.parse_args()
    pairs, scenarios, roles = args.pair or PAIRS, args.scenario or ['direct', 'derp'], args.role or ['send', 'receive']

    (ROOT / '.build').mkdir(exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix='tailcat-benchmark.', dir=ROOT / '.build'))
    if args.skip_build:
        peer, derper, swift = (args.skip_build / name for name in ('peer', 'derper', 'TailcatInterop'))
    else:
        go, env = go_tool(), go_build_environment()
        derper, peer = work / 'derper', work / 'peer'
        subprocess.run([go, 'build', *build_jobs.go_flag(), '-mod=readonly', '-o', str(derper), 'tailscale.com/cmd/derper'],
                       cwd=ROOT / 'Validation/Interop/GoDERP', env=env, check=True)
        subprocess.run([go, 'build', *build_jobs.go_flag(), '-mod=readonly', '-o', str(peer), './peer'],
                       cwd=ROOT / 'Validation/Interop/TailcatReference', env=env, check=True)
        built = subprocess.run(['scripts/interop/build-interop.sh', 'TailcatInterop'], cwd=ROOT, check=True,
                               env=dict(os.environ, SWIFT_TAILSCALE_INTEROP_CONFIGURATION='release'),
                               stdout=subprocess.PIPE, stderr=(work / 'swift-build.log').open('w'), text=True)
        swift = work / 'TailcatInterop'
        swift.write_bytes(Path(built.stdout.strip()).read_bytes())
        swift.chmod(0o755)
    harness.local_ca(work, 'swift-tailscale-tailcat-interop-ca')
    derp_port, stun_port = harness.free_port(socket.SOCK_STREAM), harness.free_port(socket.SOCK_DGRAM)
    region = {'RegionID': 900, 'RegionCode': 'local', 'RegionName': 'Local', 'Nodes': [{
        'Name': '900a', 'RegionID': 900, 'HostName': 'localhost', 'IPv4': '127.0.0.1', 'IPv6': 'none',
        'STUNPort': stun_port, 'DERPPort': derp_port, 'InsecureForTests': True}]}
    (work / 'region.json').write_text(json.dumps(region))
    derp = subprocess.Popen(derper_command(derper, f'127.0.0.1:{derp_port}', work, work / 'derper.json', stun_port),
                            stdout=(work / 'derper.log').open('w'), stderr=subprocess.STDOUT)
    fixture = Fixture(work, peer, swift, derp_port, stun_port)
    provenance = {
        'source': subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=ROOT, capture_output=True, text=True).stdout.strip(),
        'dirty': bool(subprocess.run(['git', 'status', '--porcelain'], cwd=ROOT, capture_output=True,
                                     text=True).stdout.strip()),
        'swift': subprocess.run(['swift', '--version'], capture_output=True, text=True).stdout.strip().splitlines()[0],
        'go_tailcat': 'b9491c13c63925af4119aca70bd21b1691ff3d5b', 'host': platform.platform(),
        'cpus': len(os.sched_getaffinity(0)), 'bytes': args.bytes, 'samples': args.samples,
        'allocations': args.allocations, 'allocation_stacks': args.allocation_stacks}
    results = {'provenance': provenance, 'cells': {}}
    try:
        harness.wait_until(lambda: harness.listening(derp_port), 10, 'derper did not listen')
        for scenario in scenarios:
            servers = {}
            try:
                for kind in {pair.split('-')[1] for pair in pairs}:
                    case = work / f'{scenario}-{kind}-server'
                    case.mkdir()
                    servers[kind] = fixture.server(kind, scenario, case)
                for role in roles:
                    for round_index in range(args.samples):
                        order = pairs[round_index % len(pairs):] + pairs[:round_index % len(pairs)]
                        for pair in order:
                            key = f'{scenario}/{role}/{pair}'
                            case = work / key.replace('/', '-')
                            case.mkdir(exist_ok=True)
                            try:
                                result = sample(fixture, pair, scenario, role, args.bytes, case,
                                                servers[pair.split('-')[1]], args.allocations,
                                                args.allocation_stacks)
                            except (RuntimeError, SystemExit, subprocess.TimeoutExpired) as error:
                                result = {'error': str(error)}
                            entry = {'round': round_index, 'result': result,
                                     'valid': valid(result, scenario, args.bytes)}
                            results['cells'].setdefault(key, []).append(entry)
                            print(key, 'ok' if entry['valid'] else 'INVALID', json.dumps(result), flush=True)
            finally:
                for process, _, _ in servers.values():
                    process.kill()
                    process.wait()
    finally:
        derp.kill()
        derp.wait()
    results['summary'] = {key: summarize(samples, args.bytes) for key, samples in results['cells'].items()}
    (work / 'results.json').write_text(json.dumps(results, indent=2, sort_keys=True) + '\n')
    for key, summary in results['summary'].items():
        print(key, json.dumps(summary))
    print(f'evidence: {work.relative_to(ROOT)}')
    complete = all(s['valid'] == s['samples'] for s in results['summary'].values())
    return 0 if complete else 1


if __name__ == '__main__':
    sys.exit(main())

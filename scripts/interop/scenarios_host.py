"""Scenarios that need privileges, host networking, the public internet or credentials.

Topology changes happen only in anonymous network namespaces (sudo -n unshare
--net), which re-execute live.py through a hidden `internal` command; Swift,
Go and derper drop back to the invoking user with setpriv. The hosted
scenarios use a real tailnet and stay gated on explicit credential files.
"""
import argparse
import asyncio
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import resource
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

from harness import (CALLBACK, LIVE, PROFILES, ROOT, callback, free_port, internal, internal_command,
                     one_test_passed, option, scenario, swift_test)
import build_jobs
import gvisor_reference
import tailnet_fixture
from tailnet_fixture import (derper_command, fixture_directory, go_build_environment, install_relay_certificate,
                             port_open, private_directory, private_file, run_control_map, stop, wait_for)

# The provenance of runners that hash their own source (formerly the one runner script).
SOURCES = [Path(__file__).resolve(), Path(__file__).resolve().with_name('harness.py')]


def digest(path):
    with Path(path).open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


# Kernel WireGuard -----------------------------------------------------------------------

@scenario('wireguard', 'TunnelInterop both roles against Linux kernel WireGuard in an anonymous namespace',
          replaces='interop-wireguard.sh', requires=('Linux kernel WireGuard', 'iproute2', 'ping', 'wg ($WG_TOOL)',
                                                     'sudo -n unshare'),
          profiles=PROFILES, default_profile=None)
def wireguard(run):
    binary = run.interop_binary('TunnelInterop')
    wg = os.environ.get('WG_TOOL') or shutil.which('wg')
    if not wg or not os.access(wg, os.X_OK):
        raise RuntimeError('requires the stock wg tool (set WG_TOOL)')
    run.call(['sudo', '-n', 'unshare', '--net', '--', 'bash', 'scripts/interop/interop-wireguard-namespace.sh',
              binary, wg])


# Swift/Go connectivity in network namespaces ------------------------------------------------

CONNECTIVITY = ('ipv4', 'ipv6', 'nat', 'relay')


def check_connectivity(args, error):
    if not 0 <= args.address_gap <= 10 or (args.address_gap and args.scenario != ['ipv4']):
        error('--address-gap must be 0–10 seconds and used with only --scenario ipv4')
    if platform.system() != 'Linux':
        error('This topology runner requires Linux network namespaces')


@scenario('connectivity', 'Encrypted Swift/Go traffic in three private namespaces: IPv4, IPv6, NAT, relay',
          replaces='interop-connectivity.py', requires=('Linux', 'sudo -n unshare', 'nft', 'iproute2', 'openssl'),
          profiles=PROFILES, skip_build=True,
          options=[option('--scenario', choices=CONNECTIVITY, action='append',
                          help='repeatable; default: all four'),
                   option('--address-gap', type=float, default=0,
                          help='seconds without the direct IPv4 address/default route (0–10; requires --scenario ipv4)'),
                   option('--application', choices=('udp', 'tcp'), help='use real userspace sockets on both peers')],
          check=check_connectivity)
def connectivity(run):
    """Only topology setup is privileged; no host routes, interfaces, firewall rules or sysctls change."""
    args = run.args
    prefix = {'udp': 'udp-11-5-', 'tcp': 'tcp-11-8-'}.get(args.application, 'connectivity-10-12-')
    work = run.work(prefix)
    print(f'Connectivity artifacts: {work}', flush=True)
    if not args.skip_build:
        run.call([*swift_test(args.profile, package_path=True), '--filter', 'ConnectivityLiveTests'])
    runner = run.test_runner('DataplaneTests', profile=args.profile, per_target='DataplaneTests')
    go = run.go()
    environment = go_build_environment()
    for binary, module, target in [('peer', 'GoConnectivity', '.'), ('derper', 'GoDERP', 'tailscale.com/cmd/derper')]:
        override = []
        if module == 'GoConnectivity':
            modfile = '<gvisor recovery modfile>' if run.dry_run else \
                gvisor_reference.modfile(go, ROOT / 'Validation' / 'Interop' / module)
            override = ['-modfile=' + str(modfile)]
        race = ['-race'] if binary == 'peer' and args.profile == 'tsan' else []
        with (work / (binary + '-build.log')).open('w') as log:
            run.go_build(go, module, target, work / binary, environment, extra=[*override, *race], log=log)
    run.live()
    if args.application == 'udp':
        with (work / 'udp-checksum-probe.log').open('w') as log:
            run.call([work / 'peer', '--udp-checksum-probe'], stdout=log, stderr=log)
    source_paths = [*SOURCES, *sorted((ROOT / 'Tests/DataplaneTests').glob('Connectivity*.swift')),
                    *sorted((ROOT / 'Validation/Interop/GoConnectivity').glob('*')),
                    *sorted((ROOT / 'Sources/TunnelIO').glob('*.swift')),
                    ROOT / 'Sources/DataplaneNative/DirectUDP.swift']
    if args.application:
        source_paths += sorted((ROOT / 'Sources/Netstack').glob('*.swift'))
    binaries = [runner, work / 'peer', work / 'derper', *sorted(runner.parent.glob('*.so'))]
    evidence = {'profile': args.profile, 'application': args.application,
                'gvisor_recovery': gvisor_reference.provenance(go),
                'go': subprocess.check_output([go, 'version'], env=environment, text=True).strip(),
                'go_race': args.profile == 'tsan', 'address_gap_seconds': args.address_gap,
                'sha256': {str(path): digest(path) for path in binaries},
                'source_sha256': {str(path): digest(path) for path in source_paths if path.is_file()}}
    (work / 'go-build-info.txt').write_text(subprocess.check_output([go, 'version', '-m', str(work / 'peer')], text=True))
    (work / 'provenance.json').write_text(json.dumps(evidence, indent=2) + '\n')
    sanitizer_environment = {key: value for key, value in os.environ.items()
                             if key in ('ASAN_OPTIONS', 'TSAN_OPTIONS', 'LD_LIBRARY_PATH')}
    (work / 'test-environment.json').write_text(json.dumps(sanitizer_environment))
    statuses = []
    try:
        for name in args.scenario or CONNECTIVITY:
            directory = work / name
            directory.mkdir()
            run.local_ca(directory, 'swift-tailscale-connectivity', log='certificates.log')
            command = ['sudo', '-n', 'unshare', '--net', *internal_command(
                'connectivity-namespace', '--host-netns', os.readlink('/proc/self/ns/net'), '--work', directory,
                '--runner', runner, '--scenario', name, '--address-gap', args.address_gap)]
            if args.application:
                command += ['--application', args.application]
            with (directory / 'runner.log').open('w') as log:
                result = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT)
            statuses.append({'scenario': name, 'exit': result.returncode})
            print((directory / 'runner.log').read_text(), flush=True)
            if result.returncode:
                for label in ('swift', 'peer', 'derper'):
                    path = directory / (label + '.log')
                    if path.exists():
                        print(f'{path}:\n{path.read_text()[-10000:]}', flush=True)
                raise RuntimeError(f'{name} failed; artifacts preserved at {directory}')
    finally:
        (work / 'status.json').write_text(json.dumps(statuses, indent=2) + '\n')
        print(f'Connectivity artifacts: {work}', flush=True)


def require_packets(report):
    if not any(int(count) > 0 for count in re.findall(r'counter packets (\d+)', report)):
        raise RuntimeError('kernel rule observed no packets; topology evidence is incomplete')


@internal('connectivity-namespace')
def connectivity_namespace(argv):
    parser = argparse.ArgumentParser(prog='live.py internal connectivity-namespace')
    parser.add_argument('--host-netns', required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--runner', type=Path, required=True)
    parser.add_argument('--scenario', choices=CONNECTIVITY, required=True)
    parser.add_argument('--address-gap', type=float, default=0)
    parser.add_argument('--application', choices=('udp', 'tcp'))
    args = parser.parse_args(argv)
    if os.geteuid() != 0 or os.readlink('/proc/self/ns/net') == args.host_netns:
        raise RuntimeError('refusing topology mutation outside a private root network namespace')
    work, name = args.work.resolve(), args.scenario
    if not work.is_relative_to(ROOT / '.build'):
        raise RuntimeError('artifacts must be under the repository build directory')
    uid, gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
    processes, logs, holders = [], [], []
    commands = (work / 'topology-commands.jsonl').open('w')

    def ready(condition, waited, seconds=15):
        return wait_for(condition, waited, seconds)

    def command(*parts):
        commands.write(json.dumps(parts) + '\n')
        commands.flush()
        return subprocess.check_output(parts, text=True, stderr=subprocess.STDOUT)

    def ns(pid, *parts):
        return command('nsenter', '-t', str(pid), '-n', *parts)

    def child(pid, label, argv, environment=None):
        log = (work / (label + '.log')).open('w')
        logs.append(log)
        prefix = ['nsenter', '-t', str(pid), '-n', 'setpriv', '--reuid', str(uid),
                  '--regid', str(gid), '--clear-groups']
        process = subprocess.Popen(prefix + argv, env=environment, stdout=log, stderr=subprocess.STDOUT)
        processes.append(process)
        return process

    try:
        command('ip', 'link', 'set', 'lo', 'up')
        command('sysctl', '-q', '-w', 'net.ipv4.ip_forward=1', 'net.ipv6.conf.all.forwarding=1')
        for label, subnet in [('swift', '77'), ('go', '78')]:
            holder = subprocess.Popen(['unshare', '--net', 'sleep', '180'])
            holders.append(holder)
            ready(lambda: os.readlink(f'/proc/{holder.pid}/ns/net') != os.readlink('/proc/self/ns/net'), [holder])
            command('ip', 'link', 'add', label, 'type', 'veth', 'peer', 'name', label + '-in')
            command('ip', 'link', 'set', label + '-in', 'netns', str(holder.pid))
            command('ip', 'address', 'add', f'10.{subnet}.0.1/24', 'dev', label)
            command('ip', '-6', 'address', 'add', f'fd{subnet}::1/64', 'dev', label, 'nodad')
            command('ip', 'link', 'set', label, 'up')
            ns(holder.pid, 'ip', 'link', 'set', 'lo', 'up')
            ns(holder.pid, 'ip', 'link', 'set', label + '-in', 'name', 'eth0')
            ns(holder.pid, 'ip', 'address', 'add', f'10.{subnet}.0.2/24', 'dev', 'eth0')
            ns(holder.pid, 'ip', '-6', 'address', 'add', f'fd{subnet}::2/64', 'dev', 'eth0', 'nodad')
            ns(holder.pid, 'ip', 'link', 'set', 'eth0', 'up')
            ns(holder.pid, 'ip', 'route', 'add', 'default', 'via', f'10.{subnet}.0.1')
            ns(holder.pid, 'ip', '-6', 'route', 'add', 'default', 'via', f'fd{subnet}::1')
        swift, go = (holder.pid for holder in holders)
        if name == 'ipv4':
            # A stable relay address isolates direct-data address replacement
            # from TCP reconnect acceptance (covered by the relay lifecycle gate).
            ns(swift, 'sysctl', '-q', '-w', 'net.ipv4.conf.eth0.promote_secondaries=1')
            ns(swift, 'ip', 'address', 'add', '10.77.0.9/24', 'dev', 'eth0')
            ns(go, 'ip', 'address', 'add', '10.78.0.9/24', 'dev', 'eth0')
            ns(swift, 'ip', 'route', 'replace', 'default', 'via', '10.77.0.1', 'src', '10.77.0.2')
            ns(swift, 'ip', 'route', 'add', '10.78.0.9/32', 'via', '10.77.0.1', 'src', '10.77.0.9')
        rules = '''table inet connectivity {
          chain loss { }
          chain forward { type filter hook forward priority 0; policy accept;
            jump loss
          }
        }
        '''
        if name == 'nat':
            rules += '''table ip mapping {
              chain postrouting { type nat hook postrouting priority srcnat; policy accept;
                ip saddr 10.77.0.0/24 ip daddr 10.78.0.2 udp sport 51821 counter snat to 10.78.0.1:40000
              }
              chain forward { type filter hook forward priority 10; policy accept;
                iifname "go" oifname "swift" meta l4proto udp ct state new counter drop
              }
              # Like a NAT's input firewall: an unsolicited packet to the mapped
              # port is dropped before conntrack confirms it. Accepting it left a
              # local entry that blocked Swift's later fixed-port SNAT flow for
              # the whole run.
              chain input { type filter hook input priority 0; policy accept;
                ip daddr 10.78.0.1 udp dport 40000 ct state new counter drop
              }
            }
            '''
        (work / 'rules.nft').write_text(rules)
        command('nft', '-f', str(work / 'rules.nft'))
        drop = ['nft', 'add', 'rule', 'inet', 'connectivity', 'loss', 'udp', 'dport', '51820', 'counter', 'drop']
        if name == 'relay':
            command(*drop)
        environment = dict(os.environ, SSL_CERT_FILE=str(work / 'ca.crt'), GOMAXPROCS='1')
        server = child(go, 'derper', [str(work.parent / 'derper'), '-a', ':8443', '-http-port', '-1',
                                      '-stun=false', '-certmode', 'manual', '-certdir', str(work), '-hostname',
                                      'localhost', '-c', str(work / 'derper.json')], environment)
        ready(lambda: ':8443' in ns(go, 'ss', '-H', '-ltn'), [server])
        if args.application:
            environment['SWIFT_TAILSCALE_CONNECTIVITY_APPLICATION'] = args.application
        peer = child(go, 'peer', [str(work.parent / 'peer'), str(work), name], environment)
        ready(lambda: (work / 'ready').exists() and (work / 'ready').stat().st_size == 64, [server, peer])
        environment.update(SWIFT_TAILSCALE_CONNECTIVITY_DIR=str(work), SWIFT_TAILSCALE_CONNECTIVITY_SCENARIO=name)
        environment.update(json.loads((work.parent / 'test-environment.json').read_text()))
        test = child(swift, 'swift', [str(args.runner), '--testing-library', 'swift-testing',
                                      '--filter', 'DataplaneTests.ConnectivityLiveTests', '--no-parallel'], environment)
        completed = set()
        deadline = time.monotonic() + 115
        while test.poll() is None:
            if time.monotonic() >= deadline or server.poll() is not None:
                raise RuntimeError('connectivity scenario deadline or DERP failure')
            if peer.poll() is not None and peer.returncode != 0:
                raise RuntimeError('Go peer failed')
            for request in ('drop', 'restore', 'change'):
                if request in completed or not (work / ('request-' + request)).exists():
                    continue
                if request == 'drop':
                    command(*drop)
                elif request == 'restore':
                    counters = command('nft', 'list', 'chain', 'inet', 'connectivity', 'loss')
                    (work / 'loss-counters.txt').write_text(counters)
                    require_packets(counters)
                    command('nft', 'flush', 'chain', 'inet', 'connectivity', 'loss')
                else:
                    ns(swift, 'ip', 'address', 'del', '10.77.0.2/24', 'dev', 'eth0')
                    if args.address_gap:
                        time.sleep(args.address_gap)
                    ns(swift, 'ip', 'address', 'add', '10.77.0.3/24', 'dev', 'eth0')
                    ns(swift, 'ip', 'route', 'replace', 'default', 'via', '10.77.0.1', 'src', '10.77.0.3')
                    (work / 'swift-change-addresses.json').write_text(ns(swift, 'ip', '-j', 'address'))
                (work / ('ack-' + request)).write_text('done\n')
                completed.add(request)
            time.sleep(.02)
        if test.returncode:
            raise RuntimeError(f'Swift test exited {test.returncode}')
        if peer.wait(timeout=10):
            raise RuntimeError('Go peer assertions failed')
        if not one_test_passed((work / 'swift.log').read_text()):
            raise RuntimeError('expected exactly one enabled, passing live test')
        for result in ('swift-result.txt', 'go-result.txt'):
            if not (work / result).is_file():
                raise RuntimeError(f'missing independent {result}')
        (work / 'firewall-final.txt').write_text(command('nft', 'list', 'ruleset'))
        if name == 'relay':
            require_packets(command('nft', 'list', 'chain', 'inet', 'connectivity', 'loss'))
        if name == 'nat':
            for chain in ('postrouting', 'forward'):
                counters = command('nft', 'list', 'chain', 'ip', 'mapping', chain)
                (work / ('nat-' + chain + '-counters.txt')).write_text(counters)
                require_packets(counters)
            # Nonzero only when the peer's assistance Ping beat Swift's first Ping.
            (work / 'nat-input-counters.txt').write_text(command('nft', 'list', 'chain', 'ip', 'mapping', 'input'))
        for label, pid in [('swift', swift), ('go', go)]:
            (work / (label + '-addresses.json')).write_text(ns(pid, 'ip', '-j', 'address'))
        print((work / 'swift-result.txt').read_text())
        print((work / 'go-result.txt').read_text())
    finally:
        for process in reversed(processes):
            stop(process)
        for holder in holders:
            stop(holder)
        for log in logs:
            log.close()
        commands.close()
        # Artifacts belong to the invoking developer, including failure logs.
        for path in [work, *work.rglob('*')]:
            os.chown(path, uid, gid)


# Userspace interface through a Linux TUN device --------------------------------------------------

NETSTACK_DEVICE = ROOT / 'scripts/interop/interop-netstack-device.py'
# Forwarded unchanged (paths resolved); interop-netstack-device.py applies its defaults and bounds.
NETSTACK_OPTIONS = [
    option('--binary', type=Path, required=True, help='a built NetstackDeviceInterop (or the Rust TCP application '
                                                       'reference with --applications)'),
    option('--output', type=Path, help='default .build/netstack-11-4/tun'),
    option('--tcp', action='store_true', help='validate a TCP byte stream and half-close with the Linux peer'),
    option('--applications', action='store_true', help='run actual curl/iperf through userspace TCP'),
    option('--iperf', type=Path, help='default .build/netstack-11-8/tools/root/usr/bin/iperf3'),
    option('--label', help='default swift'),
    option('--transfer-bytes', help='iperf byte target (default 1048576)'),
    option('--delay-ms', help='one-way application link delay'),
    option('--rate-mbps', help='per-direction application link rate; zero is unlimited'),
    option('--queue-packets', help='per-direction delayed packet queue capacity (default 256)'),
    option('--drop-every', help='drop every Nth application data packet in each direction'),
    option('--trace', action='store_true', help='retain timestamped TCP metadata'),
]


@scenario('netstack-device', 'Userspace interface through an isolated Linux TUN device: ICMP errors, --tcp, '
          '--applications', replaces='interop-netstack-device.py (still the implementation)',
          requires=('Linux /dev/net/tun', 'sudo -n unshare', 'iproute2', 'curl and iperf3 (--applications)'),
          options=NETSTACK_OPTIONS)
def netstack_device(run):
    """Runs interop-netstack-device.py, which stays: TCP-application provenance hashes it by name."""
    command = [sys.executable, NETSTACK_DEVICE]
    for names, keywords in NETSTACK_OPTIONS:
        value = getattr(run.args, names[0][2:].replace('-', '_'))
        if keywords.get('action') == 'store_true':
            command += [names[0]] if value else []
        elif value is not None:
            command += [names[0], value.resolve() if isinstance(value, Path) else value]
    run.call(command)


# Host network monitoring ---------------------------------------------------------------------------

@scenario('network-monitor', 'Live interface, address and route changes against a built TransportTests runner',
          replaces='test-network-monitor-live.py RUNNER', requires=('Linux sudo -n unshare, or macOS administrator',),
          options=[option('--runner', type=Path, required=True, help='the built TransportTests test executable')],
          check=lambda args, error: (args.runner.resolve().is_file()
                                     or error('Build TransportTests first and pass the actual test executable')))
def network_monitor(run):
    """Linux re-execs in a private network namespace and drops root for the tests; macOS uses a bridge.

    No default route is modified on either platform. It never builds.
    """
    runner = run.args.runner.resolve()
    if platform.system() == 'Linux':
        return run.call(['sudo', '-n', 'unshare', '--net', *internal_command('network-monitor', runner)],
                        check=False).returncode
    run.live()
    return monitor(runner, run.error)


@internal('network-monitor')
def network_monitor_namespace(argv):
    parser = argparse.ArgumentParser(prog='live.py internal network-monitor')
    parser.add_argument('runner', type=Path)
    args = parser.parse_args(argv)
    return monitor(args.runner.resolve(), parser.error)


def monitor(runner, error):
    system = platform.system()
    if system not in {'Linux', 'Darwin'}:
        error('Live mutations are supported on Linux and macOS only')
    name = 'tsnm0' if system == 'Linux' else 'bridge254'
    prefix = [] if os.geteuid() == 0 else ['sudo', '-n']

    def command(*parts):
        subprocess.run([*prefix, *parts], check=True, stdout=subprocess.DEVNULL)

    if system == 'Darwin':
        if subprocess.run(['ifconfig', name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
            error(f'Refusing to use existing interface {name}')
        # Refuse pre-existing test routes rather than replacing the host's state.
        table = subprocess.check_output(['netstat', '-rn'], text=True)
        if any(value in table for value in ['10.77', '10.78']):
            error('Test address/route range already appears in the routing table')

    def create():
        nonlocal created
        if system == 'Linux':
            command('ip', 'link', 'add', name, 'type', 'dummy')
            created = True
            command('ip', 'link', 'set', name, 'up')
        else:
            command('ifconfig', name, 'create')
            created = True
            command('ifconfig', name, 'up')

    def delete():
        if system == 'Linux':
            command('ip', 'link', 'del', name)
        else:
            command('ifconfig', name, 'destroy')

    def address(action, ip):
        if system == 'Linux':
            command('ip', 'address', action, ip + '/24', 'dev', name)
        elif action == 'add':
            command('ifconfig', name, 'inet', ip, 'netmask', '255.255.255.0', 'alias')
        else:
            command('ifconfig', name, 'inet', ip, '-alias')

    def route(action):
        if system == 'Linux':
            command('ip', 'route', action, '10.78.0.0/24', 'via', '10.77.0.1', 'dev', name)
        else:
            verb = 'delete' if action == 'del' else action
            command('route', '-n', verb, '-net', '10.78.0.0/24', '10.77.0.1', '-ifscope', name)

    process = None
    created = False
    has_route = False
    try:
        create()
        with tempfile.TemporaryDirectory(prefix='swift-tailscale-netmon-live-') as directory:
            uid = int(os.environ.get('SUDO_UID', os.getuid()))
            gid = int(os.environ.get('SUDO_GID', os.getgid()))
            if os.geteuid() == 0:
                os.chown(directory, uid, gid)
            environment = dict(os.environ, SWIFT_TAILSCALE_NETMON_LIVE_DIR=directory,
                               SWIFT_TAILSCALE_NETMON_LIVE_INTERFACE=name)
            command_line = [str(runner), '--testing-library', 'swift-testing',
                            '--filter', 'TransportTests.NetworkMonitorLiveTests', '--no-parallel']
            # Darwin test products are .xctest bundles that SwiftPM's helper loads.
            if system == 'Darwin' and '.xctest/' in str(runner):
                swift = subprocess.check_output(['xcrun', '--find', 'swift'], text=True).strip()
                helper = Path(swift).parent.parent / 'libexec/swift/pm/swiftpm-testing-helper'
                command_line = [str(helper), '--test-bundle-path', *command_line]
                platform_root = Path(subprocess.check_output(
                    ['xcrun', '--sdk', 'macosx', '--show-sdk-platform-path'], text=True).strip()) / 'Developer'
                environment.update(DYLD_FRAMEWORK_PATH=str(platform_root / 'Library/Frameworks'),
                                   DYLD_LIBRARY_PATH=str(platform_root / 'usr/lib'))
            # A namespace is privileged to create; monitoring itself must work as
            # an ordinary user. setpriv is an existing Linux system utility.
            if system == 'Linux' and os.geteuid() == 0:
                command_line = ['setpriv', '--reuid', str(uid), '--regid', str(gid), '--clear-groups', *command_line]
            with open(Path(directory) / 'test.log', 'w') as log:
                process = subprocess.Popen(command_line, env=environment, stdout=log, stderr=log)

                def wait(stage):
                    deadline = time.monotonic() + 15
                    marker = Path(directory) / f'stage-{stage}'
                    while not marker.exists():
                        if process.poll() is not None or time.monotonic() >= deadline:
                            log.flush()
                            print((Path(directory) / 'test.log').read_text())
                            raise RuntimeError(f'live test did not observe stage {stage}')
                        time.sleep(0.02)
                    print(f'Observed live network stage {stage}', flush=True)
                wait(0)
                address('add', '10.77.0.2'); wait(1)  # noqa: E702
                route('add'); has_route = True; wait(2)  # noqa: E702
                route('del'); has_route = False; wait(3)  # noqa: E702
                address('del', '10.77.0.2'); wait(4)  # noqa: E702
                address('add', '10.77.0.3'); wait(5)  # noqa: E702
                delete(); created = False; wait(6)  # noqa: E702
                create(); wait(7)  # noqa: E702
                status = process.wait(timeout=15)
            report = (Path(directory) / 'test.log').read_text()
            print(report)
            if 'with 1 test ' not in report or 'passed' not in report or status:
                raise RuntimeError('expected exactly one passing, enabled live test')
            return 0
    finally:
        try:
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        finally:
            try:
                if has_route:
                    route('del')
            finally:
                if created:
                    delete()


# Public-network netcheck ------------------------------------------------------------------------------

@scenario('netcheck', 'The three original public-network ts_netcheck tests with the live default DERP map',
          replaces='test-network-check-live.sh', requires=('public internet (login.tailscale.com, DERP servers)',
                                                           'curl'),
          options=[option('--test-args', default='', metavar='ARGS',
                          help='extra test-runner arguments, one shell-quoted string')])
def netcheck(run):
    """Needs no tailnet or credentials; the map download and the tests verify certificates normally."""
    derp_map = ROOT / '.build/netcheck-live/derp-map.json'
    if not run.dry_run:
        derp_map.parent.mkdir(parents=True, exist_ok=True)
    run.call(['curl', '--fail', '--silent', '--show-error', '--proto', '=https', '--max-time', '30',
              '--max-filesize', '8388608', '--output', derp_map, 'https://login.tailscale.com/derpmap/default'])
    return run.call([ROOT / 'scripts/validation-swift.py', 'test', *build_jobs.swift_flag(), '--no-parallel', '--filter',
                     'NetcheckLive', *shlex.split(run.args.test_args)],
                    env=dict(os.environ, SWIFT_TAILSCALE_NETCHECK_LIVE_MAP=str(derp_map)), check=False).returncode


# Hosted tailnet (credential-gated) --------------------------------------------------------------------------

@scenario('hosted-ping', 'Hosted Go CLI ping to the native Swift DERP receiver on a real tailnet',
          replaces='interop-hosted-ping.py', requires=('credentials: private auth key and identity files',
                                                       'Go tailscale/tailscaled', 'public internet'),
          options=[option('--runner', type=Path, required=True, help='a built DataplaneTests runner'),
                   option('--auth-key-file', type=Path, required=True),
                   option('--identity-file', type=Path, required=True),
                   option('--go-state-dir', type=Path, required=True),
                   option('--output', type=Path, required=True),
                   option('--tailscale', default=shutil.which('tailscale')),
                   option('--tailscaled', default=shutil.which('tailscaled'))])
def hosted_ping(run):
    """A separate userspace Go daemon owns private state/socket paths; the host daemon, TUN, routes, DNS and
    firewall are untouched. All evidence stays private/local."""
    args = run.args
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    for path in (args.auth_key_file, args.identity_file):
        private_file(path)
    for path in (args.go_state_dir, args.output):
        private_directory(path)
    work, state = args.output.resolve(), args.go_state_dir.resolve()
    if any(work.iterdir()):
        run.error('Use a fresh output directory to preserve evidence')
    if not args.tailscale or not args.tailscaled:
        run.error('Go tailscale and tailscaled binaries are required')
    state_file = state / 'tailscaled.state'
    if state_file.exists():
        private_file(state_file)
    socket_path = state / 'tailscaled.sock'
    if socket_path.exists():
        run.error('Dedicated socket already exists; another probe may be running')
    run.live()
    client = [args.tailscale, '--socket', str(socket_path)]
    daemon = swift = None
    results = []
    started = datetime.datetime.now(datetime.timezone.utc).isoformat()

    def ready(condition, processes, timeout=60):
        return tailnet_fixture.wait_for(condition, processes, timeout, 'Hosted probe readiness', interval=.1)

    try:
        with (work / 'daemon.log').open('w') as daemon_log, (work / 'swift.log').open('w') as swift_log:
            daemon = subprocess.Popen([
                args.tailscaled, '--tun=userspace-networking', '--port=0',
                '--state=' + str(state_file), '--statedir=' + str(state), '--socket=' + str(socket_path),
                '--encrypt-state=false', '--no-logs-no-support'], stdout=daemon_log, stderr=daemon_log)
            ready(socket_path.exists, [daemon], timeout=10)
            with (work / 'enroll.log').open('w') as log:
                up = subprocess.run([*client, 'up', '--auth-key=file:' + str(args.auth_key_file.resolve()),
                                     '--hostname=go-interop-ping', '--accept-dns=false', '--accept-routes=false',
                                     '--netfilter-mode=off', '--timeout=45s'], stdout=log, stderr=log, timeout=55)
            if up.returncode:
                raise RuntimeError('Dedicated Go node enrollment failed; inspect private log')
            private_file(state_file)
            status = json.loads(subprocess.check_output([*client, 'status', '--json'], timeout=10))
            environment = dict(os.environ,
                               SWIFT_TAILSCALE_HOSTED_PING_AUTH_KEY_FILE=str(args.auth_key_file.resolve()),
                               SWIFT_TAILSCALE_HOSTED_PING_DIR=str(work),
                               SWIFT_TAILSCALE_HOSTED_PING_IDENTITY=str(args.identity_file.resolve()),
                               SWIFT_TAILSCALE_HOSTED_PING_PEER=status['Self']['PublicKey'])
            swift = subprocess.Popen([str(args.runner.resolve()), '--testing-library', 'swift-testing',
                                      '--filter', 'DataplaneTests.HostedPingLiveTests', '--no-parallel'],
                                     env=environment, stdout=swift_log, stderr=swift_log)
            ready_file = work / 'ready.json'
            ready(ready_file.exists, [daemon, swift])
            identity = json.loads(ready_file.read_text())

            def peer_visible():
                # debug netmap excludes private keys by default. Keep the map
                # only in memory and select this fixture's peer; never log it.
                netmap = json.loads(subprocess.check_output([*client, 'debug', 'netmap'], timeout=10))
                return any(p.get('Key') == identity['nodeKey']
                           and p.get('DiscoKey') == identity['discoKey']
                           and p.get('HomeDERP') == identity['region']
                           for p in netmap.get('Peers', []))
            ready(peer_visible, [daemon, swift], timeout=15)
            addresses = [address.split('/')[0] for address in identity['addresses']]
            if not any(':' in a for a in addresses) or not any(':' not in a for a in addresses):
                raise RuntimeError('Expected both assigned IPv4 and IPv6 addresses')
            for index, address in enumerate(addresses):
                command = [*client, 'ping', '--c=2', '--until-direct=false', '--timeout=3s', address]
                with (work / f'ping-{index}.log').open('w') as log:
                    result = subprocess.run(command, stdout=log, stderr=log, timeout=12)
                output = (work / f'ping-{index}.log').read_text()
                replies = [line for line in output.splitlines() if line.startswith('pong from ')]
                passed = result.returncode == 0 and len(replies) == 2 and all('via DERP(' in line for line in replies)
                results.append({'family': 'IPv6' if ':' in address else 'IPv4',
                                'exit': result.returncode, 'relayReplies': len(replies), 'passed': passed})
            (work / 'finish').write_text('done\n')
            swift_exit = swift.wait(timeout=15)
            report = (work / 'swift.log').read_text()
            if (swift_exit != 0 or 'with 1 test ' not in report or 'skipped' in report
                    or not all(result['passed'] for result in results)):
                raise RuntimeError('Hosted DERP ping acceptance failed; inspect private evidence')
    finally:
        stop(swift)
        stop(daemon)
        summary = {'scenario': 'hosted-ping', 'timestamp': started, 'pings': results,
                   'swiftExit': swift.returncode if swift else None,
                   'goVersion': subprocess.check_output([args.tailscale, 'version'], text=True).strip(),
                   'sha256': {str(path): digest(path) for path in (
                       args.runner.resolve(), Path(args.tailscale), Path(args.tailscaled),
                       *sorted(args.runner.resolve().parent.glob('*.so')))},
                   'sourceSha256': {str(path): digest(path) for path in (
                       *SOURCES, ROOT / 'Tests/DataplaneTests/HostedPingLiveTests.swift')}}
        result_file = work / 'swift-result.json'
        if result_file.exists():
            summary['swift'] = json.loads(result_file.read_text())
        (work / 'result.json').write_text(json.dumps(summary, indent=2) + '\n')
        print(json.dumps({key: summary[key] for key in ('task', 'pings', 'swiftExit')}
                         | {'swift': summary.get('swift'), 'evidence': str(work)}, indent=2))


@scenario('hosted-registration', 'Opt-in registration and resume of one node in a hosted test tailnet',
          replaces='interop-hosted-registration.py', requires=('credentials: private auth key file',
                                                               'public internet'),
          options=[option('--binary', type=Path, required=True, help='a built ControlRegistrationInterop'),
                   option('--auth-key-file', type=Path, required=True),
                   option('--state-dir', type=Path, required=True,
                          help='private identity directory; repeated profiles reuse the node'),
                   option('--output', type=Path, required=True),
                   option('--hostname', default='swift-interop-registration')])
def hosted_registration(run):
    """Credentials stay in their input file; output contains only selected self-node fields."""
    args = run.args
    os.umask(0o077)
    # Disable ordinary core files before starting a process with credentials.
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    private_file(args.auth_key_file)
    private_directory(args.state_dir)
    private_directory(args.output)
    identity = args.state_dir / 'identity.json'
    existed = identity.exists() or identity.is_symlink()
    if existed:
        private_file(identity)
    result_file = args.output / 'result.json'
    if result_file.exists() or any(args.output.glob('*.log')):
        run.error('Use a fresh output directory to preserve earlier evidence')
    run.live()
    results = []
    for name, credential in [('register', str(args.auth_key_file.resolve())), ('resume', '-')]:
        # A new process reloads identity and registers again without the CI key.
        # The Swift injected clock owns cancellation; this is only a watchdog.
        with (args.output / f'{name}.log').open('w') as log:
            completed = subprocess.run([str(args.binary.resolve()), '--hosted', credential, str(identity.resolve()),
                                        args.hostname], stdout=log, stderr=subprocess.STDOUT, timeout=90)
        if completed.returncode:
            raise RuntimeError(f'{name} failed (exit {completed.returncode}); inspect its private log')
        result = json.loads((args.output / f'{name}.log').read_text())
        if (result['authorized'] is not True or result['ephemeral'] is not False
                or result['authKeySupplied'] is not (name == 'register')
                or result['hostname'] != args.hostname
                or result['controlURL'] != 'https://controlplane.tailscale.com/'
                or not result['addresses']):
            raise ValueError('Hosted registration assertions failed')
        private_file(identity)
        results.append(result)
    for field in ['nodeID', 'stableID', 'nodeKey', 'machineKey', 'addresses', 'hostname']:
        if results[0][field] != results[1][field]:
            raise ValueError(f'Resumed node changed {field}')
    summary = {
        'scenario': 'hosted-registration', 'timestamp': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'identityExistedBeforeRun': existed, 'registrations': 2,
        'resumedWithoutAuthKey': True, 'sameNode': True, 'node': results[0],
    }
    result_file.write_text(json.dumps(summary, indent=2) + '\n')
    print(json.dumps(summary, indent=2))


# Exit nodes ------------------------------------------------------------------------------------------------

EXIT_SUITE = 'TailscaleProxyTests.ExitNodeAcceptanceTests'
# The reporter and its DNS server: documentation ranges (RFC 5737, RFC 3849),
# which autogroup:internet covers, unlike private ranges. Unreachable outside
# the private namespaces.
PUBLIC4, PUBLIC6 = '203.0.113.80', '2001:db8::80'
EXITS = {'exit-a': 1, 'exit-b': 2}
# The name the suite resolves with no exit node selected, which only the host resolver is asked for.
OFF_NAME = 'off.exit.test'
EXIT_POLICY = {'acls': [{'action': 'accept', 'src': ['*'], 'dst': ['*:*']},
                        {'action': 'accept', 'src': ['*'], 'dst': ['autogroup:internet:*']}]}


@scenario('exit-node', 'A Swift node using pinned Go tailscaled exit nodes in private namespaces, direct and relay',
          replaces='interop-exit-node.py', requires=('Linux', 'sudo -n unshare', 'nft', 'iproute2',
                                                     'docker or sudo -n docker', 'openssl', 'curl'),
          skip_build=True,
          options=[option('--scenario', action='append', choices=['direct', 'relay'],
                          help='repeatable; default: direct, relay')])
def exit_node(run):
    """Topology (private network namespaces only; host interfaces, routes, resolver and firewall unchanged):

    - the pinned Headscale fixture on the host, reached through a Unix-socket bridge;
    - a private root namespace with the Swift test process, derper, and a trap on
      127.0.0.53:53, the host stub resolver's address, which must record no lookup;
    - two exit namespaces, exit-a and exit-b, each running userspace
      `tailscaled --advertise-exit-node` with its own resolv.conf, reaching the root
      namespace on 10.91.N.0/24 and the "internet" namespace on 10.90.N.0/24, fd90:N::/64;
    - an "internet" namespace with a reporter at 203.0.113.80/2001:db8::80 (HTTP 8080
      and UDP 9 answer with the caller's address) and the only DNS server that knows
      egress.exit.test.

    Headscale's policy grants every node the tailnet and autogroup:internet and both
    exits' default routes are approved. The Swift suite asks this harness for external
    changes (stop, start, withdraw approval, delete) by writing request files.
    `--scenario relay` drops UDP between the namespaces so WireGuard uses DERP.
    """
    work = run.work('exit-node-')
    print(f'Exit-node acceptance artifacts: {work}', flush=True)
    if not run.args.skip_build:
        run.call([*swift_test('debug', package_path=True), '--filter', 'ExitNodeAcceptanceTests'])
    runner = run.test_runner('package test')
    env = go_build_environment()
    go = run.go()
    # The reviewed tailscale.com release's own tailscaled and CLI (GoExitNode/go.mod).
    for name, target in [('tailscaled', 'tailscale.com/cmd/tailscaled'), ('tailscale', 'tailscale.com/cmd/tailscale')]:
        with (work / f'{name}-build.log').open('w') as log:
            run.go_build(go, 'GoExitNode', target, work / name, env, log=log)
    with (work / 'derper-build.log').open('w') as log:
        run.go_build(go, 'GoDERP', 'tailscale.com/cmd/derper', work / 'derper', env, log=log)
    run.live()
    policy = work / 'policy.json'
    policy.write_text(json.dumps(EXIT_POLICY))
    for name in run.args.scenario or ['direct', 'relay']:
        environment = dict(env, SWIFT_TAILSCALE_FIXTURE_RUNNER=str(LIVE), **{CALLBACK: 'exit-node'},
                           SWIFT_TAILSCALE_FIXTURE_POLICY=str(policy), SWIFT_TAILSCALE_EXIT_NODE_SCENARIO=name,
                           SWIFT_TAILSCALE_EXIT_NODE_BINARIES=str(work), SWIFT_TAILSCALE_EXIT_NODE_RUNNER=str(runner),
                           SWIFT_TAILSCALE_CORE_API_RELAY_PORT=str(free_port()))
        with (work / f'{name}-fixture.log').open('w') as log:
            run_control_map(environment, log)
        print((work / f'{name}-fixture.log').read_text(), flush=True)


@callback('exit-node')
def exit_node_fixture(fixture_path, control_port):
    """Runs with the Headscale fixture on the host; enters the private namespace."""
    fixture = fixture_directory(fixture_path)
    name = os.environ['SWIFT_TAILSCALE_EXIT_NODE_SCENARIO']
    work = fixture / name
    work.mkdir()
    install_relay_certificate(fixture)
    sock = work / 'control.sock'

    async def host():
        async def accepted(reader, writer):
            await bridge(reader, writer, lambda: asyncio.open_connection('127.0.0.1', control_port))

        server = await asyncio.start_unix_server(accepted, path=sock)
        config = {'work': str(work), 'fixture': str(fixture), 'scenario': name,
                  'binaries': os.environ['SWIFT_TAILSCALE_EXIT_NODE_BINARIES'],
                  'runner': os.environ['SWIFT_TAILSCALE_EXIT_NODE_RUNNER'],
                  'control_port': control_port, 'relay_port': int(os.environ['SWIFT_TAILSCALE_CORE_API_RELAY_PORT']),
                  'namespace': os.readlink('/proc/self/ns/net'),
                  'environment': {k: v for k, v in os.environ.items() if k in {'PATH', 'HOME', 'USER', 'LANG',
                                                                               'LD_LIBRARY_PATH'}}}
        path = work / 'launch.json'
        path.write_text(json.dumps(config))
        path.chmod(0o600)
        try:
            process = await asyncio.create_subprocess_exec('sudo', '-n', 'unshare', '--net',
                                                           *internal_command('exit-node-namespace', path))
            status = await process.wait()
        finally:
            server.close()
            await server.wait_closed()
            sock.unlink(missing_ok=True)
        if status:
            raise RuntimeError(f'exit-node acceptance failed; artifacts: {work}')
        print(json.dumps(summarize_exit(work)), flush=True)

    asyncio.run(host())


def summarize_exit(work):
    """Checks the evidence the Swift suite cannot see: egress and DNS sources."""
    internet = [json.loads(line) for line in (work / 'internet.jsonl').read_text().splitlines()]
    trap = read_trap(work)
    result = json.loads((work / 'swift-result.json').read_text())
    sources = {kind: sorted({entry['peer'] for entry in internet if entry['kind'] == kind})
               for kind in ('http', 'udp', 'dns')}
    # Without an exit node, a name no DNS route covers falls back to the host
    # resolver, as in Go (D2); the suite asks for off.exit.test only then, which
    # control's search domain (registration.test) also extends.
    # With an exit node selected, nothing may reach the host resolver (EX3).
    leaked = [entry for entry in trap
              if entry.get('name') != OFF_NAME and not str(entry.get('name')).startswith(OFF_NAME + '.')]
    if leaked or not trap:
        raise RuntimeError(f'expected host-resolver queries for {OFF_NAME} only: {trap}')
    exit_a = {'10.90.1.2', 'fd90:1::2'}
    exit_b = {'10.90.2.2', 'fd90:2::2'}
    if not set(sources['http']) <= exit_a | exit_b or not set(sources['http']) & exit_a:
        raise RuntimeError(f'unexpected HTTP egress sources: {sources}')
    if not set(sources['dns']) <= exit_a | exit_b:
        raise RuntimeError(f'unexpected DNS sources: {sources}')
    if result.get('path') != work.name:
        raise RuntimeError(f"expected the {work.name} path to exit-a, observed {result.get('path')}")
    return {'scenario': work.name, 'egress_sources': sources, 'host_resolver_queries': len(trap),
            'swift': result, 'artifacts': str(work)}


def read_trap(work):
    """The host-resolver trap's records."""
    path = work / 'host-resolver.jsonl'
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


# Services in the internet namespace (run as root inside it).

def dns_answer(query, records):
    """A minimal authoritative reply: A/AAAA for known names, else NXDOMAIN."""
    if len(query) < 12:
        return None
    position, labels = 12, []
    while position < len(query) and query[position]:
        length = query[position]
        labels.append(query[position + 1:position + 1 + length].decode('ascii', 'replace').lower())
        position += 1 + length
    end = position + 5
    if end > len(query):
        return None
    name = '.'.join(labels)
    qtype = int.from_bytes(query[position + 1:position + 3], 'big')
    question = query[12:end]
    answers = [a for t, a in records.get(name, []) if t == qtype]
    code = 0 if name in records else 3
    header = query[:2] + bytes([0x84 | (query[2] & 1), 0x80 | code]) + b'\x00\x01' + len(answers).to_bytes(2, 'big')
    header += b'\x00\x00\x00\x00'
    body = b''
    for address in answers:
        packed = socket.inet_pton(socket.AF_INET if qtype == 1 else socket.AF_INET6, address)
        body += b'\xc0\x0c' + qtype.to_bytes(2, 'big') + b'\x00\x01' + (30).to_bytes(4, 'big')
        body += len(packed).to_bytes(2, 'big') + packed
    return header + question + body, name, qtype


@internal('exit-node-internet')
def serve_internet(argv):
    """Reporter (HTTP 8080, UDP 9) and authoritative DNS at the public test addresses."""
    log_path, = argv
    records = {'egress.exit.test': [(1, PUBLIC4), (28, PUBLIC6)]}
    log = open(log_path, 'a', buffering=1)

    def record(kind, peer, **extra):
        log.write(json.dumps({'kind': kind, 'peer': peer, 'time': time.time(), **extra}) + '\n')

    def udp(family, address, port, handler):
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.bind((address, port))
        while True:
            data, peer = sock.recvfrom(4096)
            reply = handler(data, peer[0])
            if reply:
                sock.sendto(reply, peer)

    def dns(data, peer):
        answer = dns_answer(data, records)
        if answer:
            record('dns', peer, name=answer[1], type=answer[2])
            return answer[0]

    def echo(data, peer):
        record('udp', peer)
        return json.dumps({'remote': peer}).encode()

    def http(family, address):
        server = socket.socket(family, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((address, 8080))
        server.listen(64)
        while True:
            connection, peer = server.accept()
            threading.Thread(target=respond, args=(connection, peer[0]), daemon=True).start()

    def respond(connection, peer):
        with connection:
            connection.settimeout(10)
            request = b''
            while b'\r\n\r\n' not in request:
                chunk = connection.recv(4096)
                if not chunk:
                    return
                request += chunk
            record('http', peer, request=request.split(b'\r\n')[0].decode('ascii', 'replace'))
            body = json.dumps({'remote': peer}).encode()
            connection.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: '
                               + str(len(body)).encode() + b'\r\nConnection: close\r\n\r\n' + body)

    threads = [
        (udp, (socket.AF_INET, PUBLIC4, 53, dns)), (udp, (socket.AF_INET6, PUBLIC6, 53, dns)),
        (udp, (socket.AF_INET, PUBLIC4, 9, echo)), (udp, (socket.AF_INET6, PUBLIC6, 9, echo)),
        (http, (socket.AF_INET, PUBLIC4)), (http, (socket.AF_INET6, PUBLIC6)),
    ]
    for target, args in threads:
        threading.Thread(target=target, args=args, daemon=True).start()
    signal.sigwait({signal.SIGTERM, signal.SIGINT})


@internal('exit-node-trap')
def serve_trap(argv):
    """Records every DNS query sent to the host stub resolver's address and denies it (NXDOMAIN)."""
    log_path, = argv
    log = open(log_path, 'a', buffering=1)

    def udp():
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(('127.0.0.53', 53))
        while True:
            data, peer = sock.recvfrom(4096)
            answer = dns_answer(data, {})
            log.write(json.dumps({'proto': 'udp', 'peer': peer[0], 'time': time.time(), 'bytes': data.hex(),
                                  'name': answer[1] if answer else None}) + '\n')
            if answer:
                sock.sendto(answer[0], peer)

    def tcp():
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(('127.0.0.53', 53))
        server.listen(8)
        while True:
            connection, peer = server.accept()
            log.write(json.dumps({'proto': 'tcp', 'peer': peer[0], 'time': time.time()}) + '\n')
            connection.close()

    for target in (udp, tcp):
        threading.Thread(target=target, daemon=True).start()
    signal.sigwait({signal.SIGTERM, signal.SIGINT})


# The private root namespace.

class Topology:
    def __init__(self, work, commands):
        self.work, self.commands, self.holders = work, commands, {}

    def run(self, *args):
        self.commands.append(args)
        return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT)

    def ns(self, name, *args):
        return self.run('nsenter', '-t', str(self.holders[name].pid), '-n', *args)

    def holder(self, name):
        process = subprocess.Popen(['unshare', '--net', 'sleep', 'infinity'])
        self.holders[name] = process
        deadline = time.monotonic() + 5
        while os.readlink(f'/proc/{process.pid}/ns/net') == os.readlink('/proc/self/ns/net'):
            if time.monotonic() > deadline:
                raise RuntimeError('namespace setup timeout')
            time.sleep(.01)
        self.ns(name, 'ip', 'link', 'set', 'lo', 'up')

    def link(self, left, right, name, left_addresses, right_addresses):
        """A veth pair; `left` None is the private root namespace."""
        self.run('ip', 'link', 'add', name + 'l', 'type', 'veth', 'peer', 'name', name + 'r')
        for side, end, addresses in ((left, name + 'l', left_addresses), (right, name + 'r', right_addresses)):
            if side is not None:
                self.run('ip', 'link', 'set', end, 'netns', str(self.holders[side].pid))
            run_in = (lambda *a: self.ns(side, *a)) if side is not None else self.run
            for address in addresses:
                run_in('ip', 'address', 'add', address, 'dev', end, *(['nodad'] if ':' in address else []))
            run_in('ip', 'link', 'set', end, 'up')

    def build(self, control_port, relay_port, relay_only):
        self.run('ip', 'link', 'set', 'lo', 'up')
        self.holder('internet')
        self.ns('internet', 'ip', 'address', 'add', PUBLIC4 + '/32', 'dev', 'lo')
        self.ns('internet', 'ip', '-6', 'address', 'add', PUBLIC6 + '/128', 'dev', 'lo')
        for name, index in EXITS.items():
            self.holder(name)
            self.link(None, name, f'u{index}', [f'10.91.{index}.1/24'], [f'10.91.{index}.2/24'])
            self.link(name, 'internet', f'i{index}', [f'10.90.{index}.2/24', f'fd90:{index}::2/64'],
                      [f'10.90.{index}.1/24', f'fd90:{index}::1/64'])
            self.ns(name, 'ip', 'route', 'add', 'default', 'via', f'10.90.{index}.1')
            self.ns(name, 'ip', '-6', 'route', 'add', 'default', 'via', f'fd90:{index}::1')
            # Control and DERP use localhost; send it to the root namespace.
            self.ns(name, 'sysctl', '-q', '-w', 'net.ipv4.conf.all.route_localnet=1')
            rules = (f'table ip exit_localhost {{\n chain output {{ type nat hook output priority -100; policy accept;\n'
                     f'  ip daddr 127.0.0.1 tcp dport {{ {control_port}, {relay_port} }} dnat to 10.91.{index}.1\n }}\n'
                     f' chain postrouting {{ type nat hook postrouting priority 100; policy accept;\n'
                     f'  ip daddr 10.91.{index}.1 masquerade\n }}\n}}\n')
            path = self.work / f'{name}-nat.nft'
            path.write_text(rules)
            self.ns(name, 'nft', '-f', str(path))
            if relay_only:
                drop = self.work / f'{name}-relay.nft'
                drop.write_text('table inet relay_only {\n chain output { type filter hook output priority 0; '
                                'policy accept;\n  oifname "u%d" meta l4proto udp counter drop\n }\n}\n' % index)
                self.ns(name, 'nft', '-f', str(drop))
            self.ns('internet', 'ip', 'route', 'add', f'10.91.{index}.0/24', 'via', f'10.90.{index}.2')

    def close(self):
        for process in self.holders.values():
            process.terminate()
            process.wait()


async def bridge(reader, writer, connect):
    other = None
    try:
        incoming, other = await connect()

        async def copy(source, destination):
            while data := await source.read(65536):
                destination.write(data)
                await destination.drain()
            if destination.can_write_eof():
                destination.write_eof()

        async with asyncio.TaskGroup() as group:
            group.create_task(copy(reader, other))
            group.create_task(copy(incoming, writer))
    except* (ConnectionError, OSError):
        pass
    finally:
        for stream in (writer, other):
            if stream:
                stream.close()


class Exit:
    """One userspace tailscaled node in its namespace: an exit node unless `up_args` say otherwise."""

    def __init__(self, harness, name, up_args=('--advertise-exit-node',)):
        self.harness, self.name, self.process, self.up_args = harness, name, None, up_args
        self.directory = harness.work / name
        self.directory.mkdir(exist_ok=True)
        os.chown(self.directory, harness.uid, harness.gid)
        self.socket = self.directory / 'tailscaled.sock'
        resolv = self.directory / 'resolv.conf'
        resolv.write_text(f'nameserver {PUBLIC4}\n')

    def environment(self):
        return {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': str(self.directory),
                'SSL_CERT_FILE': str(self.harness.fixture / 'ca.pem'), 'GOMAXPROCS': '1',
                'TS_DEBUG_ALWAYS_USE_DERP': 'true' if self.harness.relay_only else 'false'}

    def start(self):
        holder = self.harness.topology.holders[self.name].pid
        log = open(self.directory / 'tailscaled.log', 'a')
        command = ['nsenter', '-t', str(holder), '-n', 'unshare', '--mount', '--propagation', 'private', 'sh', '-c',
                   'mount --bind "$1" /etc/resolv.conf && shift && exec "$@"', 'sh', str(self.directory / 'resolv.conf'),
                   'setpriv', '--reuid', str(self.harness.uid), '--regid', str(self.harness.gid), '--clear-groups',
                   str(self.harness.binaries / 'tailscaled'), '--tun=userspace-networking',
                   f'--statedir={self.directory / "state"}', f'--socket={self.socket}', '--port=0']
        self.process = subprocess.Popen(command, env=self.environment(), stdout=log, stderr=log)
        wait_for(lambda: self.socket.exists(), [self.process], what=f'{self.name} socket')
        self.cli('up', f'--login-server=https://localhost:{self.harness.control_port}',
                 f'--authkey={(self.harness.fixture / "auth.key").read_text().strip()}',
                 *self.up_args, f'--hostname={self.name}', '--timeout=60s')

    def cli(self, *args):
        holder = self.harness.topology.holders[self.name].pid
        with open(self.directory / 'tailscale-cli.log', 'a') as log:
            subprocess.run(['nsenter', '-t', str(holder), '-n', 'setpriv', '--reuid', str(self.harness.uid), '--regid',
                            str(self.harness.gid), '--clear-groups', str(self.harness.binaries / 'tailscale'),
                            f'--socket={self.socket}', *args], env=self.environment(), stdout=log, stderr=log,
                           check=True, timeout=90)

    def stop(self):
        if self.process and self.process.poll() is None:
            stop(self.process)
        self.process = None


class ExitHarness:
    def __init__(self, config):
        self.config = config
        self.work = Path(config['work'])
        self.fixture = Path(config['fixture'])
        self.binaries = Path(config['binaries'])
        self.control_port, self.relay_port = config['control_port'], config['relay_port']
        self.relay_only = config['scenario'] == 'relay'
        self.uid, self.gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
        self.headscale = json.loads((self.fixture / 'headscale-argv.json').read_text())
        # Already root here: sudo would resolve this host's name through the
        # trapped stub resolver address and pollute the leak evidence.
        while self.headscale[:1] == ['sudo'] or self.headscale[:1] == ['-n']:
            self.headscale = self.headscale[1:]
        self.commands = []
        self.topology = Topology(self.work, self.commands)
        self.exits = {}
        self.processes = []

    def headscale_json(self, *args):
        output = subprocess.check_output([*self.headscale, *args, '--output', 'json'], text=True)
        return json.loads(output)

    def node(self, name):
        return next((node for node in self.headscale_json('nodes', 'list') if node['given_name'] == name
                     or node['name'] == name), None)

    def approve(self, name, routes):
        node = self.node(name)
        subprocess.run([*self.headscale, 'nodes', 'approve-routes', '--identifier', str(node['id']),
                        '--routes', ','.join(routes)], check=True, capture_output=True)

    def act(self, action, name):
        exit_node = self.exits[name]
        if action == 'stop':
            exit_node.stop()
        elif action == 'start':
            exit_node.start()
        elif action == 'withdraw':
            self.approve(name, [])
        elif action == 'approve':
            self.approve(name, ['0.0.0.0/0', '::/0'])
        elif action == 'delete':
            exit_node.stop()
            node = self.node(name)
            subprocess.run([*self.headscale, 'nodes', 'delete', '--identifier', str(node['id']), '--force'],
                           check=True, capture_output=True)
        else:
            raise RuntimeError(f'unknown action {action}')

    def serve_requests(self, stop_event):
        requests = self.work / 'requests'
        while not stop_event.is_set():
            for request in sorted(requests.glob('*.json')):
                done = request.with_suffix('.done')
                if done.exists():
                    continue
                body = json.loads(request.read_text())
                try:
                    self.act(body['action'], body['exit'])
                    result = {'ok': True}
                except Exception as error:
                    result = {'ok': False, 'error': str(error)}
                done.write_text(json.dumps(result))
                os.chown(done, self.uid, self.gid)
            time.sleep(.05)

    async def main(self):
        if os.geteuid() != 0 or os.readlink('/proc/self/ns/net') == self.config['namespace']:
            raise RuntimeError('refusing topology changes outside a private root namespace')
        loop = asyncio.get_running_loop()
        servers = []
        try:
            self.topology.build(self.control_port, self.relay_port, self.relay_only)

            async def accepted(reader, writer):
                await bridge(reader, writer, lambda: asyncio.open_unix_connection(self.work / 'control.sock'))

            servers.append(await asyncio.start_server(accepted, '0.0.0.0', self.control_port))
            internet = subprocess.Popen(['nsenter', '-t', str(self.topology.holders['internet'].pid), '-n',
                                         *internal_command('exit-node-internet', self.work / 'internet.jsonl')])
            trap = subprocess.Popen(internal_command('exit-node-trap', self.work / 'host-resolver.jsonl'))
            self.processes += [internet, trap]
            relay_log = open(self.work / 'derper.log', 'w')
            relay = subprocess.Popen(['setpriv', '--reuid', str(self.uid), '--regid', str(self.gid), '--clear-groups',
                                      *derper_command(self.binaries / 'derper', f':{self.relay_port}', self.fixture,
                                                      self.work / 'derper.json')],
                                     stdout=relay_log, stderr=relay_log)
            self.processes.append(relay)
            await loop.run_in_executor(None, lambda: wait_for(lambda: port_open(self.relay_port), [relay],
                                                              what='derper'))
            for name in EXITS:
                self.exits[name] = Exit(self, name)
                await loop.run_in_executor(None, self.exits[name].start)
                await loop.run_in_executor(None, self.approve, name, ['0.0.0.0/0', '::/0'])
            (self.work / 'requests').mkdir(exist_ok=True)
            os.chown(self.work / 'requests', self.uid, self.gid)
            stop_event = threading.Event()
            requests = threading.Thread(target=self.serve_requests, args=(stop_event,), daemon=True)
            requests.start()
            env = dict(self.config['environment'], SWIFT_TAILSCALE_EXIT_NODE_DIR=str(self.work),
                       SWIFT_TAILSCALE_EXIT_NODE_CONTROL=f'https://localhost:{self.control_port}/',
                       SWIFT_TAILSCALE_EXIT_NODE_CA=str(self.fixture / 'ca.pem'),
                       SWIFT_TAILSCALE_EXIT_NODE_AUTH=str(self.fixture / 'auth.key'),
                       SWIFT_TAILSCALE_EXIT_NODE_SCENARIO=self.config['scenario'])
            with open(self.work / 'swift.log', 'w') as log:
                swift = await asyncio.create_subprocess_exec(
                    'setpriv', '--reuid', str(self.uid), '--regid', str(self.gid), '--clear-groups',
                    self.config['runner'], '--testing-library', 'swift-testing', '--filter', EXIT_SUITE, '--no-parallel',
                    env=env, stdout=log, stderr=log)
                status = await asyncio.wait_for(swift.wait(), timeout=600)
            stop_event.set()
            requests.join()
            if status:
                raise RuntimeError(f'Swift acceptance failed ({status}); see {self.work / "swift.log"}')
        finally:
            for exit_node in self.exits.values():
                exit_node.stop()
            for process in self.processes:
                if process.poll() is None:
                    process.terminate()
                    process.wait()
            for server in servers:
                server.close()
            self.topology.close()
            (self.work / 'topology-commands.json').write_text(json.dumps(self.commands, indent=2) + '\n')
            for path in self.work.rglob('*'):
                try:
                    os.chown(path, self.uid, self.gid)
                except OSError:
                    pass


@internal('exit-node-namespace')
def exit_node_namespace(argv):
    launch, = argv
    return asyncio.run(ExitHarness(json.loads(Path(launch).read_text())).main())

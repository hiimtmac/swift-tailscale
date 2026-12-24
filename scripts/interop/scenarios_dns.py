"""Split-DNS acceptance: a Swift node resolving through Headscale's split routes to resolvers a Go peer serves.

Topology changes happen only in anonymous network namespaces, as in the exit-node
scenario, whose namespace, bridge, trap and tailscaled helpers this module reuses.
"""
import asyncio
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import threading
import time

from harness import CALLBACK, LIVE, callback, free_port, internal, internal_command, scenario, swift_test
from scenarios_host import Exit, Topology, bridge, dns_answer, read_trap
from tailnet_fixture import (derper_command, fixture_directory, go_build_environment, install_relay_certificate,
                             port_open, run_control_map, wait_for)

SUITE = 'TailscaleTests.SplitDNSAcceptanceTests'
POLICY = {'acls': [{'action': 'accept', 'src': ['*'], 'dst': ['*:*']}]}
# Headscale assigns addresses in order from 100.64.0.1, so the Go peer, which
# registers first, gets this one; the harness checks it.
PEER_ADDRESS = '100.64.0.1'
LAN_PREFIX, LAN_ROUTER, LAN_RESOLVER = '10.92.0.0/24', '10.92.0.1', '10.92.0.53'
TAILNET_RECORDS = {'db.tailnet-dns.test': [(1, '192.0.2.53')]}
SUBNET_RECORDS = {'db.subnet-dns.test': [(1, '192.0.2.54')]}
# Asked of the host resolver only, because no route covers it (D2).
UNROUTED = 'unrouted.example'
DNS_CONFIG = f'''dns:
  magic_dns: true
  base_domain: tail.test
  override_local_dns: false
  nameservers:
    global: []
    split:
      tailnet-dns.test:
        - {PEER_ADDRESS}
      subnet-dns.test:
        - {LAN_RESOLVER}
  search_domains:
    - tailnet-dns.test'''


@scenario('split-dns', 'A Swift node using Headscale split DNS to resolvers on a Go peer and behind its subnet route',
          requires=('Linux', 'sudo -n unshare', 'nft', 'iproute2', 'docker or sudo -n docker', 'openssl', 'curl'),
          skip_build=True)
def split_dns(run):
    """Topology (private network namespaces only; host interfaces, routes, resolver and firewall unchanged):

    - the pinned Headscale fixture on the host, reached through a Unix-socket bridge,
      with split routes tailnet-dns.test -> 100.64.0.1 (the Go peer) and
      subnet-dns.test -> 10.92.0.53, and search domain tailnet-dns.test;
    - a private root namespace with the Swift test process, derper, and a trap on
      127.0.0.53:53, the host stub resolver's address, which denies and records
      every lookup;
    - a peer namespace running userspace `tailscaled --advertise-routes=10.92.0.0/24`,
      reaching the root namespace on 10.91.1.0/24, with a resolver on its loopback,
      which tailscaled forwards its tailnet address's port 53 to;
    - a LAN namespace behind the peer (10.92.0.0/24) with the resolver at 10.92.0.53.
    """
    work = run.work('split-dns-')
    print(f'Split-DNS acceptance artifacts: {work}', flush=True)
    if not run.args.skip_build:
        run.call([*swift_test('debug', package_path=True), '--filter', 'SplitDNSAcceptanceTests'])
    runner = run.test_runner('package test')
    env = go_build_environment()
    go = run.go()
    for name, target in [('tailscaled', 'tailscale.com/cmd/tailscaled'), ('tailscale', 'tailscale.com/cmd/tailscale')]:
        with (work / f'{name}-build.log').open('w') as log:
            run.go_build(go, 'GoExitNode', target, work / name, env, log=log)
    with (work / 'derper-build.log').open('w') as log:
        run.go_build(go, 'GoDERP', 'tailscale.com/cmd/derper', work / 'derper', env, log=log)
    run.live()
    policy = work / 'policy.json'
    policy.write_text(json.dumps(POLICY))
    dns = work / 'dns.yaml'
    dns.write_text(DNS_CONFIG + '\n')
    environment = dict(env, SWIFT_TAILSCALE_FIXTURE_RUNNER=str(LIVE), **{CALLBACK: 'split-dns'},
                       SWIFT_TAILSCALE_FIXTURE_POLICY=str(policy), SWIFT_TAILSCALE_FIXTURE_DNS=str(dns),
                       SWIFT_TAILSCALE_EXIT_NODE_BINARIES=str(work), SWIFT_TAILSCALE_EXIT_NODE_RUNNER=str(runner),
                       SWIFT_TAILSCALE_CORE_API_RELAY_PORT=str(free_port()))
    with (work / 'fixture.log').open('w') as log:
        run_control_map(environment, log)
    print((work / 'fixture.log').read_text(), flush=True)


@callback('split-dns')
def split_dns_fixture(fixture_path, control_port):
    """Runs with the Headscale fixture on the host; enters the private namespace."""
    enter_namespace(fixture_path, control_port, 'split-dns', summarize)


def enter_namespace(fixture_path, control_port, name, summarize):
    """Bridges Headscale through a Unix socket and runs `<name>-namespace` as root in a private namespace."""
    fixture = fixture_directory(fixture_path)
    work = fixture / name
    work.mkdir()
    install_relay_certificate(fixture)
    sock = work / 'control.sock'

    async def host():
        async def accepted(reader, writer):
            await bridge(reader, writer, lambda: asyncio.open_connection('127.0.0.1', control_port))

        server = await asyncio.start_unix_server(accepted, path=sock)
        config = {'work': str(work), 'fixture': str(fixture), 'scenario': 'direct',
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
                                                           *internal_command(f'{name}-namespace', path))
            status = await process.wait()
        finally:
            server.close()
            await server.wait_closed()
            sock.unlink(missing_ok=True)
        if status:
            raise RuntimeError(f'{name} acceptance failed; artifacts: {work}')
        print(json.dumps(summarize(work)), flush=True)

    asyncio.run(host())


def summarize(work):
    """Checks what the Swift suite cannot see: which resolver saw which name, and the host resolver."""
    def names(log):
        path = work / log
        entries = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
        return entries, sorted({entry['name'] for entry in entries})

    tailnet, tailnet_names = names('tailnet-resolver.jsonl')
    lan, lan_names = names('lan-resolver.jsonl')
    trap = read_trap(work)
    result = json.loads((work / 'swift-result.json').read_text())
    if 'db.tailnet-dns.test' not in tailnet_names or 'gone.tailnet-dns.test' not in tailnet_names:
        raise RuntimeError(f'the tailnet resolver did not see the routed names: {tailnet_names}')
    if lan_names != ['db.subnet-dns.test'] or {entry['peer'] for entry in lan} != {LAN_ROUTER}:
        raise RuntimeError(f'the subnet resolver saw {lan} rather than db.subnet-dns.test from the peer')
    # Only the unrouted name reaches the host resolver; routed names never do.
    trapped = sorted({entry.get('name') for entry in trap})
    if trapped != [UNROUTED]:
        raise RuntimeError(f'expected host-resolver queries for {UNROUTED} only: {trap}')
    return {'scenario': 'split-dns', 'tailnet_resolver_names': tailnet_names, 'subnet_resolver': lan_names,
            'host_resolver_names': trapped, 'swift': result, 'artifacts': str(work)}


@internal('split-dns-resolver')
def serve_resolver(argv):
    """An authoritative UDP resolver for `records` on `address`:53, logging each query."""
    log_path, address, records = argv
    table = {name: [tuple(record) for record in values] for name, values in json.loads(records).items()}
    log = open(log_path, 'a', buffering=1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((address, 53))

    def serve():
        while True:
            data, peer = sock.recvfrom(4096)
            answer = dns_answer(data, table)
            if answer:
                log.write(json.dumps({'peer': peer[0], 'name': answer[1], 'type': answer[2],
                                      'time': time.time()}) + '\n')
                sock.sendto(answer[0], peer)

    threading.Thread(target=serve, daemon=True).start()
    signal.sigwait({signal.SIGTERM, signal.SIGINT})


class SplitDNSHarness:
    """Runs as root in the private root namespace."""

    def __init__(self, config):
        self.config = config
        self.work = Path(config['work'])
        self.fixture = Path(config['fixture'])
        self.binaries = Path(config['binaries'])
        self.control_port, self.relay_port = config['control_port'], config['relay_port']
        self.relay_only = False
        self.uid, self.gid = int(os.environ['SUDO_UID']), int(os.environ['SUDO_GID'])
        self.headscale = json.loads((self.fixture / 'headscale-argv.json').read_text())
        # Already root here: sudo would resolve this host's name through the trap.
        while self.headscale[:1] == ['sudo'] or self.headscale[:1] == ['-n']:
            self.headscale = self.headscale[1:]
        self.commands = []
        self.topology = Topology(self.work, self.commands)
        self.processes = []

    def nodes(self):
        return json.loads(subprocess.check_output([*self.headscale, 'nodes', 'list', '--output', 'json'], text=True))

    def build(self):
        topology = self.topology
        topology.run('ip', 'link', 'set', 'lo', 'up')
        topology.holder('peer')
        topology.holder('lan')
        topology.link(None, 'peer', 'u1', ['10.91.1.1/24'], ['10.91.1.2/24'])
        topology.link('peer', 'lan', 'l1', [f'{LAN_ROUTER}/24'], [f'{LAN_RESOLVER}/24'])
        # Control and DERP use localhost; send the peer's to the root namespace.
        topology.ns('peer', 'sysctl', '-q', '-w', 'net.ipv4.conf.all.route_localnet=1')
        rules = (f'table ip peer_localhost {{\n chain output {{ type nat hook output priority -100; policy accept;\n'
                 f'  ip daddr 127.0.0.1 tcp dport {{ {self.control_port}, {self.relay_port} }} dnat to 10.91.1.1\n }}\n'
                 f' chain postrouting {{ type nat hook postrouting priority 100; policy accept;\n'
                 f'  ip daddr 10.91.1.1 masquerade\n }}\n}}\n')
        path = self.work / 'peer-nat.nft'
        path.write_text(rules)
        topology.ns('peer', 'nft', '-f', str(path))

    def resolver(self, namespace, log, address, records):
        command = internal_command('split-dns-resolver', self.work / log, address, json.dumps(records))
        process = subprocess.Popen(['nsenter', '-t', str(self.topology.holders[namespace].pid), '-n', *command])
        self.processes.append(process)

    async def main(self):
        if os.geteuid() != 0 or os.readlink('/proc/self/ns/net') == self.config['namespace']:
            raise RuntimeError('refusing topology changes outside a private root namespace')
        loop = asyncio.get_running_loop()
        servers = []
        peer = None
        try:
            self.build()

            async def accepted(reader, writer):
                await bridge(reader, writer, lambda: asyncio.open_unix_connection(self.work / 'control.sock'))

            servers.append(await asyncio.start_server(accepted, '0.0.0.0', self.control_port))
            # userspace tailscaled forwards traffic to its own tailnet address to its loopback.
            self.resolver('peer', 'tailnet-resolver.jsonl', '127.0.0.1', TAILNET_RECORDS)
            self.resolver('lan', 'lan-resolver.jsonl', LAN_RESOLVER, SUBNET_RECORDS)
            self.processes.append(subprocess.Popen(internal_command('exit-node-trap', self.work / 'host-resolver.jsonl')))
            relay_log = open(self.work / 'derper.log', 'w')
            relay = subprocess.Popen(['setpriv', '--reuid', str(self.uid), '--regid', str(self.gid), '--clear-groups',
                                      *derper_command(self.binaries / 'derper', f':{self.relay_port}', self.fixture,
                                                      self.work / 'derper.json')],
                                     stdout=relay_log, stderr=relay_log)
            self.processes.append(relay)
            await loop.run_in_executor(None, lambda: wait_for(lambda: port_open(self.relay_port), [relay],
                                                              what='derper'))
            peer = Exit(self, 'peer', up_args=(f'--advertise-routes={LAN_PREFIX}',))
            await loop.run_in_executor(None, peer.start)
            node = next(node for node in self.nodes() if node['given_name'] == 'peer' or node['name'] == 'peer')
            if PEER_ADDRESS not in node.get('ip_addresses', []):
                raise RuntimeError(f'the peer was not given {PEER_ADDRESS}: {node.get("ip_addresses")}')
            subprocess.run([*self.headscale, 'nodes', 'approve-routes', '--identifier', str(node['id']),
                            '--routes', LAN_PREFIX], check=True, capture_output=True)
            env = dict(self.config['environment'], SWIFT_TAILSCALE_SPLIT_DNS_DIR=str(self.work),
                       SWIFT_TAILSCALE_SPLIT_DNS_CONTROL=f'https://localhost:{self.control_port}/',
                       SWIFT_TAILSCALE_SPLIT_DNS_CA=str(self.fixture / 'ca.pem'),
                       SWIFT_TAILSCALE_SPLIT_DNS_AUTH=str(self.fixture / 'auth.key'))
            with open(self.work / 'swift.log', 'w') as log:
                swift = await asyncio.create_subprocess_exec(
                    'setpriv', '--reuid', str(self.uid), '--regid', str(self.gid), '--clear-groups',
                    self.config['runner'], '--testing-library', 'swift-testing', '--filter', SUITE, '--no-parallel',
                    env=env, stdout=log, stderr=log)
                status = await asyncio.wait_for(swift.wait(), timeout=600)
            if status:
                raise RuntimeError(f'Swift acceptance failed ({status}); see {self.work / "swift.log"}')
        finally:
            if peer:
                peer.stop()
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


@internal('split-dns-namespace')
def split_dns_namespace(argv):
    launch, = argv
    return asyncio.run(SplitDNSHarness(json.loads(Path(launch).read_text())).main())

"""Port-mapping acceptance: a Swift node behind a NAT gateway that speaks NAT-PMP, PCP or UPnP.

Topology changes happen only in anonymous network namespaces, as in the split-DNS
scenario, whose fixture entry and harness this module reuses.
"""
import asyncio
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import selectors
import socket
import struct
import subprocess
import threading
import time

from harness import CALLBACK, LIVE, callback, free_port, internal, internal_command, scenario, swift_test
from scenarios_dns import POLICY, PEER_ADDRESS, SplitDNSHarness, enter_namespace
from scenarios_host import Exit, bridge
from tailnet_fixture import derper_command, go_build_environment, port_open, run_control_map, wait_for

SUITE = 'TailscaleTests.PortMappingAcceptanceTests'
# The suite's order. The first two have no mapping, so no direct path: with `none` the gateway is
# silent, and with `off` it offers NAT-PMP to a node whose configuration turns mapping off.
UNMAPPED = ('none', 'off')
MODES = (*UNMAPPED, 'pmp', 'pcp', 'upnp')
HOME_ROUTER, HOME_NODE = '192.168.77.1', '192.168.77.2'
PEER_ROUTER, PEER_NODE = '192.168.88.1', '192.168.88.2'
# RFC 5737 documentation ranges: a mapping counts only on a public address.
ROUTER_WAN, PEER_WAN = '203.0.113.2', '198.51.100.2'
ROOT = {ROUTER_WAN: '203.0.113.1', PEER_WAN: '198.51.100.1'}
# Each mapping gets the next port: the kernel would send a reused port's live flows to the old node.
FIRST_EXTERNAL_PORT = 42424


@scenario('port-mapping', 'A Swift node behind endpoint-dependent NAT reaching a Go peer directly only through a '
          'NAT-PMP, PCP or UPnP mapping',
          requires=('Linux', 'sudo -n unshare', 'nft', 'iproute2', 'docker or sudo -n docker', 'openssl', 'curl'),
          skip_build=True)
def port_mapping(run):
    """Topology (private network namespaces only; host interfaces, routes and firewall unchanged):

    - the pinned Headscale fixture on the host, reached through a Unix-socket bridge;
    - a private root namespace, the "internet", with derper;
    - a home router namespace (192.168.77.1, internet side 203.0.113.2) with a scripted
      gateway that maps ports with nft, and behind it the Swift test process at 192.168.77.2;
    - a second router (198.51.100.2) with userspace Go tailscaled behind it, whose own port
      mapper is off.

    Both routers pick a random source port for every flow and drop unsolicited
    packets, so neither node's STUN address nor its replies can open a direct path.
    """
    work = run.work('port-mapping-')
    print(f'Port-mapping acceptance artifacts: {work}', flush=True)
    if not run.args.skip_build:
        run.call([*swift_test('debug', package_path=True), '--filter', 'PortMappingAcceptanceTests'])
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
    environment = dict(env, SWIFT_TAILSCALE_FIXTURE_RUNNER=str(LIVE), **{CALLBACK: 'port-mapping'},
                       SWIFT_TAILSCALE_FIXTURE_POLICY=str(policy),
                       SWIFT_TAILSCALE_EXIT_NODE_BINARIES=str(work), SWIFT_TAILSCALE_EXIT_NODE_RUNNER=str(runner),
                       SWIFT_TAILSCALE_CORE_API_RELAY_PORT=str(free_port()))
    with (work / 'fixture.log').open('w') as log:
        run_control_map(environment, log)
    print((work / 'fixture.log').read_text(), flush=True)


@callback('port-mapping')
def port_mapping_fixture(fixture_path, control_port):
    """Runs with the Headscale fixture on the host; enters the private namespace."""
    enter_namespace(fixture_path, control_port, 'port-mapping', summarize)


def summarize(work):
    """Checks what the Swift suite cannot see: what the gateway was asked, and that every mapping was released."""
    events = [json.loads(line) for line in (work / 'gateway.jsonl').read_text().splitlines()]
    result = json.loads((work / 'swift-result.json').read_text())
    if set(result) != set(MODES) or not all(result[mode].startswith('relay') for mode in UNMAPPED):
        raise RuntimeError(f'unexpected paths: {result}')
    for mode in MODES[len(UNMAPPED):]:
        actions = [event['action'] for event in events if event['mode'] == mode]
        if actions[:1] != ['map'] or actions[-1:] != ['unmap']:
            raise RuntimeError(f'{mode}: expected a mapping and then its release, saw {actions}')
        # The peer answers from a port its NAT picked, seen through the mapping.
        if not result[mode].startswith(f'direct {PEER_WAN}:'):
            raise RuntimeError(f'{mode}: expected a direct path to {PEER_WAN}, saw {result[mode]}')
        packets = next(event['packets'] for event in reversed(events)
                       if event['mode'] == mode and event['action'] == 'unmap')
        if not packets:
            raise RuntimeError(f'{mode}: the mapping carried no packets; topology evidence is incomplete')
    if any(event['mode'] in UNMAPPED for event in events):
        raise RuntimeError(f'the gateway was asked or mapped a port with mapping off: {events}')
    return {'scenario': 'port-mapping', 'paths': result, 'gateway': events, 'artifacts': str(work)}


class Gateway:
    """A home router's mapping services, one at a time as `mode` selects. Runs as root in the router namespace."""

    def __init__(self, work, wan):
        self.mode_file, self.log = work / 'mode', open(work / 'gateway.jsonl', 'a', buffering=1)
        self.wan, self.started = wan, time.monotonic()
        self.lock = threading.Lock()
        self.next_port = FIRST_EXTERNAL_PORT
        self.mapped = None  # the mode that created the mapping
        self.upnp_entry = None  # external port, internal client and internal port

    @property
    def mode(self):
        return self.mode_file.read_text().strip() if self.mode_file.exists() else 'none'

    def epoch(self):
        return int(time.monotonic() - self.started) + 1

    def map(self, client, port, external, lifetime):
        """Forwards `external` (or a port of the gateway's choice) to `client:port`; zero lifetime deletes."""
        with self.lock:
            if lifetime and not external:
                external, self.next_port = self.next_port, self.next_port + 1
            packets = 0
            if self.mapped:
                chain = subprocess.check_output(['nft', 'list', 'chain', 'ip', 'router', 'mapped'], text=True)
                packets = sum(map(int, re.findall(r'counter packets (\d+)', chain)))
            subprocess.run(['nft', 'flush', 'chain', 'ip', 'router', 'mapped'], check=True)
            # A release can arrive after the suite has moved to the next mode.
            mode, self.mapped = self.mode if lifetime else self.mapped, None
            if lifetime:
                subprocess.run(['nft', 'add', 'rule', 'ip', 'router', 'mapped', 'udp', 'dport', str(external),
                                'counter', 'dnat', 'to', f'{client}:{port}'], check=True)
                self.mapped = mode
            self.log.write(json.dumps({'mode': mode, 'action': 'map' if lifetime else 'unmap', 'client': client,
                                       'internal': port, 'external': external, 'lifetime': lifetime,
                                       'packets': packets}) + '\n')
        return external

    def note_unwanted(self, client):
        """Records any request from a node that should send none."""
        if self.mode == 'off':
            self.log.write(json.dumps({'mode': 'off', 'action': 'asked', 'client': client}) + '\n')

    def answer_binary(self, data, client):
        """NAT-PMP (RFC 6886) and PCP (RFC 6887) on UDP 5351."""
        wan = socket.inet_aton(self.wan)
        self.note_unwanted(client)
        if self.mode in ('pmp', 'off') and data == b'\0\0':
            return struct.pack('!BBHI4s', 0, 128, 0, self.epoch(), wan)
        if self.mode in ('pmp', 'off') and len(data) == 12 and data[:2] == b'\0\1':
            _, _, _, port, external, lifetime = struct.unpack('!BBHHHI', data)
            external = self.map(client, port, external, lifetime)
            return struct.pack('!BBHIHHI', 0, 129, 0, self.epoch(), port, external if lifetime else 0, lifetime)
        if self.mode == 'pcp' and len(data) >= 24 and data[0] == 2:
            lifetime, = struct.unpack('!I', data[4:8])
            if data[8:24] != b'\0' * 10 + b'\xff\xff' + socket.inet_aton(client):
                return struct.pack('!BBBBII12x', 2, data[1] | 128, 0, 12, 0, self.epoch())
            header = struct.pack('!BBBBII12x', 2, data[1] | 128, 0, 0, lifetime, self.epoch())
            if data[1] == 0:
                return header
            if data[1] == 1 and len(data) == 60 and data[36] == 17:
                port, external = struct.unpack('!HH', data[40:44])
                external = self.map(client, port, external, lifetime)
                return (header + data[24:40] + struct.pack('!HH', port, external)
                        + b'\0' * 10 + b'\xff\xff' + wan)
        return None

    def answer_search(self, data, client):
        """SSDP on UDP 1900."""
        self.note_unwanted(client)
        if self.mode == 'upnp' and data.startswith(b'M-SEARCH * HTTP/1.1\r\n') and b'ssdp:all' in data:
            return (f'HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nEXT:\r\n'
                    f'ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n'
                    f'USN: uuid:0::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n'
                    f'SERVER: Test UPnP/1.1\r\nLOCATION: http://{HOME_ROUTER}:5000/rootDesc.xml\r\n\r\n').encode()
        return None

    def soap(self, client, action, body):
        """A router that, like many, accepts only permanent leases (fault 725)."""
        def field(name):
            return re.search(f'<{name}>(.*?)</{name}>', body)[1]

        def envelope(content):
            return ('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
                    + content + '</s:Body></s:Envelope>')

        def fault(code):
            return 500, envelope('<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring>'
                                 '<detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>'
                                 f'{code}</errorCode></UPnPError></detail></s:Fault>')

        def result(content=''):
            return 200, envelope(f'<u:{action}Response xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">'
                                 f'{content}</u:{action}Response>')

        if action == 'GetExternalIPAddress':
            return result(f'<NewExternalIPAddress>{self.wan}</NewExternalIPAddress>')
        if action == 'AddPortMapping' and field('NewProtocol') == 'UDP':
            if field('NewLeaseDuration') != '0':
                return fault(725)
            if field('NewInternalClient') != client:
                return 500, ''
            self.map(client, int(field('NewInternalPort')), int(field('NewExternalPort')), 7200)
            self.upnp_entry = field('NewExternalPort'), client, field('NewInternalPort')
            return result()
        if action == 'GetSpecificPortMappingEntry':
            if not self.upnp_entry or self.upnp_entry[0] != field('NewExternalPort'):
                return fault(714)
            _, owner, port = self.upnp_entry
            return result(f'<NewInternalPort>{port}</NewInternalPort><NewInternalClient>{owner}</NewInternalClient>'
                          '<NewEnabled>1</NewEnabled><NewPortMappingDescription></NewPortMappingDescription>'
                          '<NewLeaseDuration>0</NewLeaseDuration>')
        if action == 'DeletePortMapping':
            self.map(client, 0, int(field('NewExternalPort')), 0)
            self.upnp_entry = None
            return result()
        return 500, ''

    def serve(self):
        gateway = self
        description = ('<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device><deviceType>'
                       'urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><serviceList><service>'
                       '<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>'
                       '<controlURL>/ctl/IPConn</controlURL></service></serviceList></device></root>')

        class Handler(BaseHTTPRequestHandler):
            def respond(self, status, text):
                self.send_response(status)
                self.send_header('Content-Type', 'text/xml')
                self.send_header('Content-Length', str(len(text.encode())))
                self.end_headers()
                self.wfile.write(text.encode())

            def do_GET(self):
                self.respond(200, description) if self.path == '/rootDesc.xml' else self.respond(404, '')

            def do_POST(self):
                body = self.rfile.read(int(self.headers['Content-Length'])).decode()
                action = self.headers['SOAPAction'].strip('"').partition('#')[2]
                self.respond(*gateway.soap(self.client_address[0], action, body))

        threading.Thread(target=HTTPServer((HOME_ROUTER, 5000), Handler).serve_forever, daemon=True).start()
        selector = selectors.DefaultSelector()
        for port, answer in ((5351, self.answer_binary), (1900, self.answer_search)):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(('0.0.0.0', port))
            if port == 1900:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                                socket.inet_aton('239.255.255.250') + socket.inet_aton(HOME_ROUTER))
            selector.register(sock, selectors.EVENT_READ, answer)
        while True:
            for key, _ in selector.select():
                data, peer = key.fileobj.recvfrom(4096)
                reply = key.data(data, peer[0])
                if reply:
                    key.fileobj.sendto(reply, peer)


@internal('port-mapping-gateway')
def serve_gateway(argv):
    work, = argv
    Gateway(Path(work), ROUTER_WAN).serve()


class Peer(Exit):
    """Go tailscaled with its own port mapper off, so only the Swift node can map a port."""

    def environment(self):
        return dict(super().environment(), TS_DISABLE_PORTMAPPER='true')


class PortMappingHarness(SplitDNSHarness):
    """Runs as root in the private root namespace."""

    def build(self):
        topology = self.topology
        topology.run('ip', 'link', 'set', 'lo', 'up')
        topology.run('sysctl', '-q', '-w', 'net.ipv4.ip_forward=1')
        for index, (router, node, wan, lan_router, lan_node) in enumerate((
                ('router', 'home', ROUTER_WAN, HOME_ROUTER, HOME_NODE),
                ('peer-router', 'peer', PEER_WAN, PEER_ROUTER, PEER_NODE)), start=1):
            topology.holder(router)
            topology.holder(node)
            root = ROOT[wan]
            topology.link(None, router, f'w{index}', [f'{root}/24'], [f'{wan}/24'])
            topology.link(router, node, f'h{index}', [f'{lan_router}/24'], [f'{lan_node}/24'])
            topology.ns(router, 'ip', 'route', 'add', 'default', 'via', root)
            topology.ns(node, 'ip', 'route', 'add', 'default', 'via', lan_router)
            topology.ns(router, 'sysctl', '-q', '-w', 'net.ipv4.ip_forward=1')
            # Endpoint-dependent mapping and filtering, except for mapped ports.
            self.rules(router, f'''table ip router {{
  chain mapped {{ }}
  chain prerouting {{ type nat hook prerouting priority dstnat; policy accept;
    iifname "w{index}r" jump mapped
  }}
  chain postrouting {{ type nat hook postrouting priority srcnat; policy accept;
    oifname "w{index}r" masquerade fully-random
  }}
  chain forward {{ type filter hook forward priority 0; policy accept;
    ct status dnat accept
    iifname "w{index}r" ct state new counter drop
  }}
  chain input {{ type filter hook input priority 0; policy accept;
    iifname "w{index}r" ct state new counter drop
  }}
}}
''')
            # Control and DERP use localhost; send them to the root namespace.
            topology.ns(node, 'sysctl', '-q', '-w', 'net.ipv4.conf.all.route_localnet=1')
            self.rules(node, f'''table ip localhost {{
  chain output {{ type nat hook output priority -100; policy accept;
    ip daddr 127.0.0.1 tcp dport {{ {self.control_port}, {self.relay_port} }} dnat to {root}
  }}
  chain postrouting {{ type nat hook postrouting priority 100; policy accept;
    ip daddr {root} masquerade
  }}
}}
''')

    def rules(self, namespace, text):
        path = self.work / f'{namespace}.nft'
        path.write_text(text)
        self.topology.ns(namespace, 'nft', '-f', str(path))

    async def main(self):
        if os.geteuid() != 0 or os.readlink('/proc/self/ns/net') == self.config['namespace']:
            raise RuntimeError('refusing topology changes outside a private root namespace')
        loop = asyncio.get_running_loop()
        server = peer = None
        try:
            self.build()

            async def accepted(reader, writer):
                await bridge(reader, writer, lambda: asyncio.open_unix_connection(self.work / 'control.sock'))

            server = await asyncio.start_server(accepted, '0.0.0.0', self.control_port)
            enter = {name: ['nsenter', '-t', str(holder.pid), '-n'] for name, holder in self.topology.holders.items()}
            user = ['setpriv', '--reuid', str(self.uid), '--regid', str(self.gid), '--clear-groups']
            gateway_log = open(self.work / 'gateway.log', 'w')
            gateway = subprocess.Popen([*enter['router'], *internal_command('port-mapping-gateway', self.work)],
                                       stdout=gateway_log, stderr=gateway_log)
            relay_log = open(self.work / 'derper.log', 'w')
            relay = subprocess.Popen([*user, *derper_command(self.binaries / 'derper', f':{self.relay_port}',
                                                             self.fixture, self.work / 'derper.json')],
                                     stdout=relay_log, stderr=relay_log)
            self.processes += [gateway, relay]
            await loop.run_in_executor(None, lambda: wait_for(lambda: port_open(self.relay_port), [relay, gateway],
                                                              what='derper'))
            peer = Peer(self, 'peer', up_args=())
            await loop.run_in_executor(None, peer.start)
            env = dict(self.config['environment'], SWIFT_TAILSCALE_PORT_MAPPING_DIR=str(self.work),
                       SWIFT_TAILSCALE_PORT_MAPPING_CONTROL=f'https://localhost:{self.control_port}/',
                       SWIFT_TAILSCALE_PORT_MAPPING_CA=str(self.fixture / 'ca.pem'),
                       SWIFT_TAILSCALE_PORT_MAPPING_AUTH=str(self.fixture / 'auth.key'),
                       SWIFT_TAILSCALE_PORT_MAPPING_PEER=PEER_ADDRESS)
            with open(self.work / 'swift.log', 'w') as log:
                swift = await asyncio.create_subprocess_exec(
                    *enter['home'], *user, self.config['runner'], '--testing-library', 'swift-testing', '--filter',
                    SUITE, '--no-parallel', env=env, stdout=log, stderr=log)
                status = await asyncio.wait_for(swift.wait(), timeout=300)
            if status or gateway.poll() is not None:
                raise RuntimeError(f'Swift acceptance failed ({status}); see {self.work / "swift.log"}')
        finally:
            if peer:
                peer.stop()
            for process in self.processes:
                if process.poll() is None:
                    process.terminate()
                    process.wait()
            if server:
                server.close()
            self.topology.close()
            (self.work / 'topology-commands.json').write_text(json.dumps(self.commands, indent=2) + '\n')
            for path in self.work.rglob('*'):
                try:
                    os.chown(path, self.uid, self.gid)
                except OSError:
                    pass


@internal('port-mapping-namespace')
def port_mapping_namespace(argv):
    launch, = argv
    return asyncio.run(PortMappingHarness(json.loads(Path(launch).read_text())).main())

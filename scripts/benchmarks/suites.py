"""Component benchmark suites for bench.py.

Each suite is one function that reads top to bottom: build the Rust reference,
time the Swift workloads (`run.capture`), run the reference, check the capture
and return the guard status. Workload tables hold the expected Rust checksums.
To add a suite, add a function here; guards and thresholds live with it.
"""
import copy
from dataclasses import dataclass
import hashlib
import json
import re
import subprocess

import checks
from checks import CAPTURES, PLACEHOLDER, ROOT


@dataclass(frozen=True)
class Suite:
    function: object
    summary: str
    allows_all: bool = False


SUITES = {}


def suite(name, summary, *, allows_all=False):
    def register(function):
        SUITES[name] = Suite(function, summary, allows_all)
        return function
    return register


def only(*prefixes):
    """Filter for the workloads under these prefixes plus the placeholder control."""
    return '^(' + '|'.join(re.escape(prefix) + r'\..*' for prefix in prefixes) + r'|placeholder\.integerSum)$'


def exactly(names):
    return '^(' + '|'.join(re.escape(name) for name in sorted(names)) + ')$'


def matched_suite(run, prefix, reference, workloads, guards=('local-main',), keep=False, **options):
    """The common shape: one Swift capture, one Rust reference, the matched check, the guards."""
    run.capture(only(prefix))
    if keep:
        run.keep(**{'rust-reference': reference})
    run.rust(reference)
    run.check(checks.matched, run.candidate, reference, workloads, **options)
    return run.guards(*guards)


# Wire ------------------------------------------------------------------------

def wire_workloads(family):
    """Exact cumulative selections: newly registered workloads never broaden a family."""
    names = {f'{protocol}.{mode}' for protocol in ('ipv4', 'ipv6', 'udp', 'tcp')
             for mode in ('validate', 'fields', 'truncated')}
    names.update(f'icmpv{version}.{mode}' for version in (4, 6) for mode in ('validate', 'fields', 'truncated', 'echo'))
    names.add(PLACEHOLDER)
    if family in ('checksum', 'packet-builders'):
        names.update(f'checksum.{name}' for name in
                     ('raw20', 'raw64', 'raw1280', 'raw1501', 'ipv4', 'udp4', 'tcp6', 'icmp4', 'icmp6'))
    if family == 'packet-builders':
        names.update(f'builder.{kind}.{count}' for kind, count in
                     [('udp4', 32), ('udp4', 1280), ('tcp6', 32), ('tcp6', 1280),
                      ('icmp4', 32), ('icmp6', 1280), ('raw6', 1280)])
    return names


def wire_suite(run, benches, filter, workloads, guards):
    """Swift completeness, the BenchmarkTool table, the Rust benches and the guards."""
    run.cargo_build('bench', *(argument for bench in benches for argument in ('--bench', bench)), '--no-run')
    run.capture(filter)
    run.check(checks.complete, run.candidate, workloads, output='workload-checks.txt')
    run.show()
    run.cargo_bench(*benches)
    return run.guards(*guards)


for _family, _bench, _guards in [
        ('icmp', 'icmp', ('local-main', 'ipv6-address-bounds')),
        ('checksum', 'checksum', ('local-main', 'ipv6-address-bounds', 'wire-source-result')),
        ('packet-builders', 'packet_builder',
         ('local-main', 'ipv6-address-bounds', 'wire-source-result', 'checksum-final'))]:
    suite(_family, f'Wire {_family} (exact cumulative selection)')(
        lambda run, family=_family, bench=_bench, guards=_guards:
        wire_suite(run, [bench], exactly(wire_workloads(family)), wire_workloads(family), guards))

FIELDS = ('validate', 'fields', 'truncated')


@suite('ipv4', 'IPv4 header views')
def ipv4(run):
    return wire_suite(run, ['ipv4'], only('ipv4'), {f'ipv4.{mode}' for mode in FIELDS},
                      ['local-main', 'ipv4-initial'])


@suite('ipv6', 'IPv4 and IPv6 header views')
def ipv6(run):
    return wire_suite(run, ['ipv6'], r'^(ipv[46]\..*|placeholder\.integerSum)$',
                      {f'ipv{version}.{mode}' for version in (4, 6) for mode in FIELDS},
                      ['local-main', 'ipv4-affinity'])


TRANSPORT = {f'{protocol}.{mode}' for protocol in ('ipv4', 'ipv6', 'udp', 'tcp') for mode in FIELDS}
DIAGNOSTICS = {f'wireDiagnostic.{name}' for name in ('barrier', 'udpFieldsBatched', 'tcpFieldsBatched')}


@suite('transport', 'IP, UDP and TCP header views')
def transport(run):
    return wire_suite(run, ['transport'], r'^((ipv[46]|udp|tcp)\.(validate|fields|truncated)|placeholder\.integerSum)$',
                      TRANSPORT, ['local-main', 'ipv6-address-bounds'])


@suite('transport-diagnostics', 'Wire barrier and batched-field diagnostics')
def transport_diagnostics(run):
    return wire_suite(run, ['transport_diagnostics'], only('wireDiagnostic'), DIAGNOSTICS, ['local-main'])


@suite('wire-performance', 'All header views, ICMP and the Wire diagnostics')
def wire_performance(run):
    workloads = TRANSPORT | DIAGNOSTICS
    workloads |= {f'icmpv{version}.{mode}' for version in (4, 6) for mode in (*FIELDS, 'echo')}
    workloads |= {f'wireArithmetic.{name}Fields' for name in ('ipv4', 'ipv6', 'tcp')}
    return wire_suite(
        run, ['ipv4', 'ipv6', 'transport', 'transport_diagnostics', 'icmp'],
        r'^((ipv[46]|udp|tcp)\.(validate|fields|truncated)|(icmpv[46]|wireDiagnostic|wireArithmetic)\..*'
        r'|placeholder\.integerSum)$', workloads,
        ['local-main', 'ipv6-address-bounds', 'transport-final', 'transport-consumer-only', 'icmp-final',
         'transport-consumer-only-diagnostics'])


@suite('hexdump', 'Hex dump formatting')
def hexdump(run):
    run.cargo_build('bench', '--bench', 'hexdump', '--no-run')
    run.capture(only('hexdump'))
    run.cargo_bench('hexdump')
    return run.guards('local-main', ('hexdump-initial', r'^hexdump\..*'))


@suite('tcp-options', 'TCP option parsing, with Rust transport controls')
def tcp_options(run):
    run.cargo_build('bench', '--bench', 'transport', '--no-run')
    reference = run.cargo_executable('bench', 'bench', 'tcp_options')
    run.capture(only('tcp'))
    run.keep(**{'rust-reference': reference})
    run.rust(reference)
    run.cargo_bench('transport', output='rust-controls.txt')
    run.check(checks.matched, run.candidate, reference,
              {'tcp.options.syn': 536042, 'tcp.options.sack': 10969313571840, 'tcp.options.malformed': 156870},
              rust_zero=True, swift_zero=True, metrics=True,
              controls=frozenset({'tcp.validate', 'tcp.fields', 'tcp.truncated', PLACEHOLDER}))
    return run.guards('local-main', 'upstream-20261016-all')


# Crypto ----------------------------------------------------------------------

@suite('crypto', 'BLAKE2s, HMAC/HKDF, native crypto, Noise and handshakes')
def crypto(run):
    benches = ['blake2s', 'hkdf', 'native_crypto', 'noise', 'handshake']
    run.cargo_build('bench', *(argument for bench in benches for argument in ('--bench', bench)), '--no-run')
    run.capture(only('blake2s', 'hmacBlake2s', 'hkdfBlake2s', 'nativeCrypto', 'noise', 'handshake'))
    run.check(checks.complete, run.candidate, {
        *(f'blake2s.{n}' for n in ['32', '64', '128', '1024', '1024Chunked']),
        *(f'hmacBlake2s.{n}' for n in [32, 1024]),
        *(f'hkdfBlake2s.{n}' for n in [32, 64, 96]),
        'nativeCrypto.agreement',
        *(f'nativeCrypto.{op}.{n}' for op in ['seal', 'open'] for n in [32, 1280]),
        'noise.splitAndTag', 'noise.mixKeySplitAndTag', 'noise.dhPSKSeal.32', 'noise.dhPSKSeal.1280',
        'handshake.ik', 'handshake.ikpsk2'}, output='workload-checks.txt')
    run.cargo_bench(*benches)
    # Handshake workloads are new in 3.5: there is no historical main baseline.
    return run.guards(('blake2s-final', r'^blake2s\..*'), ('hkdf-final', r'^(hmacBlake2s\..*|hkdfBlake2s\..*)$'),
                      ('native-crypto-final', r'^nativeCrypto\..*'), ('noise-state-verified', r'^noise\..*'),
                      ('local-main', r'^placeholder\.integerSum$'))


@suite('nacl-components', 'NaCl box decomposition (diagnostic; no guard)')
def nacl_components(run):
    reference = run.cargo_executable('build', 'example', 'nacl_components')
    run.capture(only('naclComponent'))
    run.rust(reference)
    run.keep(**{'rust-reference': reference})
    fixed = {'agreement32': 141088, 'nonce32': 768, '32.seal32': 197024, '78.seal32': 399968,
             '1246.seal32': 5307520, '65536.seal32': 268919488}
    # name -> (Rust checksum, Rust calls per run, Swift calls per run)
    workloads = {'naclComponent.agreement32': (fixed['agreement32'], 0, 64),
                 'naclComponent.nonce32': (fixed['nonce32'], 0, 0)}
    for count in [32, 78, 1246, 65536]:
        workloads[f'naclComponent.{count}.seal32'] = (fixed[f'{count}.seal32'], 32, 32)
        workloads[f'naclComponent.{count}.open32'] = (
            32 * (count + sum((i * 31 + 19) % 256 for i in range(count))), 32, 32)
    run.check(checks.nacl, run.candidate, workloads)


# Routing and filtering -----------------------------------------------------------

BART_BITMAP = ['bart.' + name for name in ('baseIndex', 'lpmRank', 'allot', 'packedPrefix')]
BART_TABLE = ([f'bart.table.{op}{version}'
               for op in ('lookup', 'contains', 'exact', 'prefix', 'insert', 'remove', 'modify', 'all', 'walk')
               for version in (4, 6)]
              + [f'bart.table.local{shape}' for shape in ('Empty', 'Sparse', 'Dense')]
              + [f'bart.scale.host{count}v{version}' for count in (0, 32, 4096) for version in (4, 6)]
              + [f'bart.scale.chainv{version}' for version in (4, 6)])
FILTER = (['filter.' + name for name in ('map32', 'bart32', 'map160', 'bart160', 'updateMap32', 'updateBart32')]
          + [f'filter.scale.{engine}.{case}' for engine in ('map', 'bart')
             for case in ('boundary64', 'boundary65', 'mixed1024', 'lateHit1024', 'sourceMiss1024',
                          'portMiss1024', 'capability1024', 'named1024')])


@suite('bart-bitmaps', 'BART bitmap primitives')
def bart_bitmaps(run):
    return wire_suite(run, ['bart_bitmap'], r'^(bart\.(baseIndex|lpmRank|allot|packedPrefix)|placeholder\.integerSum)$',
                      BART_BITMAP, ['local-main'])


@suite('bart-table', 'BART table operations and scaling')
def bart_table(run):
    run.cargo_build('test', '--release', '--test', 'bart_compatibility')
    return wire_suite(run, ['bart_table'], r'^(bart\.(table|scale)\..*|placeholder\.integerSum)$', BART_TABLE,
                      ['local-main'])


@suite('filter', 'Packet filter evaluation')
def packet_filter(run):
    return wire_suite(run, ['filter'], only('filter'), FILTER, ['local-main'])


@suite('routing-filter', 'All BART and filter workloads, Rust allocation probes and the BART/filter baseline guards')
def routing_filter(run):
    benches = ['bart_bitmap', 'bart_table', 'filter']
    run.cargo_build('test', '--release', '--test', 'bart_compatibility')
    run.cargo_build('bench', *(argument for bench in benches for argument in ('--bench', bench)), '--no-run')
    probes = {bench: run.cargo_executable('build', 'bench', bench) for bench in benches}
    run.capture(r'^((bart|filter)\..*|placeholder\.integerSum)$')
    run.check(checks.complete, run.candidate, BART_BITMAP + BART_TABLE + FILTER, output='workload-checks.txt')
    run.show()
    run.cargo_bench(*benches)
    run.check(checks.rust_complete, run.candidate, BART_BITMAP + BART_TABLE + FILTER, output='workload-checks.txt')
    # Linux glibc allocation differentials; table mutations allocate per batch.
    run.check(checks.rust_allocations, probes['bart_bitmap'], BART_BITMAP, 1024, output='rust-bart-allocations.txt')
    run.check(checks.rust_allocations, probes['bart_table'], BART_TABLE, 128,
              expect=lambda name: 'positive' if name.rsplit('.', 1)[1].startswith(('insert', 'remove', 'modify'))
              else 'zero', output='rust-bart-table-allocations.txt')
    run.check(checks.rust_allocations, probes['filter'], FILTER, 128, expect=lambda name: None,
              output='rust-filter-allocations.txt')
    return run.guards('local-main', 'bart-bitmaps-initial', 'bart-bitmaps-final', 'bart-table-initial',
                      'bart-table-final', 'bart-table-reviewed', 'bart-table-slot', 'bart-table-slot-final',
                      'bart-mutation-final', 'bart-mutation-followup-control', 'bart-mutation-followup-final',
                      'bart-mutation-followup-repeat', 'filter-evaluation-final')


# Matched Swift/Rust components -------------------------------------------------------

def derp_workloads(prefix, modes, header, send_extra):
    workloads = {}
    for length in (64, 1420):
        expected = 128 * (length + header + 7 + ((length - 1) * 31 + 7) % 256)
        for mode in modes:
            workloads[f'{prefix}.{mode}{length}'] = expected + (send_extra if mode == modes[2] else 0)
    return workloads


def control_inputs():
    """The selected reference's map response, plus 100- and 1,000-peer copies, as identical Swift/Rust inputs."""
    source = ROOT / '.build/rust-reference/crates/control_plane/ts_control_serde/tests/data/map_response.json'
    out = ROOT / '.build/control-bench'
    out.mkdir(parents=True, exist_ok=True)
    original = source.read_bytes()
    (out / 'map-fixture.json').write_bytes(original)
    model = json.loads(original)
    print('map-fixture', len(original), hashlib.sha256(original).hexdigest())
    for count in (100, 1000):
        value = copy.deepcopy(model)
        peers = value['PeersChanged']
        value['PeersChanged'] = [copy.deepcopy(peers[i % len(peers)]) for i in range(count)]
        for i, node in enumerate(value['PeersChanged']):
            node['ID'] = i + 1
        data = json.dumps(value, separators=(',', ':'), ensure_ascii=False).encode()
        (out / f'map-{count}.json').write_bytes(data)
        print(f'map-{count}', len(data), hashlib.sha256(data).hexdigest())


@suite('control', 'Control map decoding, plus a diagnostic capture')
def control(run):
    run.step(control_inputs, 'write .build/control-bench/map-{fixture,100,1000}.json')
    reference = run.reference('control')['control_models_reference']
    run.capture(only('control.map'))
    run.capture(r'^control\.diagnostic\..*$', name=f'{run.candidate}-diagnostic')
    run.rust(reference)
    run.check(checks.matched, run.candidate, reference,
              {'control.map.fixture': 33, 'control.map.100': 128, 'control.map.1000': 1028}, repetitions=4)
    return run.guards('local-main')


@suite('control-noise', 'Control Noise transport round trips')
def control_noise(run):
    reference = run.reference('control-noise')['control_noise_reference']
    return matched_suite(run, 'controlNoise', reference, {
        'controlNoise.roundtrip.64': 7488, 'controlNoise.roundtrip.4077': 272320,
        'controlNoise.roundtrip.16384': 1139520})


@suite('derp', 'DERP frame decoding and encoding')
def derp(run):
    reference = run.cargo_executable('build', 'example', 'derp_reference')
    return matched_suite(run, 'derp', reference, derp_workloads('derp', ('decode', 'retain', 'encode'), 0, 640))


@suite('derp-handshake', 'DERP handshake sealing and opening')
def derp_handshake(run):
    reference = run.cargo_executable('build', 'example', 'derp_handshake_reference')
    return matched_suite(run, 'derpHandshake', reference, {
        'derpHandshake.seal': 35712, 'derpHandshake.open': 25728,
        'derpHandshake.authenticatedInfo': 25166080, 'derpHandshake.reject': 128})


@suite('derp-packets', 'DERP packet receive and send')
def derp_packets(run):
    reference = run.cargo_executable('build', 'example', 'derp_packet_reference')
    return matched_suite(run, 'derpPacket', reference,
                         derp_workloads('derpPacket', ('receive', 'retain', 'send'), 9, 128 * 37))


@suite('messages', 'WireGuard message formats')
def messages(run):
    reference = run.cargo_executable('build', 'bench', 'messages')
    return matched_suite(run, 'tunnel', reference, {
        'tunnel.initiation': 547616946176, 'tunnel.response': 1103856860160, 'tunnel.cookie': 556173197824,
        'tunnel.transport': 1086610014720, 'tunnel.reject': 1024, 'tunnel.roundTrip': 10316800},
        repetitions=128, rust_zero=True, metrics=True)


# The suite and workload names predate the move to swift-serialization; they stay
# so that saved baselines and the matched Rust reference keep comparing.
@suite('new-codable', 'JSON coding (swift-serialization)')
def new_codable(run):
    reference = run.cargo_executable('build', 'example', 'newcodable_reference')
    encoded = len('{"can_ack_pings":true,"is_prober":false,"mesh_key":"","version":2}')
    return matched_suite(run, 'newcodable', reference, {
        'newcodable.decodeInfo': 128 * (2 + 65536 + 131072),
        'newcodable.decodeInfoUnknown': 128 * (2 + 65536 + 131072),
        'newcodable.encodeInfo': 128 * (encoded + 123 + 125), 'newcodable.rejectInfo': 128})


@suite('runtime', 'Runtime scheduling and deadlines')
def runtime(run):
    output = ROOT / '.build/runtime-reference'
    run.build(['mkdir', '-p', output])
    run.build(['rustc', '--edition', '2024', '-O', '--crate-name', 'ts_time', '--crate-type', 'rlib',
               ROOT / '.build/rust-reference/crates/utils/ts_time/src/lib.rs', '-o', output / 'libts_time.rlib'])
    run.build(['rustc', '--edition', '2024', '-O', '-D', 'warnings', '-F', 'unsafe-code',
               '--extern', f'ts_time={output / "libts_time.rlib"}', ROOT / 'Benchmarks/RuntimeReference/main.rs',
               '-o', output / 'runtime'])
    return matched_suite(run, 'runtime', output / 'runtime', {
        'runtime.scheduleDispatch256': 32640, 'runtime.cancelDispatch256': 16384,
        'runtime.nextDeadline256': 307200}, repetitions=128, metrics=True)


@suite('store', 'Key-value store transactions')
def store(run):
    reference = run.reference('store')['store_reference']
    return matched_suite(run, 'store', reference, {
        'store.commit128': 8256, 'store.rollback128': 8128, 'store.individual128': 16384,
        'store.batchedUpdates128': 16384, 'store.noIndex128': 8256})


@suite('stun', 'STUN requests and responses')
def stun(run):
    reference = run.reference('stun')['stun_benchmark']
    return matched_suite(run, 'stun', reference, {
        'stun.request64': 139712, 'stun.ipv4.read64': 3477440, 'stun.ipv6.read64': 3477440,
        'stun.attributes16.read64': 3477440, 'stun.truncated.read64': 64}, keep=True, swift_zero=True)


@suite('tunnel-endpoint', 'Tunnel endpoint establishment and round trips')
def tunnel_endpoint(run):
    reference = run.cargo_executable('build', 'example', 'endpoint_reference')
    return matched_suite(run, 'tunnelEndpoint', reference, {
        'tunnelEndpoint.establish1': 16, 'tunnelEndpoint.establish64': 512,
        'tunnelEndpoint.roundTrip64': 8192, 'tunnelEndpoint.roundTrip1420': 181760})


@suite('tunnel-handshake', 'WireGuard handshake MACs, cookies and exchange')
def tunnel_handshake(run):
    reference = run.cargo_executable('build', 'bench', 'tunnel_handshake')
    return matched_suite(run, 'tunnelHandshake', reference, {
        'tunnelHandshake.mac128': 1024, 'tunnelHandshake.macs': 1024, 'tunnelHandshake.cookie': 128,
        'tunnelHandshake.exchangeTransport': 16},
        # Hybrid (W10) has no Rust counterpart: measured, not matched or guarded.
        controls=frozenset({'tunnelHandshake.hybridExchangeTransport', 'tunnelHandshake.repeatedExchange', PLACEHOLDER}))


@suite('tunnel-timers', 'Tunnel timer dispatch')
def tunnel_timers(run):
    reference = run.cargo_executable('build', 'example', 'timers_reference')
    return matched_suite(run, 'tunnelTimers', reference, {
        'tunnelTimers.receiveDispatch': 1024, 'tunnelTimers.pendingPoll': 1024})


@suite('tunnel-transport', 'Transport session replay and round trips')
def tunnel_transport(run):
    reference = run.cargo_executable('build', 'example', 'transport_reference')
    return matched_suite(run, 'tunnelTransport', reference, {
        'tunnelTransport.replay': 4096, 'tunnelTransport.roundTrip0': 128,
        'tunnelTransport.roundTrip64': 128, 'tunnelTransport.roundTrip1420': 128})


DATAPLANE = {'dataplane.classify128': 192, 'dataplane.inspect4x128': 26624, 'dataplane.inspect6x128': 26624,
             'dataplane.assembled32': 4096}


@suite('dataplane', 'Packet classification and inspection', allows_all=True)
def dataplane(run):
    reference = run.reference('dataplane')['dataplane_reference']
    return matched_suite(run, 'dataplane', reference, DATAPLANE, keep=True, exact=False)


@suite('packet-buffer', 'Packet buffer construction and mutation', allows_all=True)
def packet_buffer(run):
    reference = run.reference('packet-buffer')['packet_buffer_reference']
    return matched_suite(run, 'packetBuffer', reference, {
        'packetBuffer.construct64': 110016, 'packetBuffer.prepend64': 110720,
        'packetBuffer.prependHeadroom64': 110720, 'packetBuffer.resize64': 96000,
        'packetBuffer.splitMutate64': 100224, 'packetBuffer.snapshot64': 110016}, keep=True, exact=False)


@suite('routing', 'Overlay routing', allows_all=True)
def routing(run):
    reference = run.reference('routing')['routing_reference']
    return matched_suite(run, 'routing', reference, {
        'routing.inbound4.spread128': 19008, 'routing.inbound6.spread128': 19008,
        'routing.outbound4.same128': 24512, 'routing.outbound4.spread128': 19008,
        'routing.outbound6.same128': 24512, 'routing.outbound6.spread128': 19008,
        'routing.underlay128': 18176, 'routing.packetConstruction128': 24512}, keep=True, exact=False)


@suite('peer', 'Peer lookup, with the dataplane workloads', allows_all=True)
def peer(run):
    dataplane_reference = run.reference('dataplane')['dataplane_reference']
    peer_reference = run.reference('peer-benchmark')['peer_benchmark']
    run.capture(only('peer', 'dataplane'))
    run.keep(**{'rust-reference': dataplane_reference, 'rust-peer-reference': peer_reference})
    run.rust(dataplane_reference)
    run.rust(peer_reference)
    run.check(checks.matched, run.candidate, dataplane_reference, DATAPLANE, exact=False)
    run.check(checks.matched, run.candidate, peer_reference,
              {'peer.lookup128': 16256, 'peer.replace128': 16256, 'peer.discoKey128': 8128}, exact=False,
              output='peer-allocation-checks.txt')
    return run.guards('local-main')


# Disco ---------------------------------------------------------------------------------

DISCO = {'disco.header.read64': 1088, 'disco.header.write64': 91264, 'disco.ping32.read64': 3072,
         'disco.ping32.write64': 28864, 'disco.pong.read64': 79872, 'disco.pong.write64': 28416,
         'disco.callMeMaybe8.read64': 635904, 'disco.callMeMaybe8.write64': 176448,
         'disco.packet32.read64': 3072, 'disco.packet32.write64': 115840}


def disco_crypto_workloads():
    """Sealed/opened checksums come from the pinned crypto oracle built by the suite."""
    workloads = dict(DISCO)
    endpoint = bytes([7]) * 16 + bytes([4, 210])
    ping = bytes([1, 0]) + bytes([7]) * 12 + bytes([9]) * 32
    inputs = [ping + bytes(32), bytes([2, 0]) + bytes([7]) * 12 + endpoint, bytes([3, 0]) + endpoint * 8,
              ping + bytes(1200)]
    oracle = ROOT / '.build/disco-reference/crypto-reference'

    def ask(line):
        return subprocess.check_output([str(oracle)], input=line + '\n', text=True).strip()
    peer = ask('public ' + '02' * 32)
    for name, message in zip(('ping32', 'pong', 'callMeMaybe8', 'ping1200'), inputs):
        packet = bytes.fromhex(ask(f'seal {"01" * 32} {peer} {"08" * 24} {message.hex()}'))
        workloads[f'discoCrypto.{name}.seal32'] = 32 * (len(packet) + sum(packet))
        workloads[f'discoCrypto.{name}.open32'] = 32 * (len(message) + sum(message))
    workloads['discoCrypto.reject32'] = 32
    return workloads


@suite('disco', 'Disco message codecs (allocation-free in both)')
def disco(run):
    reference = run.reference('disco')['disco_benchmark']
    run.capture(only('disco'))
    run.keep(**{'rust-reference': reference})
    run.rust(reference)
    run.check(checks.disco, run.candidate, reference, DISCO)
    return run.guards('local-main')


@suite('disco-controls', 'Disco selector and checksum controls')
def disco_controls(run):
    reference = run.reference('disco')['disco_benchmark']
    run.capture(only('discoControl'))
    run.keep(**{'rust-reference': reference})
    run.rust(reference, '--controls')
    run.check(checks.disco, run.candidate, reference,
              {'discoControl.selector64': 192, 'discoControl.checksum146x64': 74752})
    return run.guards('local-main')


@suite('disco-crypto', 'Disco codecs plus sealed and opened messages')
def disco_crypto(run):
    outputs = run.reference('disco') | run.reference('disco-crypto')
    reference = outputs['disco_benchmark']
    run.capture(only('disco', 'discoCrypto'))
    run.keep(**{'rust-reference': reference, 'rust-crypto-reference': outputs['disco_crypto_benchmark']})
    run.rust(reference)
    run.rust(CAPTURES / run.candidate / 'rust-crypto-reference')
    run.check(checks.disco, run.candidate, reference, disco_crypto_workloads,
              crypto_reference=CAPTURES / run.candidate / 'rust-crypto-reference')
    return run.guards('local-main', 'disco-endpoint-checksum')


# Netstack, core API and sockets -------------------------------------------------------

@suite('netstack', 'Userspace netstack interface, UDP and TCP echo')
def netstack(run):
    run.script('references/build-netstack-reference.py', '--native-std')
    reference = ROOT / '.build/netstack-reference-native-std/benchmark'
    workloads = {'netstack.unreachable64': 7168, 'netstack.discard64': 0, 'netstack.reassemble32': 1600,
                 'netstack.pipe64': 5376, 'netstack.udp4Echo64': 9984, 'netstack.udp6Echo64': 11264,
                 'netstack.tcp4Echo64': 10752, 'netstack.tcp6Echo64': 12032}
    for name, checksum in list(workloads.items()):
        if 'Echo' in name:
            for variant in ['Array', 'ArraySnapshot']:
                workloads[name.replace('Echo', variant + 'Echo')] = checksum
    run.capture(only('netstack'))
    run.keep(**{'rust-reference': reference})
    run.rust(reference)
    run.check(checks.netstack, run.candidate, reference, workloads)
    # The first accepted device/interface capture guards the existing kernel;
    # the accepted UDP ownership capture guards its consumer.
    return run.guards('local-main', 'netstack-interface-initial', 'netstack-udp-payload-owner')


@suite('core-api-buffers', 'Public byte conversions (exact allocations; no guard)')
def core_api_buffers(run):
    reference = run.reference('core-api')['core_api_buffers']
    run.capture(only('coreAPI'))
    run.keep(**{'rust-reference': reference})
    run.rust(reference)
    # The Swift 6.4.1 consumer emits a 56-byte packet-owner box per iteration,
    # in addition to Packet's byte storage. Keep both allocations in the measured
    # control; only the extra array belongs to the public conversion. The first
    # capture and disassembly are retained in the core API validation record.
    run.check(checks.core_api, run.candidate, reference,
              {'coreAPI.packetControl64': 64, 'coreAPI.arraySnapshot64': 128, 'coreAPI.arrayDirect64': 64},
              {'coreAPI.packetControl64': 128, 'coreAPI.arraySnapshot64': 192, 'coreAPI.arrayDirect64': 64},
              98_688)


@suite('udp-recovery', 'Recovering UDP socket overhead (its own time/allocation guards)')
def udp_recovery(run):
    reference = run.reference('udp-socket')['udp_socket_reference']
    run.capture(r'^udpSocket\..*$')
    run.keep(**{'rust-reference': reference})
    run.keep_sources('Sources/TunnelIO/RecoveringUDPSocket.swift', 'Sources/TunnelIO/UDPWriteFailure.swift',
                     'Benchmarks/Benchmarks/UDPRecoveryWorkload.swift',
                     'Benchmarks/RustReference/standalone/udp_socket_reference.rs')
    run.rust(CAPTURES / run.candidate / 'rust-reference')
    run.check(checks.udp_recovery, run.candidate, output='socket-comparison.txt')

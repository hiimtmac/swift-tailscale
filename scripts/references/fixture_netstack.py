"""Netstack fixture families from the smoltcp native-std reference (build-netstack-reference.py --native-std).

Registered with fixtures.py, which runs them; see its docstring for the modes.
Inputs attributed to smoltcp tests retain their provenance; other cases are
project regressions. Request and response transcripts stay under .build.
"""
import functools
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import shutil
import struct
import sys
import tarfile
import tomllib

from fixtures import ROOT, Fixture, family, format_swift, prepare_reference, run, text_enum
from packet_bytes import checksum, ipv4, ipv6

NATIVE_STD = ROOT / '.build/netstack-reference-native-std'


@functools.cache
def native_std():
    """Build the smoltcp/std reference executables and artifact log once per run."""
    run([sys.executable, 'scripts/references/build-netstack-reference.py', '--native-std'])
    return NATIVE_STD


def transcript(reference, requests):
    """Responses of a line-oriented native-std reference, one per request row."""
    output = run([native_std() / reference], input='\n'.join(requests) + '\n')
    assert len(output.splitlines()) == len(requests)
    return output


@family('netstack', 'Interface packet handling: smoltcp 0.14.0 test inputs and project regressions')
def netstack():
    def udp(src, dst, data):
        packet = struct.pack('!HHHH', 67, 68, len(data) + 8, 0) + data
        pseudo = ipaddress.ip_address(src).packed + ipaddress.ip_address(dst).packed
        pseudo += struct.pack('!BBH', 0, 17, len(packet))
        return packet[:6] + struct.pack('!H', checksum(pseudo + packet) or 65535) + packet[8:]

    cases = []

    def add(name, addresses, packets, raw='-', mtu=1280):
        addresses = ','.join(ipaddress.ip_address(a).exploded for a in addresses.split(',') if a)
        cases.append('|'.join([name, str(mtu), addresses, raw, ','.join(p.hex() for p in packets)]))

    smoltcp = next((Path.home() / '.cargo/registry/src').glob('*/smoltcp-0.14.0'))
    source = (smoltcp / 'src/iface/interface/tests/ipv6.rs').read_text()
    names = ['multicast_source_address', 'hop_by_hop_skip_with_icmp',
             'hop_by_hop_discard_with_icmp', 'hop_by_hop_discard_param_problem',
             'hop_by_hop_discard_with_multicast', 'imcp_empty_echo_request',
             'icmp_echo_request', 'icmp_echo_reply_as_input',
             'unknown_proto_with_multicast_dst_address', 'unknown_proto']
    for name in names:
        body = source.split(f'fn {name}(', 1)[1].split('\nfn ', 1)[0]
        data = re.search(r'let data = \[(.*?)\];', body, re.S)[1]
        packet = bytes(int(x, 16) for x in re.findall(r'0x[0-9a-fA-F]+', data))
        add(f'smoltcp::iface::interface::tests::ipv6::{name}', 'fdbe::1', [packet])

    prefix = 'smoltcp::iface::interface::tests::ipv4::'
    add(prefix + 'test_no_icmp_no_unicast', '127.0.0.1',
        [ipv4('127.0.0.1', '255.255.255.255', 12) + bytes(34)])
    add(prefix + 'test_icmp_error_no_payload', '127.0.0.1',
        [ipv4('127.0.0.2', '127.0.0.1', 12) + bytes(14)])
    for dst, suffix in [('127.0.0.1', 'unicast'), ('255.255.255.255', 'broadcast')]:
        payload = udp('127.0.0.2', dst, b'Hello, Wold!')
        add(prefix + 'test_icmp_error_port_unreachable/' + suffix, '127.0.0.1',
            [ipv4('127.0.0.2', dst, 17, payload)])
    add(prefix + 'test_icmp_reply_size', '192.168.1.2',
        [ipv4('192.168.1.1', '192.168.1.2', 17, udp('192.168.1.1', '192.168.1.2', bytes([42]) * 528))])
    fragments = [ipv4('127.0.0.2', '127.0.0.1', 99, bytes([0xaa]) * 24, 0x1234, 0x2000),
                 ipv4('127.0.0.2', '127.0.0.1', 99, bytes([0xbb]) * 6, 0x1234, 3)]
    add(prefix + 'test_raw_socket_rx_fragmentation', '127.0.0.1', fragments, '4:99')
    add('regression/fragment-out-of-order', '127.0.0.1', list(reversed(fragments)), '4:99')
    valid = ipv4('127.0.0.2', '127.0.0.1', 99, b'hello')
    for size in range(20):
        add(f'regression/truncated-ipv4-{size}', '127.0.0.1', [valid[:size]])
    corrupt = bytearray(valid)
    corrupt[10] ^= 1
    add('regression/bad-ipv4-checksum', '127.0.0.1', [corrupt])
    add('regression/raw-other-destination-v4', '127.0.0.1',
        [ipv4('127.0.0.2', '127.0.0.3', 99, b'other')], '4:99')
    add(prefix + 'test_raw_socket_no_reply_udp', '127.0.0.1',
        [ipv4('127.0.0.2', '127.0.0.1', 17, udp('127.0.0.2', '127.0.0.1', bytes([42]) * 10))], '4:17')
    # A full raw receive buffer must still suppress unknown-protocol errors.
    add('regression/raw-full-still-handles', '127.0.0.1', [valid] * 34, '4:99')
    add('regression/raw-wrong-protocol', '127.0.0.1', [valid], '4:98')
    add('regression/raw-wrong-family', '127.0.0.1', [valid], '6:99')
    add('regression/raw-tx-recalculates-checksum', '127.0.0.1', [corrupt], 'tx4:99')
    add('regression/raw-tx-other-family', 'fdbe::1', [valid], 'tx6:99')
    add('regression/raw-tx-wrong-protocol', '127.0.0.1', [valid], 'tx4:98')
    # Fragment pool capacity, overlap, conflicting final length and growable storage.
    competing = ipv4('127.0.0.2', '127.0.0.1', 99, b'12345678', 0x5678, 0x2000)
    add('regression/one-fragment-assembler', '127.0.0.1',
        [fragments[0], competing, fragments[1]], '4:99')
    overlap = ipv4('127.0.0.2', '127.0.0.1', 99, bytes([0xcc]) * 16, 0x1234, 0x2001)
    add('regression/fragment-last-write-wins', '127.0.0.1', [fragments[0], overlap, fragments[1]], '4:99')
    add('regression/fragment-conflicting-size', '127.0.0.1',
        [fragments[1], ipv4('127.0.0.2', '127.0.0.1', 99, b'xyz', 0x1234, 3), fragments[0]], '4:99')
    add('regression/reassembly-grows-past-1500', '127.0.0.1',
        [ipv4('127.0.0.2', '127.0.0.1', 99, bytes([42]) * 1480, 7, 0x2000),
         ipv4('127.0.0.2', '127.0.0.1', 99, bytes([43]) * 520, 7, 185)], '4:99')
    prefix6 = 'smoltcp::iface::interface::tests::ipv6::'
    add(prefix6 + 'test_icmp_reply_size', 'fe80::2',
        [ipv6('fe80::1', 'fe80::2', 17, udp('fe80::1', 'fe80::2', bytes([42]) * 1192))])
    for dst in ['fdbe::1', 'fdbe::3', 'abcd::1', 'ff02::1:ff00:1', 'ff02::1:ff00:3']:
        add('regression/ipv6-destination-' + dst, 'fdbe::1', [ipv6('fdbe::2', dst, 99, b'hi')])
    add('regression/ipv6-fragment-header-unrecognized', 'fdbe::1',
        [ipv6('fdbe::2', 'fdbe::1', 44, bytes.fromhex('6300000000000001') + b'hi')])
    add('regression/raw-other-destination-v6', 'fdbe::1', [ipv6('fdbe::2', 'fdbe::3', 99, b'hi')], '6:99')
    add('regression/raw-ipv6-fragment-header', 'fdbe::1',
        [ipv6('fdbe::2', 'fdbe::1', 44, bytes.fromhex('6300000000000001') + b'hi')], '6:44')
    for name, options in [
        ('padn', bytes([1, 4, 0, 0, 0, 0])),
        ('alert', bytes([5, 2, 0, 0, 1, 0])),
        ('bad-alert', bytes([5, 1, 0, 1, 1, 0])),
        ('error-before-malformed', bytes([0x80, 0, 1, 3, 0, 0])),
        ('fifth-option-ignored', bytes([0, 0, 0, 0, 0x80, 0])),
        ('fifth-option-malformed', bytes([0, 0, 0, 0, 0x80, 1])),
        ('sixth-option-unparsed', bytes([0, 0, 0, 0, 0, 0x80])),
    ]:
        add('regression/hbh-' + name, 'fdbe::1', [ipv6('fdbe::2', 'fdbe::1', 0, bytes([99, 0]) + options + b'hi')])
    add('regression/hbh-raw-retains-original-next-header', 'fdbe::1',
        [ipv6('fdbe::2', 'fdbe::1', 0, bytes([99, 0, 1, 4, 0, 0, 0, 0]) + b'hi')], '6:0')
    for size in [100, 1280, 1281, 1500, 1501]:
        add(f'regression/ipv4-transmit-size-{size}', '127.0.0.1',
            [ipv4('127.0.0.1', '127.0.0.2', 99, bytes([42]) * (size - 20))], 'tx4:99')
    for size in [40, 1280, 1281]:
        packet = bytes.fromhex('60000000') + struct.pack('!HBB', size - 40, 99, 64)
        packet += ipaddress.ip_address('fdbe::1').packed + ipaddress.ip_address('fdbe::2').packed
        packet += bytes([42]) * (size - 40)
        add(f'regression/ipv6-transmit-size-{size}', 'fdbe::1', [packet], 'tx6:99')
    output = transcript('reference', cases)
    lines = []
    for request, response in zip(cases, output.splitlines()):
        name, packets, raw = response.split('|')
        assert request.split('|')[0] == name
        lines.append(request + '|' + packets + '|' + raw)
    evidence = ROOT / '.build/netstack-11-4'
    evidence.mkdir(exist_ok=True)
    (evidence / 'reference-input.txt').write_text('\n'.join(cases) + '\n')
    (evidence / 'reference-output.txt').write_text(output)
    print(f'{len(cases)} reference cases')
    return [Fixture('Tests/NetstackTests/Fixtures/InterfacePackets.swift', text_enum([
        '// Inputs: smoltcp 0.14.0 and project regressions.',
        '// Outputs: tailscale-rs 0d41a6ff725c, with smoltcp/std for its CUBIC compile defect.',
        '// Generated by scripts/references/fixtures.py write netstack; '
        'see Sources/Netstack/Netstack.docc/IPInterface.md.'], 'InterfacePackets', lines))]


@family('udp', 'UDP socket results, including smoltcp integration boundaries')
def udp_sockets():
    def udp(src, dst, data=b'abcdef', sport=49500, dport=53, length=None, check=True):
        source, target = ipaddress.ip_address(src), ipaddress.ip_address(dst)
        body = struct.pack('!HHHH', sport, dport, length if length is not None else len(data) + 8, 0) + data
        if check:
            pseudo = source.packed + target.packed + struct.pack('!I3xB', len(body), 17)
            body = body[:6] + struct.pack('!H', checksum(pseudo + body) or 65535) + body[8:]
        return body

    def endpoint(ip, port=53):
        ip = ipaddress.ip_address(ip)
        return f'{ip}:{port}' if ip.version == 4 else f'[{ip}]:{port}'

    cases = []

    def add(name, local, incoming=(), sends=(), bindings=None, size=4096, count=32, maximum=0, mtu=1280, raw='-'):
        addresses = ','.join(ipaddress.ip_address(a).exploded for a in local.split(','))
        cases.append('|'.join([name, str(mtu), addresses, str(size), str(count),
                               ','.join(bindings or [endpoint(local.split(',')[0])]),
                               ','.join(b.hex() for b in incoming),
                               ';'.join(f'{i},{ep},{data.hex()}' for i, ep, data in sends), str(maximum), raw]))

    for v, local, remote, foreign in [(4, '192.168.1.1', '192.168.1.2', '192.168.1.3'),
                                      (6, 'fe80::1', 'fe80::2', 'fe80::3')]:
        wrap = ipv4 if v == 4 else ipv6
        valid = wrap(remote, local, 17, udp(remote, local))
        add(f'udp{v}/receive', local, [valid])
        add(f'udp{v}/raw-and-udp-both-receive', local, [valid], raw=str(v))
        add(f'udp{v}/duplicate-binds-first-wins', local, [valid] * 2, bindings=[endpoint(local)] * 2, count=1)
        add(f'udp{v}/truncated', local, [valid] * 2, maximum=4)
        add(f'udp{v}/exact-maximum', local, [valid], maximum=6)
        add(f'udp{v}/full-message', local, [valid], maximum=7)
        add(f'udp{v}/zero-byte-buffer', local, [valid, wrap(remote, local, 17, udp(remote, local, b''))], size=0, count=1)
        add(f'udp{v}/zero-slots', local, [valid], count=0)
        add(f'udp{v}/byte-full', local, [valid] * 3, size=6)
        add(f'udp{v}/message-full', local, [valid] * 3, count=1)
        add(f'udp{v}/wrong-port', local, [wrap(remote, local, 17, udp(remote, local, dport=54))])
        add(f'udp{v}/wrong-local', local + ',' + foreign, [wrap(remote, foreign, 17, udp(remote, foreign))])
        add(f'udp{v}/zero-source-port', local, [wrap(remote, local, 17, udp(remote, local, sport=0))])
        add(f'udp{v}/zero-destination-port', local, [wrap(remote, local, 17, udp(remote, local, dport=0))])
        add(f'udp{v}/zero-checksum', local, [wrap(remote, local, 17, udp(remote, local, check=False))])
        # Pinned Go accepts a zero checksum field when the full arithmetic sum
        # is nevertheless valid. Preserve this boundary separately from omission.
        balanced = bytearray(udp(remote, local, b'abcd\0\0', check=False))
        pseudo = (ipaddress.ip_address(remote).packed + ipaddress.ip_address(local).packed
                  + struct.pack('!I3xB', len(balanced), 17))
        balanced[-2:] = struct.pack('!H', checksum(pseudo + balanced))
        assert checksum(pseudo + balanced) == 0
        add(f'udp{v}/zero-checksum-valid-sum', local, [wrap(remote, local, 17, balanced)])
        bad = bytearray(udp(remote, local))
        bad[-1] ^= 1
        add(f'udp{v}/bad-checksum', local, [wrap(remote, local, 17, bad)])
        add(f'udp{v}/trailing-ip-payload', local, [wrap(remote, local, 17, udp(remote, local) + b'trailing')])
        for length in [0, 7, 8, 15, 65535]:
            add(f'udp{v}/length-{length}', local, [wrap(remote, local, 17, udp(remote, local, length=length))])
        for length in range(8):
            add(f'udp{v}/header-prefix-{length}', local, [wrap(remote, local, 17, udp(remote, local)[:length])])
        unspecified = '0.0.0.0' if v == 4 else '::'
        add(f'udp{v}/unspecified-bind-is-specific', local, [valid], bindings=[endpoint(unspecified)])
        for size in [0, 6, 1232, 1252, 1253, 1472, 1473, 4096, 4097]:
            add(f'udp{v}/send-{size}', local, sends=[(0, endpoint(remote, 49500), bytes([42]) * size)])
        add(f'udp{v}/invalid-send-endpoints', local, sends=[
            (0, endpoint(remote, 0), b'hi'), (0, endpoint(unspecified), b'hi'),
            (0, endpoint('fe80::2' if v == 4 else '192.168.1.2'), b'hi')])
    for dest in ['255.255.255.255', '224.0.0.1']:
        add('udp4/broadcast-multicast-' + dest, '192.168.1.1', [ipv4('192.168.1.2', dest, 17, udp('192.168.1.2', dest))])
    add('udp6/multicast', 'fe80::1', [ipv6('fe80::2', 'ff02::1', 17, udp('fe80::2', 'ff02::1'))])
    body = udp('192.168.1.2', '192.168.1.1', b'fragmented payload')
    first = ipv4('192.168.1.2', '192.168.1.1', 17, body[:16], ident=7, flags=0x2000)
    last = ipv4('192.168.1.2', '192.168.1.1', 17, body[16:], ident=7, flags=2)
    add('udp4/reassembly', '192.168.1.1', [first, last])
    add('udp4/reassembly-reverse', '192.168.1.1', [last, first])
    valid6 = udp('fe80::2', 'fe80::1')
    add('udp6/hop-by-hop', 'fe80::1', [ipv6('fe80::2', 'fe80::1', 0, bytes([17, 0, 1, 4, 0, 0, 0, 0]) + valid6)])
    output = transcript('udp-reference', cases)
    records = []
    for query, response in zip(cases, output.splitlines()):
        name, rest = response.split('|', 1)
        assert query.split('|')[0] == name
        records.append(query + '|' + rest)
    evidence = ROOT / '.build/netstack-11-5'
    evidence.mkdir(exist_ok=True)
    (evidence / 'udp-reference-input.txt').write_text('\n'.join(cases) + '\n')
    (evidence / 'udp-reference-output.txt').write_text(output)
    print(f'{len(records)} UDP reference records')
    return [Fixture('Tests/NetstackTests/Fixtures/UDPPackets.swift', text_enum([
        '// Project integration regressions; UDP inputs include smoltcp 0.14.0 test addresses/payloads',
        '// Outputs: tailscale-rs 0d41a6ff725c with smoltcp/std.',
        '// Generated by scripts/references/fixtures.py write udp.'], 'UDPPackets', records))]


MASK = 0xffffffff
REMOTE = (-10001) & MASK
_state = 0
for _ in range(2):
    _state = (_state * 0xbb2efcec3c39611d + 0x7590ef39) & ((1 << 64) - 1)
# The reference's first initial sequence number from its fixed random seed.
LOCAL = (_state >> (29 - (_state >> 61))) & MASK


def tcp_packet(ipv6, flags=16, seq=REMOTE + 1, ack=LOCAL + 1, window=256,
               payload=b'', options=b'', source_port=49500, destination_port=80):
    local = ipaddress.ip_address('fd00::1' if ipv6 else '192.168.1.1').packed
    remote = ipaddress.ip_address('fd00::2' if ipv6 else '192.168.1.2').packed
    options += b'\0' * (-len(options) % 4)
    tcp = struct.pack('!HHIIBBHHH', source_port, destination_port, seq & MASK,
                      ack & MASK, (20 + len(options)) // 4 << 4, flags, window, 0, 0) + options + payload
    pseudo = remote + local + (struct.pack('!I3xB', len(tcp), 6) if ipv6 else struct.pack('!BBH', 0, 6, len(tcp)))
    tcp = tcp[:16] + struct.pack('!H', checksum(pseudo + tcp)) + tcp[18:]
    if ipv6:
        ip = struct.pack('!IHBB', 6 << 28, len(tcp), 6, 64) + remote + local
    else:
        ip = struct.pack('!BBHHHBBH', 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0) + remote + local
        ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
    return 'i:' + (ip + tcp).hex()


def tcp_scenarios():
    rows = []
    for ipv6 in [False, True]:
        def add(name, actions, capacity=64, mode='listen'):
            rows.append('|'.join([f'tcp{6 if ipv6 else 4}/{name}',
                                  'fd00::1' if ipv6 else '192.168.1.1',
                                  'fd00::2' if ipv6 else '192.168.1.2', str(capacity), '1280', mode,
                                  ';'.join(actions)]))

        def p(**kw):
            return tcp_packet(ipv6, **kw)
        syn = p(flags=2, seq=REMOTE, ack=0)
        handshake = [syn, p()]
        add('passive-handshake', handshake)
        add('active-handshake', ['p:0', p(flags=18, seq=REMOTE)], mode='connect')
        add('simultaneous-open', ['p:0', syn, p()], mode='connect')
        add('active-retransmit', ['p:0', 'p:999', 'p:1000', 'p:2999', 'p:3000', p(flags=18, seq=REMOTE)], mode='connect')
        add('passive-retransmit', [syn, 'p:999', 'p:1000', 'p:3000', p()])
        add('send-retransmit', handshake + ['s:' + b'abcdef'.hex(), 'p:999', 'p:1000', 'p:3000', p(ack=LOCAL + 7)])
        add('partial-ack-timer', handshake + ['s:' + b'abcdef'.hex(), 'p:500', p(ack=LOCAL + 4), 'p:1000', 'p:1500',
                                              p(ack=LOCAL + 7)])
        add('close-data', handshake + ['s:' + b'abcdef'.hex(), 'c', p(ack=LOCAL + 7), p(flags=17, ack=LOCAL + 8),
                                       'p:10000'])
        add('half-close-data', handshake + [p(flags=17, payload=b'abcdef'), 'r:3', 'r:20', 'r:20', 's:676869', 'c',
                                            p(seq=REMOTE + 8, ack=LOCAL + 5)])
        add('out-of-order-fin', handshake + [p(flags=17, seq=REMOTE + 7, payload=b'ghi'), p(payload=b'abcdef'), 'r:64',
                                             p(flags=17, seq=REMOTE + 10), 'r:64'])
        add('delayed-ack', handshake + [p(payload=b'abc'), 'p:9', 'p:10', 'r:64'])
        add('nagle', handshake + ['s:616263', 's:646566', p(ack=LOCAL + 4), p(ack=LOCAL + 7)])
        add('fast-retransmit', handshake + ['s:' + (b'x' * 64).hex()] + [p()] * 4 + [p(ack=LOCAL + 65)])
        add('zero-window', handshake + [p(window=0), 's:616263', 'p:1000', 'p:3000', p(window=0), 'p:7000',
                                        p(window=64), p(ack=LOCAL + 4)])
        add('receive-window', handshake + [p(payload=b'x' * 64), p(seq=REMOTE + 65, payload=b'y'), 'r:32',
                                           p(seq=REMOTE + 65, payload=b'y'), 'r:64', 'r:64'])
        add('ring-wrap', handshake + [p(payload=b'012345'), 'r:4', p(seq=REMOTE + 7, payload=b'6789ab'), 'r:64',
                                      'r:64'], capacity=8)
        add('sack-holes', [p(flags=2, seq=REMOTE, ack=0, options=b'\4\2'), p()]
            + [p(seq=REMOTE + 1 + n, payload=b'ab') for n in [2, 6, 10, 14, 18, 0, 4, 8, 12, 16]] + ['r:64'])
        add('source-removed', handshake + ['x', 's:61', 'r:64'])
        add('abort', handshake + ['a', 'r:64', 's:61'])
        add('reset-buffered', handshake + [p(payload=b'abc'), p(flags=4, seq=REMOTE + 4), 'r:64', 'r:64'])
        add('sequence-wrap', [p(flags=2, seq=0xfffffffc, ack=0), p(seq=0xfffffffd), p(seq=0xfffffffd, payload=b'abcdef'),
                              'r:64', p(flags=17, seq=3), 'r:64'])
        for size in [0, 1, 8, 64, 65535, 65536, 65537, 131072]:
            for scale in [None, 0, 14, 255]:
                options = b'' if scale is None else bytes([3, 3, scale])
                add(f'buffer-{size}-scale-{scale}', [p(flags=2, seq=REMOTE, ack=0, options=options), p(), 's:616263'],
                    capacity=size)
        for mss in [0, 1, 47, 48, 536, 1200, 65535]:
            add(f'mss-{mss}', [p(flags=2, seq=REMOTE, ack=0, options=struct.pack('!BBH', 2, 4, mss)), p(),
                               's:' + (b'x' * 64).hex()])
        for name, options in [
            ('unknown', b'\xfe\x02\x02\x04\x04\xb0'), ('duplicate', b'\x02\x04\x00\x01\x02\x04\x04\xb0'),
            ('end', b'\0\2\0\0'), ('bad-mss', b'\2\3\0'), ('bad-scale', b'\3\2'), ('bad-unknown', b'\xfe\1'),
            ('timestamp', b'\x08\x0a' + b'\0' * 8), ('sack4', b'\x05\x22' + b'\0' * 32),
        ]:
            add('options-' + name, [p(flags=2, seq=REMOTE, ack=0, options=options), p()])
        states = {
            'listen': [], 'syn-received': [syn], 'syn-sent': ['p:0'], 'established': handshake,
            'fin-wait-1': handshake + ['c'], 'fin-wait-2': handshake + ['c', p(ack=LOCAL + 2)],
            'close-wait': handshake + [p(flags=17)],
            'closing': handshake + ['c', p(flags=17)],
            'last-ack': handshake + [p(flags=17), 'c'],
            'time-wait': handshake + ['c', p(flags=17, ack=LOCAL + 2)],
        }
        for name, prefix in states.items():
            mode = 'connect' if name == 'syn-sent' else 'listen'
            for flags in [0, 1, 2, 4, 8, 16, 17, 18, 20, 24]:
                for delta in [-1, 0, 1, 65]:
                    add(f'{name}-flags{flags}-ack{delta}', prefix + [p(flags=flags, ack=LOCAL + 1 + delta), 'p:10',
                                                                     'p:10000'], mode=mode)
            for offset in [-65, -1, 0, 1, 63, 64, 65]:
                for flags in [4, 16, 17, 18]:
                    add(f'{name}-seq{offset}-flags{flags}',
                        prefix + [p(flags=flags, seq=REMOTE + 1 + offset, payload=b'x' if flags == 16 else b'')],
                        mode=mode)
    return rows


@family('tcp-state', 'TCP packet/state transcripts through the reviewed smoltcp graph')
def tcp_state():
    rows = tcp_scenarios()
    work = ROOT / '.build/netstack-11-7'
    work.mkdir(exist_ok=True)
    (work / 'tcp-reference-input.txt').write_text('\n'.join(rows) + '\n')
    records = []
    for row, output in zip(rows, transcript('tcp-reference', rows).splitlines()):
        name, expected = output.split('|', 1)
        assert name == row.split('|', 1)[0]
        records.append(row + '|' + expected)
    print(f'{len(rows)} TCP transcripts')
    return [Fixture('Tests/NetstackTests/Fixtures/TCPTranscripts.swift', format_swift('\n'.join([
        '// Generated by scripts/references/fixtures.py write tcp-state; do not hand-edit.',
        '// Source: smoltcp 0.14.0 through tailscale-rs 0d41a6ff725c00c1b16c2f883e61f464243effc9.',
        'enum TCPTranscripts {', '  static let records = """', *('    ' + record for record in records),
        '    """', '}', ''])))]


def congestion_inputs():
    for mss in (48, 536, 1220, 1460):
        for rtt in (0, 1, 20, 200):
            for step in (100, 100_000):
                now = 0
                actions = [f'm:0:{mss}', 'w:0:131072', f'r:0:{rtt}']
                for _ in range(80):
                    now += step
                    actions.append(f'a:{now}:{mss * 2}:w')
                actions += [f'l:{now}:w', f'a:{now}:0:w', f'd:{now}', f'l:{now}:w',
                            f'a:{now + 1}:{mss}:w']
                for _ in range(80):
                    now += step
                    actions.append(f'a:{now}:{mss}:w')
                # Idle does not move the curve forward; include sub-ms timestamps.
                actions += [f'a:{now + 1}:0:0', f'p:{now + 5_000_001}',
                            f'a:{now + 5_000_002}:{mss}:w']
                now += 5_000_002
                actions += [f'l:{now}:w', f'a:{now}:{mss}:w', f't:{now}:32768',
                            f't:{now + 1}:1024', f'a:{now + 2}:0:0', f't:{now + 3}:512',
                            f'a:{now + 4}:{mss}:w', f't:{now + 5}:4096']
                for _ in range(80):
                    now += step
                    actions.append(f'a:{now}:{max(1, mss // 2)}:w')
                yield f'mss{mss}-rtt{rtt}-step{step}', actions
    # Actual RTT samples, Karn suppression, partial ACKs, wraparound, backoff cap.
    yield 'rtt-sequence-wrap-and-karn', [
        's:0:4294967290', 'k:999:4294967289', 'k:20000:4294967290',
        's:21000:10', 'k:41000:10', 's:42000:20', 'l:43000:20',
        's:44000:20', 'k:45000:20', 's:46000:30', 'k:86000:30',
        *[f't:{100000 + i}:32' for i in range(10)],
        's:200000:40', 'k:220000:40', 'r:230000:60000', 'r:240000:1',
    ]


@family('tcp-congestion', 'CUBIC/RTT calls from unchanged smoltcp source in a standalone projection')
def tcp_congestion():
    """Compile the original controller module and the exact private RTT source excerpt, never smoltcp's tests.

    Source hashes, the native-std feature selection and the command stay in provenance.json for audit.
    """
    native_std()
    reference = prepare_reference()
    artifacts = [json.loads(line) for line in (NATIVE_STD / 'artifacts.jsonl').read_text().splitlines()]
    artifact = next(item for item in artifacts
                    if item.get('reason') == 'compiler-artifact' and item['target']['name'] == 'smoltcp')
    source = Path(artifact['manifest_path']).parent
    assert source.name == 'smoltcp-0.14.0'
    # Validate every file used by the projection against Cargo's reviewed archive.
    package = next(p for p in tomllib.loads((reference / 'Cargo.lock').read_text())['package']
                   if p['name'] == 'smoltcp')
    archive = source.parent.parent.parent / 'cache' / source.parent.name / 'smoltcp-0.14.0.crate'
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == package['checksum']
    hashes = {}
    with tarfile.open(archive) as original:
        for relative in ['src/socket/tcp.rs', 'src/socket/tcp/congestion.rs', 'src/socket/tcp/congestion/cubic.rs',
                         'src/socket/tcp/congestion/no_control.rs']:
            digest = hashlib.sha256((source / relative).read_bytes()).hexdigest()
            assert (source / relative).read_bytes() == original.extractfile('smoltcp-0.14.0/' + relative).read(), relative
            hashes[relative] = digest
    tcp = (source / 'src/socket/tcp.rs').read_text()
    start = tcp.index('const RTTE_INITIAL_RTO:')
    end = tcp.index('#[derive(Debug, Clone, Copy, PartialEq)]', start)
    work = ROOT / '.build/netstack-11-9/reference'
    work.mkdir(parents=True, exist_ok=True)
    projection = work / 'congestion'
    projection.mkdir(exist_ok=True)
    shutil.copyfile(source / 'src/socket/tcp/congestion.rs', projection / 'mod.rs')
    for name in ('cubic', 'no_control'):
        shutil.copyfile(source / f'src/socket/tcp/congestion/{name}.rs', projection / f'{name}.rs')
    driver = (ROOT / 'Benchmarks/RustReference/standalone/tcp_congestion_reference.rs').read_text()
    driver = driver.replace('// RTT_SOURCE', tcp[start:end]).replace('CONGESTION_SOURCE', str(projection / 'mod.rs'))
    (work / 'reference.rs').write_text(driver)
    library = next(path for path in artifact['filenames'] if path.endswith('.rlib'))
    command = ['rustc', '--edition=2024', '-C', 'opt-level=3', '-F', 'unsafe-code',
               '--cfg', 'feature="socket-tcp-cubic"', '-L', f'dependency={reference}/target/release/deps',
               '--extern', f'smoltcp={library}', str(work / 'reference.rs'), '-o', str(work / 'reference')]
    run(command)
    rows = list(congestion_inputs())
    data = '\n'.join(name + '|' + ';'.join(actions) for name, actions in rows) + '\n'
    (work / 'input.txt').write_text(data)
    output = run([work / 'reference'], input=data)
    (work / 'output.txt').write_text(output)
    snapshots = output.splitlines()
    assert len(snapshots) == len(rows)
    records = []
    count = 0
    for (name, actions), snapshot in zip(rows, snapshots):
        actual_name, states = snapshot.split('|')
        assert actual_name == name and len(states.split(';')) == len(actions)
        records.append('    ' + name + '|' + ';'.join(actions) + '|' + states)
        count += len(actions)
    (work / 'provenance.json').write_text(json.dumps({
        'source_sha256': hashes, 'features': artifact['features'], 'command': command,
        'rustc': run(['rustc', '--version']).strip(),
        'binary_sha256': hashlib.sha256((work / 'reference').read_bytes()).hexdigest(),
        'transcripts': len(rows), 'actions': count}, indent=2) + '\n')
    prepare_reference()
    print(f'{len(rows)} controller/RTT transcripts, {count} actions')
    return [Fixture('Tests/NetstackTests/Fixtures/TCPCongestionTranscripts.swift', format_swift('\n'.join([
        '// Generated by scripts/references/fixtures.py write tcp-congestion; do not hand-edit.',
        '// Source: unchanged smoltcp 0.14.0 CUBIC and RTT at the reviewed tailscale-rs lockfile.',
        'enum TCPCongestionTranscripts {', '  static let records = """', *records, '    """', '}', ''])))]

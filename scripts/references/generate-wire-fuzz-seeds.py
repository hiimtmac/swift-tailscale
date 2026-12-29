#!/usr/bin/env python3
"""Export bounded, reproducible libFuzzer seeds from the committed Rust fixtures.

Sources: etherparse 0.19.0 and
tailscale-rs v0.6.1, via the reference generators.
Original bytes remain in the Tests/*/Fixtures loaders and their Resources text;
this only exports selected bytes.
"""

import argparse
import hashlib
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
from swift_fixture_resource import fixture_literals, fixture_text  # noqa: E402

FIXTURES = ROOT / 'Tests/WireTests/Fixtures'


def seeds(provider_checkout=ROOT / ".build/checkouts/swift-serialization"):
    result = {b''}
    for filename in ('IPv4', 'IPv6', 'Transport', 'ICMP'):
        for name, corpus in fixture_literals(FIXTURES / f'{filename}ReferenceCases.swift'):
            if name == 'icmpv6ChecksumCases':
                continue
            rows = [line.strip().split('|') for line in corpus.splitlines()]
            # Fixed samples spread over the entire corpus, including hostile
            # lengths/versions/offsets and the deterministic random tail.
            for row in rows[::max(1, len(rows) // 64)]:
                result.add(bytes(int(b) for b in row[0].split(',') if b))
            if filename == 'ICMP':
                seen = set()
                for row in rows:
                    raw = bytes(int(b) for b in row[0].split(',') if b)
                    fields = row[1].split(',')
                    if fields[0] == '0' and fields[3] == '1' and raw[:2] not in seen:
                        seen.add(raw[:2])
                        result.add(raw)
    # All option kinds/lengths, valid SACK widths and frozen malformed
    # records. Include raw option streams and actual bounded TCP headers.
    text = fixture_text(FIXTURES / 'TCPOptionReferenceCases.swift')
    for line in text.splitlines():
        if '|' not in line or line.startswith('//'):
            continue
        options = bytes.fromhex(line.strip().split('|')[0])
        result.add(options)
        if len(options) <= 40:
            padded = options + bytes((-len(options)) % 4)
            header = bytearray(20)
            header[12] = (5 + len(padded) // 4) << 4
            result.add(bytes(header) + padded)
    # Actual reference-built packets and their transport messages, preserving
    # valid checksums and varied options/payload sizes as mutation starting points.
    text = fixture_text(FIXTURES / 'PacketBuilderReferenceCases.swift')
    rows = [line.strip().split('|') for line in text.splitlines() if '|' in line and not line.startswith('//')]
    for row in rows[::31]:
        packet = bytes.fromhex(row[-1])
        result.add(packet)
        length = (packet[0] & 15) * 4 if packet[0] >> 4 == 4 else 40
        result.add(packet[length:])
    # WireGuard layout fixtures: exact fixed sizes, transport prefixes, and arbitrary bytes.
    text = fixture_text(ROOT / 'Tests/TunnelTests/Fixtures/MessageReferenceCases.swift')
    rows = [line.strip().split('|') for line in text.splitlines() if '|' in line and not line.startswith('//')]
    for row in rows[::31]:
        result.add(bytes.fromhex(row[0]))
    # Authenticated WireGuard initiation and XChaCha cookie for the harness's
    # fixed local key. Mutations exercise both early rejection and deep success.
    text = fixture_text(ROOT / 'Tests/TunnelTests/Fixtures/CookieVectors.swift')
    for line in text.splitlines():
        fields = line.split()
        if fields and fields[0] in ('initiation', 'cookieSeed'):
            result.add(bytes.fromhex(fields[1]))
    text = fixture_text(ROOT / 'Tests/TunnelTests/Fixtures/TransportVectors.swift')
    for line in text.splitlines():
        fields = line.split()
        if fields and fields[0] == 'packet':
            result.add(bytes.fromhex(fields[3]))
    for kind, size in ((1, 148), (2, 92), (3, 64), (4, 16), (4, 32), (4, 1500)):
        for length in (size - 1, size, size + 1):
            for reserved in (0, 255):
                raw = bytearray((j * 31 + 7) % 256 for j in range(length))
                raw[:4] = bytes((kind, reserved, reserved, reserved))
                result.add(bytes(raw))
    # Disco: both pinned receive policies and valid wrapper boundaries.
    text = fixture_text(ROOT / 'Tests/DiscoTests/Fixtures/ReferenceCases.swift')
    for line in text.splitlines():
        if '|' in line and not line.startswith('//'):
            raw = bytes.fromhex(line.strip().split('|')[0])
            result.add(raw)
            result.add(b'TS\xf0\x9f\x92\xac' + bytes(range(32)) + bytes(range(24)) + bytes(16) + raw)
    for size in range(60, 81):
        result.add((b'TS\xf0\x9f\x92\xac' + bytes(80))[:size])
    # STUN: every pinned Go/Rust differential input, including legacy fallback,
    # duplicate attributes, padding boundaries and malformed known attributes.
    text = fixture_text(ROOT / 'Tests/TransportTests/Fixtures/STUNReferenceCases.swift')
    for line in text.splitlines():
        if '|' in line and not line.startswith('//'):
            result.add(bytes.fromhex(line.strip().split('|')[1]))
    # DERP framing: all named types plus extensions, complete and hostile lengths.
    for kind in (*range(1, 11), *range(16, 22), 0, 255):
        for size in (0, 1, 8, 32, 64, 1420):
            frame = bytes((kind,)) + size.to_bytes(4, 'big') + bytes((i * 31 + 7) % 256 for i in range(size))
            result.add(frame)
            result.add(frame + bytes((6, 0, 0, 0, 0)))
            result.add(frame[:max(0, len(frame) - 1)])
        for size in (65536, 65568, 1048576, 1048577, 0xffffffff):
            result.add(bytes((kind,)) + size.to_bytes(4, 'big'))
    # Ensure boundary sizes are represented even if sampling changes upstream.
    for count in (0, 1, 7, 8, 19, 20, 21, 39, 40, 59, 60, 61, 1500, 65535):
        result.add(bytes(count))
    # Unmodified fixtures from the resolved external provider. Its LICENSE.md
    # and JSON5/spec/LICENSE.md retain the upstream licensing notices.
    # The JSON oracle uses strict JSON; JSON5 inputs also exercise rejection.
    fixtures = provider_checkout / 'Tests/SerializationTests/Resources'
    if not (fixtures / 'JSON').is_dir() or not (fixtures / 'JSON5').is_dir():
        raise ValueError(f'Missing external swift-serialization fixtures: {fixtures}')
    for path in fixtures.rglob('*'):
        if path.suffix in ('.json', '.json5', '.txt') and path.is_file():
            data = path.read_bytes()
            if len(data) <= 4096:
                result.add(data)
    for data in (b'{}', b'[]', b'null', b'true', b'1', b'1.5',
                 b'{"version":2}', b'{"future":[null,true,{"x":"y"}]}'):
        result.add(data)
    # Checked integer conversion: every supported width, followed by delimiters
    # that trigger the upstream typed-conversion defect on overflow.
    for width in (8, 16, 32, 64, 128):
        for value in (-(1 << (width - 1)) - 1, -(1 << (width - 1)),
                      (1 << (width - 1)) - 1, 1 << (width - 1),
                      (1 << width) - 1, 1 << width):
            number = str(value).encode()
            result.update((number, b'[' + number + b',null]', b'{"value":' + number + b'}'))
    for data in (b'{"version":2,x":3}', b'{"unknown":{"a":1,x":3},"version":2}'):
        result.add(data)
    # DERP's typed-number and ordered-field policy must be exercised directly.
    for data in (b'{"version":9223372036854775808}', b'{"version":-9223372036854775809}',
                 b'{"version":2.0}', b'{"version":2e0}', b'{"VERSION":1,"version":2}',
                 b'{"version":2,"VERSION":null}', b'{"TokenBucketBytesPerSecond":2147483648}'):
        result.add(data)
    result.add(b'\xef\xbb\xbf{"version":2}')
    result.add('{"version":2}'.encode('utf-16-le'))
    result.add('{"version":2}'.encode('utf-32-be'))
    for document in ('{"version":2,}', '{"unknown":[1,]}', '{"unknown":{"x":1,}}'):
        result.add(document.encode())
    # Authenticated DERP corpus uses fixed public test material verified by Rust and Go.
    handshake = fixture_text(ROOT / 'Tests/DERPTests/Fixtures/HandshakeVectors.swift')
    for row in handshake.splitlines():
        fields = row.split()
        if len(fields) != 5 or len(fields[0]) != 64 or not all(c in '0123456789abcdef' for c in fields[0]):
            continue
        sender, receiver, nonce, message, ciphertext = fields
        greeting = b'DERP\xf0\x9f\x94\x91' + bytes.fromhex(sender)
        info = bytes.fromhex(nonce + ciphertext)
        result.add(b'\x01' + len(greeting).to_bytes(4, 'big') + greeting + b'\x03' + len(info).to_bytes(4, 'big') + info)
        if message != '-':
            result.add(bytes.fromhex(message))
    # Authenticated Disco wrappers from the pinned Rust/Go fixture generator.
    crypto = fixture_text(ROOT / 'Tests/DiscoTests/Fixtures/CryptoVectors.swift')
    for row in crypto.splitlines():
        fields = row.strip().split('|')
        if len(fields) != 6 or fields[1] not in ('1', '2'):
            continue
        packet = bytes.fromhex(fields[3])
        result.add(packet)
        for length in (6, 38, 62, 77, 78, len(packet) - 1):
            result.add(packet[:length])
        tampered = bytearray(packet)
        tampered[62] ^= 1
        result.add(bytes(tampered))
        if fields[2] != '-':
            result.add(bytes.fromhex(fields[2]))
    # Low-order NaCl agreements are accepted. Keep the historical forged
    # packet reachable, including all fourteen encodings and altered-tag paths.
    low_fixture = fixture_text(ROOT / 'Tests/DiscoTests/Fixtures/LowOrderReference.swift')
    low = bytes.fromhex(re.search(r'let discoLowOrderPacket = """\s*([0-9a-f]+)', low_fixture)[1])
    points = re.findall(r'"([0-9a-f]{64})"',
                        fixture_text(ROOT / 'Tests/KeysTests/Fixtures/GoLowOrderPoints.swift'))
    assert len(points) == 7
    for point in points:
        for high_bit in (False, True):
            raw = bytearray.fromhex(point)
            if high_bit:
                raw[31] |= 0x80
            packet = bytearray(low)
            packet[6:38] = raw
            result.add(bytes(packet))
            packet[62] ^= 1
            result.add(bytes(packet))
    # HTTP upgrade boundary: success with immediate DERP bytes, rejection and truncation.
    for response in (b'HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\n',
                     b'HTTP/1.1 101 Switching Protocols\r\n\r\n',
                     b'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n',
                     b'HTTP/1.1 100 Continue\r\n\r\n'):
        result.add(response)
        result.add(response + b'\x01\x00\x00\x00\x28DERP')
        for cut in range(len(response)):
            result.add(response[:cut])
    # TS2021 authenticated Rust records and malformed/truncated control headers.
    text = fixture_text(ROOT / 'Tests/NoiseTests/Fixtures/ControlNoiseRustRecords.swift')
    for encoded in re.findall(r'"([0-9a-f]+)"', text):
        wire = bytes.fromhex(encoded)
        result.add(wire)
        result.add(wire[:-1])
    for kind in (0, 1, 2, 3, 4, 255):
        for size in (0, 15, 16, 48, 4093, 4094, 65535):
            result.add(bytes((kind,)) + size.to_bytes(2, 'big'))
    # Selected control/filter fixtures, plus pinned Go hostile-field probes.
    text = fixture_text(ROOT / 'Tests/ControlTests/Fixtures/ControlFixtures.swift')
    import textwrap
    for document in re.findall(r'#+"""\n(.*?)\n\s*"""#+', text, re.S):
        result.add(textwrap.dedent(document).encode())
    text = fixture_text(ROOT / 'Tests/ControlTests/Fixtures/ControlGoFixtures.swift')
    for document in re.findall(r'#"(.*?)"#', text):
        result.add(document.encode())
    for document in ('{"CapMap":{"x":[1e10000,184467440737095516160000]}}',
                     '{"PeersChanged":[{"ID":9223372036854775808}]}',
                     '{"SrcIPs":["::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"],"DstPorts":[]}',
                     '{"Node":{"CapMap":{"x":[{"opaque":1e10000}]}}}'):
        result.add(document.encode())
    # Tailnet Lock updates and node-key signatures, valid and damaged.
    text = (ROOT / 'Tests/TailnetLockTests/Resources/GoReferenceCases/TailnetLock.txt').read_text()
    for line in text.splitlines():
        kind, *fields = line.split()
        if kind in ('aum', 'nks') and fields[0] != '-':
            result.add(bytes.fromhex(fields[0]))
    # Map stream framing: coalesced full/delta/keepalive and truncated lengths/bodies.
    maps = [b'{"Node":{"ID":1},"Peers":[{"ID":2}]}',
            b'{"PeersChangedPatch":[{"NodeID":2,"Endpoints":[]}]}',
            b'{"KeepAlive":true}', b'{"PeersRemoved":[2]}']
    framed = b''.join(len(value).to_bytes(4, 'little') + value for value in maps)
    result.add(framed)
    result.add(framed[:-1])
    for value in (b"", b"{", b"{}"):
        result.add(len(value).to_bytes(4, 'little') + value)
    result.add(bytes([255, 255, 255, 255]))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination', nargs='?', type=Path,
                        default=ROOT / '.build/wire-fuzz/Seeds/WireViews')
    parser.add_argument('--provider-checkout', type=Path,
                        default=ROOT / '.build/checkouts/swift-serialization')
    args = parser.parse_args()
    destination = args.destination
    destination.mkdir(parents=True, exist_ok=True)
    corpus = seeds(args.provider_checkout)
    for data in sorted(corpus):
        (destination / hashlib.sha256(data).hexdigest()).write_bytes(data)
    print(f'Exported {len(corpus)} deterministic seeds ({sum(map(len, corpus))} bytes) to {destination}')


if __name__ == '__main__':
    main()

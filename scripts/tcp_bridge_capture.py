"""Analyze synthetic tsnet capture metadata; never infer wire segmentation from GSO.

The USER0 prefix follows the pinned Tailscale feature/capture implementation.
Path 3 is tsnet's synthesized outbound IP packet, possibly before segmentation;
path 1 is a decrypted packet from the peer. This is diagnostic evidence only.
"""
import struct
from collections import Counter
from statistics import median


def tcp_packets(stream):
    header = stream.read(24)
    if len(header) != 24 or struct.unpack_from('<I', header)[0] != 0xA1B2C3D4:
        raise ValueError('expected little-endian pcap')
    if struct.unpack_from('<I', header, 20)[0] != 147:
        raise ValueError('expected Tailscale USER0 link type')
    while record := stream.read(16):
        if len(record) != 16:
            raise ValueError('truncated record header')
        seconds, microseconds, length, original = struct.unpack('<IIII', record)
        if length > 1_048_576 or microseconds >= 1_000_000:
            raise ValueError('invalid capture record bounds')
        data = stream.read(length)
        if len(data) != length or length != original or length < 4:
            raise ValueError('truncated packet')
        path = struct.unpack_from('<H', data)[0]
        offset = 2
        for _ in range(2):
            if offset >= length or data[offset] not in (0, 4, 16):
                raise ValueError('invalid capture address')
            offset += 1 + data[offset]
        if offset >= length:
            raise ValueError('missing IP packet')
        if path not in (0, 1, 2, 3):
            continue
        data = data[offset:]
        version = data[0] >> 4
        if version == 4 and len(data) >= 20:
            offset, protocol = (data[0] & 15) * 4, data[9]
            if offset < 20 or struct.unpack_from('!H', data, 6)[0] & 0x3FFF:
                continue  # Fragmented IP is outside this TCP diagnostic.
        elif version == 6 and len(data) >= 40:
            offset, protocol = 40, data[6]
        else:
            continue
        if protocol != 6:
            continue  # IPv6 extension chains are outside the fixture's scope.
        if len(data) < offset + 20:
            raise ValueError('truncated TCP header')
        source, destination, sequence, ack = struct.unpack_from('!HHII', data, offset)
        tcp_length = (data[offset + 12] >> 4) * 4
        if tcp_length < 20 or len(data) < offset + tcp_length:
            raise ValueError('invalid TCP offset')
        yield dict(us=seconds * 1_000_000 + microseconds, path=path, source=source,
                   destination=destination, sequence=sequence, ack=ack,
                   length=len(data) - offset - tcp_length,
                   window=struct.unpack_from('!H', data, offset + 14)[0])


def summarize(capture, result):
    with capture.open('rb') as stream:
        packets = [p for p in tcp_packets(stream)
                   if p['source'] in (8091, 8092, 8093) or p['destination'] in (8091, 8092, 8093)]
    summaries = []
    for window in result['echo_windows']:
        port = int(window['local_address'].rsplit(':', 1)[1])
        start, end = window['start_ns'] // 1000, window['end_ns'] // 1000
        rows = [p for p in packets if start <= p['us'] <= end
                and port in (p['source'], p['destination'])]
        stalls, previous = [], 0
        for index, elapsed in enumerate(window['iteration_ns']):
            begin, finish = start + previous // 1000, start + elapsed // 1000
            previous = elapsed
            if finish - begin < 100_000:
                continue
            selected = [p for p in rows if begin <= p['us'] <= finish]
            if len(selected) < 2:
                raise ValueError('stall lacks packet evidence')
            gap, gap_index = max((b['us'] - a['us'], i)
                                 for i, (a, b) in enumerate(zip(selected, selected[1:])))
            following = selected[gap_index + 1]
            repeated = (following['path'] in (0, 3) and following['length'] > 0 and any(
                p['path'] == following['path'] and p['length'] > 0
                and (following['sequence'] - p['sequence']) % (2**32) < p['length']
                for p in selected[:gap_index + 1]))
            stalls.append(dict(iteration=index, elapsed_ms=(finish - begin) / 1000,
                               packet_silence_ms=gap / 1000, outbound_retransmission=repeated,
                               before=selected[gap_index], after=following))
        summaries.append(dict(mode=window['mode'], sample=window['sample'],
                              elapsed_ms=(end - start) / 1000, packets=len(rows), stalls=stalls))
    return {'capture_boundary': 'Go decrypted input and pre-segmentation synthesized output',
            'windows': summaries,
            'http_windows': summarize_http(packets, result.get('http_windows', []))}


def summarize_http(packets, windows):
    """Describe actual decrypted response segmentation, excluding synthesized GSO."""
    summaries = []
    for window in windows:
        start, end = window['start_ns'] // 1000, window['end_ns'] // 1000
        payloads = [p for p in packets if start <= p['us'] <= end
                    and p['path'] == 1 and p['source'] == 8091 and p['length'] > 0]
        if not payloads:
            raise ValueError('HTTP window lacks decrypted response payloads')
        gaps = [b['us'] - a['us'] for a, b in zip(payloads, payloads[1:])]
        captured = sum(p['length'] for p in payloads)
        summaries.append(dict(sample=window['sample'], slow=window['slow'],
                              elapsed_ms=(end - start) / 1000,
                              response_packets=len(payloads),
                              captured_payload_bytes=captured,
                              # HTTP headers and retransmissions can add bytes;
                              # zero shortfall alone does not prove completeness.
                              observed_payload_shortfall_bytes=max(0, window['bytes'] - captured),
                              payload_size_counts=dict(sorted(Counter(p['length'] for p in payloads).items())),
                              first_payload_delay_ms=(payloads[0]['us'] - start) / 1000,
                              payload_span_ms=(payloads[-1]['us'] - payloads[0]['us']) / 1000,
                              median_payload_gap_ms=median(gaps) / 1000 if gaps else 0,
                              max_payload_gap_ms=max(gaps, default=0) / 1000))
    return summaries

#!/usr/bin/env python3
"""Summarize retained application results and TCP traces without rerunning them."""
import argparse
from collections import Counter, defaultdict, deque
import json
from pathlib import Path
import statistics


def summarize(directory):
    report = json.loads((directory / 'application-results.json').read_text())
    result = {'label': report['label'], 'complete': report['complete'], 'link': report['link'],
              'binary_sha256': report['binary_sha256'], 'applications': []}
    trace = directory / 'tcp-packets.jsonl'
    observed = defaultdict(list)
    pending = defaultdict(deque)
    residence = []
    if trace.exists():
        for line in trace.open():
            packet = json.loads(line)
            key = tuple(packet[field] for field in ['direction', 'version', 'source', 'destination',
                                                    'sequence', 'ack', 'flags', 'window', 'length'])
            if packet['event'] == 'observed':
                pending[key].append(packet['us'])
                observed[packet['workload']].append(packet)
            elif packet['event'] == 'delivered':
                residence.append(packet['us'] - pending[key].popleft())
            elif packet['event'].endswith('_drop'):
                pending[key].popleft()
    if residence:
        result['link_residence_us'] = {'minimum': min(residence), 'median': statistics.median(residence),
                                       'maximum': max(residence)}
        # Recorded delivery cannot precede the configured one-way delay.
        assert min(residence) >= report['link']['delay_ms'] * 1000 - 2
    for application in report['results']:
        name = application['application']
        row = dict(application)
        if name.startswith('curl'):
            metadata = json.loads((directory / (name + '.stdout')).read_text())
            row['curl_seconds'] = {k: metadata[k] for k in ['time_connect', 'time_starttransfer', 'time_total']}
        else:
            metadata = json.loads((directory / (name + '.stdout')).read_text())
            row['receiver_seconds'] = metadata['end']['sum_received']['seconds']
        packets = [p for p in observed[name] if p['version'] == (4 if 'ipv4' in name else 6)
                   and (p['source'] == (8080 if name.startswith('curl') else 5201)
                        or p['destination'] == (8080 if name.startswith('curl') else 5201))]
        row['trace'] = {}
        for direction in ('in', 'out'):
            data = [p for p in packets if p['direction'] == direction and p['length']]
            if data:
                keys = Counter((p['source'], p['destination'], p['sequence'], p['length']) for p in data)
                gaps = [b['us'] - a['us'] for a, b in zip(data, data[1:])]
                row['trace'][direction] = {'data_packets': len(data), 'data_span_us': data[-1]['us'] - data[0]['us'],
                    'repeated_data_ranges': sum(n - 1 for n in keys.values()),
                    'mean_gap_us': statistics.mean(gaps) if gaps else 0,
                    'maximum_gap_us': max(gaps, default=0)}
        result['applications'].append(row)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directories', type=Path, nargs='+')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.write_text(json.dumps({str(p): summarize(p) for p in args.directories}, indent=2) + '\n')


if __name__ == '__main__':
    main()

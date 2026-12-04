#!/usr/bin/env python3
"""Application workloads for the isolated netstack device harness."""
import hashlib
import http.server
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

from tcp_packet_link import PacketLink

PAYLOAD = bytes(range(256)) * 1024


class HTTPPeer(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.reply(PAYLOAD)

    def do_POST(self):
        size = int(self.headers['Content-Length'])
        if size != len(PAYLOAD):
            self.send_error(400)
            return
        self.reply(self.rfile.read(size))

    def reply(self, data):
        self.send_response(200)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def exchange(args, process, selector, tun, bridge):
    """Use actual curl and iperf3; both cross userspace TCP before reaching Linux."""
    environment = dict(os.environ)
    local_lib = args.iperf.parent.parent / 'lib/aarch64-linux-gnu'
    environment['LD_LIBRARY_PATH'] = str(local_lib) + ':' + environment.get('LD_LIBRARY_PATH', '')
    servers, logs = [], []
    counters = {'ingress': 0, 'egress': 0, 'maximum_packet': 0}
    link = PacketLink(args, tun, bridge)
    ready = False
    results = []
    commands = []

    def pump():
        nonlocal ready
        if process.poll() is not None:
            raise RuntimeError(f'Netstack stopped: {process.returncode}')
        link.flush()
        for key, _ in selector.select(link.timeout()):
            if key.data == 'tun':
                packet = os.read(tun, 65535)
                if packet[0] >> 4 not in (4, 6) or packet[9 if packet[0] >> 4 == 4 else 6] != 6:
                    continue
                link.submit('in', packet)
                counters['ingress'] += 1
            else:
                packet, remote = bridge.recvfrom(65535)
                assert remote == ('127.0.0.1', 42614)
                if packet == b'ready':
                    ready = True
                    continue
                assert 0 < len(packet) <= 1280
                counters['egress'] += 1
                link.submit('out', packet)
            counters['maximum_packet'] = max(counters['maximum_packet'], len(packet))

    def run(name, argv):
        commands.append({'name': name, 'argv': argv})
        link.workload = name
        start = time.monotonic()
        limit = 60 if args.transfer_bytes > 1048576 or args.delay_ms or args.rate_mbps or args.drop_every else 25
        with (args.output / (name + '.stdout')).open('wb') as out, (args.output / (name + '.stderr')).open('wb') as err:
            command = subprocess.Popen(argv, env=environment, stdout=out, stderr=err)
            try:
                while command.poll() is None:
                    pump()
                    if time.monotonic() - start > limit:
                        raise TimeoutError(name)
                if command.returncode:
                    raise RuntimeError(f'{name}: exit {command.returncode}; see retained stderr')
            finally:
                if command.poll() is None:
                    command.kill()
                    command.wait()
        return time.monotonic() - start

    try:
        for name, argv in [
            ('http', [sys.executable, str(Path(__file__).resolve()), '--http']),
            ('iperf-server', [str(args.iperf), '-s', '-B', '127.0.0.1', '-p', '5201']),
        ]:
            log = (args.output / (name + '.log')).open('w')
            logs.append(log)
            servers.append(subprocess.Popen(argv, env=environment, stdout=log, stderr=subprocess.STDOUT))
        deadline = time.monotonic() + 10
        while not ready:
            pump()
            if time.monotonic() > deadline:
                raise TimeoutError('netstack readiness')
        # Check real server readiness outside the measured workload.
        for port in (8080, 5201):
            while True:
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=.1):
                        break
                except OSError:
                    pump()
                    if time.monotonic() > deadline:
                        raise TimeoutError('application server readiness')
        upload = args.output / 'upload.bin'
        upload.write_bytes(PAYLOAD)
        for version, destination in [(4, '192.168.32.33'), (6, 'fd00::33')]:
            url = f'http://{destination if version == 4 else "[" + destination + "]"}:8080/payload'
            for method in ('get', 'post'):
                name = f'curl-ipv{version}-{method}'
                body = args.output / (name + '.body')
                argv = ['curl', '--silent', '--show-error', '--fail', '--noproxy', '*', '--max-time', '20',
                        '--output', str(body), '--write-out', '%{json}', url]
                if method == 'post':
                    argv += ['--data-binary', '@' + str(upload), '-H', 'Expect:']
                elapsed = run(name, argv)
                assert body.read_bytes() == PAYLOAD
                metadata = json.loads((args.output / (name + '.stdout')).read_text())
                assert metadata['http_code'] == 200 and metadata['size_download'] == len(PAYLOAD)
                results.append({'application': name, 'bytes': len(PAYLOAD), 'elapsed_seconds': elapsed,
                                'sha256': hashlib.sha256(PAYLOAD).hexdigest()})
                print(f'PASS {name}: {len(PAYLOAD)} verified bytes', flush=True)
            for reverse in (False, True):
                name = f'iperf-ipv{version}-' + ('reverse' if reverse else 'forward')
                elapsed = run(name, [str(args.iperf), '-c', destination, '-p', '5201',
                                     '-n', str(args.transfer_bytes),
                                     '-l', '16384', '-P', '2', '-J',
                                     # Bound the host queues in small acceptance cases so
                                     # one writer cannot enqueue the entire byte budget
                                     # before its sibling starts. Larger measurements
                                     # retain the original host socket configuration.
                                     *(['-w', '16K'] if args.transfer_bytes == 1048576 else []),
                                     *(['-R'] if reverse else [])])
                report = json.loads((args.output / (name + '.stdout')).read_text())
                assert 'error' not in report, report.get('error')
                sent, received = report['end']['sum_sent'], report['end']['sum_received']
                if args.transfer_bytes == 1048576:
                    # Preserve the original 1 MiB acceptance contract: exact delivery.
                    assert sent['bytes'] == received['bytes'] and received['bytes'] >= args.transfer_bytes
                else:
                    # iperf 3.16 stops at the requested aggregate byte count,
                    # including in reverse mode (iperf_client_api.c). The two
                    # 16 KiB writers can overshoot it. TEST_END travels on a
                    # separate control connection and may close the receiver
                    # before queued data drains.
                    # Preserve this minimum-delivery assertion: a successful
                    # iperf exit alone does not prove complete transfer.
                    assert args.transfer_bytes <= received['bytes'] <= sent['bytes'] <= args.transfer_bytes + 2 * 16384
                assert len(report['end']['streams']) == 2
                assert all(s['receiver']['bytes'] > 0 for s in report['end']['streams'])
                results.append({'application': name, 'bytes': received['bytes'], 'elapsed_seconds': elapsed,
                                'receiver_bits_per_second': received['bits_per_second'],
                                'sent_bytes': sent['bytes'], 'exact_accounting': sent['bytes'] == received['bytes']})
                print(f'PASS {name}: {received["bytes"]} bytes, {received["bits_per_second"] / 1e6:.3f} Mbit/s', flush=True)
    finally:
        link.close()
        for server in servers:
            server.terminate()
            try:
                server.wait(timeout=3)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
        for log in logs:
            log.close()
        (args.output / 'application-results.json').write_text(json.dumps({
            'label': args.label, 'complete': len(results) == 8, 'commands': commands,
            'kernel': os.uname().release,
            'source_sha256': {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in
                [Path(__file__), Path(__file__).resolve().parents[1] / 'scripts/interop/interop-netstack-device.py', Path(__file__).with_name('tcp_packet_link.py')]},
            'curl_version': subprocess.check_output(['curl', '--version'], text=True).splitlines()[0],
            'iperf_version': subprocess.check_output([str(args.iperf), '--version'], env=environment, text=True).splitlines()[0],
            'binary_sha256': hashlib.sha256(args.binary.read_bytes()).hexdigest(),
            'iperf_sha256': hashlib.sha256(args.iperf.read_bytes()).hexdigest(),
            'packets': counters, 'results': results,
            'link': {'delay_ms': args.delay_ms, 'rate_mbps': args.rate_mbps,
                     'queue_packets': args.queue_packets, 'drop_every': args.drop_every,
                     'transfer_bytes': args.transfer_bytes, 'counts': link.counts},
        }, indent=2) + '\n')


if __name__ == '__main__':
    if sys.argv[1:] != ['--http']:
        raise SystemExit('Use interop-netstack-device.py --applications')
    http.server.HTTPServer(('127.0.0.1', 8080), HTTPPeer).serve_forever()

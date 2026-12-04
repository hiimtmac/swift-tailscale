#!/usr/bin/env python3
"""Exercise the userspace interface through a real, isolated Linux TUN test device.

The harness owns the descriptor and bridges complete IP packets over loopback
UDP to the existing safe Swift NIO adapter. No host networking is changed. The
default mode checks kernel-validated ICMP port-unreachable errors from the
userspace interface. --tcp checks a byte stream, partial writes and half-close.
"""
import argparse
import errno
import fcntl
import os
from pathlib import Path
import selectors
import socket
import struct
import subprocess
import sys
import time


# Direct execution also needs the shared modules in scripts/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tcp_applications import exchange as application_exchange

ROOT = Path(__file__).resolve().parents[2]


def inside(args):
    if os.geteuid() != 0 or os.readlink('/proc/self/ns/net') == args.host_namespace:
        raise RuntimeError('TUN validation requires its own root network namespace')

    def ip(*argv):
        subprocess.run(['ip', *argv], check=True)

    ip('link', 'set', 'lo', 'up')
    # Interface names hold at most 15 bytes (IFNAMSIZ 16 with its terminator);
    # longer names are truncated by the kernel, so the device would not be found.
    name = 'swifttail-test'
    tun = os.open('/dev/net/tun', os.O_RDWR | os.O_NONBLOCK)
    fcntl.ioctl(tun, 0x400454ca, struct.pack('16sH22x', name.encode(), 0x1001))
    ip('link', 'set', name, 'mtu', '1280', 'up')
    ip('addr', 'add', '192.168.32.32/24', 'dev', name)
    ip('-6', 'addr', 'add', 'fd00::32/64', 'dev', name, 'nodad')
    bridge = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    bridge.bind(('127.0.0.1', 42615))
    bridge.setblocking(False)
    selector = selectors.DefaultSelector()
    selector.register(tun, selectors.EVENT_READ, 'tun')
    selector.register(bridge, selectors.EVENT_READ, 'bridge')
    environment = dict(os.environ)
    args.output.mkdir(parents=True, exist_ok=True)
    with (args.output / 'swift.log').open('w') as log:
        process = subprocess.Popen([str(args.binary), *(['--tcp'] if args.tcp else []), *(['--applications'] if args.applications else [])], stdout=log, stderr=subprocess.STDOUT, env=environment)
        try:
            if args.applications:
                application_exchange(args, process, selector, tun, bridge)
            if args.tcp:
                tcp_exchange(args, process, selector, tun, bridge)
            for family, destination in ([] if args.tcp or args.applications else [(socket.AF_INET, '192.168.32.33'), (socket.AF_INET6, 'fd00::33')]):
                version = 4 if family == socket.AF_INET else 6
                with socket.socket(family, socket.SOCK_DGRAM) as client:
                    client.connect((destination, 1000))
                    client.setblocking(False)
                    client.send(b'hi')  # Original udp_tun example's host payload.
                    deadline = time.monotonic() + 10
                    request = None
                    response = None
                    while time.monotonic() < deadline:
                        if process.poll() is not None:
                            raise RuntimeError(f'Swift bridge stopped: {process.returncode}')
                        for key, _ in selector.select(0.1):
                            if key.data == 'tun':
                                packet = os.read(tun, 1280)
                                if packet[0] >> 4 != version or packet[9 if version == 4 else 6] != 17:
                                    continue
                                request = packet
                                bridge.sendto(request, ('127.0.0.1', 42614))
                            else:
                                packet, remote = bridge.recvfrom(65535)
                                assert remote == ('127.0.0.1', 42614)
                                assert len(packet) <= 1280
                                if packet[0] >> 4 != version:
                                    continue
                                response = packet
                                os.write(tun, packet)
                        try:
                            client.recv(1280)
                        except BlockingIOError:
                            # Retry startup delivery on this private link; UDP has
                            # no acceptance acknowledgement while Swift is binding.
                            if request is not None:
                                bridge.sendto(request, ('127.0.0.1', 42614))
                        except OSError as error:
                            if error.errno != errno.ECONNREFUSED:
                                raise
                            assert response is not None
                            assert response[0] >> 4 == version
                            offset = 20 if version == 4 else 40
                            assert response[offset:offset + 2] == (b'\x03\x03' if version == 4 else b'\x01\x04')
                            (args.output / f'ipv{version}-request.hex').write_text(request.hex() + '\n')
                            (args.output / f'ipv{version}-response.hex').write_text(response.hex() + '\n')
                            print(f'PASS IPv{version}: TUN ingress/egress, MTU and kernel-validated port-unreachable', flush=True)
                            break
                    else:
                        raise TimeoutError(f'No validated response for {destination}')
            bridge.sendto(b'', ('127.0.0.1', 42614))
            process.wait(timeout=10)
            if process.returncode:
                raise RuntimeError(f'Swift shutdown failed: {process.returncode}')
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            selector.close()
            bridge.close()
            os.close(tun)


def tcp_exchange(args, process, selector, tun, bridge):
    for family, destination in [(socket.AF_INET, '192.168.32.33'), (socket.AF_INET6, 'fd00::33')]:
        version = 4 if family == socket.AF_INET else 6
        with socket.socket(family, socket.SOCK_STREAM) as client:
            client.setblocking(False)
            assert client.connect_ex((destination, 1000)) in (0, errno.EINPROGRESS)
            payload = bytes(range(256)) * 32
            sent = 0
            ready = False
            shutdown = False
            received = bytearray()
            captured = []
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError(f'Swift bridge stopped: {process.returncode}')
                for key, _ in selector.select(0.001):
                    if key.data == 'tun':
                        packet = os.read(tun, 65535)
                        if packet[0] >> 4 == version and packet[9 if version == 4 else 6] == 6:
                            captured.append('in ' + packet.hex())
                            bridge.sendto(packet, ('127.0.0.1', 42614))
                    else:
                        packet, remote = bridge.recvfrom(65535)
                        assert remote == ('127.0.0.1', 42614) and len(packet) <= 1280
                        captured.append('out ' + packet.hex())
                        os.write(tun, packet)
                try:
                    data = client.recv(65535)
                    if not data:
                        assert ready and received == payload + b'done\n', (len(received), received[-20:])
                        (args.output / f'ipv{version}-tcp-packets.txt').write_text('\n'.join(captured) + '\n')
                        print(f'PASS IPv{version}: TCP handshake, 8192-byte echo through 256-byte rings, half-close and EOF', flush=True)
                        break
                    received.extend(data)
                    if not ready and len(received) >= 6:
                        assert received[:6] == b'ready\n'
                        del received[:6]
                        ready = True
                except BlockingIOError:
                    pass
                if ready and sent < len(payload):
                    try:
                        sent += client.send(payload[sent:])
                    except BlockingIOError:
                        pass
                if sent == len(payload) and not shutdown:
                    client.shutdown(socket.SHUT_WR)
                    shutdown = True
            else:
                (args.output / f'ipv{version}-tcp-packets.txt').write_text('\n'.join(captured) + '\n')
                raise TimeoutError(f'TCP exchange timed out: IPv{version}, sent {sent}, received {len(received)}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--output', type=Path, default=ROOT / '.build/netstack-11-4/tun')
    parser.add_argument('--tcp', action='store_true', help='Validate a TCP byte stream and half-close with the Linux peer')
    parser.add_argument('--applications', action='store_true', help='Run actual curl/iperf through userspace TCP')
    parser.add_argument('--iperf', type=Path, default=ROOT / '.build/netstack-11-8/tools/root/usr/bin/iperf3')
    parser.add_argument('--label', default='swift')
    parser.add_argument('--transfer-bytes', type=int, default=1048576, help='iperf byte target; larger transfers measure sustained delivered throughput')
    parser.add_argument('--delay-ms', type=float, default=0, help='One-way application link delay')
    parser.add_argument('--rate-mbps', type=float, default=0, help='Per-direction application link rate; zero is unlimited')
    parser.add_argument('--queue-packets', type=int, default=256, help='Per-direction delayed packet queue capacity')
    parser.add_argument('--drop-every', type=int, default=0, help='Drop every Nth application data packet in each direction')
    parser.add_argument('--trace', action='store_true', help='Retain timestamped TCP metadata')
    parser.add_argument('--inside', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--host-namespace', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not 1048576 <= args.transfer_bytes <= 268435456 or not 0 <= args.delay_ms <= 1000 or not 0 <= args.rate_mbps <= 1000 or not 1 <= args.queue_packets <= 4096 or args.drop_every < 0:
        parser.error('invalid bounded link configuration')
    if not args.applications and (args.transfer_bytes != 1048576 or args.delay_ms or args.rate_mbps or args.drop_every or args.trace):
        parser.error('link options require --applications')
    args.binary = args.binary.resolve(strict=True)
    args.output = args.output.resolve()
    if args.applications:
        args.iperf = args.iperf.resolve(strict=True)
    if args.applications and args.tcp:
        parser.error('--tcp and --applications are separate workloads')
    if args.inside:
        inside(args)
    else:
        subprocess.run(['sudo', '-n', 'unshare', '--net', sys.executable, str(Path(__file__).resolve()),
                        '--inside', '--host-namespace', os.readlink('/proc/self/ns/net'),
                        '--binary', str(args.binary), '--output', str(args.output), *(['--tcp'] if args.tcp else []),
                        *(['--applications', '--iperf', str(args.iperf), '--label', args.label,
                           '--transfer-bytes', str(args.transfer_bytes), '--delay-ms', str(args.delay_ms),
                           '--rate-mbps', str(args.rate_mbps), '--queue-packets', str(args.queue_packets),
                           '--drop-every', str(args.drop_every), *(['--trace'] if args.trace else [])] if args.applications else [])], check=True)


if __name__ == '__main__':
    main()

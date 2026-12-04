"""A counting HTTP CONNECT (and absolute-form GET) or SOCKS5 proxy for interop runs.

Shared by the tailcat-proxy and core-api interop scenarios. Each
proxy records one event per request, requires the given credentials and resolves
`names` itself, so a client can be made to reach a host only through it.
"""
import base64
import select
import socket
import socketserver
import struct
import threading


def relay(a, b):
    sockets = [a, b]
    try:
        while True:
            readable, _, _ = select.select(sockets, [], [], 60)
            if not readable:
                return
            for source in readable:
                data = source.recv(65536)
                if not data:
                    return
                (b if source is a else a).sendall(data)
    except OSError:
        return
    finally:
        a.close()
        b.close()


class Proxy(socketserver.ThreadingTCPServer):
    """A counting HTTP CONNECT (and absolute-form GET) or SOCKS5 proxy."""
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, kind, user, password, names=None):
        self.kind = kind
        self.user, self.password = user, password
        self.names = names or {}
        self.events = []
        self.lock = threading.Lock()
        super().__init__(('127.0.0.1', 0), ProxyHandler)

    def record(self, event):
        with self.lock:
            self.events.append(event)


class ProxyHandler(socketserver.BaseRequestHandler):
    def handle(self):
        if self.server.kind == 'connect':
            self.http()
        else:
            self.socks()

    def read_head(self):
        data = b''
        while b'\r\n\r\n' not in data:
            chunk = self.request.recv(4096)
            if not chunk:
                return None, b''
            data += chunk
        head, rest = data.split(b'\r\n\r\n', 1)
        return head.decode('latin-1').split('\r\n'), rest

    def http(self):
        lines, rest = self.read_head()
        if not lines:
            return
        method, target, _ = lines[0].split(' ', 2)
        headers = {line.split(':', 1)[0].lower(): line.split(':', 1)[1].strip() for line in lines[1:] if ':' in line}
        expected = 'Basic ' + base64.b64encode(f'{self.server.user}:{self.server.password}'.encode()).decode()
        if headers.get('proxy-authorization') != expected:
            self.server.record(f'{method} {target} unauthorized')
            self.request.sendall(b'HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n')
            return
        self.server.record(f'{method} {target}')
        if method == 'CONNECT':
            host, port = target.rsplit(':', 1)
            upstream = socket.create_connection((self.server.names.get(host, host), int(port)))
            self.request.sendall(b'HTTP/1.1 200 Connection established\r\n\r\n')
            relay(self.request, upstream)
        elif method == 'GET' and target.startswith('http://'):
            authority, _, path = target[7:].partition('/')
            host, _, port = authority.partition(':')
            upstream = socket.create_connection((self.server.names.get(host, host), int(port or 80)))
            kept = [line for line in lines[1:] if not line.lower().startswith('proxy-')]
            upstream.sendall(f'GET /{path} HTTP/1.1\r\n'.encode() + '\r\n'.join(kept).encode() + b'\r\n\r\n' + rest)
            relay(self.request, upstream)

    def socks(self):
        sock = self.request

        def exact(count):
            data = b''
            while len(data) < count:
                chunk = sock.recv(count - len(data))
                if not chunk:
                    raise EOFError
                data += chunk
            return data

        try:
            version, count = exact(2)
            methods = exact(count)
            if 2 not in methods:
                self.server.record('SOCKS without credentials')
                sock.sendall(b'\x05\xff')
                return
            sock.sendall(b'\x05\x02')
            _, length = exact(2)
            user = exact(length).decode()
            password = exact(exact(1)[0]).decode()
            if (user, password) != (self.server.user, self.server.password):
                self.server.record('SOCKS bad credentials')
                sock.sendall(b'\x01\x01')
                return
            sock.sendall(b'\x01\x00')
            _, command, _, kind = exact(4)
            if kind == 1:
                host = socket.inet_ntoa(exact(4))
            elif kind == 4:
                host = socket.inet_ntop(socket.AF_INET6, exact(16))
            else:
                host = exact(exact(1)[0]).decode()
            port = struct.unpack('>H', exact(2))[0]
            self.server.record(f'SOCKS {command} {host}:{port}')
            upstream = socket.create_connection((self.server.names.get(host, host), port))
            sock.sendall(b'\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00')
            relay(sock, upstream)
        except (EOFError, OSError, ValueError):
            return

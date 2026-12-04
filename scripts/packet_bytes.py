"""Minimal IPv4/IPv6 packet construction for reference fixture generators."""
import ipaddress
import struct


def checksum(data):
    """The Internet checksum (RFC 1071) of `data`, padded to an even length."""
    data += bytes(len(data) % 2)
    value = sum(struct.unpack('!' + 'H' * (len(data) // 2), data))
    while value >> 16:
        value = (value & 65535) + (value >> 16)
    return value ^ 65535


def ipv4(src, dst, proto, data=b'', ident=0, flags=0x4000):
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(data), ident, flags,
                         64, proto, 0, ipaddress.ip_address(src).packed,
                         ipaddress.ip_address(dst).packed)
    return header[:10] + struct.pack('!H', checksum(header)) + header[12:] + data


def ipv6(src, dst, proto, data=b''):
    return (struct.pack('!IHBB', 6 << 28, len(data), proto, 64)
            + ipaddress.ip_address(src).packed + ipaddress.ip_address(dst).packed + data)

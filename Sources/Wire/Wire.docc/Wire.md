# ``Wire``

Borrowed IPv4, IPv6, TCP, UDP and ICMP header views, explicit checksums, TCP option decoding and allocation-free packet builders.

## Topics

### Design and validation

- <doc:PacketViewsAndBuilders>

### Header views

- ``IPv4HeaderView``
- ``IPv6HeaderView``
- ``TCPHeaderView``
- ``UDPHeaderView``
- ``ICMPv4View``
- ``ICMPv6View``

### TCP options

- ``TCPOptionsIterator``
- ``TCPOption``

### Checksums

- ``Sum16BitWords``
- ``ChecksumLayer``

### Building packets

- ``PacketBuilder``
- ``PacketIPHeader``
- ``PacketTransportHeader``

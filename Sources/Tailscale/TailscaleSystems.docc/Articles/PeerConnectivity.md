# Direct paths, NAT traversal and DERP

Learn how peers discover reachable addresses and move encrypted packets between direct UDP and relay paths.

## Overview

Knowing a peer's public key does not tell a node which network address can reach it. Home routers and firewalls may translate or block traffic, and a device's local address is often not reachable from the public Internet. Peer connectivity is the process of discovering candidate paths, testing them and choosing a usable transport.

Path selection comes after route selection. BART answers which peer owns a destination. Discovery asks where that peer can be reached. Both are needed for an application packet to arrive.

### STUN discovers an observed UDP mapping

STUN lets a node ask an external server which source address and port the server observed for a UDP request. This can reveal a router's public mapping. It is a clue for connection setup, not a guarantee that an arbitrary peer can send to that mapping. NAT filtering, port-dependent behavior, firewalls and network changes can still prevent a direct path.

### A port mapping asks the router instead

Many home routers accept a request to forward one public UDP port to a device. The node asks with NAT-PMP, PCP or UPnP, advertises the public address it is given, renews the lease and deletes it on shutdown. This opens direct paths through routers that choose a new port for every destination, where a STUN address does not help. It is on by default on Linux and macOS and off on iOS, tvOS, watchOS and visionOS; `NodeConfiguration.mapsPorts` changes that (<doc:RunningANode#Let-the-router-forward-a-port>). Setting `TS_DISABLE_PORTMAPPER=1`, as for Go Tailscale, always turns it off. <doc:/documentation/TransportNative/PortMapping> describes the protocols and limits.

### Authenticated probes test a candidate

Peers exchange discovery messages containing transaction identifiers and cryptographic identity. A matching authenticated reply proves that the responding peer received the probe and reports its observed source endpoint. The sender can measure round-trip time and retain the candidate that actually answered. Merely seeing an address in a control map or STUN response does not prove it is reachable from the other peer.

Successful probes are grouped into generations. At a generation boundary, discovery can publish the best successful direct path while new probes run. If a completed generation has no successful reply, this implementation withdraws the stale direct path so the existing DERP fallback can take over. The generation boundary avoids changing the selected endpoint in response to every individual packet.

### DERP relays the ciphertext

DERP is the encrypted-packet relay path. Each node connects to a relay region and sends a peer packet addressed to the other node's key. The relay forwards that packet over its connection to the destination node. WireGuard encryption remains end to end; the relay is not given the peer session key.

DERP is a reliable fallback when direct UDP is unavailable, but it adds a relay hop and may have different latency and throughput. Discovery can keep using DERP while probing for a direct path. Moving between those transports does not change the peer's overlay IP address or the key that protects its packets.

### How the pieces are implemented

`Sources/Disco/` encodes authenticated discovery messages. `Sources/Transport/` defines transport and peer identifiers, and `Sources/TransportNative/` owns STUN, relay latency probes and host network monitoring. `Sources/DataplaneNative/` coordinates peer activity, direct path selection and multi-region DERP connections. `Sources/DERP/` implements the relay protocol framing and `Sources/DERPNative/` its native client transport. `Sources/Tunnel/` continues to own WireGuard peer encryption independently of the underlay path.

Actor-owned state manages connection lifecycle and protocol transitions. The packet path can use short synchronous state access where profiling justifies it, but connection setup, cancellation and discovery generations stay under structured task ownership. Clocks are injected into probing, timeout and retry logic so tests can advance time deterministically.

The main diagnostic is to identify which question failed: was a peer selected for the destination, did its authenticated probe succeed, is the chosen transport still current, and did the encrypted packet reach the receiving relay or UDP socket? A working DERP connection proves only the relay segment; it does not by itself prove that the destination peer decrypted or delivered the packet.

Previous: <doc:TunnelSecurity>. Next, read <doc:MagicDNS> to see how a local name becomes the address that routing and peer discovery use. Then continue to <doc:BART> for destination-to-peer selection.

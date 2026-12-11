# Rendezvous and the tunnel

How a client becomes the server's WireGuard peer without a control plane, and how the Swift runtime composes the native data plane.

## Overview

Both endpoints connect to the address's DERP region, keeping it as their home relay. The client sends a *meow ping* to the server's node key through DERP: the 4-byte magic `meow`, type `0x01`, then its node and disco public keys. The relay drops packets for a key that is not connected, so the client resends every second for up to ten seconds. The server identifies the client by the relay's authenticated source key (not the key inside the ping), asks ``ServerConfiguration/allowClient`` if set, adds the client as a peer and only then answers *meowed* (`meow`, `0x02`). Meow packets are intercepted before the data plane; everything else on the relay is WireGuard or disco traffic.

Peers are ordinary netmap nodes built locally: the server is node 1 and each admitted client gets the next ID, never reused, with its single tunnel address as its route. WireGuard uses the address's pre-shared key (Noise IKpsk2), so a relay operator who learns both node keys still cannot join the tunnel; a client with the wrong key completes the meow handshake but never the WireGuard one.

Without a control plane, peers learn each other's direct endpoints only from disco CallMeMaybe messages sent through DERP. As in Go, each side advertises its local and STUN-learned endpoints when the meow handshake completes (the server on admission, the client on acknowledgment) and whenever they change; the peer pings those candidates, and a direct UDP path replaces DERP when a pong returns. Path discovery also repeats CallMeMaybe each round, as on a tailnet node.

The Tailcat client installs no inbound TCP or UDP grants for the server. The dataplane admits replies to connections or flows the client initiates and drops new connections the server initiates. TCP admits replies other than a bare SYN, and UDP admits replies to tracked outbound flows.

### Runtime composition

`TailcatRuntime` owns one joined task tree per endpoint: the userspace stack, the relay manager (one region, fixed home), an IPv4 and, where the host allows, an IPv6 UDP socket sharing STUN and host network monitoring, disco path discovery, the peer runtime, outbound forwarding and, on servers, client admission. It reuses `PeerRuntime`, `MultiDERP`, `DirectUDP` and `UserspaceStack` from the native node; the peer runtime now accepts a pre-shared key for its WireGuard peers (zero for tailnet nodes, as before). The first service failure ends ``Server/run()`` or ``Client/run()``; ``Server/shutdown()`` ends it normally.

## Reference behavior

The protocol follows the reviewed Go Tailcat reference (`locoBackend`, `Server`, `Client`, `disco.go`). Interop is verified both ways over direct (IPv4 and IPv6) and forced-DERP paths. The acknowledgment check differs from Go (TC3):

| ID | Go | Swift | Reason |
| --- | --- | --- | --- |
| TC3 | Any DERP peer's meowed packet completes the client's handshake | Only the server's key | The acknowledgment is meaningful only from the server; Go peers send it from there |

Region selection measures HTTPS latency to each region's DERP nodes, as the native node's network check does; Go's netcheck also uses STUN. Both choose the lowest-latency region. Not implemented: a public DERP map cache interface (the cache is in memory per process), `ServedTCPPorts` restrictions.

## Validation

- `TailcatTests` (`RelayStreamTests`, `AuthorizationTests`, `AdvertisementTests`) run a Swift server and client through an in-process relay: bidirectional and concurrent streams, half-close, UDP, peer identification, admission, disconnection, wrong or absent pre-shared keys and CallMeMaybe in both directions after the handshake. `DERPMapTests` cover map decoding, the cache, region lookup, latency fallback and `Client.resolve`.
- `python3 scripts/interop/live.py run tailcat` runs a local `derper` with STUN and the pinned Go peer: Go-to-Go baselines, then the Swift client against the Go server (with the CLI's short address, resolved through a locally served DERP map) and the Go client against the Swift server (which picks its region from that map), over direct paths and with forced DERP. Run it alone.

# How a tailnet moves packets

Separate coordination from packet delivery to understand where encrypted connectivity comes from.

## Overview

A tailnet connects devices that may sit behind different routers, firewalls or networks. It has two kinds of work:

- **Coordination** establishes identity and tells each node how to find and authenticate its peers.
- **Packet delivery** carries application traffic between those peers.

Keeping these jobs distinct explains a common surprise: the service that helps two devices discover one another does not need to carry their ordinary traffic. The control service can be unavailable after peers have learned each other's keys and routes, while existing data paths continue to carry packets.

### The pieces and their jobs

#### The control plane describes the network

Each node has cryptographic identity and registers with the control service. The service returns an authenticated network map, often called a *netmap*, that describes the local node, peer keys, peer addresses, allowed IP prefixes and relay regions. Nodes use this state to decide which peers are relevant and how to attempt a connection.

The map is configuration. It is not a stream of application packets and it does not itself encrypt or forward them. A node applies changes to its local peer and routing state as updates arrive.

#### The data plane protects and routes packets

When an application sends to a tailnet address, the sender chooses a route for that destination. The selected peer's WireGuard keys protect the inner IP packet. The resulting encrypted packet travels over an available transport. The remote node authenticates and decrypts it before handing the original packet to its local network stack or application.

The routing decision and the transport decision answer different questions:

1. **Which peer should receive this destination?** The overlay routing table answers this, commonly with longest-prefix matching.
2. **Where can that peer be reached right now?** Peer discovery and path selection choose a direct UDP endpoint or a relay path.

This separation lets the same encrypted peer packet use different underlay paths without changing its destination or peer identity.

#### Direct paths and relays are transport choices

Nodes exchange discovery messages and test candidate UDP paths. NAT traversal can make a direct path possible even when neither node has a public listening address. A direct path avoids a relay, but it is not always available or stable.

DERP is an encrypted-packet relay. It forwards packets between peers when a direct path cannot be used. The relay sees transport metadata and encrypted bytes; it does not become the WireGuard endpoint and does not decrypt the inner traffic. Nodes can later move from DERP to a direct path while retaining the same peer keys and overlay addresses.

#### Names are resolved before routing

MagicDNS maps a tailnet name to the peer's tailnet IP address. Once the name is resolved, ordinary routing and encrypted peer transport carry the connection. DNS supplies a useful name; it does not create a separate packet path.

### One packet, end to end

Suppose an application connects to `build.example` and MagicDNS resolves that name to `100.90.0.12`:

1. The application asks its socket to connect to `100.90.0.12`.
2. The local node looks up the destination in its overlay routes and selects the peer that owns the matching prefix.
3. The peer state supplies the WireGuard identity and candidate transports.
4. WireGuard encrypts and authenticates the inner packet for that peer.
5. A direct UDP path carries it when available; otherwise the DERP client sends the encrypted packet through a relay region.
6. The peer decrypts the packet, checks that the source belongs to the authenticated peer, applies its inbound packet grants, and delivers an accepted packet to its local stack.

Changing step 5 does not change the route in step 2 or the cryptographic peer in step 4. That is why relay fallback can preserve end-to-end encryption.

### Where this appears in this repository

The public node composition is in `Sources/Tailscale/`. Control registration and map models and decoding are in `Sources/Control/`; the native connection lifecycle is in `Sources/ControlNative/`. Peer discovery and transport selection are split across `Sources/Disco/` (discovery messages), `Sources/Dataplane/` (the portable packet engine), `Sources/Transport/` (transport identifiers) and `Sources/DataplaneNative/` (peer and path tracking, direct UDP and relay selection). WireGuard message handling and encrypted sessions are in `Sources/Tunnel/`; DERP framing is in `Sources/DERP/` and its native client transport in `Sources/DERPNative/`. The route lookup used by the dataplane is implemented in `Sources/BART/`.

Next, read <doc:IPPackets> to learn what the network and transport headers describe. Then <doc:ControlPlane> explains how a node registers and receives the peer map used by those packet paths.

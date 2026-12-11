# Registration and the control plane

Learn how a node becomes part of a tailnet and how it learns which peers and routes exist.

## Overview

An encrypted network still needs a way to establish who a node is and tell it which peers it may reach. The **control plane** performs that coordination. It authenticates a node, distributes configuration, and reports changes. The **data plane** carries application packets between nodes.

This distinction is about responsibility. A control service can tell two nodes about each other without forwarding their ordinary traffic. Once the nodes have enough peer state, encrypted packets can use a direct path or DERP without passing through the map service.

### Registration establishes a node's place in the tailnet

A node presents its public identity and registration information to the control service. Depending on authorization state, registration may succeed, require an interactive user action, or be rejected. The node must not treat these outcomes as the same thing: retrying a rejected key cannot make it authorized, while an interrupted connection may be established again with the same persistent identity.

The server returns a network map, or **netmap**, containing the local node, peers, public keys, endpoint candidates, allowed prefixes, DNS configuration and DERP regions. This is configuration for local routing and connection management. It is not a packet capture or a queue of application traffic.

### Map changes update local behavior

The map is a changing snapshot. A peer can add or lose addresses, a route can change, and relay-region information can be refreshed. The node applies these updates to its peer runtime, packet filters, route tables and name resolver. The map service and the local data plane therefore have different lifetimes: the control connection delivers updates, while existing peer transports may remain active between updates or during a reconnect.

The control connection itself has several layers: server authentication and transport setup, an authenticated control protocol, and HTTP/2 requests for registration and map exchange. These layers explain why a successful TCP connection alone does not prove the node registered or received a valid map.

### The Swift implementation

`Sources/Control/` contains the configuration and wire models, registration and map codecs and network-map state; `Sources/Noise/` owns the control Noise records, and `Sources/ControlNative/` owns the native connection, map polling and reconnect lifecycle. The public node composition in `Sources/Tailscale/` owns that service and publishes the map to the packet and socket subsystems. The node keeps durable machine identity outside a single connection attempt, so reconnecting does not create a new identity.

`ControlLifecycle` owns the current connection and its update stream. When a connection fails, the lifecycle establishes a fresh authenticated transport and registers again. A late failure from an old connection must not close its replacement. Interactive authorization is reported to the caller; rejected authorization remains a terminal outcome. Cancellation closes the connection work owned by that run.

The Rust implementation uses Tokio tasks and an actor runtime. Swift keeps long-lived protocol state in actors and uses structured child tasks for the service lifetime. This makes the owner that starts the node responsible for joining its shutdown and observing service errors. It avoids detaching a reconnect loop from the application that owns the node.

### What the control plane does not do

The control plane does not select the best live UDP path for every packet, and it does not have to relay application traffic. Peer discovery and path selection handle transport reachability; WireGuard protects packet payloads; the local routing table selects the peer. Those responsibilities are explained in <doc:PeerConnectivity>, <doc:TunnelSecurity> and <doc:BART>.

An application may use an authenticated map to resolve a peer name locally, but that does not make this component a general-purpose DNS forwarder. See <doc:MagicDNS> for the embedded name-resolution contract.

Previous: <doc:IPPackets>. Next, learn the cryptographic jobs that protect the control stream and peer packets in <doc:CryptographicBuildingBlocks>.

# ``Tailscale``

Learn how a tailnet coordinates peers, routes packets and protects traffic, then see how this project builds those pieces in Swift.

## Overview

This guide is for Swift developers who want to understand the systems underneath an encrypted peer-to-peer network. You do not need Rust experience or prior knowledge of Tailscale. Familiarity with IP addresses and basic Swift types is helpful; unfamiliar networking terms are introduced where they first matter.

By following the articles in order, you will be able to:

- Explain which work belongs to the control plane and which work carries packets.
- Describe how registration and network-map updates configure a node.
- Explain what each encryption layer protects and why DERP does not decrypt traffic.
- Tell route selection apart from peer discovery and transport selection.
- Trace how a destination address selects a route and a peer.
- Describe how the embedded userspace stack connects an application socket to the overlay.
- Distinguish an encrypted tunnel from the direct or relayed transport that carries it.
- Explain why this implementation uses move-only storage, borrowing and structured concurrency.
- Distinguish a hash, a message authentication code, a key derivation function, key agreement and authenticated encryption.
- Explain what packet filters decide and how that decision differs from route selection.
- Trace a hostname connection across name resolution, route lookup, policy, encryption, transport and socket delivery.

Each guide begins with the problem and a mental model, then describes this repository's implementation. Follow the sequence below: the cryptographic handshake and route lookup tutorials apply ideas introduced by their articles, and the final packet journey combines the network concepts. Allow about an hour to read the articles and complete the worked checks. No terminal or repository checkout is needed to follow the explanations. Performance measurements describe the hosts they were taken on and are not universal language comparisons.

## Topics

### Start with the whole system

- <doc:NetworkArchitecture>
- <doc:IPPackets>
- <doc:ControlPlane>
- <doc:CryptographicBuildingBlocks>
- <doc:CryptographicHandshakeWalkthrough>
- <doc:TunnelSecurity>
- <doc:PeerConnectivity>

### Resolve, route and authorize

- <doc:MagicDNS>
- <doc:BART>
- <doc:BARTRouteWalkthrough>
- <doc:PacketPolicy>

### Deliver packets to applications

- <doc:UserspaceNetworkStack>
- <doc:PacketJourney>

### Understand the Swift ownership model

- <doc:SwiftOwnership>
- <doc:SwiftConcurrency>

### Build with the node API

- <doc:RunningANode>
- <doc:NodeSockets>
- <doc:HostingServices>
- <doc:NodeQueries>
- <doc:ResolvingNames>
- <doc:NodeShutdown>

### Browse the guided walkthroughs

- <doc:TailscaleSystemsTutorials>

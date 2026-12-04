# Control security and encrypted tunnels

Separate node coordination from peer traffic, then follow how the tunnel protects an IP packet.

## Overview

Tailscale uses cryptography for more than one relationship. A node must authenticate to the control service, and it must encrypt packets to a peer. These connections have different keys, protocols and jobs:

- The **control connection** authenticates the node to the coordination service and protects registration and network-map exchanges.
- The **WireGuard tunnel** authenticates a peer and protects the inner IP packets exchanged between nodes.

Keeping these roles distinct prevents a control key or a successful map exchange from being mistaken for the key that encrypts peer traffic.

### A packet is protected for a peer

Before sending an overlay packet, the sender selects a peer from its routes. WireGuard uses that peer's public identity and the session keys established by its handshake to encrypt and authenticate the packet. The receiver verifies the authentication tag before accepting the plaintext. A relay transports the encrypted WireGuard packet but does not have the peer's session key, so it cannot read the inner packet.

The handshake is a short exchange that authenticates the static peer keys, contributes fresh ephemeral key material and derives directional traffic keys. Afterward each direction has its own nonce sequence. Replay-window state rejects packets that are duplicated or too old. Rekeying and keepalives keep long-lived peer sessions within their protocol limits.

Encryption does not decide whether an application request is authorized. The peer identity and packet filter determine which peer sent traffic and which destinations are permitted. Cryptographic validity is necessary, but it is not application permission by itself.

### Control Noise protects a different stream

This repository also implements TS2021 control Noise. It authenticates the machine key and the known control-server key, then protects the byte stream used for registration and map updates. TLS, the HTTP upgrade and HTTP/2 are transport and request layers around that control protocol. None of them replaces the peer-to-peer WireGuard tunnel.

The distinction is useful when diagnosing a failure. A TLS or control Noise failure prevents registration or map updates. A WireGuard handshake failure prevents encrypted packet exchange with a particular peer. A DERP path can be healthy while the peer handshake is failing, because the relay only proves that bytes can pass between the clients.

### Swift implementation and ownership

The control Noise codecs are in `Sources/Noise/`; WireGuard handshake, sessions, replay state and packet MAC handling are in `Sources/Tunnel/`. The key wrappers in `Sources/Keys/` distinguish key purposes so a control identity, node identity and discovery identity cannot be casually interchanged.

Secret-bearing session state has one owner and is not implicitly copied. Noncopyable session types and `consuming` operations make transfer and close boundaries visible. Borrowed spans let parsers and cryptographic adapters read packet bytes without taking ownership of the caller's buffer. Temporary plaintext and key material still need explicit cleanup; borrowing alone does not erase secrets.

Rust uses ownership and moves for the same resource boundary. Swift expresses it with `~Copyable`, `borrowing`, `consuming` and safe standard-library storage. The algorithms and wire messages follow the selected reference behavior; these Swift types are a language-level way to make lifetimes and transfers checked.

Previous: <doc:CryptographicHandshakeWalkthrough>. Next, read <doc:PeerConnectivity> to see how the encrypted packets travel over direct UDP or DERP. Return to <doc:NetworkArchitecture> for the whole packet path.

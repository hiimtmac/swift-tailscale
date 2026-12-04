# Resolving tailnet names

Turn a tailnet node name into an address through the node itself, and keep the original hostname for TLS and HTTP.

## Overview

The node can answer name lookups from the authenticated network map it already holds, without installing a host resolver, changing system DNS or sending any DNS packet. Without a selected exit node, unknown names are never forwarded to a public resolver. With one, names the map does not answer go through the exit node's resolver path; see <doc:ResolvingNames#Public-names-through-an-exit-node>. The concepts are introduced in <doc:MagicDNS>; this article is the API contract.

```swift
let destination = try await node.resolve("database", family: .ipv6)
let endpoint = destination.endpoint(port: 443)
// Connect to endpoint; keep destination.hostname for TLS and the HTTP authority.

try await node.withTCPConnection(to: "database", port: 443) { stream in
    // An encrypted overlay byte stream, not a TLS client.
}
```

## Resolve a name

`resolve(_:family:)` returns a `ResolvedHost` holding the hostname exactly as you passed it and the selected `IPAddress`. `endpoint(port:)` turns it into a numeric `SocketEndpoint` for the TCP and UDP APIs. Pass the host and port separately: bracketed IPv6 literals and `host:port` strings are not hostnames.

| `IPAddressFamily` | Selected address |
| --- | --- |
| `.any` (default) | The node's first IPv4 address, or its first IPv6 address if it has no IPv4 |
| `.ipv4` | The first IPv4 address |
| `.ipv6` | The first IPv6 address |

The order of addresses in the map does not change the IPv4 preference. A numeric address is accepted without checking that a peer owns it; routes and access control are the socket layer's concern. It must still match the requested family, so a caller that asks for `.ipv6` never receives an IPv4 endpoint. Scoped IPv6 addresses are rejected.

The hostname overload of `withTCPConnection(to:port:family:body:)` resolves once. With `.any` and a name that has both families, it races them as Go's embedded dialer (`tsdial.UserDial`) does: IPv4 first, IPv6 after 300 ms or as soon as IPv4 fails, and the first connection wins. A tailnet peer reachable over only one family, or an exit node without working IPv6, therefore still connects. It does not retry a connection or rerun your closure, which runs once, on the winner. UDP has no hostname overload: resolve with the family of your bound socket and pass the endpoint to `send(_:to:)`.

## Which names resolve

The node itself and every peer resolve by full name, ignoring case and one trailing dot. Names inside this node's own tailnet also resolve without that tailnet's suffix. If this node is `self.tail-scale.ts.net.`:

| Query | Resolves |
| --- | --- |
| `peer1.tail-scale.ts.net.`, `PEER1.tail-scale.ts.net` | Yes |
| `peer1` | Yes |
| `service.peer1` for `service.peer1.tail-scale.ts.net.` | Yes |
| `shared` for a shared node `shared.other.ts.net.` | No; use the full name |

The suffix must match at a label boundary: a name that merely ends with the same characters does not qualify. Short names work whether or not the tailnet enables MagicDNS for system resolvers. They are not expanded against arbitrary DNS search domains.

Avoid duplicate full names; they are not a disambiguation mechanism. When two nodes share a name, the later one in control-ID order, after this node, wins.

## Results, errors and freshness

Resolution waits for the first network map, like the other queries.

- An unknown name, or a node without an address in the requested family, throws `NodeError.nameNotFound`. This is a local answer, not a DNS NXDOMAIN reply. The hostname TCP overload throws `SocketScopeError.operation(.nameNotFound)` without running your closure.
- With an exit node selected, a public name that does not exist throws `nameNotFound` (the resolver's NXDOMAIN), a failed or refusing resolver throws `nameResolutionFailed`, and an unusable exit node throws `exitNodeUnavailable(_:)`.
- Cancellation throws `NodeError.cancelled` and removes only this caller.
- Shutdown and authorization failures reach waiting callers through the node's usual lifecycle errors.

The name index is rebuilt with every network map, in the same actor step that installs the map, so a lookup always sees one complete version. It holds only current control-provided names: failed queries are not cached, a missing name resolves as soon as it appears, and a renamed or removed node stops resolving immediately. There is no TTL, because control owns the data; during a control outage the node keeps using its last map. A returned `ResolvedHost` is a snapshot, so resolve again for current data.

## Keep the hostname for TLS

Use the address only as the transport destination. The hostname remains the URL authority, HTTP `Host` and TLS verification name; replacing it with the IP changes which certificate the client authenticates. Neither `resolve` nor the TCP overload implements TLS, SNI or HTTP.

## Not supported

Service VIP routing, DNS search domains, split DNS, external fallback, reverse DNS and a DNS server for packets are outside this API. Control's extra A and AAAA records (`DNS.ExtraRecords`, for example service names) are resolved after node names, which always win; because Tailscale Services are not implemented, such an address can resolve but be unreachable.

## Reference behavior

The Rust reference at tailscale-rs v0.7.1 has no embedded resolver: `tcp_connect` takes a numeric `SocketAddr`, and `peer_by_name` is the exact metadata lookup that `peer(named:)` keeps. Name resolution is therefore a bounded extension that follows Go's application dialer in tailscale.com v1.104.1 (`7f4efe814ff14b064eb080344389ceb9ea2d37ac`): `net/tsdial` name canonicalization, `MagicDNSSuffixOfNodeName`, the node backend's full and tailnet-relative names, and `resolveMagicDNS`'s first address per family with IPv4 preference. Go's packet DNS server applies different short-name and AAAA policies; the dialer's behavior is the one selected. Like Go's `resolveMagicDNS`, names not found among nodes fall back to control's `ExtraRecords`; PTR and subdomain-capability behavior is not included.

Difference **MD2**: Go handles extra records two ways. Its dialer takes only records with an empty `Type` and keeps one address per name; its quad-100 DNS server, which answers applications on a Tailscale client, also takes `A` and `AAAA` records and keeps every address. Swift resolves empty, `A` and `AAAA` records and keeps one address per family, so a name resolves as a Tailscale client's DNS server answers it and a dual-stack service name keeps both families. Tailscale Services support would revisit this choice.

Difference **MD1**: Go's dialer returns a numeric literal without considering the requested network family. Swift applies the requested family to numeric inputs too, so a family-constrained UDP caller cannot receive an endpoint its socket cannot use. The difference is bounded to numeric inputs of `resolve(_:family:)`.


## Public names through an exit node

While `NodePreferences.exitNodeID` selects an exit node, a name that is neither numeric nor a tailnet name is resolved as Go's `dnsConfigForNetmap` configures Tailscale's resolver for that exit node (modes in <doc:RunningANode#Use-an-exit-node>). Tailnet names, including one asked for in a family the node lacks, are still answered locally and never sent out. The node asks for A records (AAAA for `.ipv6`, or first when the exit node routes only IPv6), follows CNAME chains, and keeps positive answers for their TTL until the selection changes. A lookup started before a switch is repeated under the new selection, so it never returns the previous exit node's answer. While the selection is pending, a lookup waits up to 10 seconds for it to apply, then throws `timedOut`.

The resolvers race as Go's forwarder runs them (`resolversWithDelays`), each with a five-second limit; the first NOERROR or NXDOMAIN answer wins, and SERVFAIL, REFUSED or a transport failure only counts if no resolver answers. A well-known public resolver given by address, such as 8.8.8.8, is first asked through its DNS-over-HTTPS endpoint, with its port-53 address 500 ms later (and another address of the same provider and family 200 ms after that); one that serves only DoH, such as a NextDNS profile address, is asked only over DoH. Transports: numeric resolvers over UDP, retried over TCP after a truncated reply; the exit node's peer API with DNS over HTTPS (HTTP/1.1 over WireGuard); and `https://` resolvers with TLS, dialed at a known provider's addresses, the resolver's bootstrap addresses or an IP literal host, never by resolving the server's own name. All of these use the node's tailnet sockets, so public resolvers are reached through the exit node. DNS over TLS (`tls://`) resolvers are not supported.

## See Also

- <doc:MagicDNS>
- <doc:NodeSockets>
- <doc:NodeQueries>

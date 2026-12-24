# Resolving names

Turn a tailnet node name, or a name the tailnet's DNS policy covers, into an address through the node itself, and keep the original hostname for TLS and HTTP.

## Overview

The node answers tailnet names from the authenticated network map it already holds, without installing a host resolver, changing system DNS or sending any DNS packet. Other names follow the DNS policy control gives the tailnet, as Go's embedded resolver applies it: search domains, split-DNS routes to particular resolvers and default resolvers, without reconfiguring the host; see <doc:ResolvingNames#Names-outside-the-tailnet>. With a selected exit node, they go through the exit node's resolver path instead; see <doc:ResolvingNames#Public-names-through-an-exit-node>. The concepts are introduced in <doc:MagicDNS>; this article is the API contract.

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
| `.any` (default) | The first IPv4 address, or the first IPv6 address if there is no IPv4 |
| `.ipv4` | The first IPv4 address |
| `.ipv6` | The first IPv6 address |

The order of addresses in the map does not change the IPv4 preference. A numeric address is accepted without checking that a peer owns it; routes and access control are the socket layer's concern. It must still match the requested family, so a caller that asks for `.ipv6` never receives an IPv4 endpoint. Scoped IPv6 addresses are rejected.

An exit node that routes only IPv6 changes the `.any` preference to IPv6 for names outside the tailnet.

The hostname overload of `withTCPConnection(to:port:family:body:)` resolves once, then dials what the name gives it:

| Name | Addresses dialed with `.any` |
| --- | --- |
| Numeric address | That address |
| Tailnet name | One address, IPv4 if the node has it. The other family is not tried if it fails; pass `family: .ipv6` to choose IPv6. |
| Name outside the tailnet with both families | Both, raced as Go's embedded dialer does (`tsdial.UserDial`, `netx.RaceDial`): IPv6 first, IPv4 after 300 ms or as soon as IPv6 fails. The first connection wins, so an exit node without working IPv6 still connects. |

An explicit family dials only that family. The overload does not retry a connection or rerun your closure, which runs once, on the winner. UDP has no hostname overload: resolve with the family of your bound socket and pass the endpoint to `send(_:to:)`.

## Which names resolve

The node itself and every peer resolve by full name, ignoring case and one trailing dot. Names inside this node's own tailnet also resolve without that tailnet's suffix. If this node is `self.tail-scale.ts.net.`:

| Query | Resolves |
| --- | --- |
| `peer1.tail-scale.ts.net.`, `PEER1.tail-scale.ts.net` | Yes |
| `peer1` | Yes |
| `service.peer1` for `service.peer1.tail-scale.ts.net.` | Yes |
| `shared` for a shared node `shared.other.ts.net.` | No; use the full name |

The suffix must match at a label boundary: a name that merely ends with the same characters does not qualify. Short names work whether or not the tailnet enables MagicDNS for system resolvers, as in Go's dialer; a trailing dot does not stop a node name from resolving either.

Avoid duplicate full names; they are not a disambiguation mechanism. When two nodes share a name, the later one in control-ID order, after this node, wins.

## Names outside the tailnet

Without a selected exit node, a name that is neither numeric nor a tailnet name is resolved as Go's tsnet `LookupIP` resolves it, with the DNS configuration from the current network map:

1. **Search domains.** A name with a trailing dot is tried as given. Otherwise a dotted name is tried as given first and then under each of control's search domains, followed by the MagicDNS suffix when MagicDNS is on; a single label is tried under the search domains first and as given last. The first candidate with an address wins; when none has one, the last candidate's outcome is reported.
2. **Routes.** Each candidate is asked for A and AAAA records at once. A candidate inside an authoritative tailnet zone (the MagicDNS suffix, its reverse zones and the zones of control's extra records) is answered from the map. Otherwise it goes to the resolvers of the most specific split-DNS route that covers it, or to control's default resolvers, which race as described for exit nodes below.
3. **Sockets.** A resolver whose address belongs to a tailnet node, this one included, or lies inside an accepted subnet route is reached over the node's tailnet sockets; any other resolver is reached over the host's own network, as Go's dialer reaches it.
4. **Host fallback.** A candidate that no route covers, whose queries all failed, goes to the host's own resolver. It is asked for the name as written when that is a single label without a trailing dot, so the host can apply its own search list, and as an absolute name otherwise. The host resolver returns one address of whichever family it lists first; an address of another family than the requested one is not found (difference **MD3**). A denial from a configured resolver never falls back to the host, so a split-DNS name is never sent to the host's resolver.

A lookup starts with the current configuration. If the DNS configuration, the exit-node selection or the login changes while it is waiting, it starts again under the new one, up to three times, with the tailnet's own names first: a map that changed the configuration may also have added the name. In particular, a lookup that began without an exit node never asks the host's resolver after one is selected. Answers are not cached.

## Results, errors and freshness

Resolution waits for the first network map, like the other queries.

- An unknown tailnet name, or a node without an address in the requested family, throws `NodeError.nameNotFound`. This is a local answer, not a DNS NXDOMAIN reply. The hostname TCP overload throws `SocketScopeError.operation(.nameNotFound)` without running your closure.
- A name outside the tailnet that does not exist, or has no address in the requested family, throws `nameNotFound`; a failed or refusing resolver throws `nameResolutionFailed`, and a query that outlasts Go's ten-second limit throws `timedOut`. With search domains, the last candidate decides: when the MagicDNS suffix is searched last, a failing public name therefore throws `nameNotFound`, as in Go.
- With an exit node selected, an unusable exit node throws `exitNodeUnavailable(_:)`.
- Cancellation throws `NodeError.cancelled` and removes only this caller.
- Shutdown and authorization failures reach waiting callers through the node's usual lifecycle errors.

The tailnet name index is rebuilt with every network map, in the same actor step that installs the map, so a lookup always sees one complete version. It holds only current control-provided names: failed queries are not cached, a missing name resolves as soon as it appears, and a renamed or removed node stops resolving immediately. There is no TTL, because control owns the data; during a control outage the node keeps using its last map. A returned `ResolvedHost` is a snapshot, so resolve again for current data.

## Keep the hostname for TLS

Use the address only as the transport destination. The hostname remains the URL authority, HTTP `Host` and TLS verification name; replacing it with the IP changes which certificate the client authenticates. Neither `resolve` nor the TCP overload implements TLS, SNI or HTTP.

## Not supported

Reverse DNS, a DNS server for packets, DNS over TLS (`tls://`) resolvers and a lookup returning every address are outside this API. Control's extra A and AAAA records (`DNS.ExtraRecords`, for example Tailscale Service names) are resolved after node names, which always win. A Service's addresses are single Tailscale addresses in its host's AllowedIPs, so they are routed to the host like the host's own addresses, without accepting subnet routes, and a node reaches a Service by name or address. Hosting one is described in <doc:HostingServices>.

## Reference behavior

The Rust reference at tailscale-rs v0.7.1 has no embedded resolver: `tcp_connect` takes a numeric `SocketAddr`, and `peer_by_name` is the exact metadata lookup that `peer(named:)` keeps. Name resolution is therefore a bounded extension that follows Go's application dialer in tailscale.com v1.104.1 (`7f4efe814ff14b064eb080344389ceb9ea2d37ac`): `net/tsdial` name canonicalization, `MagicDNSSuffixOfNodeName`, the node backend's full and tailnet-relative names, and `resolveMagicDNS`'s first address per family with IPv4 preference. Go's packet DNS server applies different short-name and AAAA policies; the dialer's behavior is the one selected. Like Go's `resolveMagicDNS`, names not found among nodes fall back to control's `ExtraRecords`; PTR and subdomain-capability behavior is not included.

Difference **MD2**: Go handles extra records two ways. Its dialer takes only records with an empty `Type` and keeps one address per name; its quad-100 DNS server, which answers applications on a Tailscale client, also takes `A` and `AAAA` records and keeps every address. Swift resolves empty, `A` and `AAAA` records and keeps one address per family, so a name resolves as a Tailscale client's DNS server answers it and a dual-stack Service name keeps both families. Go v1.106.3's dialer still keeps one address per name, the last record's, so a dual-stack Service named by one record per family dials only that family through Go's dialer; Swift dials either family.

Names outside the tailnet follow Go v1.106.3 tsnet (`tsnet/dns.go` and `dns_lookup.go`: `LookupIP`, `searchCandidates`, `lookupCandidate`, `hostFallbackName`, `parseResponse`, `searchDomainsFromNetmap`), which Go's dialer calls for every name its network map does not answer (`tsdial.SetUserDialResolver`). Each resolver is reached as Go's forwarder dials it with `UseNetstackForIP` (`LocalBackend.PeerForIP`): over netstack for a tailnet node's address or an address a peer route covers, over the host's sockets otherwise. Go answers its own lookups through its full DNS resolver; Swift answers authoritative zones from the same index as tailnet names and forwards only the rest.

Difference **MD3**: Go's host fallback asks `net.DefaultResolver` for the requested family and returns every address, telling a missing name apart from a failed lookup. Swift uses NIO's existing `getaddrinfo` path, which returns the first address the host lists, of either family, and reports any failure as a missing name: an address of the other family is not found, and a dial gets one host address to try. NIO exposes no public lookup returning every address, and binding `getaddrinfo` directly would need new unsafe code. The difference is bounded to names no route covers; it ends when NIO exposes such a lookup or a reviewed binding is accepted.

Difference **MD1**: Go's dialer returns a numeric literal without considering the requested network family. Swift applies the requested family to numeric inputs too, so a family-constrained UDP caller cannot receive an endpoint its socket cannot use. The difference is bounded to numeric inputs of `resolve(_:family:)`.


## Public names through an exit node

While `NodePreferences.exitNodeID` selects an exit node, a name that is neither numeric nor a tailnet name is resolved as Go's `dnsConfigForNetmap` configures Tailscale's resolver for that exit node (modes in <doc:RunningANode#Use-an-exit-node>). Tailnet names, including one asked for in a family the node lacks, are still answered locally and never sent out. Search candidates and their errors are as in <doc:ResolvingNames#Names-outside-the-tailnet>, without the host fallback. The node asks for A and AAAA records at once (only A for `.ipv4` and only AAAA for `.ipv6`), preferring IPv6 when the exit node routes only IPv6, follows CNAME chains, and keeps positive answers for their TTL until the selection, the DNS configuration or the login changes. A lookup that a switch overtakes stops and starts again under the new selection: it neither waits for the previous exit node, returns its answer, nor asks a resolver that was still to be tried. While the selection is pending, a lookup waits up to 10 seconds for it to apply, then throws `timedOut`.

The resolvers race as Go's forwarder runs them (`resolversWithDelays`), within Go's ten-second limit for the whole query, after which a lookup throws `timedOut`. The first reply wins unless it is a SERVFAIL or REFUSED from a numeric resolver: such a reply is held until every resolver has failed, or until two seconds after the last resolver started, in case a healthier resolver answers; then the lookup throws `nameResolutionFailed`. A DNS-over-HTTPS reply wins whatever its code, as in Go, and any code other than NOERROR and NXDOMAIN throws `nameResolutionFailed`. A well-known public resolver given by address, such as 8.8.8.8, is first asked through its DNS-over-HTTPS endpoint, with its port-53 address 500 ms later (and another address of the same provider and family 200 ms after that); one that serves only DoH, such as a NextDNS profile address, is asked only over DoH. Transports: numeric resolvers over UDP and TCP at once, as Go's forwarder sends the queries its tsnet lookups make, where a UDP SERVFAIL or REFUSED ends that resolver's attempt, a truncated UDP reply waits for TCP (and is used if TCP fails) and TCP has a five-second limit; the exit node's peer API with DNS over HTTPS (HTTP/1.1 over WireGuard); and `https://` resolvers with TLS, dialed at a known provider's addresses, the resolver's bootstrap addresses or an IP literal host, never by resolving the server's own name. While an exit node is selected, all of these use the node's tailnet sockets, so public resolvers are reached through the exit node (difference **EX2**). The host's resolver is never used, for names or for an `https://` resolver's own name (difference **EX3**). DNS over TLS (`tls://`) resolvers are not supported.

## See Also

- <doc:MagicDNS>
- <doc:NodeSockets>
- <doc:NodeQueries>

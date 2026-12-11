# Embedded MagicDNS

Resolve a tailnet node name inside the library and keep the original hostname for the application connection.

## Overview

DNS maps human-readable names to IP addresses. In an embedded tailnet client, the library can resolve peer names from the authenticated network map it already holds. This feature is called embedded **MagicDNS**. It does not install a host resolver, change system DNS settings or, unless an exit node is selected, forward other names to a DNS server; see <doc:ResolvingNames>.

Resolution answers “which tailnet IP belongs to this known name?” Routing then answers “which peer carries packets for that IP?” Those are separate steps.

### Keep the name as well as the address

A resolved destination has both the selected numeric IP address and the hostname the application supplied. The socket needs the numeric address to route packets, but TLS certificate verification and HTTP authority use the hostname. Replacing the hostname with the selected IP can make a valid server certificate appear to be for the wrong identity.

The library's hostname TCP convenience method resolves once and delegates to the existing scoped TCP API. The connection body is not automatically retried, and the raw TCP stream is not a TLS client. Applications choose and configure their own TLS layer when needed.

### Local answer, local limits

The resolver waits until the node has its first control map, then looks up the local node and peers. An unknown name or unavailable address family is a local `nameNotFound` result; it is not an observed DNS NXDOMAIN response. The API does not add arbitrary search-domain behavior or a public DNS fallback.

These constraints keep embedded name resolution tied to the node's current authenticated peer state. For packet delivery after lookup, see <doc:UserspaceNetworkStack> and <doc:BART>.

### Swift implementation

`TailscaleNode.resolve` reads the current map and returns an immutable resolved host value. The async API waits for map readiness without blocking a thread. Cancellation removes only the waiting caller; it does not cancel the shared node or another resolver. Shutdown and authorization failures propagate through the node's typed lifecycle errors.

The implementation is in `Sources/Tailscale/` and indexes the node records of the network map from `Sources/Control/`. It stores small address values inline and keeps the hostname as an owned string. This is a case where an owned result is clearer than returning a borrowed view into the changing map.

Previous: <doc:PeerConnectivity>. Next, see how the resolved address selects an overlay peer in <doc:BART>.

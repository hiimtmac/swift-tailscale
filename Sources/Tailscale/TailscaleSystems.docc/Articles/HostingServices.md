# Hosting Tailscale Services

Serve a TCP port of a Tailscale Service from this node.

## Overview

A Tailscale Service is a named destination on a tailnet, such as `svc:web`, with its own IPv4 and IPv6 addresses and a MagicDNS name, `web.example.ts.net`. Clients connect to the Service rather than to a particular device, and control sends their connections to the devices that host it. A client needs nothing special: it reaches the Service's addresses like any tailnet address (see <doc:ResolvingNames>).

``TailscaleNode/withServiceListener(_:port:body:)`` makes this node a host for one port of a Service for the duration of its body:

```swift
try await node.withServiceListener("svc:web", port: 443) { listener in
    try await withThrowingDiscardingTaskGroup { group in
        let acceptor = listener.acceptor
        while true {
            group.addTask {
                try await acceptor.withConnection { stream in
                    // stream.localEndpoint is the Service address the client dialed;
                    // stream.remoteEndpoint is the client's tailnet address.
                }
            }
        }
    }
}
```

A Service with several ports needs one listener per port. Each listener is TCP. Bytes arrive as the client sent them: the node does not terminate TLS or parse HTTP.

## Prerequisites

Hosting needs control-side setup that the node cannot do itself:

- The node must be tagged. An untagged node gets ``NodeError/untaggedServiceHost``.
- An administrator defines the Service and approves this node as a host, by hand or through auto-approval rules. Until then the listener is open but receives nothing.
- The tailnet policy must grant clients access to the Service.

## How hosting works

While a Service has an open listener, the node tells control about it. It reports a hash of its hosted Services in its host information. When the hash changes, control asks the node for the list itself through a control-to-node request, `GET /vip-services` (see <doc:/documentation/ControlNative/ControlRequests>). Each entry names a Service, its ports with a listener, and whether it is active. Closing the last listener for a Service keeps an inactive entry, as Go does, so control stops sending connections to this node. Opening or closing a listener only records the change: the running node sends the newest hash to control on its own, as Go's `ListenService` only edits preferences, so a listener scope that ends by cancellation still withdraws its port.

Once control approves the node, it assigns the Service's addresses through the node's `service-host` capability. The node then routes packets for those addresses to its network stack. The stack processes only TCP covered by an open Service listener, or by one of that listener's connections. Other packets to a Service address are dropped without a reply: an unserved port, another protocol, or an ordinary listener's port, even on the unspecified address. A connection ends if control withdraws the address it uses.

A runtime restart, such as a node-key regeneration or ``TailscaleNode/logout()``, ends Service listeners as it ends other sockets. The node keeps its hosted-Service list across the restart until those listeners close.

## Not supported

HTTP mode, TLS termination, the PROXY protocol, TUN mode and UDP Services are not supported. Pings to a Service address are not answered, as for the node's own addresses. A connection from this node to a Service it hosts goes to another host of that Service, if any, rather than to its own listener.

## Reference behavior

Rust has no Services support. Hosting is a bounded extension that follows Go's tsnet `ListenService` in TCP mode, reviewed at tailscale.com v1.106.3. That includes `ServiceName.Validate`, the tag check, one handler per Service port, and the reference-counted advertisement that `ServiceListener.Close` withdraws. The node also follows the local backend's `vipServicesFromPrefsLocked`, `vipServiceHash`, `handleC2NVIPServicesGet` and `addServiceIPs`, and netstack's `shouldProcessInbound` for Service addresses.

Difference **SV1**: Go's `ListenService` opens a localhost TCP listener and adds a serve-configuration entry that proxies each Service connection to it, so the application sees a loopback peer unless it enables the PROXY protocol. Swift has no serve configuration or localhost proxy. The listener accepts connections directly from the network stack on the Service's addresses, and each stream's endpoints are the Service address and the client's tailnet address. On the wire, the Service list, hash and accepted traffic are Go's. Go's `/vip-services` reply also reports ports from serve-configuration entries the application wrote itself, which Swift does not have.

The live `services` interop scenario runs Go's pinned testcontrol. It makes the Swift node a tagged Service host and checks that control's `GET /vip-services` reply carries the hash in the node's host information. It also checks that a Go client echoes through the Service's name and both addresses.

## See Also

- <doc:NodeSockets>
- <doc:ResolvingNames>

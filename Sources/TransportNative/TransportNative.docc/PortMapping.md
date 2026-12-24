# Mapping a port on the home gateway

Ask the router for a fixed public UDP port with NAT-PMP, PCP or UPnP, so peers can reach this node directly through a NAT that would otherwise block them.

## Overview

A home router translates addresses (NAT): a packet from the internet is delivered only if it answers one that a device inside sent. Two peers can usually open a path by sending to each other's STUN address at the same time. That fails when both routers choose a new port for every destination, and traffic stays on a DERP relay.

A *port mapping* avoids the problem: the router agrees to forward one of its public ports to the node until the lease ends. The node advertises the public address as a `portMapped` endpoint, before its STUN endpoint, and tells control which services the router offers (`NetInfo`). Peers need no change; they ping the endpoint like any other.

``PortMapper`` is an actor with one structured runner, ``PortMapper/run(onReport:)``, started beside the node's other direct-transport services. Requests leave from their own short-lived socket and name the WireGuard port in their body, as in Go, so the traffic socket is not shared. All waiting uses the injected clock.

## The three protocols

| Protocol | Transport | Request |
| --- | --- | --- |
| NAT-PMP (RFC 6886) | 2–16 byte UDP messages to port 5351 | ``NATPMP`` |
| PCP (RFC 6887), its successor | 24–60 byte UDP messages to port 5351, with a nonce that identifies the mapping | ``PCP`` |
| UPnP IGD | A UDP multicast search, an XML device description over HTTP, then SOAP (XML over HTTP POST) | ``UPnPGateway`` |

One probe asks for all three and waits 250 ms. The order is Go's: NAT-PMP, else PCP, else UPnP. If NAT-PMP or PCP refuses, the attempt ends; if it does not answer, UPnP is tried. An answer is trusted for ten minutes.

Among a UPnP router's services, the first that is connected and has a public address wins. The external address is read before the mapping is made, because some routers create only permanent mappings (faults 402 and 725 are retried that way) and one made before a failure would be forgotten.

## Schedule

- A lease is requested for two hours and renewed after half of what was granted, asking for the same port. A lease that cannot be renewed is withdrawn when it ends.
- With a mapping, the gateway is asked again at least every ten minutes, and a lost mapping is requested again on the same port. NAT-PMP and PCP answers carry the gateway's uptime counter: one that has fallen behind the elapsed time (RFC 6886 section 3.6, RFC 6887 section 8.5) means a restart, or for PCP also a new public address. UPnP has no counter, so the node looks its mapping up, also just before a renewal: a gateway that then reports a lost mapping or an unusable public address is told apart from one that does not answer, whose lease stays until it ends.
- A new public address is adopted at that check. It is therefore up to ten minutes late.
- Without one, checks back off from 20 seconds to ten minutes.
- One UPnP attempt has Go's five seconds for all its requests. Once they are used up, or the attempt is cancelled, no further service or device is asked; deleting a mapping has its own limit.
- A changed gateway, local address or interface withdraws the old address, releases its mapping, resets the schedule and checks at once. So does leaving a network and returning to one with the same addresses, because many home networks use the same ones. A check still waiting for the old gateway then starts no renewal there; it only deletes what that gateway may have granted.
- Stopping the node deletes the mapping. The request ignores task cancellation, because the runner has already been cancelled by then. A mapping request whose answer never arrived is deleted too, because the gateway may have acted on it, and so is a lease from before a switch between NAT-PMP and PCP. A process that crashes deletes nothing: its lease expires, but a permanent UPnP mapping stays on the router.
- UPnP deletes by external port alone, whoever owns it. The node therefore looks the entry up first and never deletes one that forwards elsewhere. If the router cannot say, only a mapping it had confirmed is deleted. The two steps are separate requests, so another device could still take the port between them.
- A version 2 UPnP router may choose another port than the one asked for. If that answer is lost, the node does not know the port, and the mapping stays until its lease ends.
- An address that the internet cannot route to, such as a private or carrier-shared one, means a second NAT in front of the gateway. The node then advertises no mapping and leaves none behind. This also applies when an established mapping's public address becomes one of these.

## When mapping is off

- The host has no private IPv4 default gateway with a local address on the same network, as on most servers. Android has no network monitor here, so it never maps.
- The environment has a true `TS_DISABLE_PORTMAPPER`, as in Go, whatever the application chose. The repository's test runner sets it.
- `NodeConfiguration.mapsPorts` is false. That is the default on iOS, tvOS, watchOS and visionOS, where contacting the router shows the system's local-network permission prompt, which an application should choose to do. macOS maps by default, as in Go; an application there can see the same prompt and can turn mapping off.
- Control's `debug-disable-upnp` node attribute turns off UPnP only, for later attempts.

## Reading gateway XML

Foundation's XML parser is a separate library that brings all of Foundation and libxml2 on Linux, so ``XMLElement`` reads the small part UPnP needs: elements, attributes (syntax checked, then dropped; their character references are not read), text, CDATA, comments, processing instructions, and the predefined and numeric character references. Prefixes are removed from names, because routers use them inconsistently.

A device on the local network is not trusted. A document is limited to 256 KiB, 32 levels and 4,096 elements. A document type or custom entity is an error, so entity expansion and external entities do not exist. Only UTF-8 is accepted. The wire fuzzer covers this reader and the binary formats.

HTTP is equally narrow: numeric hosts only, no DNS and no redirects, and the same body limit. The description and every control request go to the gateway's own address, whatever host the reply or the description names.

## Reference behavior

tailscale-rs has no port mapper. This follows Go v1.106.3 `net/portmapper` and the parts of `huin/goupnp` it uses. **PM1** records the differences:

- Go probes again with every STUN round, about every 20–26 seconds. Swift uses the schedule above, which sends far less to a router that offers nothing.
- Go accepts a NAT-PMP or PCP probe reply from any address with the right port. Swift accepts it only from the gateway, as both RFCs require.
- A NAT-PMP release sends external port zero, as RFC 6886 requires. Go sends the mapped port.
- Go compares an uptime counter only with its value when the mapping was made, so it can miss a restart, and it does not check a UPnP mapping before renewal. Swift applies the RFC rules and looks the mapping up.
- Go takes a NAT-PMP mapping's public address from when it was made, advertises private and carrier-shared addresses, and forgets a request that was cancelled or went unanswered. Swift updates, withholds and deletes these.
- A grant with a zero lifetime or port is a refusal rather than a mapping.
- Go deletes a UPnP mapping without looking up its owner and follows control URLs to any host. Swift does neither.
- After a gateway refuses PCP, Go reports PCP as available while it trusts the earlier answer. Swift keeps reporting it as unavailable.
- The HTTP and XML limits, and the Apple device default above.

Tailcat does not map ports.

## Validation

`TransportTests` ports Go's codec, discovery, service-selection and mapping cases with that revision's router responses, and drives the schedule with a manual clock. `scripts/interop/live.py run port-mapping` puts a complete node and Go `tailscaled` behind routers that pick a random port for every flow and drop unsolicited packets. The path stays on the relay without a mapping, or with `mapsPorts` off, and becomes direct with each of the three protocols, and every mapping is released. The unit tests also pass on macOS 26. No physical router has been tested.

## Topics

### Mapping

- ``PortMapper``
- ``PortMappingReport``
- ``GatewayRoute``
- ``PortMappingTransport``

### Protocols

- ``NATPMP``
- ``PCP``
- ``UPnPGateway``
- ``UPnPService``
- ``XMLElement``

# ``Tailcat``

Connect two processes over Tailscale's WireGuard data plane without the Tailscale control plane, interoperating with Go `tailcat`.

## Overview

A ``Server`` listens through a DERP relay and prints a short address. A ``Client`` given that address announces itself through the relay, then opens TCP and UDP sockets to the server over an end-to-end WireGuard tunnel. NAT traversal upgrades the path to direct UDP when it can; DERP remains the relay of last resort. There is no account, no control server and no change to the host's routes, DNS or interfaces: all networking is in-process.

The product reuses the native data plane, userspace network stack and socket types of the `Tailscale` product. Tailcat has its own addressing, discovery and authorization; MagicDNS, tailnet ACLs and managed `.ts.net` certificates do not apply.

## Topics

### Essentials

- <doc:TailcatGettingStarted>
- <doc:TailcatAddresses>
- <doc:TailcatRendezvous>

### Endpoints

- ``Server``
- ``ServerConfiguration``
- ``Client``
- ``ClientConfiguration``

### Forwarding and datagrams

- ``TCPForwarder``
- ``UDPForwarder``
- ``UDPConnection``
- ``UDPConnectionSender``
- ``UDPConnectionReceiver``

### Identity and relays

- ``Identity``
- ``RelaySelection``
- ``RelayRegion``
- ``RelayNode``
- ``defaultDERPMapURL``

### Errors

- ``TailcatError``

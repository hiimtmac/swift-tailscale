# Connections through proxies

Reach control, DERP relays and ACME through the HTTP CONNECT or SOCKS5 proxy the environment names, as Go's node and Tailcat do.

## Overview

tailscale.com `feature/useproxy` (`net/tshttpproxy`) makes Go's control client, derphttp client and default HTTP client use proxies from the environment, and its `netns` dialer adds `ALL_PROXY` SOCKS5 to raw dials. `tailscaled`, `tsnet` and Go Tailcat all link it. ``ProxyConfiguration`` reads the same variables, with the precedence and matching rules of golang.org/x/net v0.62.0, which Go uses. It is applied to:

- the node's control connections: the `/key` fetch and the TS2021 Noise upgrade (`ControlSocket`, after Go's `controlhttp` transport);
- every relay connection and region latency probe, for the node and for Tailcat (Go's netcheck dials probes through the same path);
- managed-certificate ACME requests, as Go's ACME client uses `http.DefaultClient`;
- Tailcat's DERP map fetch, as Go's `http.DefaultClient` would.

The node takes its proxies from `NodeConfiguration.proxies`, which defaults to the process environment; Tailcat always reads the environment. Direct UDP paths and STUN are never proxied, so a node that reaches the internet only through a proxy relays its traffic over DERP, as in Go. The DERP-over- WebSocket fallback stays Tailcat-only, as Go keeps it out of `tailscaled` and `tsnet` (TC12).

## Which proxy

For a relay node, Go first asks x/net `httpproxy` for an `https` request to the node's TLS name; for control, for a request to the control URL with its own scheme:

- The proxy comes from `https_proxy`, then `HTTPS_PROXY`; the lowercase name wins, as in httpproxy.
- `localhost` and loopback addresses are never proxied. `localhost` matches in any capitalization; x/net compares an ASCII host case-sensitively (TC12).
- `no_proxy`/`NO_PROXY` entries are skipped: `*`, CIDR prefixes, IP addresses and domain suffixes (`example.com` also matches subdomains, `.example.com` only subdomains, `*.` a leading wildcard), each optionally with a port.
- A value without a scheme and host is read as `http://value`.

With an HTTP proxy, Go's `dialNodeUsingProxy` tunnels to the node's *host name*: no IPv4/IPv6 race, and the proxy resolves the name. It writes exactly:

```
CONNECT <host>:<port> HTTP/1.1
Host: <host>:<port>
Proxy-Authorization: Basic <user:password>
```

The authorization line is sent only when the proxy URL names a user and a password. An `https` proxy URL is reached over TLS, verified with the system roots. Any other scheme is spoken to as a plain HTTP proxy, as Go does. Only status 200 opens the tunnel; TLS to the relay then runs inside it, with the relay's own certificate checks unchanged.

Without an HTTP proxy, x/net/proxy `FromEnvironment` applies to each TCP dial:

- `ALL_PROXY`, then `all_proxy`, if it is a `socks5` or `socks5h` URL (port 1080 by default);
- unless `NO_PROXY`/`no_proxy` bypasses the dial's host, with `PerHost`'s simpler rules: exact names, `*.` zones, IP addresses and CIDR prefixes.

The SOCKS5 CONNECT names the address the dial would have used, or the host name for a DNS entry; for control, the dial plan's address when one is chosen. RFC 1929 credentials are offered only when the URL has a user. The DERP map fetch uses `http_proxy`/`HTTP_PROXY` for `http` URLs as an absolute-form request, and a CONNECT tunnel for `https` URLs, but not `ALL_PROXY`, as Go's default HTTP client does.

## Control requests

Go's control dial runs through an `http.Transport` with `tshttpproxy.ProxyFromEnvironment`, so the request's scheme decides:

- An `https` control URL with an HTTP proxy is tunneled with the CONNECT request above to `<host>:<port>` (IPv6 literals bracketed), then TLS to the control name runs inside the tunnel.
- An `http` control URL with `http_proxy`/`HTTP_PROXY` is sent to the proxy itself in absolute form, `POST http://<authority>/ts2021` and `GET http://<authority>/key?v=…`, with `Proxy-Authorization` when the proxy URL has credentials. The proxy must forward the `101 Switching Protocols` upgrade.
- Otherwise `ALL_PROXY` applies to the TCP dial as above.

Go also dials port 80 first with a delayed 443 fallback; Swift dials the control URL's own scheme and port, as tailscale-rs does, so only these cases apply. An `https` control URL that names an IP address is refused through a tunnel: without SNI, NIOSSL would compare the certificate with the proxy's address rather than the URL's.

## The handshake handler

The internal `ProxyHandshake` handler runs on the event loop of a channel connected to the proxy. It writes the CONNECT request or the SOCKS5 greeting, parses the reply, including split reads and SOCKS5's variable-length bound address, and removes itself. The caller then installs TLS to the relay on the same channel. A proxy that sends bytes before the client has spoken fails the handshake: Go's `bufio.Reader` would silently drop them, which would corrupt the tunnel either way. ``ProxyError`` names each failure. ``ProxyTunnel`` connects to the proxy (over TLS for an `https` proxy URL) and runs the handler for both control and relay callers.

## Not ported

- Windows and Apple system proxy settings, WPAD and Go's `TS_DEBUG_FAKE_PROXY_AUTH`.
- IPv4-mapped IPv6 addresses are matched as distinct from IPv4 in `no_proxy`, whereas Go's `net.IP.Equal` treats them as equal.

## Topics

- ``ProxyConfiguration``
- ``ProxyURL``
- ``ProxyRequest``
- ``ProxyError``
- ``ProxyTunnel``

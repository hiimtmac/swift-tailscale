# Proxy protocols

The exact SOCKS5 and HTTP CONNECT subset the proxy accepts, how it authenticates clients and how it chooses the destination.

## Overview

Both frontends do the same job: authenticate a local client, learn the destination host and port, ask the node to connect, report success or failure, and then forward opaque bytes. SOCKS5 (RFC 1928, with RFC 1929 username and password authentication) is a small binary protocol understood by most native networking stacks, including WebKit. HTTP CONNECT (RFC 9110) asks an HTTP proxy to open a tunnel and is what HTTP clients such as AsyncHTTPClient and URLSession use for both `http://` and `https://` URLs. After either handshake the proxy never looks at the bytes again, so TLS, HTTP and the client's Host, SNI and certificate checks stay entirely client-owned.

Only TCP connections are supported. SOCKS BIND and UDP ASSOCIATE, general HTTP forwarding with absolute URLs and unauthenticated access are not implemented.

## Credentials

Each ``LocalProxy`` generates ``ProxyCredentials`` once: a 128-bit random username and a 256-bit random password, each rendered as fixed-width lowercase hexadecimal. SOCKS5 compares both fields, and HTTP compares the whole Basic token, without exiting early on the first differing byte; the username and password results are combined only after both comparisons run. Printing, debug-printing or dumping ``ProxyCredentials`` redacts the password.

## SOCKS5

| Step | Client sends | Proxy accepts | Reply |
| --- | --- | --- | --- |
| Greeting | Version 5, method list | Version 5 and method 2 (username/password) offered | `05 02`; otherwise `05 FF` and close |
| Authentication | Version 1, username, password | Both nonempty and matching | `01 00`; otherwise `01 01` and close |
| Request | Version 5, command, reserved 0, address, port | CONNECT (command 1), nonzero port | Success after the dial, failure otherwise |

The request address may be IPv4 (type 1), IPv6 (type 4) or a domain name (type 3) of 1–255 printable ASCII bytes without spaces. The protocol's one-byte length fields bound credentials and names; the decoder buffers at most 513 bytes. Failures use the RFC reply codes:

| Condition | Reply code |
| --- | --- |
| Bad version or reserved byte, malformed name, port zero, dial failure | 1, general failure |
| Command other than CONNECT | 7, command not supported |
| Unknown address type | 8, address type not supported |

A success reply carries the local tailnet endpoint of the new connection. Bytes the client sends after the request are forwarded once the dial succeeds.

### Go-compatible SOCKS5 mode

A Go-compatible SOCKS5 server can use this parser, the reply encoding, `ProxyInput` and the transfer pump through `@_spi(AdapterSupport)`. It selects `SOCKSDecoder(authentication: .none, allowsUDPAssociate: true)`, as Go's net/socks5 serves: method 0 instead of 2, and UDP ASSOCIATE decoded as `ProxyMessage.associate` (its address may be 0.0.0.0:0). ``LocalProxy`` always builds the decoder with its credentials and CONNECT only, so the table above is unchanged for it, and the transfer pump and tunnel bytes are the same code.

## HTTP CONNECT

HTTP parsing is delegated to NIO's HTTP/1 request decoder. The proxy then accepts only this subset, answering anything else with an error status and `Connection: close`:

| Requirement | Otherwise |
| --- | --- |
| Method is CONNECT | `405 Method Not Allowed` |
| Exactly one `Proxy-Authorization: Basic` header with the instance's token | `407 Proxy Authentication Required`, with `Proxy-Authenticate: Basic realm="tailscale"` |
| HTTP/1.1, exactly one Host, no Content-Length, Transfer-Encoding or body | `400 Bad Request` |
| Authority form `host:port`, at most 512 bytes, no user information, path, query, fragment, percent-encoding or scope | `400 Bad Request` |
| Total header at most 8 KiB, each field at most 2 KiB, at most 32 fields | `400 Bad Request` |
| Dial succeeds | `502 Bad Gateway` |

A successful dial is answered with `HTTP/1.1 200 Connection Established`.

### Choosing the destination

The CONNECT authority alone selects the destination; Host can confirm it but never redirect it. Host must equal the authority, or the authority's host without its port. AsyncHTTPClient 1.36.2 through 1.37.0 sends that portless spelling. A bracketed IPv6 literal, `[fd7a:115c:a1e0::1]:443`, must contain an IPv6 address.

Apple URLSession on macOS and iOS 27 sends an IPv6 target unbracketed, as `CONNECT fd7a:115c:a1e0::1:9080` with an identical Host. Because CONNECT always carries a port, an authority with more than one colon is read as its final field being the port and the remainder being a whole, unscoped IPv6 address. Host must then equal that authority, or the bracketed address without its port. Both IPv6 forms reject a literal that parses as an IPv4 address; IPv4 targets use the plain `a.b.c.d:port` form.

### Bytes that arrive with the request

A client may send tunnel bytes, such as a TLS ClientHello, in the same segment as its CONNECT request. After the request the proxy installs a byte forwarder and removes the HTTP decoder, which NIO completes on a later event-loop turn and which then forwards any bytes it had buffered. The header limit counts only up to the blank line ending the header, so coalesced payload does not count against it; the decoder may hold up to one 16 KiB socket read of payload during the handoff. If the client's FIN arrives before the handoff completes, the proxy holds the end-of-input event until those bytes are forwarded, so they are not lost.

## Reference behavior

Reference difference **PX1**. The proxy implements an authenticated, TCP-only subset of a SOCKS5 server. Authentication is mandatory because the listener is reachable by every local process, and any of them could otherwise use the node's tailnet identity.

The Rust reference at the reviewed tailscale-rs pin has no managed proxy, so there is no Rust behavior to follow. Tailscale Go v1.104.2 (`e26db7a5797683ec99ad1516c40b628c7f2dfd71`) `net/socks5` is the selected behavior reference for SOCKS authentication, EOF and reset handling. Go also offers a no-authentication mode and UDP ASSOCIATE; those, and Go's UDP tests, are outside this subset. HTTP CONNECT follows RFC 9110 and RFC 7617 directly; Go has no matching CONNECT server to compare against.

These Go tests are ported in `Tests/TailscaleProxyTests`:

| Go test | Swift expectation |
| --- | --- |
| `TestReadPassword` | Credential parsing and rejection, including no authentication offered |
| `TestTCPHalfClose` | EOF in one direction keeps the other direction open |
| `TestTCPBackendReset` | A read failure cancels and joins the other direction |
| `TestTCPBackendResetMidResponse` | A failed write lets the opposite reader drain a full 16 MiB response first |

The reset tests are adapted at the structured pump boundary described in <doc:ProxyConnectionLifecycle#Forwarding>; they do not reproduce an OS `SO_LINGER` reset. The Go license in `THIRD-PARTY-NOTICES.md` covers the ported test behavior.

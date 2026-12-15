# DERP over WebSocket

Carry DERP's byte stream in WebSocket messages when a proxy refuses DERP's own HTTP upgrade.

## Overview

Some sandboxes, such as ChatGPT Work's, reach the internet only through an HTTP proxy that intercepts TLS. Such proxies forward WebSocket upgrades, which browsers need, but refuse the `Upgrade: DERP` request every native DERP client sends. Browsers already speak DERP inside a WebSocket with the `derp` subprotocol, and Go's `derper` serves it (`derpserver.AddWebSocketSupport`). tailscale.com `6a92f86aceb2` added the client side as the opt-in `feature/derpwebsocket`, which Go Tailcat links and `tailscaled` and `tsnet` do not. ``DERPUpgrade/webSocket`` is the Swift equivalent. Only Tailcat selects it, through the dataplane's `NativeDERPConnector`.

## The handshake

After TLS, the internal upgrade handler, configured by `WebSocketUpgrade`, sends, in place of the DERP upgrade:

```
GET /derp HTTP/1.1
Host: <serverName>[:<port>]
Connection: Upgrade
Upgrade: websocket
Sec-WebSocket-Version: 13
Sec-WebSocket-Key: <16 random bytes, base64>
Sec-WebSocket-Protocol: derp
```

The response must pass the checks coder/websocket v1.8.15, Go's client library, makes:

- status 101;
- `Upgrade: websocket` and `Connection: Upgrade` tokens;
- the RFC 6455 `Sec-WebSocket-Accept` value (base64 of SHA-1 of the key and the protocol GUID, from swift-crypto's `Insecure.SHA1`);
- no subprotocol other than `derp`;
- no extension, since compression stays off as in Go.

Failures throw the same ``ConnectionError`` values as the DERP upgrade, and bytes that arrive with the response reach the frame decoder.

## The byte stream

The internal `WebSocketByteStream` handler sits between NIO's WebSocket frame codec and the caller's byte stream. It works like tailscale.com/net/wsconn's `NetConn` with binary messages:

- Inbound binary and continuation payloads become bytes in order, since DERP framing ignores message boundaries.
- Pings are answered with pongs.
- A close frame, a text message or a reserved opcode ends the connection with a close frame.
- Outbound bytes become masked binary messages of at most 16 KiB. The derper's WebSocket keeps coder/websocket's default 32,768-byte read limit, and a batch of DERP frames can exceed it.

The DERP client above the stream is unchanged; it reads the server key from the greeting, as Go does when it cannot use its TLS fast start.

## When it is used

Go's derphttp client tries the DERP upgrade first. If that exchange fails after TLS succeeded (a non-101 status, or a read or write error), ``ConnectionError/upgrade(_:)`` in Swift, it redials and upgrades to a WebSocket. Once that works, it keeps using WebSockets for the region's reconnects until one fails, then starts over. `NativeDERPConnector` does the same per region. A failure after the relay session started is an ordinary disconnect, not a reason to switch.

## Topics

- ``DERPUpgrade``
- ``HTTPTransport/configureHTTP(on:authority:upgrade:)``
- ``ConnectionError/upgrade(_:)``

# Control-to-node requests

How a node answers the HTTP requests control sends it over the map stream.

## Overview

Control sometimes needs to ask a node something, for example which Tailscale Services it advertises. Tailscale calls these control-to-node (c2n) requests. Control cannot connect to a node, so it sends the request inside the map stream: a map response carries a `PingRequest` whose `Types` is `c2n`, whose `Payload` is a serialized HTTP/1.1 request, and whose `URL` says where to post the answer. The node runs the request through its handler table and posts the serialized HTTP/1.1 response to that URL over the same Noise connection. The URL's host is only the `Host` header; control sends `unused`.

``ControlLifecycle`` looks at every map response, keepalives included, and answers each new URL once, across reconnects; a request without a URL or with the previous request's URL is ignored. Each request is answered concurrently in a child task of the lifecycle, so a slow handler delays neither the map stream nor other requests. A handler gets the deadline that the request's `C2n-Handler-Timeout` header names in Go's duration syntax, one minute by default, and is cancelled when it passes; its response is still awaited and posted. The post has a one-minute deadline, and its reply status is not checked. A request that does not parse, or that arrives while no session is active, is dropped with a debug log line.

``C2NRouter`` matches a request as Go does: a handler registered for the method and path, then one for the path with any method, then the first matching prefix. An unmatched path that a handler serves with another method gets 405 `bad method`, any other 400 `unknown c2n path`. Every node serves `/echo`, which returns the request body. The node also serves `GET /vip-services` (Go's `handleC2NVIPServicesGet`), the Tailscale Services it hosts and their hash as JSON, which control fetches when the node's `Hostinfo.ServicesHash` changes. Handlers Go registers for features this library does not have, such as log upload, profiling, Tailnet Lock and LocalAPI, are absent and answer 400.

Ping requests of other types (Go's HEAD pings to a URL, and TSMP, disco, ICMP and PeerAPI pings that report a path to a peer) are not answered.

## Reference behavior

tailscale-rs decodes `PingRequest` but answers no ping requests. The behavior follows Go v1.106.3: `control/controlclient/direct.go` (`isUniquePingRequest`, `answerPing`), `feature/c2n/c2n.go` (`answerC2NPing`) and `ipn/ipnlocal/c2n.go` (`handleC2N`, `handleC2NEcho`). ``C2NRequest`` parses the payload as `net/http.ReadRequest` does; a body shorter than its declared length, or a malformed chunked body, reaches the handler as the bytes before the failure, which is what Go's handlers read before ignoring the read error. Go's response recorder omits `Content-Length` and sniffs a `Content-Type` when a handler sets none; ``C2NResponse`` always states the length, which Go's `http.ReadResponse` reads the same way, and handlers set any content type explicitly. Go's live test `TestC2NPingRequest` is reproduced by the `services` interop scenario against Go's `testcontrol`.

## Topics

- ``C2NRouter``
- ``C2NRequest``
- ``C2NResponse``

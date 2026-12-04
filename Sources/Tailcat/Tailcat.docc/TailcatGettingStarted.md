# Getting started with Tailcat

Serve a port to one or more clients identified only by a Tailcat address.

## Overview

Both endpoints are actors that you run as a child task, as with a tailnet node. Socket operations started meanwhile wait for the endpoint to come up.

```swift
import Tailcat

let server = Server(configuration: ServerConfiguration())

try await withThrowingTaskGroup { services in
    services.addTask { try await server.run() }
    print("tailcat address: \(try await server.address)")
    try await server.withTCPListener(port: 80) { listener in
        try await listener.withConnection { stream in
            try await stream.writeAll(Array("hello from Swift\n".utf8))
            try await stream.finishSending()
        }
    }
    await server.shutdown()
    try await services.waitForAll()
}
```

The client side:

```swift
let client = try Client(address: address)
try await withThrowingTaskGroup { services in
    services.addTask { try await client.run() }
    let greeting = try await client.withTCPConnection(port: 80) { stream in
        try await stream.receive()
    }
    await client.shutdown()
    try await services.waitForAll()
}
```

Streams, listeners and UDP sockets are the `Tailscale` product's types: borrowed within a scope, closed when it ends, with sending and receiving halves usable from sibling tasks. Socket failures are `NodeError` values inside `SocketScopeError`; endpoint failures are ``TailcatError``. To call those types' members or match their errors, also add the `Tailscale` product and `import Tailscale`.

Vapor and HummingbirdCore also declare `Server`, and Vapor `Client` and `ServerConfiguration`. In a file that imports one of them, qualify Tailcat's types: `Tailcat::Server(configuration: Tailcat::ServerConfiguration())`.

An endpoint runs once: after ``Server/run()`` or ``Client/run()`` returns or throws, create a new endpoint to start again.

## Discover and finish a connection

Use `Client.discoverAddress(for:lookupTXT:)` to find a peer address in a hostname's first `tailcat=` TXT record. Supply an asynchronous lookup that returns complete records and controls its own deadline. You can pass the result directly to `Client(address:)`.

Before shutting down a finite endpoint, call `stream.finishSendingAndDrain(timeout: .seconds(5))` inside the connection scope to wait for the remote TCP stack to acknowledge the data and FIN. A peer application can confirm processing with its own protocol response.

## Choose a relay

By default a server behaves like Go's: ``Server/run()`` fetches the public Tailcat DERP map (``defaultDERPMapURL``), measures each region's latency and listens on the fastest, falling back to a random region when none answers within five seconds. ``ServerConfiguration/relay`` can instead name a map region (``RelaySelection/region(id:)``) or give your own relay (``RelaySelection/custom(_:)``, for example Tailscale's `derper`), which needs no map. ``Server/address`` is available once the region is chosen and always embeds it, so clients need no map for it. A saved Go identity records its choice in ``Identity/relay``.

Go's CLI prints a short address naming only a region ID by default. A ``Client`` accepts it and fetches the map (``ClientConfiguration/derpMapURL``) when it runs; ``Client/resolve(address:derpMapURL:)`` turns it into a self-contained address ahead of time, as Go's `Addr.Resolve` does. ``Client/isValidAddress(_:)`` checks that a string decodes as an address, as Go's `ParseAddr` does, without building a client. Fetched maps are cached in memory for an hour, revalidated with their ETag afterwards and used stale if a later fetch fails, as in Go.

Relay connections verify TLS. A node marked `InsecureForTests`, as Go test relays are, is still verified by native Swift; trust the relay's certificate through the platform instead.

## Keep an identity

Each run generates a new key and address unless you supply an ``Identity``. Persist it to keep the address stable across restarts. Unless the configuration sets them, the server uses the identity's relay and its pre-shared-key choice, as Go's `serve --key` does:

```swift
let path = "/var/lib/app/tailcat/server.private.json"
let identity = try await Identity(contentsOfFile: path)  // or Identity(), then write(toFile:)
let server = Server(configuration: ServerConfiguration(), identity: identity)
```

Endpoints borrow the identity and copy its keys, so one identity can create several clients.

The file is Go's `tailcat.PrivateKey` JSON, compatible with `tailcat genkey` and `--key`. It contains the private key and the pre-shared key; it is written owner-only and an existing file is replaced only with `overwrite: true`.

``Identity/init(relay:presharedKey:)`` makes an identity as `genkey` does, recording its relay: ``RelaySelection/automatic`` to choose by latency at each start, a fixed region, or a custom region embedded in the address; nil makes a client identity. ``RelayRegion/regions(derpMapURL:)`` lists the DERP map's regions and ``RelayRegion/nearest(among:)`` measures the fastest, for a region fixed when the identity is created. ``Identity/address`` is the address the saved information encodes, as `genkey` prints it.

## Authorize clients

By default any client that knows the address may connect: the address carries the server's node key and a WireGuard pre-shared key, so treat it as a secret. To restrict clients, set ``ServerConfiguration/allowClient`` to decide by the client's node public key (``ServerConfiguration/allowedClients(_:)`` builds the decision for a fixed list, as Go's `serve --allow` does), and give each client a persistent ``Identity`` whose ``Identity/publicKey`` you allow. ``Server/clientPublicKey(for:)`` names the authenticated client of an accepted stream. This is transport identity only; application protocols such as SSH keep their own authentication.

## Reference behavior

Reference difference **TC5**. Go's JSON decoding of a `tailcat.PrivateKey` leaves a missing or zero private key zero, and Go's server and client then generate a fresh key, so a damaged key file silently becomes a new identity and address. ``Identity/init(json:)`` rejects it with ``TailcatError/invalidIdentity``. Swift also derives the stored public keys from the private key instead of keeping stored values; Go replaces them the same way when it serves. Every other row of the pinned Go `e00cdde` identity fixture loads and re-exports byte-for-byte.

## Topics

### Related

- <doc:TailcatAddresses>
- <doc:TailcatRendezvous>

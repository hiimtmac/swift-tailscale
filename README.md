# Swift Tailscale

[![Swift version compatibility](https://img.shields.io/endpoint?url=https%3A%2F%2Fswiftpackageindex.com%2Fapi%2Fpackages%2Fhiimtmac%2Fswift-tailscale%2Fbadge%3Ftype%3Dswift-versions)](https://swiftpackageindex.com/hiimtmac/swift-tailscale)
[![Platform compatibility](https://img.shields.io/endpoint?url=https%3A%2F%2Fswiftpackageindex.com%2Fapi%2Fpackages%2Fhiimtmac%2Fswift-tailscale%2Fbadge%3Ftype%3Dplatforms)](https://swiftpackageindex.com/hiimtmac/swift-tailscale)

A Swift implementation of Tailscale networking for applications. Embed a node, resolve tailnet names, and open TCP or UDP sockets without running a separate Tailscale daemon or changing the host's routing and DNS configuration.

The implementation follows reviewed [tailscale-rs](https://github.com/tailscale/tailscale-rs) revisions, with Go Tailscale as the authority for wire behavior. Swift products do not build or link Rust or Go.

**Status: 0.x, in development.** APIs can change between releases, including in source-breaking ways.

## Start here

- [Use the library](docs/USING.md): choose a product and run an example.
- [Learn how it works](Sources/Tailscale/TailscaleSystems.docc/Tailscale.md): an ordered guide to the networking concepts and the Swift ownership model.
- [Browse the documentation](docs/README.md): usage, design and contributor references.

## Requirements

Swift **6.4 or newer**. CI uses the version in `.swift-version` on Linux and Xcode's Swift on Apple platforms.

| Platform | Support | Tested |
| --- | --- | --- |
| Linux (arm64, x86_64) | Full | Build, tests, sanitizers and live interoperability with Go and Rust peers in CI |
| macOS, iOS, tvOS, watchOS, visionOS 26+ | Full | Build and tests on macOS 27 and the iOS 26 and 27 Simulators; tvOS, watchOS (including 32-bit `arm64_32`) and visionOS builds only. Physical devices and energy use are not tested yet |
| Android (Swift SDK) | Userspace networking | Cross-build and tests on an emulator |
| Browser (WebAssembly) | Experimental, `TailscaleBrowser` only | Browser tests in Chromium and Firefox; relay connections only |

Apple builds substitute a few Swift 6.4 APIs that Apple ships only in its 27 runtimes ([Apple 26 compatibility](docs/APPLE-26-COMPATIBILITY.md)). The Vapor adapter requires Apple 27, as Vapor 5 does. Embedded Swift is not supported.

## Using Swift Tailscale

Add the package and select the products your target needs:

```swift
dependencies: [
    .package(url: "https://github.com/hiimtmac/swift-tailscale.git", .upToNextMinor(from: "0.1.0")),
],
targets: [
    .executableTarget(
        name: "MyApp",
        dependencies: [.product(name: "Tailscale", package: "swift-tailscale")]
    ),
]
```

`from: "0.1.0"` would also accept 0.2.0 and later. The SSH, Vapor and browser adapters have no tagged releases because they use changes that no upstream release contains, so pin them by revision as their READMEs describe. To start from the revisions this package was tested with, copy its `Package.resolved` next to your manifest before running `swift package resolve`.

## Packages

This package holds the core node and the integrations that need nothing beyond its own dependencies. Integrations with other frameworks live in separate packages, so an application resolves only the frameworks it uses. Each adapter package depends on this one.

| Package | Products | Description |
| --- | --- | --- |
| swift-tailscale | `Tailscale` | Embedded node: scoped TCP/UDP sockets, peer and state sequences, MagicDNS, WhoIs, ping and login management |
| | `TailscaleNIO` | Owned TCP streams as bounded SwiftNIO channels |
| | `TailscaleProxy` | Managed, authenticated loopback SOCKS5 and HTTP CONNECT proxy |
| | `TailscaleURLSession` | Apple URLSession configured through the proxy |
| | `TailscaleHTTPS` | Managed tailnet HTTPS certificates and server TLS configuration |
| | `Tailcat` | Point-to-point tunnels with Go [`tailcat`](https://github.com/tailscale/tailcat) peers, without a control server (still being tested) |
| [swift-tailscale-async-http-client](https://github.com/hiimtmac/swift-tailscale-async-http-client) | `TailscaleAsyncHTTPClient` | AsyncHTTPClient requests through the tailnet |
| [swift-tailscale-hummingbird](https://github.com/hiimtmac/swift-tailscale-hummingbird) | `TailscaleHummingbird` | Serve Hummingbird 2 routes over tailnet TCP |
| [swift-tailscale-vapor](https://github.com/hiimtmac/swift-tailscale-vapor) | `TailscaleVapor` | Serve Vapor 5 applications over tailnet TCP |
| [swift-tailscale-grpc](https://github.com/hiimtmac/swift-tailscale-grpc) | `TailscaleGRPC` | Client and server transports for gRPC Swift 2 |
| [swift-tailscale-ssh](https://github.com/hiimtmac/swift-tailscale-ssh) | `TailscaleSSH` | In-process SSH services authenticated by tailnet identity |
| [swift-tailscale-service-lifecycle](https://github.com/hiimtmac/swift-tailscale-service-lifecycle) | `TailscaleServiceLifecycle` | Swift Service Lifecycle composition for nodes, proxies and clients |
| [swift-tailscale-browser](https://github.com/hiimtmac/swift-tailscale-browser) | `TailscaleBrowser` | Experimental browser HTTPS over tailnet relays (WebAssembly) |
| [swift-tailscale-examples](https://github.com/hiimtmac/swift-tailscale-examples) | — | Hummingbird and Vapor servers with SSH admin commands and gRPC sync, plus iOS, Android, browser and command-line clients |

`_`-prefixed products and `@_spi` symbols exist so these packages can share implementation details. Applications should not use them.

System VPN backends, terminal rendering and full tsnet parity are out of scope.

## Security limitations

- **Tailnet Lock trusts the first contact.** On a tailnet with Tailnet Lock enabled, the node drops peers that no trusted key signed, so the control server cannot add devices by itself. The first time it joins, it accepts the lock that control sends, as other Tailscale clients do. If that first download fails, peers are not verified until it succeeds, and `NodeState.tailnetLock` reports it. A node without a key file, and the browser client, start over at each launch. The node cannot turn a lock on or sign other devices; use `tailscale lock` for that. See [Tailnet Lock](Sources/Tailscale/TailscaleSystems.docc/Articles/RunningANode.md#tailnet-lock).
- **Control is trusted for policy.** Packet filters, capability grants and peer addresses come from the control server, as in every Tailscale client.

Report vulnerabilities privately through the repository's **Security** tab, as described in [CONTRIBUTING.md](CONTRIBUTING.md#reporting-security-problems).

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request. Run `make help` for the development commands. Measured results and how to benchmark a change are in [performance](docs/PERFORMANCE.md).

## License

Licensed under [BSD-3-Clause](LICENSE). Code and tests adapted from other projects keep their license texts in [third-party notices](THIRD-PARTY-NOTICES.md).

# Getting started with URLSession

Configure a URLSession to reach tailnet services through the local proxy while URLSession keeps doing everything else.

## Overview

URLSession does not let an application supply its own TCP connections, but on Apple 26 platforms it accepts a native per-session proxy configuration (`URLSessionConfiguration.proxyConfigurations`, using `Network.ProxyConfiguration`). This product fills that configuration from a running `TailscaleProxy` `LocalProxy`, so requests for tailnet names and addresses are tunnelled through the embedded node while the session still owns requests, TLS trust, redirects, caching and connection pooling. There is no proxy process, no global setting, no URL rewriting and no custom `URLProtocol`.

Select the `TailscaleURLSession` library product of this package; it needs no integration traits. Swift 6.4 is required; proxying works on Apple 26 platforms (on Linux the product compiles but throws, see below).

## Configure a session

```swift
import Foundation
import TailscaleProxy
import TailscaleURLSession

let proxy = LocalProxy(protocol: .httpConnect)
// Run `proxy.run(node:)` in a child task, then:
let endpoint = try await proxy.endpoint
let configuration = URLSessionConfiguration.ephemeral
try configuration.useTailscaleProxy(endpoint)
let session = URLSession(configuration: configuration)
let (data, response) = try await session.data(
    from: URL(string: "http://hummingbird-example:8080/index.html")!
)
session.invalidateAndCancel()
```

`useTailscaleProxy(_:matchingDomains:)` works with either proxy protocol and installs the proxy's generated username and password. With the default empty domain list, the proxy applies to every destination. Pass domain suffixes such as `["example.ts.net"]` for split routing: matching hosts use the tailnet and everything else uses the session's ordinary networking. Apple's networking stack performs the matching and follows redirects. Failover to a direct connection is disabled, so a proxied request never silently leaves the tailnet. The node resolves proxied names.

The method replaces only the configuration's proxy list; headers, timeouts, caching and TLS settings are untouched. Configure before you create the session, because URLSession copies its configuration.

It throws ``URLSessionProxyError`` before changing anything:

| Error | Cause |
| --- | --- |
| ``URLSessionProxyError/invalidMatchDomain`` | A domain is empty, longer than 253 bytes, or contains a space, control or non-ASCII byte, `/`, `:`, `@`, `?`, `#` or `\` |
| ``URLSessionProxyError/backgroundSessionUnsupported`` | The configuration has a background identifier |
| ``URLSessionProxyError/platformUnsupported`` | The platform has no per-session proxy API |

## Ownership

The application owns the node, the proxy and every session. Start and authorize the node before requests, keep the proxy running while sessions use it, and invalidate sessions before stopping the proxy and then the node. Several sessions can share one proxy. Configuration does not enroll the node, start a service or take ownership of anything; see <doc:/documentation/TailscaleProxy/ProxyGettingStarted> for enrollment and the proxy's lifetime.

Scope the session to the application's request task:

```swift
let session = URLSession(configuration: configuration)
defer { session.invalidateAndCancel() }
try await performRequests(using: session)
```

Join child request tasks before leaving the scope. URLSession needs no Service Lifecycle conformance or wrapper.

HTTPS stays end-to-end: the proxy forwards opaque TLS bytes and cannot change trust or hostname checks. Do not disable TLS trust or install an authentication delegate to make tailnet HTTPS work; use a certificate the device already trusts, such as one from `TailscaleHTTPS`.

## Platform behavior

- **Background sessions** are rejected because Apple's transfer daemon can outlive the application's embedded node and proxy.
- **Suspension**: suspending an ordinary app can suspend its node. This product provides no NetworkExtension and no background execution.
- **Local destinations**: URLSession connects directly to `localhost`, loopback addresses and the host's own interface addresses, even when the proxy is configured for every destination.
- **App Transport Security** on iOS rejects cleartext HTTP to numeric tailnet addresses unless the app sets `NSAllowsArbitraryLoads`; named hosts can use `NSExceptionDomains`.
- **Linux**: FoundationNetworking has no per-session proxy API. The product compiles there, and configuration throws ``URLSessionProxyError/platformUnsupported`` without changing anything. Use `TailscaleAsyncHTTPClient` for embedded HTTP on Linux.

## Reference behavior

Go's `tsnet.Server.HTTPClient` injects the node's dialer into Go's HTTP transport. URLSession has no supported dialer hook, so this product configures the native per-session proxy instead; this is reference difference **HC1**, shared with `TailscaleAsyncHTTPClient`. The Rust reference has no URLSession adapter. The configuration helper contains no request engine, timer, task, delegate or unsafe networking.

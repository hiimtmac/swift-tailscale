# Fetch the independent Hummingbird example with URLSession

Start the server in one terminal:

```sh
swift run --package-path ../swift-tailscale-hummingbird/Validation/HummingbirdHello Hello
```

On Apple 27, run this single-executable package in another terminal:

```sh
swift run --package-path Validation/HTTP/URLSessionFetch fetch tailnet \
  http://hummingbird-example:8080/index.html
```

Each process enrolls its own ephemeral node. Follow each printed browser-login URL to join the same tailnet. For unattended client enrollment, pass `--auth-key-file /path/to/key.txt` or `--auth-key <key>` to `fetch tailnet`. `--control-url https://headscale.example/` selects a trusted Headscale service; `--hostname my-client` selects the client node's name. Fetch does not read `TS_AUTHKEY` or `TS_CONTROL_URL`. Hello's server CLI is unchanged. Tailnet policy must allow port 8080. Use the printed numeric address or full MagicDNS name when the short name is unavailable. See the [shared command reference](../README.md#client-commands).

The command's task group owns the node and a `LocalProxy` loopback CONNECT proxy on NIO's shared event loops. After enrollment and address readiness, `TailnetRequests` injects the endpoint into an ordinary URLSessionConfiguration and constructs the session; `HTTPRequests` uses that session directly. When the requests finish, the session is invalidated, then the proxy and node shut down in that order. Interrupting the process ends it without that ordered shutdown; the ephemeral node is removed by the control server. Standard certificate validation stays enabled. The code compiles on Linux, but tailnet mode fails before enrollment there. The package depends only on swift-tailscale and swift-argument-parser; Service Lifecycle composition is optional (see [ordinary client configuration](https://github.com/hiimtmac/swift-tailscale-service-lifecycle/blob/main/Sources/TailscaleServiceLifecycle/TailscaleServiceLifecycle.docc/ServiceLifecycleGettingStarted.md#configure-ordinary-clients)).

For an ordinary OS-network control, run `Hello --socket`, then:

```sh
swift run --package-path Validation/HTTP/URLSessionFetch fetch direct \
  http://127.0.0.1:8080/index.html
```

The same bounded workload options as AHC are available: `--requests N` (1–10,000), `--concurrency N` (1–64), `--fresh` and `--bytes N` (1–1,048,576). For example:

```sh
swift run --package-path Validation/HTTP/URLSessionFetch fetch tailnet \
  --requests 8 --concurrency 4 --bytes 1048576 \
  http://hummingbird-example:8080/bytes/1048576
```

The byte workload checks the entire response against Hello's deterministic body, warms the client before timing, and prints batch time and per-request p50/p95. `--fresh` creates a separate ephemeral session for each request. URLSession's `data(from:)` buffers the response before the example checks its 1 MiB size limit; use these workloads with the bounded Hello service. This has different buffering and connection ownership costs from AHC's streaming client and is not a claim of equivalent performance. Linux ordinary-network results cannot establish Apple's native proxy performance.

On macOS, run the same commands with Xcode's Swift; the tailnet mode uses the native URLSession proxy configuration.

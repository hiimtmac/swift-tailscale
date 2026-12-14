# HTTP validation consumers

These standalone SwiftPM packages consume the public root libraries across a real package boundary. Each selects its core and adapter packages through local paths. They are validation consumers, not the project's examples: the [tailnet examples](https://github.com/hiimtmac/swift-tailscale-examples/blob/main/README.md) are the applications to start from.

| Directory | Purpose | Adapter packages |
| --- | --- | --- |
| [HummingbirdHello](https://github.com/hiimtmac/swift-tailscale-hummingbird/tree/main/Validation/HummingbirdHello) | Swift port of the tailscale-rs `examples/axum` server; its routes and `www` assets back the root Axum-parity tests and the HTTP interop scripts | `Hummingbird`, `ServiceLifecycle` |
| [VaporHello](https://github.com/hiimtmac/swift-tailscale-vapor/tree/main/Validation/VaporHello) | The same Axum routes on Vapor 5; root `TailscaleVaporTests` compile its sources | `Vapor`, `ServiceLifecycle` |
| [AsyncHTTPClientFetch](https://github.com/hiimtmac/swift-tailscale-async-http-client/tree/main/Validation/AsyncHTTPClientFetch) | AHC `fetch` client and the live managed-proxy acceptance runner | `AsyncHTTPClient`, `ServiceLifecycle` |
| [URLSessionFetch](URLSessionFetch) | URLSession `fetch` client and the native Apple 27 acceptance consumer | None (core `TailscaleProxy` and `TailscaleURLSession`) |

`scripts/test-tsan.py`, the adapters' own interop scenarios (`make interop SCENARIO=managed-proxy` in the AsyncHTTPClient adapter, `SCENARIO=tcp-bridge` in the Hummingbird adapter) and, in the monorepo, the root `scripts/interop.py run http-examples` build or read these packages; keep their paths in step with any move.

## Client commands

The two HTTP client packages vend one executable named `fetch`, using Swift Argument Parser 1.8.2. This dependency belongs only to the examples, not the libraries. Run from the repository root; substitute `../swift-tailscale-async-http-client/Validation/AsyncHTTPClientFetch` for the package path to use AHC with the same command syntax:

```sh
swift run --package-path Validation/HTTP/URLSessionFetch fetch --help
swift run --package-path Validation/HTTP/URLSessionFetch fetch tailnet --help
swift run --package-path Validation/HTTP/URLSessionFetch fetch direct --help
```

| Command or option | Meaning |
| --- | --- |
| `fetch tailnet <url>` | Enroll an ephemeral embedded node, then use its authenticated local proxy. |
| `fetch direct <url>` | Use ordinary OS networking, including an already-connected official Tailscale client; no embedded node or enrollment. |
| `--auth-key <key>` | Tailnet enrollment key; omit both key options for browser login. |
| `--auth-key-file <path>` | Read a UTF-8 enrollment key, trimming surrounding whitespace; mutually exclusive with `--auth-key`. |
| `--control-url <url>` | Tailnet control server; defaults to `https://controlplane.tailscale.com`. |
| `--hostname <name>` | Embedded node name; defaults to `ahc-example` or `urlsession-example`. |
| `--requests <count>` | Requests per batch, 1–10,000; default 1. |
| `--concurrency <count>` | Workers, 1–64 and no greater than requests; default 1. |
| `--fresh` | Use a fresh connection for each request; connections are reused by default. |
| `--bytes <count>` | Validate Hello's deterministic body length/content, 1–1,048,576 bytes. |

The URL is a required HTTP/HTTPS positional argument. Enrollment options belong only to `tailnet`; `direct` rejects them. Both clients ignore `TS_AUTHKEY` and `TS_CONTROL_URL`; configure the command explicitly. `--auth-key-file` keeps the key value out of the command line. A new process creates a new ephemeral node, so browser login is needed for each invocation unless a suitable key is supplied.

Hello and `fetch tailnet` are independent processes; enroll each on the same tailnet. Hello retains its existing `TS_AUTHKEY`/`TS_CONTROL_URL` options or printed browser-login URL. The examples wait for readiness before requests. Automated Linux interop uses disposable local Headscale identities.

Both clients accept the server's numeric Tailscale address or full MagicDNS name. `direct` selects OS networking; it does not force a peer-to-peer path instead of DERP. Automatic host-client detection is not implemented.

URLSession's embedded proxy configuration requires native Apple APIs. Linux supports `fetch direct`; `fetch tailnet` reports `platformUnsupported` before enrollment. Run `fetch tailnet` on macOS or in an iOS Simulator for the native proxy path. The [URLSession guide](../../Sources/TailscaleURLSession/TailscaleURLSession.docc/URLSessionGettingStarted.md) describes the adapter.

Both examples construct ordinary HTTPClient/URLSession instances and inject a bound proxy endpoint into their configuration. Request code uses the original client directly. Their optional `TailscaleServiceLifecycle` services own client shutdown; separate services own the node and proxy. Fixed groups finish/cancel request work, close clients, join proxy work and then stop the node. Direct mode uses the same ordinary clients without node/proxy services. The libraries also work without Service Lifecycle: select only `AsyncHTTPClient` for AHC or `[]` for URLSession and manage the standalone proxy/client lifetimes in your application. See the [lifecycle guide](https://github.com/hiimtmac/swift-tailscale-service-lifecycle/blob/main/Sources/TailscaleServiceLifecycle/TailscaleServiceLifecycle.docc/ServiceLifecycleGettingStarted.md) for both styles.

Root unit tests live in `Tests/Tailscale{Hummingbird,AsyncHTTPClient,URLSession,GRPC}Tests`. The example packages retain external integration tests and shared fixtures. The URLSession example also compiles its shared configuration suite as an external consumer. AHC's trait-guarded unit suite runs at the root because trait compilation conditions belong to the package that declares them.

Run tests with `--no-parallel`; pass `--jobs N` to limit build memory on a small machine. Each example keeps its own reviewed `Package.resolved`. Component benchmarks live in the separate `Benchmarks/` package.

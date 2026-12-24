# DERP latency checks

Measure HTTPS round-trip time to each DERP region and rank the regions so the node can choose its home relay.

## Overview

DERP relays carry encrypted packets when two peers cannot reach each other directly. Each node picks a *home DERP* region: the relay where other peers can always reach it. The best home is usually the region with the lowest round trip, so the node measures every region and reports the results to the control server, which shares them with peers.

This target does the measuring. ``HTTPSProbe`` times `GET /derp/latency-check` requests to one DERP server over verified TLS, and ``DERPLatency`` probes all regions in a map at once and returns a sorted list of ``RegionLatency`` values. Scheduling, publication to control and relay home selection live in the `DataplaneNative` runtime (<doc:DERPLatencyChecks#Using-the-results>).

The implementation follows tailscale-rs `ts_netcheck::{https,derp_latency}`, `ts_derp::dial` and `ts_runtime::{derp_latency,control_runner,multiderp::uniderp}` (tailscale-rs v0.7.1).

## Measuring one server

``HTTPSProbe`` dials TCP, completes certificate-verified TLS and then reuses one HTTP/1.1 connection for every request. Connection and TLS setup are not part of the measurement. Each sample starts just before the request is sent and stops when the final response headers arrive. Informational 1xx responses other than 101 are skipped. Before the next request starts its timer, the previous response body is read and discarded; bodies are never buffered, and the last body need not finish before the connection closes.

``HTTPSLatencyConfiguration`` controls the sampling. The defaults match Rust:

| Setting | Default | Behavior |
| --- | --- | --- |
| `warmupCount` | 1 | Results discarded; errors ignored |
| `sampleCount` | 1 | Zero samples never dials |
| `failOnStatus` | `true` | A status outside 200–299 fails the sample |

With several samples the result is their mean, truncated to whole nanoseconds like Rust's `Duration` division.

### Choosing the address

Each server races its enabled IPv4 and IPv6 settings, and the first TCP connection to succeed wins. TLS then runs on that connection only: a TLS or HTTP failure makes the probe return `nil`, and the caller moves on to the next server rather than retrying the address that lost the race. A `UseDns` setting resolves the hostname for both families, as the reference does, regardless of which family field it is in. STUN-only servers and servers with both families disabled are skipped. A DERP port of zero means 443. Losing connections, late DNS results after cancellation and every socket left in the probe are closed.

``DERPRegionTransport`` reuses the same race to open relay connections; there only a TCP failure advances to the next server, and a TLS or HTTP failure ends the attempt.

### Certificate identity

The certificate identity is the server's `CertName` when set, otherwise its hostname. The HTTP `Host` header is always the hostname.

- A DNS-name identity is passed to NIOSSL as the server name and checked by its built-in hostname verification.
- An IP-literal identity cannot be sent as SNI. TLS verifies the chain without NIOSSL's hostname check, which would compare against the TCP remote address, and the probe then requires an IP subject-alternative-name that exactly matches the configured address before sending any HTTP. This also supports an identity that differs from the dialed address, as in Rust.
- A `sha256-raw:<hex>` name pins the certificate, as in Go: the hostname is the server name and ``PinnedCertificate`` replaces chain verification during the handshake (<doc:DERPLatencyChecks#D16-pinned-certificates>). The reference skips such servers instead.

The SAN check uses NIOSSL's underscored `_subjectAlternativeNames()` collection, safe API on the exactly pinned NIOSSL version. A NIOSSL upgrade must keep the IP-identity tests passing. Rust's optional insecure-for-tests feature is not implemented: test trust roots still go through full chain and name verification.

TLS setup runs on the channel's event loop, and cancellation can close TCP while that setup is queued. Setup therefore rejects a closed channel and settles the handshake promise on every failure: a throwing constructor, a pipeline error, channel closure or handler removal. An unsettled NIO promise is a fatal error in debug builds.

## Measuring a map

``DERPLatency`` probes every region concurrently, skipping regions marked `NoMeasureNoHome`. Within a region it tries servers in map order and keeps the first success. A region with no successful server is left out of the result, which is sorted by latency and then by region ID. Region `Avoid` flags and home-region scores do not affect this selection, as in the pinned reference.

``DERPLatencyConfiguration`` decides when to stop:

- the measurement completes when at least `completeThreshold` regions (3) have succeeded **and** `minimumDuration` (250 ms) has passed, or when every region has finished;
- each region's probes stop at `probeTimeout` (5 s) and the whole measurement at `timeout` (5 s), both measured from its start (<doc:DERPLatencyChecks#NC2-probe-and-measurement-deadlines>). A region still unanswered then counts as no answer: its TCP, TLS or HTTP work is cancelled and closed, and the regions that did answer are kept;
- the caller can end the measurement earlier by cancelling it;
- the window and both deadlines run on an injected clock, and a clock failure cancels the measurement and returns an empty result.

``RegionLatency/latencyMapKey`` is `"<id>-v4"` even when the winning connection used IPv6, matching the reference. The actual remote address is kept separately in `connectedRemote`.

### Concurrency and ownership

Rust collects region results from a Tokio `JoinSet` and publishes them as an `Arc<Vec<RegionResult>>` in Kameo actor messages. Swift uses a task group, so returning from `measure` cancels and joins every unfinished child. A private actor collects completed results. Each child awaits its append before it finishes, so the final snapshot includes every child that completed, which covers the role of Rust's final nonblocking `try_join_next` drain. Sealing the collection returns the snapshot without suspending, and later appends are ignored. Actor isolation suits this infrequent work without a lock or a manual `Sendable` conformance; its scheduling cost has not been benchmarked.

The HTTP response iterator has a single `~Copyable` owner, `LatencyHTTPConnection`, so its protocol state cannot be duplicated by accident. The timing loop is generic over `Client: LatencyHTTPClient & ~Copyable` and `C: Clock<Duration>`, so tests substitute a scripted client and a manual clock. Results are small owned values; no packet-buffer lifetimes or unsafe pointers are involved. Cancellation is coordinated between Swift tasks and NIO's event loop, so the per-address connection attempt is a synchronized shared reference rather than a unique owner.

## Using the results

`NetworkCheckRuntime` in `DataplaneNative` owns scheduling. It is one actor with one caller-owned `run` loop:

- `apply(_:)` takes control updates; only updates that carry a DERP map, or that replace the previous state, trigger a new measurement.
- `networkChanged(_:)` takes each host snapshot from <doc:HostNetworkMonitoring>. A snapshot that differs from the last one triggers a new measurement; an identical one does not.
- A revision counter and a task-group race cancel and join an obsolete measurement before the replacement map or network is measured, so stale results are never published.

The runner reports the fastest region and each region's latency in seconds through the control lifecycle's DERP update. That update uses the existing serialized queue, keeps endpoints and other host metadata, and is retained for reconnection if sending fails. The caller sees the error without losing the local measurement.

`DERPHomeSelection` is the observable home-region input to the multi-region relay manager. A new subscriber sees the current home at once, and returning or cancelling its scope ends the subscription. An empty measurement tells control the preferred region is zero with no latencies, while relay selection keeps the previous home, as Rust's `Uniderp` handler does. A repeated identical measurement publishes nothing.

## Reference behavior

### NC1: network-change refresh

Swift behavior: Swift measures again when either the DERP map or the host network changes. A network change can move the node much closer to a different region, and measuring only on map updates would keep a stale home until the next map.

Reference behavior: the pinned Rust latency actor (`ts_runtime::derp_latency`, tailscale-rs v0.7.1) subscribes only to DERP map updates. Go's `magicsock` also re-runs its netcheck when the link changes. Swift follows the Go-style trigger and keeps Rust's measurement and publication rules otherwise. Tests: `NetworkCheckRuntimeTests` and `NetworkCheckIntegrationTests` in `DataplaneTests`.

### NC2: probe and measurement deadlines

Swift behavior: a region's servers have `probeTimeout` (5 s) to answer and the whole measurement has `timeout` (5 s), both from the start of the measurement on the injected clock. At either deadline an unanswered region counts as no answer: its probe is cancelled, which closes its sockets, and the result holds the regions that answered, so home selection proceeds with them. Without these bounds, a map with three or fewer regions (common for Tailcat and Headscale) let one server that accepts TCP and never answers hold home selection until the next map or network change. Tailcat's own 5 s wrapper, which discarded the regions that had answered when it fired, is removed.

Reference behavior: Go `net/netcheck` (v1.104.5, `netcheck.go`) bounds each region's `measureHTTPSLatency` by `httpsProbeTimeout` (equal to `ReportTimeout`, 5 s) and `GetReport` by `ReportTimeout`. Go runs HTTPS only after STUN has failed for up to `stunProbeTimeout` (3 s), so its HTTPS probes get what is left of the 5 s; Swift measures over HTTPS directly and gives them the full 5 s. tailscale-rs `ts_netcheck::derp_latency::measure_derp_map` (v0.7.1) has only the 250 ms minimum window and waits for every region when fewer than `complete_threshold` succeed; neither `ts_netcheck::https` nor `ts_derp::dial` bounds TCP, TLS or HTTP. Swift follows Go. Tests: `DERPLatencyTests` (`goDeadlines`, `regionDeadline`, `overallDeadline`, `stalledServer`) in `TransportTests`.

### NC3: identical DERP maps

Swift behavior: a DERP map equal to the current one is not a change. The network check does not measure again, and STUN neither re-resolves its servers nor probes early; a changed map, a replacement session with a different map, or a host network change still triggers both. Before this, every control response carrying the same map re-measured every region and restarted STUN. On the macOS local fixture, whose Headscale re-sends its DERP map every second, a connected idle node armed 66 timers in 15 s (39 for latency measurement, 16 for STUN, 11 for control deadlines) and 3 after the change; idle CPU fell from 0.82% to 0.60% in a same-session four-way pass.

Reference behavior: Go `magicsock.Conn.setDERPMap` (v1.104.7, `derp.go`) returns early when the new map is `reflect.DeepEqual` to the current one, so neither a re-STUN nor a netcheck runs. tailscale-rs `ts_runtime::derp_latency` (v0.7.1 through v0.8.1) measures again on every state update that carries a DERP map. Swift follows Go. Tests: `NetworkCheckRuntimeTests.identicalMap`, `STUNRuntimeTests.identicalMap` and `NetworkCheckIntegrationTests.maps` in `DataplaneTests`.

### D16: pinned certificates

**Reference.** tailscale-rs v0.7.1 parses a `sha256-raw:` `CertName` as 128 hex characters and skips the server, because pins are unsupported; a malformed pin falls back to the hostname. Go, the wire authority, connects: `derphttp.Client.tlsClient` sends the hostname as the server name and `tlsdial.SetConfigExpectedCertHash` replaces normal verification, so a relay with a self-signed certificate is usable when the DERP map pins it.

**Swift.** Relay connections and latency probes follow Go. ``PinnedCertificate`` runs as NIOSSL's verification callback, before any HTTP is sent, and accepts the connection only when, ignoring certificates whose common name starts with `derpkey` (Go's meta certificates), exactly one certificate remains, the lowercase hex of its SHA-256 equals the pin text exactly (no trimming, so an uppercase, padded or 128-digit pin never matches), it is valid for the hostname (Go's `VerifyHostname`: DNS SANs with a leading `*` label, or an IP SAN for an IP hostname) and the current time is within its validity period. The trust roots are not consulted. A failed check is a TLS failure, which ends that relay attempt as any TLS failure does. A changed pin is a changed region configuration.

**Removal.** Keep this while the reference skips pinned servers; if a reviewed tailscale-rs release verifies pins as Go does, follow it and retire the ID. `PinnedCertificateTests` (Go's hash, name, date and certificate-count rules and `matchHostnames` rows) and the pinned modes of `DERPRegionTransportTests` (an accepted pin with public trust roots only, a wrong pin, a right pin for the wrong hostname) cover it.

## Validation

Deterministic tests cover per-region and overall deadlines, a local server that accepts TCP and never answers, warmup failures, header timing, body exclusion, status policy, nanosecond averaging, server fallback, ties, missing regions, the threshold and window, cancellation, stale refresh, publication and control reconnection. Local TLS tests use real sockets and private roots to cover DNS and IP identities, informational responses, closed-channel setup, throwing TLS constructors, removed handlers and cancellation during TLS and HTTP reads.

The three original network tests keep their upstream names in `NetcheckLiveTests` and `NetcheckLiveMapTests` (`TransportTests`): `https::test::{basic_test,repeated}` against `derp1f.tailscale.com` (ten requests on one connection for `repeated`), and `derp_latency::test::map` against the public map at `https://login.tailscale.com/derpmap/default`. They need public HTTPS access but no tailnet credentials, and ordinary suites skip them, as upstream does. To run them:

```sh
scripts/interop/live.py run netcheck
```

The script downloads the map and sets `SWIFT_TAILSCALE_NETCHECK_LIVE_MAP`. Changes to this code run release, ASan and TSan over Transport, Dataplane and Control consumers. Network round-trip times measure the route, not the language, so no Swift/Rust timing comparison is made for this cold path.

## Topics

### Measurement

- ``DERPLatency``
- ``DERPLatencyConfiguration``
- ``HTTPSProbe``
- ``HTTPSLatencyConfiguration``
- ``NetworkCheckError``

### Results

- ``RegionLatency``
- ``ServerLatency``

### Relay connections

- ``DERPRegionTransport``

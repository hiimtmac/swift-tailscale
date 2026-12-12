# Four-way public API comparison

This development-only suite runs swift-tailscale, native Go tsnet, tailscale-rs and TailscaleKit (Go `libtailscale` called from Swift) as four separate optimized application processes. Each transfers TCP data to a fixed peer over a disposable network. The root Swift package does not link either foreign implementation. [Performance](../../docs/PERFORMANCE.md) shows swift-tailscale's current Linux results.

The pinned version of each candidate is in [references.json](references.json). All four public APIs expose node startup, a TCP listener, outgoing connections and explicit cleanup, so the shared operations are one-way outgoing and incoming TCP transfers. TailscaleKit's outgoing connection type can only send and its incoming type can only receive, so bidirectional request/reply comparisons are not available through it.

## Running on Linux

```sh
python3 scripts/benchmarks/benchmark-four-way.py
```

The runner builds serially, then runs serial samples. It requires the pinned Swift, Rust and Tailscale Go toolchains, Docker, OpenSSL, `sudo -n`, and `ip`, `nft`, `unshare`, `nsenter` and `setpriv`. Install the Go compiler with `make go-toolchain` (`python3 scripts/go_toolchain.py --install`) and fetch tailscale-rs with `make reference`. The Rust reference's `rust-toolchain.toml` selects its compiler independently of the host default.

Start with a small smoke selection:

```sh
python3 scripts/benchmarks/benchmark-four-way.py \
  --skip-build --samples 1 --bytes 1048576 --connections 1 \
  --scenario direct --role send
```

Repeat `--candidate`, `--scenario`, `--role` and `--connections` to select a scope. Candidates are `swift-tailscale`, `go`, `rust`, `kit`; scenarios are `direct`, `relay`, `nat`. Roles are from the candidate's perspective. The receiver checks all bytes, including warmup, and exact EOF. Counts and durations must be nonempty. Failures remain failures in the saved matrix.

### Connection churn

`--workload churn --bytes 64` selects a small one-way connection-and-delivery workload. `--connections 8` bounds the batch to eight connections. Swift and Kit open outgoing connections concurrently; Go and Rust open them sequentially before concurrent transfer, so eight-connection churn rates describe these drivers and must not be used as matched cross-candidate opening-rate ratios. This is not a bidirectional echo benchmark: TailscaleKit does not offer that intersection.

Churn establishes the network path and the WireGuard session before opening application connections: once its discovery probe finishes, the Go peer sends one TSMP ping, which completes the handshake inside WireGuard without either application (`peer/session-warmup.json` records the reply, or the error from a candidate that does not answer TSMP; the handshake completes either way). Churn uses no payload barrier or warmup, and reports the complete open/deliver/close batch rate, including connection-record JSON publication. It is a bounded batch, not a long-running rate under continuous arrivals. Report setup-inclusive timings separately from the warmed payload interval. Ordinary bulk mode establishes connections and warms each before its separate payload interval.

`--workload first-connection` is the same single 64-byte connection on the cold session left after startup, so its open includes the WireGuard handshake. Report it separately from churn.

### Keeping the drivers comparable

The drivers must do the same work inside every timed window. Changes to any driver keep these properties:

- **Records are published without syncing.** Every driver writes a temporary file and renames it into place, so the harness never reads a partial record. Foundation's `String` and `Data` writes call `fsync` on Linux (about 3 ms per file on the development VM), so the Swift and Kit drivers write through swift-system's `FileDescriptor`, as the Go and Rust drivers write without a sync.
- **Receivers verify every byte with a vectorizing check.** Swift and Kit OR `byte ^ 90` over a `Span`, Rust folds the same expression, and Go compares against a prefilled buffer with `bytes.Equal`. An early-exit scalar loop measured about 3% slower throughput and 8% more receiver CPU.
- **tailscale-rs is built at `opt-level = 3`.** Its workspace release profile optimizes for size, but a profile applies only to the workspace being built, so an application depending on the crate compiles it at its own release default. The builder overrides the profile with `CARGO_PROFILE_RELEASE_OPT_LEVEL=3`.
- **The runner stays off the candidate's CPUs.** It samples every candidate thread each 10 ms during payload, so it pins itself to the support CPUs beside the peer and relay.

Use `--relay-diagnostics` only in a separate local-fixture run, to capture relay Prometheus counters before the payload and after completion or failure; do not pool those samples with ordinary results.

### Reference profiles and network diagnostics

`--reference-profile upstream` is the default and keeps stock Go/gVisor binaries in `.build/four-way`. `--reference-profile recovery` builds a content-pinned gVisor sender repair into Go and TailscaleKit in `.build/four-way-recovery`. Both the candidate and its Go peer use the selected profile; Swift and Rust source stay identical. The recovery profile is correctness evidence, and the headline report generator rejects its captures. Its exact source boundary is recorded in [gvisor-reference.json](../../Validation/Interop/GoConnectivity/gvisor-reference.json). The builder verifies every materialized source file and never patches Go's module cache. Use the same profile when building and when passing `--skip-build`.

`--loss-percent 1 --reorder-percent 25` adds loss and reordering on the disposable Linux router, with a 2 ms delay for reordering. These diagnostics retain `netem-counters.json` and the topology commands; ordinary workloads keep their normal queues, deadlines and network conditions. Neither recovery profiles nor loss/reordering diagnostics are headline performance comparisons.

## Running on macOS

The drivers, JSON protocol and portable process sampler have a Darwin path. The driver packages require Swift 6.4 and macOS 27. macOS results must be obtained on a Mac; Linux runs say nothing about Apple platforms.

The local fixture needs no credentials. Build Headscale natively from the pinned source named in `scripts/interop/interop-control-map.sh` and select it:

```sh
SWIFT_TAILSCALE_HEADSCALE_BINARY=/path/to/headscale \
  python3 scripts/benchmarks/benchmark-four-way.py --scenario direct --scenario relay
```

Run it from a clone on a local APFS volume, with a fetched `tailscale-rs` and the Rust toolchain on `PATH`. VirtIOFS shares, such as a VM's shared folder, lack `renamex_np`, Unix sockets and `fsync`, and builds there can stall. A Headscale built with the pinned Tailscale Go fork panics on its toolchain-revision check; set `TS_PERMIT_TOOLCHAIN_MISMATCH=1` for that support process only.

Trust stays inside the processes: Go 1.27 honors `SSL_CERT_FILE` on macOS, Rust reads the DER CA, and the Swift driver passes the disposable CA as its only trust root through `runNativeForTesting(clock:trustRoots:)`. The keychain is never modified.

Without network namespaces, relay is forced by `TS_DEBUG_ALWAYS_USE_DERP` and verified only by the Go peer's path records; there is no kernel UDP counter, and NAT is unavailable. `--idle-seconds` lengthens the connected-idle window for a separate idle pass. Drivers poll their barrier files every 100 ms, so idle samples are not dominated by the drivers themselves; barriers are published 200 ms ahead and each driver waits for the published instant. Without CPU affinity, `--nio-event-loops 2` gives swift-tailscale the same two-worker budget as `GOMAXPROCS=2` and Tokio; the runner verifies the loop count from libproc thread names.

### External control plane

An external profile uses a disposable test tailnet with system-trusted TLS. A profile names paths to credentials and never embeds an auth key in the command:

```json
{
  "control_url": "https://control.example.test/",
  "auth_file": "/absolute/private/path/auth.key"
}
```

```sh
python3 scripts/benchmarks/benchmark-four-way.py --external-profile /path/profile.json \
  --scenario direct --scenario relay
```

All four candidates and the fixed peer use that service's DERP configuration. This is a different fixture from the Linux local-relay measurement; do not merge the results as if the topology were identical. A private `ca_file` can be supplied for Go and Rust, but Swift's native Darwin trust must already accept it. The runner does not alter macOS keychains. The disposable local CA mount and the kernel NAT topology are Linux-specific. Darwin CPU affinity and peak RSS are unavailable and remain explicit missing fields.

The fixture copies the profile's key into the sample directory without surrounding whitespace and deletes it afterwards. Path samples include `candidate_derp` and `peer_derp`, the two home regions. Hosted DERP is rate-limited to about 1 MiB/s, so relay cells need a small `--bytes` (such as 4 MiB) to finish within the transfer timeout, and then measure the relay's limit rather than the candidate.

## Measurements and artifacts

Every capture has its command, exact source/binary hashes, compiler/OS/CPU metadata, positive allocation/CPU/RSS controls, raw candidate/peer results, idle and loaded process samples, path observations, logs and a summary. Each sample gets fresh processes and disposable control state in the local fixture. Candidate order rotates across repetitions. `--output` selects an artifact directory; otherwise captures live under `.build/four-way-capture-*`.

### Resource budget

Each candidate gets two CPUs on Linux; the peer and relay use the other CPUs. Go has `GOMAXPROCS=2`; Tokio has two workers. Swift keeps its normal executor within the same CPU affinity. Go GC uses `GOGC=100`, `GOMEMLIMIT=off`.

### Process samples

Support process memory is excluded from candidate RSS. RSS includes shared resident pages and runtime stacks, and excludes kernel socket buffers. Allocation volume is a different quantity from resident memory.

Linux process samples come from `/proc/PID/stat` and `status`: CPU at clock-tick resolution, RSS, peak RSS (`VmHWM`) and threads, plus `context_switches`, the voluntary and involuntary switches summed over the live threads in `/proc/PID/task`. Threads that exit drop out of that sum, so compare its rate only over windows without thread churn, such as connected idle.

Darwin process samples come from `proc_pid_rusage` and `proc_pidinfo`: nanosecond CPU, RSS, physical footprint and its lifetime peak, wakeups, Unix system calls, context switches and threads. Physical footprint is a different quantity from RSS, so it has its own fields; `peak_rss_bytes` remains unavailable.

### Allocations

Native Go reports `runtime.MemStats` heap events/bytes and an idle control. These include setup, warmup and background work over the declared window. They do not count native C allocations. Complete allocation accounting for Swift, Rust and the combined Swift/Go binding is unavailable until independently validated counters are added, so no cross-language allocation percentage may use these partial counters. The binding's Go heap cannot be inferred from malloc hooks.

### Timing windows

The warmed payload interval begins after every connection's declared warmup bytes, a common six-second post-warmup discovery interval (`--path-settling-seconds`), and path checks; it ends after receiver verification and EOF. Swift and Rust path discovery is activated by application traffic and selects a path at a five-second generation boundary. Starting the settling interval before that traffic can mislabel outgoing DERP traffic as direct even when the peer already reports a reachable UDP endpoint; independent kernel payload counters reject that case.

The combined window spans the earliest payload start to the latest completion. The whole-operation timer also includes connection setup and warmup. CPU snapshots span the orchestrated application operation and have the host sampler's resolution; very short operations do not give precise CPU-per-byte estimates.

### Linux network topology

Every Linux scenario uses private candidate, peer and router network namespaces. Direct mode routes without translation; relay mode drops forwarded UDP. The router serves local DERP and explicit STUN on UDP/3478. STUN is reachable in every scenario; forcing relay blocks endpoint-to-endpoint UDP forwarding, including discovered paths.

The NAT backend uses a one-sided 10.77/10.78 topology. Candidate UDP is SNATed to `10.78.0.1:40000`; unsolicited peer-to-candidate UDP is dropped. Public APIs choose their own UDP ports, so the rule matches the candidate's UDP traffic rather than a fixed port. Kernel rules, counters and commands are retained.

Only control traffic crosses an opaque Unix/TCP bridge to Headscale on the host; relay and data traffic stay within the private topology. No host interface, route, firewall or sysctl is changed.

## Application paths

The monorepo's root `scripts/benchmark-application-paths.py` runs the public adapters over the same fixture, with these four-way helpers: namespaces, local Headscale/DERP, NAT, netem, CPU affinity and process sampling. Each sample has one server process and one client process. `--role send` makes the candidate the server; `--role receive` makes it the client.

The implementations:

- **Swift** (the `Benchmarks/FourWay/Applications` package at the workspace root, beside the adapter packages): Hummingbird through `TailscaleHummingbird`; AsyncHTTPClient through `TailscaleAsyncHTTPClient` and the local proxy; and gRPC through `TailscaleGRPC`.
- **Go** (`Go/applications.go`): net/http over the same tsnet driver.
- **Rust** (`Rust/applications.rs`): the reference crate's own axum feature. It is a server only, because the reference has no HTTP client adapter.

The fixed peer is Go by default. `--peer swift-tailscale` gives Swift-to-Swift paths. gRPC is Swift-to-Swift only, because the Go driver has no gRPC dependency.

```sh
# From the monorepo workspace root.
python3 scripts/benchmark-application-paths.py \
  --candidate swift-tailscale --candidate go --scenario direct --connections 1 --samples 1
```

Workloads (`--workload`):

- `http`: one streamed response per connection after a warmup response.
- `http-requests`: pooled 256-byte requests; `--fresh` uses one connection per request.
- `grpc`: server-streaming download.
- `grpc-requests`: unary echo.
- `tcp`: pairs the unchanged core four-way drivers (`--candidate` and `--peer` may each be `swift-tailscale`, `go` or `rust`) for bulk TCP on the same topology, for example to compare path convergence across the NAT. IPv4 only.

Options:

- `--tls`: adds MagicDNS-named HTTPS, plus wrong-host and untrusted-CA rejection checks.
- `--family ipv6`: uses overlay IPv6.
- `--reader-delay-us`: slows the client reader to exercise backpressure.
- `--path-change DELAY DURATION`: blackholes forwarded peer UDP during the payload.
- `--reference-profile recovery`: uses the repaired Go sender, as in the core suite. It is never a headline comparison.
- `--candidate-env KEY=VALUE`: diagnostic environment for the candidate process only, such as `GLIBC_TUNABLES`. Such runs are never headline comparisons.

Independent router counters for forwarded UDP and DERP TCP classify every payload interval as `direct`, `relay` or `mixed`. They work with either peer, because the Swift node has no public path-status API. `--report CAPTURE...` renders tables. HTTP uses HTTP/1.1 throughout, because the Swift adapter is HTTP/1.1.

## Testing the harness

```sh
python3 -m unittest discover -s scripts/four_way -p 'test_*.py'   # also part of make tooling-test
swift format lint --strict --recursive Benchmarks/FourWay/Swift/Sources \
  Benchmarks/FourWay/Kit/Sources Benchmarks/FourWay/Support/Sources
```

Rerun the comparison after public API or reference changes that could affect it. This suite measures the public application path; it does not replace component benchmarks, tests, sanitizer and ownership checks, or platform acceptance.

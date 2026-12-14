# The control lifecycle

Keep one authorized control connection alive, reconnect with Go's backoff, and publish local endpoint and relay changes on it.

## Overview

A node needs its control connection for as long as it runs: the map stream delivers peer and policy changes, and the node reports its own endpoints and preferred DERP region back on the same connection. Connections fail, servers restart and networks change, so something must own the connection, re-register after a drop and tell downstream consumers when to discard their state.

``ControlLifecycle`` is that owner. It is a package-scoped actor with exactly one structured runner. Start its `run(to:configuration:machineKey:networkLockKey:authKey:trustRoots:clock:...)` method as a child task of the application's task group. Each connection it makes fetches and verifies the control key, completes TS2021 and HTTP/2 (<doc:ConnectingAndRegistering>), registers through a new ``ControlAuthorization`` (<doc:AuthorizationOutcomes>), and then reads the map stream (<doc:MapPolling>). Interactive followup, the map stream and local updates all share that one connection.

## Connection ownership

- The runner *borrows* the caller's noncopyable machine identity for the whole run; every reconnect performs a fresh Noise handshake and registers the same identity again. Neither the actor nor the copyable HTTP/2 handle stores a private key.
- `onAuthorization` receives the authorized, interactive and rejected-key outcomes in order. A rejected key ends the run with `ControlLifecycleError.registration(.machineNotAuthorized(authURL: nil))` and an expired node key with `.registration(.nodeKeyExpired)`; both would repeat on every retry.
- Cancelling the runner closes the transport and ends with `.cancelled`. A second `run` on the same instance fails with `.alreadyStarted`.
- The first registration on a connection runs under the setup deadline. An interactive followup does not: it long-polls until a person approves the device, and slow approval must not count as a failed connection.
- Connection attempts, successes, failures and setup time are recorded through the optional `MetricsFactory`; `TailscaleNode` passes swift-metrics' bootstrapped `MetricsSystem.factory`, so the application's backend receives them; messages go at debug level to the `Logger` given at initialization, by default the task-local `Logger.current`.

`ControlSessionTransport` is the internal seam between the actor and the network, so tests can drive reconnects deterministically. It is an existential because it is used once per control update, not per packet. NIO owns the socket and HTTP/2 multiplexer; the single-owner Noise codecs own the cipher state.

## Local updates

``ControlLifecycle/update(endpoints:preferredDERP:derpLatencies:)``, ``ControlLifecycle/updateEndpoints(_:)`` and ``ControlLifecycle/updateDERP(preferredDERP:latencies:)`` change the retained map request. Endpoint discovery and DERP measurement each update only their own fields. While connected, the change is also sent as an update-only request on a new HTTP/2 stream of the shared connection; while disconnected it is only retained, and the next map request includes it.

Actor isolation alone does not order operations that suspend, so updates take turns through a FIFO queue. Each waiting caller owns a one-element `AsyncStream`; granting a turn yields into the next caller's stream, and a grant that races cancellation is passed on only by the caller that actually owns it. A cancelled caller therefore cannot release another caller's turn, and a later update cannot overtake an in-flight request.

A failed update closes the connection so the map reader reconnects. The handle used for that close is captured before the `await`, so a late failure cannot close a newer connection. A caller that is merely cancelled ends its own stream and leaves the shared connection and its map poll running.

## Restarts

Control retries with Go's backoff and never gives up while the runner is not cancelled. After the *n*th consecutive failed session the runner waits

```text
min(n² × 10 ms, 30 s) × jitter,  jitter uniform in 0.5–1.5
```

so the first retries follow within milliseconds, the wait passes one second after about ten failures, and the 30-second cap (applied before jitter) is reached after 55. A long outage therefore costs one connection attempt every 15–45 seconds rather than a burst followed by failure.

- EOF, including a clean end of the HTTP/2 stream, and transport, map and registration failures count as failures and retry. The map long poll should never end, so a clean EOF is not success.
- The consumer returning `false`, cancellation, a rejected key and an expired node key end the run instead.
- The failure count resets when a session delivered a complete network map to the consumer before it ended. A session that fails during setup or before its first map keeps the count growing.
- Each retry logs `Control session ended; retrying` at debug level with the failure and the chosen delay as metadata. Cancellation during the wait ends the run with `.cancelled`.

The schedule is injectable (`retryDelay`) so tests can drive reconnects without waiting.

## Idle watchdog

A map long poll that delivers no complete message for 120 seconds is closed. Control sends a keepalive about once a minute, so that much silence means a half-open connection, for example after NAT state expired or the host slept, which TCP alone may not report for a long time. The watchdog cancels the connection attempt and the poll fails with `MapPollingError.connection(.timedOut)`, which then retries like any other failure.

The deadline starts when the poll starts and is re-armed after every decoded map message, keepalives included. It is paused while a message is being processed, so a slow consumer is not mistaken for a silent server, and bytes trickling into one incomplete message do not reset it.

Setup, TCP connect, registration, update and watchdog deadlines and the retry wait use the injected `Clock<Duration>`, so tests advance time manually and production uses a monotonic clock.

## Dial plans

The server can send a *dial plan*, a list of IP candidates for reaching control when DNS is unreliable. `ControlDialer` keeps it across connections:

1. Candidates are ordered by decreasing priority (clamped to 0…256), then start delay, then timeout, then kind. Candidates with neither an IP nor an ACE host, or with negative or non-finite times, are dropped. ACE proxy candidates are kept but never dialed.
2. A candidate becomes eligible once its start delay has passed since the plan last changed. Each connection attempt takes the first eligible candidate not yet tried; ineligible ones stay for a later attempt.
3. A candidate's timeout bounds its TCP connect; the setup deadline still bounds the whole connection.
4. With no candidate left, the connection uses system DNS for the URL host, or the explicit address the caller supplied.
5. An identical plan does not restart the delay clock. A changed plan keeps the set of already-tried positions, as Rust does, even though resetting it might seem more intuitive.

A planned IP changes only where the control connection goes. Key discovery uses the URL's DNS name (or the explicit address), and TLS still verifies the URL's host, including numeric IP identities.

**CR8**: the key from the first successful connection is reused by later reconnects, as Go's `Direct.serverNoiseKey` is, instead of being fetched before every attempt as in tailscale-rs v0.7.1. A reconnect therefore makes one fewer TCP and TLS connection, and a dial-plan address can be used while the control host's DNS name does not resolve, the case dial plans exist for. A Noise failure or an HTTP rejection of the upgrade, which a rotated control key would cause, drops the cached key so the next attempt fetches it; transport failures and timeouts keep it. `ControlKeyCacheTests` covers the rules.

## Downstream refresh

Each connection's map stream starts from fresh netmap state. The first update that has a local node is published with ``ControlLifecycleUpdate/replacesPrevious`` set; later ones have it cleared. A keepalive that arrives before the first full map can update the dial plan but is not published, so consumers never replace working state with an empty map. The runner awaits the consumer for every update, which gives backpressure; returning `false` ends the run normally.

Consumers should replace their whole state on a replacement update, including an empty peer set and fresh filter and relay state. That is how a server that removes the last peer without an explicit removal is eventually reconciled, without changing Go's rule that an empty `Peers` list inside one stream is not a deletion (the Control catalog article `NetmapUpdates.md`).

## Toolchain constraints

On Swift 6.4 release builds for Linux arm64, capturing an inline `Endpoint` value, which contains a nested `UInt128` address, directly in a `Sendable` async callback corrupted its fields before it reached the actor. The standalone probe reproduces this without Control, NIO or Swift Testing, so it is a compiler problem, not a transport race. Two places avoid that capture:

- the lifecycle tests capture the owned `[Endpoint]` array that `update` accepts, and still check every field across reconnects;
- the dial adapter copies a candidate's timeout out before its async setup closure instead of capturing the `UInt128`-bearing candidate.

No layout, safety setting or sanitizer test is changed for this. Recheck it on every compiler update; once direct capture exits 0 on an adopted toolchain, record that here and in `docs/KNOWN-ISSUES.md`, and delete the probe. Do not generalize the finding to all async captures.

```sh
swiftc -O -parse-as-library -swift-version 6 -strict-concurrency=complete \
  -strict-memory-safety -enable-experimental-feature Lifetimes \
  scripts/runtime/ControlEndpointCaptureProbe.swift -o .build/control-capture-probe
.build/control-capture-probe            # direct capture: exits 133 when affected
.build/control-capture-probe --array    # owned-array capture: exits 0
```

## Reference behavior

The lifecycle follows Rust `ts_runtime/src/control_runner.rs`, `ts_control/src/control_dialer.rs` and `ts_control/src/dial_plan.rs` (tailscale-rs v0.7.1) for connection ownership, local updates, dial plans and downstream refresh. Rust runs a Kameo 0.21.1 actor (`ts_runtime` still uses Kameo, although v0.7.1 adds `ts_actor`) holding cloned `HttpConn` handles, a supervised registration task and a stream of shared `Arc<StateUpdate>` values; Swift uses one scoped async loop and actor isolation. None of these files have upstream unit tests, so Swift tests name their provenance instead of Rust test names. The retained tried-candidate set is Rust's behavior, kept deliberately. The followup registration's lack of a deadline matches both Rust and Go; an earlier Swift version applied the setup deadline to it.

- **CL1, reconnect backoff.** Rust's restarts come from the Kameo **0.21.1** supervisor in its lockfile (`supervision.rs`, `links::ErasedChildSpec::should_restart`): five immediate restarts, a count reset only after more than five seconds without a restart, and then failure of the owner, which ended the node. Go `controlclient` retries forever with `util/backoff` (tailscale.com v1.104.5 `backoff.go`) and resets it when `mapRoutine` receives a full network map. Swift follows Go, as described above under *Restarts*: a node no longer fails because control was unreachable for a few seconds. The former `ControlLifecycleError.retriesExhausted` case is gone. The browser client keeps its own reconnect schedule (BR1), owned by the browser client design.
- **CL3, rate limits.** Rust has no rate-limit handling. Go `direct.go` treats a `/machine/` response with HTTP 429, or 503 with a `Retry-After` header, as a rate limit (`isRateLimitedResponse`). The delay is `Retry-After` as integer seconds or an HTTP date; a missing, non-positive or over-an-hour value becomes 5 s plus up to 5 s of jitter (`parseRateLimitError`), and `auto.go` caps the wait at five minutes (`maxRetryWindow`) without advancing the backoff. Swift follows Go: registration, map polls, map updates and certificate DNS requests report `rateLimited(retryAfter:)`, and the lifecycle waits that long before reconnecting while its backoff count stays unchanged. The `/key` fetch, which Go does not rate-limit, keeps ordinary failure handling.
- **CL2, idle watchdog.** Rust has no watchdog: a quiet stream stays open until EOF, a transport failure or cancellation. Go `direct.go` closes the map poll after `watchdogTimeout` (120 s) without a message and re-arms after each one, pausing while a message is handled. Swift follows Go, as described under *Idle watchdog*. Go also re-arms the timer before sending the request and on the response headers; Swift arms it once when the poll starts and after each message.

## Validation

`ControlLifecycleTests`, `ControlLifecycleUpdateTests`, `ControlBackoffTests`, `ControlMapWatchdogTests` and `ControlDialerTests` in `Tests/ControlTests` cover reconnects, retry until cancellation and the reset after a delivered map, ordered and cancelled updates, the backoff curve, jitter range and cap, the watchdog's expiry and pause, dial-plan ordering and eligibility, and native socket candidates.

```sh
# Local Headscale map and reconnect probe (see the script header for the pin).
scripts/interop/interop-control-map.sh
```

The map probe runs the lifecycle against a disposable local Headscale and DERP map. Beyond the map-polling checks in <doc:MapPolling>, it sends endpoint updates on the shared session, deletes the last peer, then resets the established sockets. The trace must contain exactly two replacement updates: the initial map and the post-reset map, which has no peers, refreshed DERP metadata, the expected filter decisions (port 80 denied, 81 allowed) and the retained local endpoint. Deleted peers' processes are stopped first so their reusable keys cannot re-register, and the server stays up throughout, so the probe does not imply recovery from an arbitrarily long outage.

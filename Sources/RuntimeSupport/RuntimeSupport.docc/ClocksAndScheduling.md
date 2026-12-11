# Clocks, scheduling and deadlines

Take time from an injected clock, keep timed events in a synchronous queue with drop-to-cancel handles, and race work against deadlines with structured concurrency.

## Overview

Tunnels, relays and path discovery are full of timers: rekey after a while, send a keepalive if idle, give up on a probe after three seconds. Tests must be able to reach every one of those deadlines without waiting in real time, so nothing in the runtime reads a global clock. Every component takes a `C: Clock<Duration>` as a generic parameter, chosen once at the service boundary, and tests substitute a manually advanced clock.

A clock supplies `now`, a minimum resolution and `sleep(until:tolerance:)`. An *instant* is a point in that clock's own time domain; a `Duration` is the difference between two instants, not a date. The standard library provides two monotonic clocks, unaffected by civil-time corrections:

- `ContinuousClock` keeps advancing while the machine is suspended.
- `SuspendingClock` stops while the machine is suspended. On Linux this matches the reference's `std::time::Instant` (`CLOCK_MONOTONIC`) more closely.

There is no type-erased clock box and no hard-coded production clock, and no external clock package is needed.

WireGuard's TAI64N handshake timestamp is a different thing: it comes from system time, is reduced in precision and is clamped to increase. Never serialize an elapsed-time instant as that timestamp; the handshake owns it.

## The scheduler

``Scheduler`` stores events, each with an inclusive earliest-to-latest ``TimeRange`` in which it may run. It starts no timers and runs no tasks. The owning service asks for ``Scheduler/nextDispatchRange``, sleeps on its clock and calls `dispatch()`, which returns every event whose start is at or before now. Calling early is harmless and overdue events dispatch immediately. The scheduler sends no notification when the queue changes, so the service must re-read the next deadline after scheduling.

The next deadline intersects overlapping ranges, so one wakeup can serve several events. For the reference's ranges (1,9), (2,8), (3,7), (4,6), (5,5) and (2,4), the first wakeup is at 4 and releases every event except (5,5), which dispatches at 5.

``ScheduledHandle`` is the single cancellation right for one event:

- dropping the handle, or calling `cancel()`, removes the event;
- `forget()` gives up the right and leaves the event queued;
- the handle holds its storage weakly, so it may outlive both the event and the scheduler; `addUncancelable(_:event:)` returns no handle at all.

`TimeRange(start:end:)` requires `start <= end` and offers inclusive `contains(_:)` and `duration`. Callers construct both endpoints explicitly; generic `InstantProtocol` has no checked add or subtract for a "range around an instant" convenience.

``Deadline`` is the same interval as `Duration` offsets from a ``ClockEpoch``'s origin. Standard-library instants such as `ContinuousClock.Instant` are resilient, so even specialized code tests an optional `TimeRange` of one for `nil`, copies it or compares it through runtime metadata and value witnesses; `Duration` is frozen and compiles to direct code. Timers queried per peer or per packet (the tunnel's) keep `Deadline`s against one shared epoch and convert with ``ClockEpoch/range(_:)`` at their boundary. Converting through a closure such as `map(epoch.range)` boxes the epoch on each call; use `if let`.

## Storage and synchronization

The scheduler is `~Copyable` and owns one storage object guarded by a `Mutex`. Entries live directly in a `UniqueArray` sorted by descending start time, so the earliest events sit at the end and dispatch removes them from the tail in ascending order. Cancellation finds the handle's start time with a binary search and scans the equal-start entries for its numeric ID, as the reference does. Dispatch removes each due batch under one lock and returns an owned `UniqueArray`, independent of later queue changes.

The storage is a class only because weak handles need a shared identity; the scheduler holds the only persistent strong reference, and a handle that is cancelling may retain it briefly. The lock is synchronous so that a handle's `deinit` can cancel without starting a task. No user code, task or suspension runs while it is held, and removed payloads are released after unlocking so a payload's destructor may cancel another event. Scans, array movement and allocation do run under the lock, so its hold time is not bounded and has not been measured under contention. Revisit the lock with the integrated service workloads rather than assuming it is either harmless or unsuitable.

Event payloads are copyable `Sendable` values, suited to small event enums and identifiers.

## Deadlines and timeouts

`withDeadline(_:operation:)` and `withTimeout(for:operation:)` extend `Clock`. They run the operation and a zero-tolerance sleep until the deadline as two children of a task group; the first to finish wins, and the other is cancelled and joined before the call returns. `withTimeout` computes its deadline once on entry.

```swift
let reply = try await clock.withTimeout(for: .seconds(3)) {
	try await probe()
}
```

``TimeoutError`` distinguishes `expired`, `cancelled` (the parent task was cancelled), `operation(_:)` with the operation's own typed error, and `clock(_:)` for a failing clock, which is never reported as expiry. An already-expired deadline does not start the operation. Parent cancellation is checked before starting and before returning, and if both children finish together either may win.

Cancellation in Swift is cooperative: the helper cannot stop an operation that ignores it, and it does not return while that operation runs. That is the point of the design. It replaces Tokio abort handles and actor lifetimes with structured child tasks, so no detached work survives a timeout, but operations must use cancellation-aware I/O or check for cancellation in long computations.

The standard clock protocol and throwing task groups erase error types, so the children report through a private outcome enum and the public API still uses typed throws; an explicit `do throws(Failure)` keeps the operation's error type inside the child closure.

## Testing with manual time

`Tests/RuntimeSupportTests/ManualClock.swift` is an actor holding a `Duration` offset from a synthetic zero, its pending sleepers and readiness observers. The offset is also published through an `Atomic<Duration>` (release on write by the actor, acquire on read) so the protocol's synchronous `now` can be `nonisolated`. Each sleeper waits on its own bounded `AsyncStream`; task cancellation ends the iteration and the actor removes the request before `sleep` returns. Tests can await a minimum number of registered sleepers before advancing time instead of polling. Advancing time wakes eligible sleepers but does not wait for them to finish; tests join their tasks. It is test support, not a production clock.

## Reference behavior

The scheduler follows tailscale-rs v0.7.1 `crates/utils/ts_time/src/lib.rs`: the same inclusive ranges, descending-start ordering, range intersection, dispatch and drop-to-cancel handles. Swift differs in representation only:

- Rust stores a vector of individually reference-counted events behind `Arc<Mutex<...>>`, and handles hold weak references to both. Swift keeps inline entries in one contiguous array with no per-event allocation; the handle holds one weak reference, an ID and the start time.
- Rust's `new_around` constructor is replaced by explicit endpoints.
- Kameo actors and Tokio tasks in `ts_runtime` are replaced by native structured task scopes; panics are modeled as thrown errors, because a Swift trap ends the process.

All five `ts_time` test paths run in `RuntimeSupportTests` under their original names: `test_basic`, `test_cancel` and `test_many` with the original inputs, and the two property tests as deterministic seeded ports, 256 event cases and 1,000 handle action sequences in the original domains. They port the properties; they are not Rust-generated fixtures. Three `ts_runtime::task::test` paths are adapted to task scopes.

An alternative with an actor-owned queue and one atomic cancellation marker per event was tried and reverted: it allocated a marker per cancellable event and added cleanup and race semantics without a timing benefit.

## Mutex contention diagnostic

ThreadSanitizer on Linux reports a data race on state protected by the standard `Synchronization.Mutex` whenever that mutex is contended, even though the program is correct. `scripts/runtime/MutexContentionProbe.swift` reproduces it with nothing but a `Mutex<Int>`, four child tasks and 40,000 protected increments; the final count is always right, yet the TSan build reports an access race and exits 66. With Swift 6.4.1, the probe reported a race in 3 of 3 runs, while an otherwise identical control using `pthread_mutex_t` reported none in 3 of 3. Swift 6.4.2 behaves the same.

The cause is visible in the toolchain's `Synchronization` interface. `_lock()` is an `@_alwaysEmitIntoClient` compare-exchange compiled into the instrumented caller, but under contention it falls back to `_lockSlow()`, which, like `_unlockSlow()`, lives in the uninstrumented `libswiftSynchronization.so` and blocks with raw futex system calls that TSan neither intercepts nor annotates. The release-acquire edge of a contended handoff never reaches TSan, so the protected accesses look unordered. Any contended `Mutex` can produce this report until the toolchain annotates those slow paths (for example with `__tsan_mutex_*`) or routes them through instrumented code.

This explains the TSan reports retained against `Mutex`-protected state elsewhere: the external AsyncHTTPClient observation and the shared-HTTP `ProxyConnections` subscenario, whose two reported accesses are both inside one `Mutex<State>.withLock`, and the gRPC provider exception, whose reports are in `GRPCInProcessTransport` state that grpc-swift 2.4.4 protects with the standard `Mutex`. It is evidence for those exceptions' root cause, not permission to suppress them: their removal conditions still require a clean Mutex control and their own live rechecks. Do not generalize a passing suite to every contention pattern. The scheduler keeps the standard `Mutex`, and its cancellation-against-dispatch race test stays enabled.

The manual test clock first guarded its waiters with a `Mutex` too; all behavior tests passed, but ThreadSanitizer reported 15 race warnings under contention. The actor-based clock replaced that locked waiter machinery and passes ThreadSanitizer without suppressions. The exit-node DNS tests' recording resolver made the same change: its `Mutex`-guarded table drew reports when a cancelled held query and a new query contended, and as an actor it runs clean.

Preserve the probe as a toolchain diagnostic and rerun it with each toolchain update. It contains no runtime-clock code. Do not suppress the reports, add a lock shim or disable the scheduler's race test in response to it.

```sh
swiftc -swift-version 6 -strict-memory-safety -sanitize=thread -parse-as-library \
  scripts/runtime/MutexContentionProbe.swift -o /tmp/swift-tailscale-mutex-probe
/tmp/swift-tailscale-mutex-probe
```

## Validation

```sh
scripts/validation-swift.py test --no-parallel --filter RuntimeSupportTests
python3 scripts/test-tsan.py --filter RuntimeSupportTests
scripts/benchmarks/bench.py run runtime NEW_CANDIDATE
scripts/benchmarks/bench.py guard runtime-stage6-1 NEW_CANDIDATE --filter '^runtime\.'
```

Run the benchmark commands inside the repository's bounded resource scope. `runtime-stage6-1` is the original scheduler capture and `runtime-mutex-restored` confirms the current mutex design; the shared `local-main` placeholder guard and the unchanged 5% time and zero-added-allocation thresholds also apply.

The tests also cover clock boundaries, cancellation before registration, equal deadlines, both standard clocks, cleanup before a timeout returns, clock failures, stale handles and races between cancellation and both time advancement and dispatch. The benchmark compiles the unmodified pinned `ts_time` library directly with `rustc` for a standalone reference executable, without Cargo or registry dependencies, and measures three 256-event queue workloads in both languages; it does not measure task creation or operating system timer latency.

# Shutting down a node

Stop a node, wait for its cleanup to finish, and still observe the service's own result.

## Overview

`run()` owns the node's task tree and its failures. Shutdown is a request plus a join: the caller asks the node to stop and waits until that tree has finished. Sharing the actor does not hand service ownership to whichever client asks it to stop.

```swift
await node.shutdown()
let completedInTime = try await node.shutdown(timeout: .seconds(5))
```

## Stop and join

`shutdown()` never throws, can be called any number of times, and waits for cleanup even when the calling task is already cancelled. Repeated and concurrent callers all join the same cleanup, and the stopping state is published once. Shutdown wakes pending callers, closes sockets and resources, then cancels and joins every child task. Neither overload consumes the node.

`shutdown(timeout:)` joins the same cleanup and then reports whether completion happened before the deadline. It is a *completion budget*, not a bound on when the call returns:

| Situation | Result |
| --- | --- |
| Cleanup completes before the deadline | `true` |
| Cleanup completes at or after the deadline, including a zero or negative budget | `false`, after cleanup joins |
| Node never ran, or has already stopped | `true` immediately, with no timer |
| Caller cancelled, before or during the call | Throws `NodeError.cancelled`, after cleanup joins |

Concurrent callers keep independent deadlines. Cancellation takes precedence over the Boolean result.

## Observe the service result

A `true` result does not mean the service ended without error. Service and resource-close failures are thrown by `run()` and recorded in `NodeState.failure`. Collect them explicitly:

```swift
try await withThrowingTaskGroup { services in
    services.addTask { try await node.run() }
    // ... application work ...
    await node.shutdown()
    try await services.waitForAll()
}
```

With `async let service = node.run()`, write `try await service`. Leaving a task group or an `async let` scope implicitly cancels and joins its children but does not rethrow an error you never consumed.

When cleanup itself fails, `run()` throws `NodeError.cleanup(primary:failures:)`, which keeps the failure that started the shutdown, including cancellation, together with every close failure reported to the node. A failure thrown directly by a service is never replaced by an earlier cleanup report. The node can only collect failures that its services report.

## Cancellation

Cancelling the task running `run()`, for example by leaving its task group scope, cancels and joins the whole node, and `run()` then throws `NodeError.cancelled`. Cancelling an individual socket operation, query or authorization wait affects only that call. After a stop request, a service that returns normally before cancellation reaches it is expected and is not reported as a failure.

## What shutdown does not do

Shutdown cannot forcibly destroy a task that does not cooperate with cancellation; it waits for it. It does not flush TCP send buffers or complete an application protocol. Finish your exchange and call `finishSending()` before stopping the node when the peer must receive everything. Unsent UDP datagrams are discarded when their socket closes.

## Reference behavior

Rust's `Device::shutdown(self, Option<Duration>) -> bool`, reviewed at tailscale-rs v0.7.1, requests a graceful actor stop and waits; on timeout it returns `false` and kills the runtime, documenting possible resource leaks. Its tasks also abort their owned futures on an ordinary stop, so neither implementation drains TCP or application data. Since v0.7.1 the Rust netstack also skips requests whose caller was cancelled, except cleanup closes.

Difference **NA2**: Swift keeps the completion-budget result but never abandons cleanup. Cancellation starts with the stop request, and the deadline only reports whether the joined completion happened in time, so every call returns after sockets are closed and children are joined. Swift has no way to force-kill a task, and returning early would leave cleanup unfinished. The difference is bounded to the timeout overload's return timing; there is no additional TCP drain protocol.

The reference's `kill_stops_task`, `task_complete_stops_actor` and `task_panic_stops_actor` cases are exercised through the public node. A service that returns while the node should still be running is reported as `serviceEnded(_:)`. A thrown service error stands in for Rust's recoverable actor panic; a Swift trap cannot be caught this way.

## See Also

- <doc:RunningANode>
- <doc:SwiftConcurrency>

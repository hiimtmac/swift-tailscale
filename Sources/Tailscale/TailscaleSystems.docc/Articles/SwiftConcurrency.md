# Structured concurrency in the node runtime

Understand how actors, child tasks, cancellation and clocks give long-lived networking services clear owners.

## Overview

A network node runs several pieces of work for a long time: control updates, peer discovery, socket operations, relay readers and the userspace stack. The hard part is not merely starting asynchronous functions. It is knowing who owns them, how they stop, and which errors reach the application.

Swift's structured concurrency organizes work into a task tree. A parent starts child work and joins it before leaving scope. Cancellation flows down that tree, but work must cooperate by checking cancellation or awaiting a cancellation-aware operation.

### Actors own changing protocol state

An actor serializes access to its isolated mutable state. This is a good fit for a control lifecycle, a node's peer map or a connection state machine: one owner decides which transition happens next. Actors do not promise that every method runs on one fixed operating-system thread, and an `await` can allow another actor operation to run before the suspended method resumes. Code must therefore revalidate assumptions that can change across an `await`.

Actors are not a substitute for every lock. Packet queues or a published UDP writer may need a very short synchronous critical section on a hot path. The project uses `Mutex` only where measurements and ownership review support it; protocol lifecycle and connection work remain actor-owned.

### Child tasks give services a lifetime

Tokio's `spawn` creates an independent task handle. The project generally uses Swift task groups or `async let` for equivalent service work, so the owner must cancel and join its children. A node's `run()` method owns the service tree; `shutdown()` asks it to stop and waits for cleanup. An individual cancelled socket does not cancel the shared node.

An `AsyncStream` can bridge synchronous state changes to asynchronous consumers, but the continuation and its termination need an owner. Creating an unstructured `Task {}` to keep a loop alive hides that lifetime. The repository reserves unstructured tasks for documented top-level entry points.

### Injected clocks make time behavior testable

Timeouts, retries and periodic probes depend on time. Passing a `Clock` into the implementation lets tests advance a manual clock and check exact boundaries without waiting in real time. Public convenience methods can use `ContinuousClock`; internal clock-generic overloads let module tests and benchmarks control time.

Use the clock that owns the operation's deadline. A control registration timeout belongs to the control connection; a discovery generation interval belongs to peer discovery. A fixed sleep or a wall-clock check hidden inside a helper makes cancellation and deterministic tests harder to reason about.

### What callers should observe

Cancellation is a request to stop, not proof that resources are already closed. A correct shutdown joins child work and closes each owned socket or stream. Service errors should reach the service owner; a cleanup error should not silently replace the failure that caused cleanup to start. A timeout on shutdown can report whether the completion budget was met, while still joining the cleanup work when the API promises joined shutdown.

These ownership rules mirror Rust's task groups, cancellation and owned actor handles. Swift provides native actor isolation and task trees, so the implementation does not need Dispatch queues or detached background loops.

The node and userspace stack code in `Sources/Tailscale/` and `Sources/Netstack/` show these boundaries. Previous: <doc:SwiftOwnership>. This completes the guide's ordered route.

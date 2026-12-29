# Authorization outcomes

Turn registration responses into an outcome, follow interactive login until it completes, and answer any number of waiting callers.

## Overview

Registering does not always admit the machine immediately. With a valid auth key the server authorizes it at once. Without one, the server returns a URL that a person must open to approve the device; the client then repeats the registration with that URL as its *followup* and waits until approval. A tailnet that requires device approval registers the machine but leaves it unauthorized until an administrator approves it. A rejected auth key comes back with error text, and no amount of interactive login can fix it.

The response fields are checked in Go's order, and the first match decides:

| Registration response | Outcome |
| --- | --- |
| `Error` is not empty | ``AuthResponse/keyRejected`` |
| `NodeKeySignature` is not empty | `RegistrationError.nodeKeyExpired(signature:)` with that signature |
| `NodeKeyExpired` is true | `RegistrationError.nodeKeyExpired(signature: nil)` |
| `AuthURL` is an absolute URL | ``AuthResponse/interactiveAuthRequired(_:)`` |
| `AuthURL` is not empty and not a URL with a scheme | `RegistrationError.invalidResponse` |
| `MachineAuthorized` is true | ``AuthResponse/authorized`` |
| Otherwise | ``AuthResponse/machineApprovalRequired`` |

At the transport level a rejection is `RegistrationError.machineNotAuthorized(authURL: nil)` and an interactive response `machineNotAuthorized(authURL:)` with the URL. A server may report a rejected key with an HTTP 200 body that has error text, `MachineAuthorized: false` and no URL; Headscale does exactly that, so the outcome comes from the body, not the status code.

A rejected key and an expired node key are terminal: the lifecycle does not retry them (<doc:ReconnectLifecycle>). A returned signature belongs to the expired key on a tailnet with Tailnet Lock; the node wraps it in a rotation signature for its new key, as Go's `ResignNKS` does, and sends that with the next registration. Awaiting approval is not a failure: map polling continues, and once a network map's self node reports `MachineAuthorized` the node publishes that it is authorized.

## Login URLs shown to the application

**CR7.** Before the node publishes `interactiveRequired(url:)`, `AuthURLPolicy` applies Go's `validPopBrowserURLLocked` (tailscale.com v1.104.5): only `https` URLs, or `http` when the control URL itself is plain `http`, and on Tailscale's control plane (`login.` or `controlplane.tailscale.com`) only `tailscale.com` and its subdomains. A URL that fails is not shown, so an application never opens a `javascript:`, `file:` or other unexpected scheme supplied by control or by a man-in-the-middle on plain-http control. Registration still follows the URL up and the node keeps waiting, as in Go. tailscale-rs passes any absolute URL.

## Running authorization

``ControlAuthorization`` is an actor with one runner and any number of queries. Run ``ControlAuthorization/run(_:onResponse:)`` as a structured child task, passing an operation that performs one registration with the given followup URL (`nil` the first time):

```swift
let authorization = ControlAuthorization()
async let registered = authorization.run { followup throws(RegistrationError) in
    try await session.register(followup: followup)
}
let outcome = try await authorization.response()
```

- Each interactive response publishes `.interactiveAuthRequired(url)`, wakes every waiting caller, then registers again with that URL as followup.
- Success publishes `.authorized`, or `.machineApprovalRequired` when the machine still awaits administrator approval, and returns the decoded response.
- A rejected key publishes `.keyRejected` and rethrows the original error without retrying.
- An expired node key, transport, malformed-response, timeout and cancellation failures resolve waiting callers with that typed error.
- `onResponse` receives each published outcome in order; failures are thrown, not passed to it.

``ControlAuthorization/response()`` returns the current outcome immediately once there is one, and otherwise suspends until the first arrives. Cancelling a query ends only that query. A second `run` on the same instance fails with `authorizationAlreadyStarted` and leaves the outcome alone; use a fresh instance per connection. The actor adds no retry timer: each registration keeps the caller's clock and deadline, and reconnection belongs to <doc:ReconnectLifecycle>.

## Logging out

`ControlLifecycle.logout()` is Go's `TryLogout`: on the active session it registers the current node key with `Expiry` set to Unix time 123 and no auth key, so control expires the key. It does not end the lifecycle; the public node then replaces its runtime with a fresh node key and network-lock key, and the next registration starts a new login. Without an active session it throws `transport`; a server error rejects it. Go also clears its whole persisted login and keeps the machine key, which the public node mirrors.

## Concurrency design

Actor methods release the actor while they await the network or a result, so no lock is ever held across an `await`. Each waiting caller gets its own `AsyncStream` with a one-element buffer. Publishing an outcome removes the pending entries, yields once into each stream and finishes it. A per-caller stream matters for two reasons: a single shared stream would hand each message to only one consumer, and the buffer keeps an interactive result even if the followup succeeds before the waiter resumes. A cancelled query terminates its own stream, and `defer` removes its entry when the actor resumes. No unstructured tasks or manually managed continuations are involved.

The registration operation is `@Sendable`, so its captures can cross isolation, and errors are typed `throws(RegistrationError)`. ``AuthResponse`` is a plain copyable enum. The actor stores no private key, auth key or connection: the caller's transport borrows the noncopyable machine identity.

## Reference behavior

This follows Rust `ts_runtime/src/control_runner.rs` and `ts_control/src/client/register.rs` (tailscale-rs v0.7.1). The earlier `b44db0da` pin added `AuthKeyRejected` and drains pending requests instead of reaching the earlier unimplemented branch. Rust's Kameo actor keeps a `RegState`, a vector of pending reply senders and a cloned connection, and clones the outcome for each reply; Swift keeps per-caller streams and no connection. Neither reference file has unit tests for authorization, so the Swift tests describe their provenance instead of borrowing Rust test names.

**CR4, registration outcomes.** Rust classifies only `MachineAuthorized` and `AuthURL`, so a response that is not authorized and has no URL is a rejected key. Go `direct.go` `doLogin` (tailscale.com v1.104.5) checks `Error`, then `NodeKeyExpired`, then `AuthURL`, and treats anything else as a successful registration; an unapproved machine then learns of its approval from the network map's self node. Swift follows Go's order, so a tailnet with device approval no longer looks like a rejected key. Go answers `NodeKeyExpired` by generating a new node key and registering again once, with `OldNodeKey` naming the expired key (`doLoginOrRegen`). The control lifecycle reports the terminal `nodeKeyExpired`; the public node then does the same as Go: it keeps the machine and network-lock keys, generates a new node key, saves the identity (to its key file, and through the node's identity callback), and restarts its runtime, which registers with `OldNodeKey`. Every later expiry regenerates again, as Go's `doLoginOrRegen` does; only a replacement key that control rejects before it ever registered is terminal. Go also persists the old key in its state file; Swift's key file has the Rust layout's three keys only, so `OldNodeKey` is sent only by the run that regenerated the key.

## Validation

`Tests/ControlTests/AuthorizationTests.swift` starts queries before an outcome exists and checks later queries, multiple waiters, followup success and rejection on a manual clock, immediate followup, typed failures, independent query cancellation, runner cancellation, pre-cancellation and duplicate runners, and registration that awaits administrator approval. `RegistrationTests.swift` checks the response classification order, including expired node keys and error text alongside other fields. Tests wait for the actor's pending-request count instead of a fixed number of yields or a wall-clock delay.

`scripts/interop/live.py run control-registration` also checks three outcomes against Headscale: two authorized registrations, an interactive request cancelled after its URL arrives (the runner and later queries must report cancellation), and an invalid auth key, which must throw `machineNotAuthorized(authURL: nil)` and leave the actor at `.keyRejected`. Completing interactive approval in a browser is covered only by the deterministic tests.

With Headscale 0.27.1, `hscontrol/auth.go:handleRegisterWithAuthKey` builds an internal HTTP 401 error, but `hscontrol/noise.go:NoiseRegistrationHandler` turns it into an HTTP 200 `RegisterResponse` with `Error` text, `MachineAuthorized: false` and an empty `AuthURL`. It is still rejected under CR4 because the `Error` text is set. The first version of the probe expected HTTP 401 and failed; the assertion was corrected after reading both handlers, and production behavior was already right. Auth keys and server error bodies are never logged.

Authorization is registration control flow, not a parser, codec or forwarding path, so it has no Swift/Rust throughput measurement.

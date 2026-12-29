# Running a node

Configure an embedded tailnet node, give it an identity, run it as a child task and wait for authorization.

## Overview

`TailscaleNode` is an actor that joins your process to a tailnet. It has no host network interface: applications reach the tailnet through the node's own TCP and UDP sockets. One node is shared by every client in the process, and one caller owns its service lifetime.

A node is built from three separate inputs:

| Input | Type | Why it is separate |
| --- | --- | --- |
| Registration options | `NodeConfiguration` | A copyable value; the node snapshots it at construction |
| Persistent private keys | `NodeIdentity` | Noncopyable; transferred into exactly one node |
| Registration credential | `String?` auth key | Never stored in configuration or identity files |

```swift
let identity = try await NodeIdentity(keyFile: "/var/lib/app/tailscale.json")
let node = try TailscaleNode(
    configuration: NodeConfiguration(hostname: "app"),
    identity: identity,
    authKey: NodeConfiguration.authKey()
)

try await withThrowingTaskGroup { services in
    services.addTask { try await node.run() }
    switch try await node.authorization() {
    case .authorized: break
    case .machineApprovalRequired: print("Waiting for an administrator to approve this device")
    case .interactiveRequired(let url): print("Approve this device: \(url)")
    case .keyExpired: print("The node key expired; reauthenticate or restart the node")
    }
    // Use the node's sockets here.
    await node.shutdown()
    try await services.waitForAll()
}
```

## Configure the node

| Field | Type | Default and behavior |
| --- | --- | --- |
| `controlURL` | `String` | `https://controlplane.tailscale.com/`; normalized and validated when the node is constructed |
| `hostname` | `String?` | `nil`, which leaves the name to the control server. An empty string is kept distinct from `nil` |
| `clientName` | `String?` | `nil`; identifies the application in the registration's host information |
| `tags` | `[String]` | Empty. Tags to advertise, such as `tag:server`, like `tailscale up --advertise-tags`. Control applies them only if the tailnet policy allows this node's owner or auth key to use them |
| `ephemeral` | `Bool` | `false`; registers an ephemeral node, independent of how identity is stored |
| `acceptsSubnetRoutes` | `Bool` | `defaultAcceptsSubnetRoutes`, Go's platform default: on for iOS, tvOS, watchOS, visionOS, Android and Windows, off for macOS and Linux. When on, connections to addresses in a peer's advertised subnet routes go to that peer, like `tailscale up --accept-routes` |
| `proxies` | `NodeConfiguration.Proxies` | `.environment`: the process's proxy variables when the configuration is created, as Go `tailscaled` and `tsnet` use them. Control, DERP relay, relay-latency and managed-certificate ACME connections go through an HTTP CONNECT proxy (`HTTPS_PROXY`; `HTTP_PROXY` forwards an `http` control URL) or a SOCKS5 proxy (`ALL_PROXY`), honoring `NO_PROXY`. Use `.none` to connect directly or `Proxies(environment:)` to supply the variables |
| `mapsPorts` | `Bool` | On for macOS and Linux, off for iOS, tvOS, watchOS and visionOS. Whether the node asks a home router to forward a public UDP port to it, so peers can connect directly; see <doc:RunningANode#Let-the-router-forward-a-port>. Set it after creating the configuration |

`hostname` and `acceptsSubnetRoutes` are the node's starting `preferences` (`NodePreferences`), which can change while it runs; see <doc:RunningANode#Rename-or-log-out>. The other fields are fixed for the node's life.

A peer's own tailnet addresses are always reachable. Exit-node routes are never used: a peer advertising itself as an exit node cannot carry this node's internet traffic, and its packets are accepted only from the addresses this node routes to it. This follows Go rather than Rust; see <doc:RunningANode#Reference-behavior>.

Apart from the proxy variables, which Go's node also reads by default, plain initialization never reads the environment. Opt in explicitly:

- `NodeConfiguration(environment:)` and `fromEnvironment()` read `TS_CONTROL_URL`, `TS_HOSTNAME` and, for `proxies`, the given dictionary's proxy variables. An empty `TS_CONTROL_URL` keeps the default control plane. Any other value is kept as given, so a malformed or unusable URL makes `TailscaleNode(configuration:)` throw `invalidConfiguration` instead of silently registering at the public control plane.
- `NodeConfiguration.authKey()` and `authKey(environment:)` read the auth key separately from the options: a nonempty `TS_AUTHKEY`, otherwise `TS_AUTH_KEY`, preserving the difference between an absent and an empty value (difference AK1).

`TailscaleNode.init(configuration:identity:authKey:)` validates the control endpoint, consumes the identity and snapshots the options. Changing your copy of the configuration later does not affect a running node. The initializer starts no task and performs no network I/O.

### Let the router forward a port

On iOS, tvOS, watchOS and visionOS, contacting the router shows the system's local-network permission prompt, so an application opts in, ideally when a person has asked for a faster connection:

```swift
var configuration = NodeConfiguration()
configuration.mapsPorts = true
```

Add `NSLocalNetworkUsageDescription` to the application's `Info.plist` to explain the prompt. Finding UPnP routers sends multicast, which on iOS and iPadOS also needs the `com.apple.developer.networking.multicast` entitlement, granted by Apple on request. Without it, NAT-PMP and PCP are unaffected and a UPnP router is found only if it answers the direct search. If permission is denied, the node keeps working over its other paths.

A macOS application can see the same prompt and can set `mapsPorts` to `false` to avoid it. A true `TS_DISABLE_PORTMAPPER` in the process environment turns mapping off on every platform, even when `mapsPorts` is `true`.

## Manage identity

`NodeIdentity` owns the machine, node and network-lock private keys. It is `~Copyable`, so the compiler rejects a second owner of the same private state, and it is `Sendable`, so it can still move between tasks. Sharing the node actor does not copy the keys.

- `NodeIdentity()` generates a fresh in-memory identity. A node built with the default identity gets a new device on every launch.
- `NodeIdentity(keyFile:badFormat:)` loads a key file, or creates and saves one if none exists. A valid file is not rewritten. Malformed contents throw `NodeError.identityRead` unless you pass `.overwrite`, which replaces them with new keys. A file that is not owner-only (mode `0600`, owned by the current user) throws `NodeError.identityInsecure` and is never replaced while its keys are valid: fix its mode to keep the device.
- `NodeIdentity(serialized:)` and `export()` use the same JSON representation for application-managed storage. Exported bytes are secrets, and `Array` and `String` copies are not securely erased. Export before giving the identity to a node; a running node does not export keys.
- `replacingLogin()` keeps the machine key and returns new node and network-lock keys, a fresh login on the same machine; see <doc:RunningANode#Sign-out-without-control>. An identity loaded from a key file saves the new keys there before it returns.
- `machinePublicKey`, `nodePublicKey` and `networkLockPublicKey` return the same prefixed text that peer metadata uses.

Persistent keys survive a reload; discovery keys are regenerated for each runtime. Key files are replaced atomically, but callers must still serialize access to a path. A key file is not atomic storage, a keychain or a tsnet state file, and errors never echo credentials or file contents.

## Service ownership and authorization

`run()` suspends for the node's whole life: control, peer processing, the userspace network stack, direct UDP, DERP relays, discovery and network monitoring all run as its children and are joined before it returns. Start it as a child task and do your application work in a sibling. Awaiting `run()` before anything else would wait until the node stops. The node launches no hidden task, and the `TailscaleServiceLifecycle` product can own this scope for a Service Lifecycle group.

The node's phases are idle, running, stopping and stopped. A node runs once: a second or concurrent `run()` throws `alreadyStarted` without disturbing the first, and `run()` on a stopped node throws `stopped`. Reconnection happens inside the single run using the transports' own retry policies. A node stopped before it runs never opens a transport.

`authorization()` waits for control's answer and may be called before `run()` has started:

- `.authorized` means control accepted the node. It does not mean an address has arrived or that any peer is reachable.
- `.machineApprovalRequired` means control registered the node but the tailnet requires an administrator to approve new devices. The node keeps its control connection and moves to `.authorized` once a later network map shows the device approved.
- `.interactiveRequired(url:)` is a successful result: show the URL, and the node keeps following the login. Every waiting caller receives that first outcome; later calls see the current one.
- `.keyExpired` means the node's own key expired while it ran, judged on the local clock as Go's client does. The node keeps its control and relay connections, its network map and its name lookups, but its dataplane has no peers, so connections to the tailnet fail. A later network map with an extended key (an administrator extended it, or the user reauthenticated) restores the dataplane and moves the state back to `.authorized`, or to `.machineApprovalRequired` if the device is not approved. Restarting the node instead registers a new key, as described next. Observe it with `stateUpdates()`.
- A rejected auth key throws `authKeyRejected` to current and later callers, stops the node, and remains its terminal failure; cleanup does not replace it with a generic `stopped`. Construct a new node to retry with a corrected key or no key.
- A pre-signed auth key (`tskey-auth-…--TL…`, from `tailscale lock sign`) joins a tailnet that uses Tailnet Lock without a further signature. The node signs its own key with the signing material in the suffix and sends control only the part before it.
- If control reports that the node key has expired, the node replaces it, as Go's client does: it keeps the machine and network-lock keys, generates a new node key, registers again naming the old key, and restarts its network services. Sockets opened before the restart fail with `restarted`; see [restarts](#Restarts). An identity loaded from a key file is saved back to that file; pass `onIdentityChange` to `TailscaleNode(configuration:identity:authKey:onIdentityChange:)` to persist an identity your application stores itself. If the new key is reported expired too, the node throws `nodeKeyExpired`.

While control is unreachable, authorization stays pending: the node keeps retrying with a growing, jittered delay of at most 45 seconds and does not give up on its own. Any terminal failure, or a stop, reaches every waiting caller instead of leaving it suspended. Cancelling one `authorization()` call removes only that caller. Because the node is an actor, its queries and `shutdown()` keep working while `run()` is suspended.

## Tailnet Lock

A tailnet that uses Tailnet Lock trusts a device only when one of its signing keys has signed the device's node key. The node enforces this by itself: it leaves unsigned peers out of every query and connection. `NodeState.tailnetLock` is `nil` when the tailnet has no lock; otherwise it says what the node does:

```swift
for await state in await node.stateUpdates() {
    guard let lock = state.tailnetLock else { continue }
    if lock.isLockedOut { print("Another device must sign this node: tailscale lock sign") }
    for peer in lock.droppedPeers { print("Ignoring \(peer.name): \(peer.reason)") }
}
```

- `isEnforced` is false when control says the tailnet is locked but the node could not download the lock. Peers are then not verified.
- `isLockedOut` means this node's own key is not signed. It still sees signed peers, but they ignore it.

The node stores the lock beside its key file, in `<key file>.tailnet-lock`. If that file is damaged or readable by other users, the node stops with `tailnetLockUnreadable` instead of accepting unsigned peers. Fix its owner or mode, or delete it to accept the lock that control sends next. Keep the key file: deleting that loses the node's identity. If a change to the lock cannot be saved, `lastNetworkIssue` reports `tailnetLockNotSaved`; the node keeps enforcing the lock and saves again at the next network map, but a restart before then uses the last saved one. An identity your application stores itself has no such file, so the lock is downloaded again at each start.

## Rename or log out

`updatePreferences(_:)` changes the settings a running node can change, as `tailscale set` does, and returns them as changed:

```swift
let preferences = try await node.updatePreferences {
    $0.hostname = "build-agent"
    $0.acceptsSubnetRoutes = true
}
```

`NodePreferences` holds the hostname and whether the node uses peers' subnet routes. A node starts with `NodeConfiguration.preferences`, and `preferences` returns the current values. The edit runs on the node in one step, so concurrent updates do not lose each other's fields. A route change applies to new packets at once. A hostname change reaches control in the next map request, and control renames the node and its MagicDNS name in the following network map; open connections are unaffected. Cancelling an update stops only the wait: the node keeps the new values and still sends the latest ones to control. Before `run()` an update only changes what registration will use. Reconnects, key regenerations and logouts keep the preferences for this node instance; store them to pass to a later node. `setHostname(_:)` changes the hostname alone, like `tailscale set --hostname`.

`logout()` is `tailscale logout` followed by a fresh login. Control expires the node's key, so the device leaves the tailnet. The node keeps its machine key, generates new node and network-lock keys, discards its auth key, saves the identity as a key regeneration does, and restarts its network services, which closes open sockets with `restarted`. Queries then wait for the next network map, and `authorization()` and `stateUpdates()` report the new login, normally `.interactiveRequired(url:)`. To leave the tailnet for good, call `shutdown()` afterwards. Logging out needs a connected control session: while control is unreachable it throws `controlUnavailable` and changes nothing. When control refuses the logout, `controlRejected(_:)` carries its reason for the user. When `logout()` returns, the old login is gone and the new identity is saved, so shutting the node down at once cannot bring the old login back. If the identity cannot be saved, both `logout()` and `run()` throw `identityWrite`. Cancelling the call after control has accepted the logout does not undo it: the node still saves the new identity. On Apple platforms the cancelled call can throw `cancelled` before `run()` has saved it, and cancelling the task that runs `run()` as well can prevent the save.

### Sign out without control

When `logout()` throws because control is unreachable, or the application cancels it after its own deadline, the application can still sign out on this device. Shut the node down, replace the login in the identity, and run a new node with it and no auth key:

```swift
do {
    try await node.logout()
} catch .controlUnavailable, .timedOut, .cancelled {
    // `.cancelled` covers a deadline the application enforces by cancelling.
    await node.shutdown()
    let identity = try await NodeIdentity(keyFile: path)   // read after shutdown
    let signedOut = try await identity.replacingLogin()    // saved to the file
    let next = try TailscaleNode(configuration: configuration, identity: signedOut)
    // Run `next`; its state reports `.interactiveRequired(url:)`.
}
```

Control is not told about this sign-out, so the old node key stays valid there until it expires or the machine signs in again. The machine key stays the same, so control treats the next sign-in as the same device. The pinned Headscale keeps the device's record and MagicDNS name and drops the old node key. A brand-new `NodeIdentity()` would register a second device instead (`swift-relogin-1` in the live test). Go's `LocalBackend.DeleteProfile`, which tsnet applications use to sign out, likewise forgets the profile without contacting control. `logout()` itself keeps its contract: it either revokes at control or changes nothing.

## Use an exit node

An exit node is a tailnet peer that forwards internet traffic. Select one with `NodePreferences.exitNodeID`, its stable ID (`NodeInfo.stableID`), as `tailscale set --exit-node` does; clear it with nil:

```swift
let status = await node.exitNodeStatus
if let exit = status.candidates.first(where: { $0.status == .online }) {
    try await node.updatePreferences { $0.exitNodeID = exit.stableID }
}
```

`exitNodeStatus.candidates` lists peers whose approved routes include both `0.0.0.0/0` and `::/0`, as Go's `ExitNodeOption` does, with their presence. `exitNodeStatus.selection` reports what the request achieved, and `exitNodeStatusUpdates()` follows it as network maps, presence, paths, preferences and restarts change it:

| Selection | Meaning |
| --- | --- |
| `.off` | No exit node. Internet addresses have no route and public names are not resolved; the application connects to them directly if it wants to. |
| `.pending(stableID:)` | Waiting for the first network map, or for a relay or direct path to the exit node. Internet packets are dropped meanwhile. |
| `.unavailable(stableID:reason:)` | Not in the network map, offering no default route this node can use, expired, or reported offline by control. Internet dials and public lookups throw `exitNodeUnavailable(reason)`. |
| `.active(_:)` | The exit node's default routes are installed, per family (`ipv4`, `ipv6`), with the resolver mode in `nameResolution`. |

Selection fails closed: internet traffic never falls back to the local network or the host's resolver. A selection supplied in `NodeConfiguration.preferences` blocks internet traffic from the start, so nothing is sent before the first map applies it. Switching replaces the previous exit node's routes in one step, so connections through it stop receiving packets; clearing the selection removes them. Tailnet addresses and accepted subnet routes keep precedence over the default route, and control, relay, Disco and STUN traffic keeps its own paths. `active` means the routes are installed; probe a public destination to establish that the exit node forwards it. The selection is reported to control in `Hostinfo.ExitNodeID`, as Go does. Store the stable ID with the application's other preferences to restore it in a later node.

While an exit node is selected, `resolve(_:family:)` and the hostname `withTCPConnection(to:port:family:body:)` answer numeric and tailnet names locally first, then send other names to the resolvers Go's `dnsConfigForNetmap` chooses (`ExitNodeNameResolution`):

- `.exitNode`: the exit node's own resolver over DNS-over-HTTPS on its peer API (`/dns-query`), when its capability version is 26 or later or it advertises the `peerapi-dns-proxy` service, or, for a WireGuard-only exit node when control configures no default resolvers, the resolvers it advertises;
- `.controlResolvers`: control's default resolvers marked `UseWithExitNode`, which replace the exit node's resolver, or, for an older exit node, all of control's default resolvers;
- `.fallbackResolvers`: control's fallback resolvers, for an older exit node when control configures no default resolvers;
- `.unavailable`: none, so public names throw `nameResolutionFailed`.

Split-DNS routes apply as in Go: with an exit node that resolves names, only `UseWithExitNode` resolvers and empty routes remain. A name inside any empty route is answered locally, even where a more specific route has resolvers; other names go to their most specific route. MagicDNS names and control's extra records are never sent elsewhere. Every resolver is reached through the tailnet: numeric resolvers over UDP and TCP at once and `https://` resolvers over TLS, both through the exit node's route; the host's resolver and the local network are never used.

## Observe state

`state` and `stateUpdates()` expose `NodeState`: the phase, the latest authorization outcome, `lastNetworkIssue` for a recoverable transport problem or an unsaved Tailnet Lock, and `failure` for the terminal error. Recoverable transport loss stays with the component that reconnects it and appears only as `lastNetworkIssue`; an unavailable optional IPv6 socket is reported the same way. Failing to bind the required IPv4 socket is terminal.

### Metrics

The node reports connection metrics through swift-metrics' global backend, the one the application bootstraps with `MetricsSystem.bootstrap(_:)` before starting the node; without a bootstrap they are discarded. The library never bootstraps a backend itself. The labels are stable and carry no dimensions, so no peer, key or address reaches a backend:

| Label | Kind | Meaning |
| --- | --- | --- |
| `swift_tailscale.control.connection.attempts` | Counter | Control connection attempts |
| `swift_tailscale.control.connection.ready` | Counter | Control sessions that completed registration and authorization |
| `swift_tailscale.control.connection.failures` | Counter | Control attempts that failed and sessions that ended, including a long poll the server closed |
| `swift_tailscale.control.connection.exhausted` | Counter | Not used by control; kept for symmetry with DERP |
| `swift_tailscale.control.connection.setup` | Timer | Time from attempt to an authorized session |
| `swift_tailscale.derp.connection.attempts` | Counter | DERP relay connection attempts |
| `swift_tailscale.derp.connection.ready` | Counter | DERP relay connections that completed setup |
| `swift_tailscale.derp.connection.failures` | Counter | DERP relay setup failures and lost connections |
| `swift_tailscale.derp.connection.exhausted` | Counter | Regions that exhausted their restart budget |
| `swift_tailscale.derp.connection.setup` | Timer | DERP relay connection setup time |
| `swift_tailscale.derp.send.dropped` | Counter | Relay batches dropped from a full 32-batch region queue |

A Tailcat endpoint reports the DERP metrics.

### Restarts

A node-key regeneration or `logout()` restarts the node's network services while `run()` keeps running and `state.phase` stays `.running`. Sockets opened before the restart fail with `NodeError.restarted`, and `NodeState.restartCount` increases. A long-running server opens its listener again:

```swift
var restarts = await node.state.restartCount
while true {
    do {
        try await node.withTCPListener(at: endpoint) { listener in
            while true { try await listener.withConnection { stream in /* … */ } }
        }
    } catch {
        // Depending on where it was waiting, the listener's `restarted` error can
        // arrive wrapped in an enclosing scope's error; the count is unambiguous.
        let current = await node.state.restartCount
        guard current > restarts else { throw error }
        restarts = current
    }
}
```

Once a restart begins, new sockets wait for the restarted services' first network map.

## Handle errors

Node operations throw `NodeError`, an `Equatable` enumeration. Match its cases rather than parsing text; diagnostic strings carried by some cases come from dependencies and are not stable. New cases may be added, so keep a `default` branch in a `switch`.

| Area | Cases |
| --- | --- |
| Configuration and identity | `invalidConfiguration`, `identityRead`, `identityInsecure`, `identityWrite`, `tailnetLockUnreadable`, `tailnetLockNotSaved` |
| Control | `authKeyRejected`, `nodeKeyExpired`, `controlUnavailable`, `invalidControlResponse`, `timedOut` |
| Lifecycle | `alreadyStarted`, `stopped`, `restarted`, `cancelled`, `serviceEnded(_:)`, `serviceFailed(_:_:)`, `cleanup(primary:failures:)` |
| Addresses and names | `invalidAddress`, `nameNotFound`, `nameResolutionFailed`, `unaddressable`, `wrongIPVersion` |
| Exit nodes | `exitNodeUnavailable(_:)` with an `ExitNodeUnavailableReason` |
| Sockets | `invalidSocket`, `invalidSocketState`, `packetTooLarge`, `zeroBuffer`, `connectionReset`, `bufferFull`, `concurrentReceive` |
| Direct UDP | `udpUnavailable`, `udpSystem(_:)` with the `errno`, `udpIO(_:)` |
| DERP relays | `relayUnavailable`, `relayConnection(_:)`, `relayRetriesExhausted`, `relayRegion(_:failure:)` |
| Other | `internalFailure` |

`serviceEnded` and `serviceFailed` name the background service with `NodeComponent`. Terminal failures are thrown by `run()` and also recorded in `NodeState.failure`. Socket scopes wrap these errors in `SocketScopeError`; see <doc:NodeSockets>.

## Reference behavior

The node follows the public operations of the Rust `tailscale` crate's `Device`, reviewed at tailscale-rs v0.7.1. Rust's `Config` holds exported private keys next to the options, and `Device::new(&config, auth_key)` restores keys from a borrowed configuration. Swift separates copyable options from the noncopyable identity so that applications can copy options freely and transfer identity once. Rust spawns a supervised actor tree and returns a handle; Swift runs the same services as children of the caller's `run()`.

Difference **RT1**: Rust routes every prefix a peer advertises, including an exit node's `0.0.0.0/0` and `::/0`, so an approved exit node would silently carry traffic to public addresses and could send packets from any public source address. Swift follows Go's route manager: subnet routes only with `acceptsSubnetRoutes` (Go's `RouteAll`, with its platform default), exit routes only to and from the exit node selected by `exitNodeID`; see <doc:RunningANode#Use-an-exit-node>.

tailscale-rs connects to control and relays directly. Swift follows Go's `feature/useproxy`, which `tailscaled` and `tsnet` link by default, for the connections listed under `proxies` (difference TC12, with the exact rules in ControlNative's proxies article). Direct UDP paths and STUN are never proxied, so a node behind a proxy-only network relays its traffic over DERP; the DERP-over-WebSocket fallback remains Tailcat-only, as in Go.

Difference **AK1**: tailscale-rs reads the auth key only from `TS_AUTH_KEY`. Go tsnet (`tsnet.go` `getAuthKey`, v1.104.5) prefers a nonempty `TS_AUTHKEY` and falls back to `TS_AUTH_KEY`. Swift follows Go's order, so environments written for tsnet work unchanged; Rust's variable still works on its own.

Rust's default leaves the hostname unset, even though its field comment mentions the operating-system hostname, and Swift keeps that. Rust's registration ignores requested tags; Swift sends them as Go does (difference CR6). Network-lock keys follow Go's format, which differs from Rust's (difference K1).

## See Also

- <doc:NodeSockets>
- <doc:NodeQueries>
- <doc:ResolvingNames>
- <doc:NodeShutdown>

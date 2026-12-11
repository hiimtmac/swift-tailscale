# Host network monitoring

Keep a complete, owned picture of the host's interfaces, addresses and routes, and learn which local addresses can become direct endpoint candidates.

## Overview

A node needs to know when its own network changes. Joining a new Wi-Fi network, losing a cable or gaining an IPv6 address changes the addresses that peers could use to reach it directly, and may change which interface carries the default route. The operating system reports these changes through a kernel interface: *route netlink* on Linux and Android, and a *PF_ROUTE* socket plus `sysctl` table dumps on Darwin.

``HostNetworkMonitor`` turns that kernel stream into a sequence of complete ``NetworkState`` snapshots. Each snapshot is a value: interfaces, the address/prefix pairs assigned to them and the routes through them. A consumer never sees a partial table. The two consumers in this package are the direct path runtime, which replaces its local candidate set from ``NetworkState/endpointCandidates``, and the DERP latency runtime, which remeasures relays when the network changes (see <doc:DERPLatencyChecks>).

The monitor reports host state only. Binding the direct UDP socket, adding its real port to a candidate and probing peers belong to the `DataplaneNative` runtime; the monitor never invents a port.

## What a snapshot contains

| Field | Contents |
| --- | --- |
| `interfaces` | ``NetworkInterface`` by ``InterfaceID``: name, up state, optional MTU and hardware address, IPv4 and IPv6 interface metrics |
| `addresses` | A set of ``InterfaceAddress`` per interface |
| `routes` | Per interface, route identity (destination plus gateways) mapped to its metric |

These rules define equality and identity:

- An ``InterfaceAddress`` keeps its host bits. `10.0.0.2/24` is the assigned address, not the `10.0.0.0/24` network, and the prefix length is part of the identity.
- An ``InterfaceID`` is the kernel index tagged with its source (`rtnetlink`, `pf_route` or a test replay), so indexes from different sources never compare equal.
- A route's metric is not part of its identity. An update to the metric replaces the route's preference instead of adding a second route.

``NetworkState/defaultIPv4`` and ``NetworkState/defaultIPv6`` choose the default interface from the current records each time they are read. A candidate route has prefix length zero, at least one gateway and an up interface. Its preference is the route metric plus that family's interface metric; equal totals go to the lower interface identity. Because the choice is derived from stored metrics rather than a separately maintained index, it cannot go stale (see <doc:HostNetworkMonitoring#Reference-behavior>). Host configuration changes are rare, so a scan is cheaper to keep correct than an ordered index; no packet path calls these properties.

### Endpoint candidates

``NetworkState/endpointCandidates`` is a fresh set built from every address on an up interface, except:

| Family | Excluded |
| --- | --- |
| IPv4 | `0.0.0.0`, `255.255.255.255`, loopback `127.0.0.0/8`, multicast `224.0.0.0/4`, documentation ranges `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24`, and the Tailscale overlay `100.64.0.0/10` |
| IPv6 | `::`, `::1`, multicast `ff00::/8` and the Tailscale overlay `fd7a:115c:a1e0::/48` |

Private and link-local addresses stay eligible. Each ``EndpointCandidate`` keeps its ``InterfaceID``, which preserves the scope an IPv6 link-local address needs. Consumers replace their whole candidate set from each snapshot, so an address that disappears stops being advertised.

## Running the monitor

`HostNetworkMonitor.run(clock:interval:onUpdate:)` runs inside a structured task that the caller owns. There is no detached task and no global event bus.

On Darwin the monitor waits for the route socket to become readable, as tailscale-rs does with Tokio's `AsyncFd`. The socket owner transfers the descriptor to SwiftNIO's `NIOPipeBootstrap`, so NIO's selector becomes its single owner and closes it with the channel. The monitor publishes an initial snapshot, then each route message opens a debounce window of `interval` (50 ms by default, Rust's `fold_debounce`) on the injected clock. Messages inside the window coalesce into at most one more snapshot, and `onUpdate` runs only when the snapshot differs from the previous one. An idle Darwin monitor makes no wakeups.

On Linux the monitor also waits for readiness, as tailscale-rs waits on its rtnetlink connection. The netlink source keeps its own socket and `recvmsg` reads, because snapshot reconciliation needs the sender check, multicast group metadata and dump requests on the same socket, which a pipe channel does not carry. A second netlink socket, opened first and subscribed to the same groups, is transferred to `NIOPipeBootstrap` as a change signal. Its bytes are discarded unparsed, so a forged datagram on it can only cause one more read of the source. Each signal opens the same `interval` debounce window as on Darwin before the source is drained. The source is polled every `interval` only while input is outstanding that the signal cannot announce: dump replies during startup or an M1 resync, or datagrams left after a poll reached its read bound. NIO closes a pipe channel on any read error, including `ENOBUFS` from an overflowing signal queue; the monitor then reopens the signal and reads the source once more before waiting again. An idle settled Linux monitor makes no wakeups. On Linux arm64 the four-way connected-idle pass fell from 128 to 48 context switches a second (three passes each), with bulk throughput unchanged in an interleaved A/B.

The loop only ends by throwing:

- Cancellation of the caller's task throws ``NetworkMonitorError/cancelled`` and closes the socket.
- A failing clock throws ``NetworkMonitorError/clockFailure``.
- An unrecoverable kernel or parsing failure throws the corresponding error.

Treat any exit as loss of monitoring. The caller decides whether and when to start a fresh scope; the monitor does not keep running on state it cannot trust.

Neither path blocks a Swift executor thread on a kernel read. A Linux startup or resync poll checks readiness and returns before allocating a receive buffer. On both platforms a change waits one debounce window before its snapshot. If NIO's bootstrap fails before it creates the channel, the descriptor is not closed again, because the error does not say whether NIO handed it back. Energy use has not been measured on a device, so this is not a claim about ideal mobile behavior.

Limits keep a misbehaving kernel stream from growing memory without bound:

| Limit | Value | When exceeded |
| --- | --- | --- |
| One received datagram | 256 KiB | Linux: a truncated datagram fails the receive. Darwin: NIO reads into a fixed 256 KiB buffer and every message must pass the length check |
| One `sysctl` dump | 16 MiB | ``NetworkMonitorError/snapshotOverflow`` |
| Changes queued during the initial dump | 65,536 events | ``NetworkMonitorError/snapshotOverflow`` |
| Datagrams handled per Linux poll | 128 | The rest are read by the next poll, one `interval` later |

## Linux: route netlink

The socket subscribes to the link, IPv4/IPv6 address and IPv4/IPv6 route multicast groups *before* it requests any dump, so no change can fall between the dump and the subscription. It then requests the link, address and route dumps one at a time, each with its own sequence number. Notifications that arrive before all three dumps finish are queued and applied afterwards, and only then is the first snapshot published.

Two receive rules keep dump replies and notifications apart:

- The receive boundary rejects any sender other than the kernel: a datagram whose sender has a nonzero netlink port ID fails with `EPERM`. It records the sender's multicast-group field separately from the message header.
- A multicast notification's header can carry another process's request sequence, even one equal to ours, so the header cannot identify a dump reply. The parser treats a datagram as a notification when its sender group is nonzero, whatever its sequence number.

An interrupted dump (`NLM_F_DUMP_INTR` or `NLMSG_OVERRUN`) or `ENOBUFS` from an overflowing receive queue means the kernel lost changes. The source discards its state and starts a new dump with fresh sequence numbers, so late replies to the abandoned dump are ignored. It gives up and throws only after 16 consecutive resynchronizations that never complete a snapshot. Other kernel errors and truncated completion status are thrown as typed errors. This recovery is reference difference M1.

## Darwin: PF_ROUTE and sysctl

On Darwin the PF_ROUTE socket only signals that something changed. A poll that receives any routing message reads fresh route and interface tables with `sysctl` and replaces the whole snapshot. Notification payloads are not trusted: a newly added route can arrive without its resolved interface index. Both references make the same choice.

`BSDNetworkSnapshot` decodes both complete dumps before building the replacement, keeping the reference's ignored interface names, route flags, netmask handling and its tolerance of trailing empty IPv6 broadcast entries. If a table grows between the size query and the read (`ENOMEM`), the dump is retried, with at most three attempts in total; after that it throws ``NetworkMonitorError/interruptedDump``.

Refreshing both tables on every notification burst can do more work than Rust's targeted refresh, but it avoids a second reconciliation path for partial tables. As in Rust, the two `sysctl` reads are not atomic together; a change between them is followed by another notification and another refresh.

## The native boundary

The approved dependencies do not cover this API. NIO's interface enumeration has no up state, MTU, hardware address, routes or notifications, and its socket address type cannot express netlink or PF_ROUTE. Swift System does not wrap these socket and `sysctl` calls. Network.framework's path monitor reports reachability changes but not the full interface, address and route inventory.

So `TransportNative` calls libc directly through the `Darwin`, `Glibc`, `Musl` or `Android` module, with no C target. This is the project's narrow OS interoperability exception to the profiling-only `unsafe` rule; it is not a performance exception, and it authorizes no unsafe parsing. The unsafe code is confined to four types:

| Type | Responsibility |
| --- | --- |
| `NativeNetworkSystem` | The synchronous syscalls: socket creation and binding, readiness, nonblocking send and receive, `sysctl`, close. Errors return as negative `errno`, captured before any cleanup |
| `NativeNetlinkAddress` | Linux `sockaddr_nl` encoded as native-endian words |
| `NativeNetworkSocket` | The noncopyable owner of one descriptor; it closes exactly once on every exit |
| `NativeNetworkSocketPair` | Owns both ends of the socket pair used by the reference's raw-message tests |

Their invariants:

- Each descriptor has one owner. Moving the owner transfers the duty to close it. A failure during partial acquisition closes everything acquired so far. `close` is never retried on `EINTR`, because the number may already belong to another descriptor.
- Every descriptor is nonblocking and close-on-exec.
- Pointers exist only inside the synchronous call that uses them; libc retains none.
- Receive storage is a `UniqueArray<UInt8>` filled through an `OutputSpan`. Its initialized count changes only after a successful write no larger than the real allocation.
- Truncated datagrams, malformed lengths, kernel errors and interrupted dumps are typed failures, never usable partial snapshots.

The libc modules do not import the Linux netlink UAPI structs, and a Swift struct has no guaranteed C layout. `NativeNetlinkAddress` therefore stores `sockaddr_nl`'s 12 bytes (family, padding, port ID, groups) as three native-endian `UInt32` words, plus a fourth so the buffer has the full extent of `sockaddr` for the scoped rebinding at the call; only 12 bytes are passed to the kernel. A dump request is eight words: the 16-byte message header and a zeroed body of up to 16 bytes, whose length selects the link, address or route dump. Glibc imports socket kinds as C enums while Musl and Darwin import integers; conditional declarations cover the difference.

Everything above the boundary is safe Swift. Parsers borrow the received bytes as a `Span<UInt8>` only while decoding, read integers with bounds-checked `RawSpan` loads and return owned values. Snapshots use dictionaries and sets, so a consumer can keep an old snapshot while the monitor builds the next one. `scripts/checks/check-ownership.py network-monitor` checks that the socket owner can be consumed and cannot be copied.

## Platform support

| Platform | Status |
| --- | --- |
| Linux arm64 | Supported: initial snapshot, replay tests and all eight live change stages pass |
| macOS 27+ | Apple SDK build, both live `sysctl` dump tests and all eight live change stages pass on a macOS 27.0 VM |
| iOS 27+ | Simulator: SDK build and Transport tests pass, including live initialization. Device sandbox behavior is not established |
| tvOS, watchOS, visionOS 27+ | Darwin branch present; SDK, ABI and device behavior are not established |
| Android | Not started by the node, as in tailscale-rs; see <doc:HostNetworkMonitoring#Android> |
| Linux x86_64 | Same source path; not yet executed on that host |
| Musl | Import branch present; SDK and runtime unverified |
| Embedded and Wasm | Not a target of this module; any other platform throws ``NetworkMonitorError/unsupportedPlatform`` |

A platform import branch is not evidence that its SDK or runtime works, and mobile or Android support may need adapter changes rather than only a test run.

### Android

A node does not run the monitor on Android. Since API level 30, Android's SELinux policy denies apps both the `bind` that subscribes to rtnetlink multicast groups and the `RTM_GETLINK` dump, so the subscription fails with `EACCES`. tailscale-rs has no Android monitor either: `ts_netmon::platform_mon()` returns `None` there, and `ts_runtime` starts no monitor actor. The node matches it. Without host network updates it advertises no local endpoint candidates, and a changed network is noticed through STUN, DERP and path-discovery timeouts instead of a prompt update. Go's Android build uses a ten-minute polling monitor and relies on the official app to inject changes; neither is ported. Tailcat already continues without a monitor when the subscription is denied.

The Linux netlink code still compiles for Android, so a later application-driven change signal can reuse its snapshot types.

### Unverified platforms

Support on the remaining platforms stays unverified until, on each remaining platform, the SDK builds, the applicable tests pass and endpoint candidates update without stale addresses: iOS, tvOS, watchOS and visionOS sandbox and device support, and native tests plus the live change stages on Linux x86_64. Those platforms may also need adapter fixes. Linux fixture replay does not verify them, and neither does a platform import branch that has not been built and run. Reproduce each platform's live check with `scripts/interop/live.py run network-monitor` (see <doc:HostNetworkMonitoring#Validation>).

## Reference behavior

The monitor ports tailscale-rs `ts_netmon`, `ts_runtime::netmon` and the host address filter of `ts_runtime::direct` at tailscale-rs v0.7.1. Rust drives Linux through the `rtnetlink` crate's asynchronous connection and the BSD socket through Tokio `AsyncFd`. Swift waits on NIO readiness with the injected-clock debounce and whole-snapshot reconciliation described above; it does not change subscription groups, route policy or candidate filtering. These differences are bounded corrections, each with a deterministic regression test, and authorize no others:

| ID | Rust behavior | Swift behavior and reason |
| --- | --- | --- |
| M1 | An interrupted netlink dump or `ENOBUFS` stops the monitor, and with it endpoint updates | Restarts from a fresh dump, giving up after 16 consecutive failures, as Go's netmon keeps running |
| M2 | Requests the three initial dumps concurrently on one socket; the kernel can answer `EBUSY` and the address inventory stays empty | Requests the dumps one at a time, so the startup race cannot occur |
| M3 | `DefaultRouteState::add_route` removes the old metric entry using the *incoming* metric, so raising a route's metric can leave its old preference selected | Derives the default from current metrics; there is no index to go stale |
| M4 | `NetmonActor::handle_event(InterfaceRemoved)` combines its removals with a short-circuiting OR, so once removing the interface sets `modified` the address and route removals are skipped and a reused interface index resurrects them | Performs every removal before combining the results |

Swift follows Go for M1: Go's netmon keeps running after lost netlink input, and Swift bounds the retries so a kernel that never completes a dump still ends the scope. M2 needs no emulation because the sequential design predates it; it was reproduced against the pinned Rust monitor during an earlier reference review: netlink `EBUSY`, route and interface events, and no address events. M3 and M4 are reference defects with no Go counterpart. Each correction is limited to the code path named in its row; none changes subscription groups, route policy or candidate filtering.

As in the reference, the Darwin snapshot uses *weak delete*: removing an interface does not remove its addresses and routes, and default-route selection keeps the interface's metadata until each route is removed explicitly. Linux uses strong delete, where M4 applies.

## Validation

All 20 applicable upstream test definitions are ported, with the upstream path in each Swift Testing name; the two Windows tests are out of scope.

| Upstream | Swift coverage |
| --- | --- |
| `bsd/net_table/addr.rs::test` (11 tests) | `BSDAddressTests`, including IPv4, IPv6, netmask, KAME scope and trailing-empty fixtures |
| `netmon.rs::test::different_gateway` | `NetworkStateTests` |
| `bsd/route_socket.rs::test::{open,simple,arb_msg}` | Native socket opening and socket-pair round trips for every payload length 0 to 2045 |
| `tests/macos.rs::{chunks,parse_internal,parse_full}` | Four sanitized route dumps replayed on Linux and macOS |
| `tests/macos.rs::dump`, `bsd/net_table/dump.rs::test::dump` | Live `sysctl` tests, macOS only |

`Tests/TransportTests/Fixtures/BSDDumpFixtures.swift` holds the four original binary captures (378 messages) as hex text decoded at runtime, with their original file names, reference revision, BSD-3-Clause notice and SHA-256 hashes. Added tests cover malformed and truncated input, nested netlink attributes, multicast sequences (including one equal to the dump sequence), foreign unicast senders, deletion during a stale dump, dump interruption, truncated completion status, resynchronization, snapshot replacement, candidate exclusions, default selection, strong and weak deletion, injected-clock replay and cancellation.

The live test is opt-in. Build the Transport tests, then pass the test executable (on Darwin, the `.xctest` bundle, loaded through `swiftpm-testing-helper`) to the runner inside the normal bounded validation scope:

```sh
scripts/interop/live.py run network-monitor --runner PATH_TO_TRANSPORT_TEST_RUNNER
```

The runner waits for the monitor to observe each stage before the next mutation: an empty up test interface; address `10.77.0.2/24` added; route `10.78.0.0/24` added and removed; the address replaced by `10.77.0.3/24` with no stale candidate; the interface deleted with no remaining candidate; and the interface recreated without resurrected addresses. On Linux it runs in a private network namespace and drops privileges for the Swift monitor; on macOS it uses a temporary bridge and an interface-scoped route, refuses to reuse an existing test interface or range, and cleans up afterwards. Neither changes the default route.

Changes to the boundary also need the release, AddressSanitizer and ThreadSanitizer runs for Transport and its Dataplane consumers, plus the ownership check:

```sh
scripts/validation-swift.py test --no-parallel -c release --filter '^(TransportTests|DataplaneTests)'
scripts/validation-swift.py test --no-parallel --disable-xctest --disable-experimental-prebuilts --sanitize address --filter '^(TransportTests|DataplaneTests)'
python3 scripts/test-tsan.py --filter '^(TransportTests|DataplaneTests)'
scripts/checks/check-ownership.py network-monitor
```

A change to the syscall boundary itself also reaches the Netstack consumers of interface snapshots: widen the release and sanitizer filters to include `NetstackTests`, run the live runner against the debug, release, ASan and TSan test binaries, and confirm ASan and TSan instrumentation in the changed native objects and their consumers. Monitor CPU and energy use are not measured.

## Topics

### Monitoring

- ``HostNetworkMonitor``
- ``NetworkMonitorError``

### Snapshots

- ``NetworkState``
- ``NetworkInterface``
- ``InterfaceID``
- ``InterfaceAddress``
- ``NetworkRoute``
- ``EndpointCandidate``

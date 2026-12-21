# Peer key expiry

How a node stops using a peer whose node key has expired, on control's clock, without waiting for control to say so.

## Overview

Every node key carries an expiry time, `Node.KeyExpiry`. Tagged nodes and nodes with expiry disabled carry Go's zero time, which never expires. Once a key expires, the peer must stop being reachable until its owner reauthenticates and control extends the key. Control normally marks such a peer itself (`Node.Expired`, with its endpoints and DERP region cleared), but only when it next sends that peer in a map. A node whose map poll stays quiet would keep using the peer until then.

Go's backend closes that gap locally, and Swift follows it. tailscale-rs has no counterpart; see *Reference behavior* below.

## Control's clock

Expiry is judged on control's clock, not the local one, because a key expires when control says it does. Each map that carries a nonzero `MapResponse.ControlTime` updates `PeerExpiry`'s clock offset: control's time minus local wall time, kept only when it exceeds one minute, so ordinary clock jitter is ignored. The offset outlives a connection, as Go's backend-owned expiry manager does.

As a defense against a broken control time, nothing is flagged or scheduled while the skew-adjusted time is before 2023-01-10, the epoch Go hard-codes.

## Flagging

Before each map reaches the node, a copy of it has every peer whose key expiry is at or before control's current time marked as Go's `flagExpiredPeers` does:

- `expired` is set;
- endpoints are cleared and the home DERP region is set to zero;
- the node key gets Go's `[bad01]` prefix, so the WireGuard peer is rebuilt with a key that matches no real node.

Peers control already marked expired are left as they are. The merged map state itself is never changed, so when control later extends a key, its next update is applied to the original peer.

The dataplane then treats the peer as Go's magicsock treats an expired endpoint, whose `send` refuses every path: an expired peer, flagged here or by control, gets no route, not even over a direct path that discovery chose for it, uses no relay region, and a ping sends nothing.

## Re-delivery timer

The same pass also finds the soonest future key expiry in the map, the node's own key included, so each expiry is parsed once per map. The lifecycle then re-delivers the latest map, flagged again at the current time, 10 seconds after that expiry, as Go's `nmExpiryTimer` and `handleNetmapExpiry` do. A re-delivery carries an empty `MapResponse`, so consumers see no wire change apart from the newly flagged peers. When local clock skew would place the next expiry in the past, the timer fires 30 seconds from now instead, so it never fires at once.

The timer runs on the injected clock as a child task of the lifecycle's whole run, beside its connection attempts, because Go's backend owns it: keys still expire while control is unreachable, and the timer re-delivers the last map between sessions. Map deliveries and timer re-deliveries take turns, so a re-delivered map can never overtake a newer one. A map that moves the next expiry re-arms the timer and makes the armed time stale; most maps leave it unchanged, and the armed timer then still fires on time and delivers whatever map is latest. Keepalives neither re-arm nor cancel the timer.

## This node's own key

When this node's own key expires while it runs, Go's backend moves to `NeedsLogin` and reconfigures its engine with empty WireGuard, router and DNS configurations, keeping its control connection and network map. It compares the self node's `KeyExpiry` with the local clock, not control's, and treats a key as expired only once its expiry is before now. The public node follows it: each delivered map's self expiry is checked, and while it has passed the dataplane receives the map with no peers, packet filter rules or capability grants, the node's own entry is marked expired (so DNS configuration stops, as Go's `dnsConfigForNetmap` does), and the node publishes `Authorization.keyExpired`. Name lookups and peer queries keep using the stored map, as Go's dialer resolves tailnet names from its network map. A later map with an extended key restores the dataplane and publishes `.authorized`, or `.machineApprovalRequired` when the device is not approved.

The re-delivery timer above includes the node's own expiry, so the check runs 10 seconds after the key expires without a new map from control. Go's tsnet signs in again only at startup; a running node waits for control to extend the key. After a restart, control decides: a node key that control reports expired at registration is regenerated, as Go's `doLogin` does, and with no auth key the new key waits for an interactive login (<doc:AuthorizationOutcomes>). Headscale instead accepts the persisted key again when an auth key comes with it.

## Reference behavior

- **CL4, local peer key expiry.** tailscale-rs decodes `KeyExpiry`, `Expired` and `ControlTime` but takes peer expiry only from control's `Expired` flag. Swift follows Go v1.106.3 `ipn/ipnlocal/expiry.go` and `local.go`: the control-clock offset, `flagExpiredPeers`, `nextPeerExpiry` and the 10-second re-delivery timer. Go also keeps the expiry manager's log-once state, which has no behavioral effect and is not ported. The same ID covers the node's own expiry: Go's backend `keyExpired`, judged on the local clock, with an empty dataplane until control extends the key. Go also empties the engine's own addresses and router configuration; the userspace stack keeps its addresses, which reach nothing without peers.

## Validation

`PeerExpiryTests` ports Go's `TestFlagExpiredPeers` and `TestNextPeerExpiry`, including its clock-skew case, with the same inputs and expected results. `ControlLifecycleExpiryTests` drives the lifecycle with a manual clock: a peer is flagged and re-delivered exactly after Go's 10-second grace, control's clock decides expiry, the timer fires between sessions, and keys that never expire arm no timer. `PeerRuntimeExpiryTests` checks that an expired peer gets no route over a chosen direct path. `SelfKeyExpiryTests` ports the ExpireKey and ExtendKey steps of Go's `TestStateMachine` and the expired case of `TestEngineReconfigOnStateChange`.

`make interop SCENARIO=key-expiry` runs the public node against pinned Headscale and a Go tsnet peer. Through `headscale nodes expire`, it expires and extends this node's key and then the Go peer's, each without a restart, and checks the published authorization, reachability in both directions and how Go sees this node. It then cuts this node's control connection while its key runs out, and restarts with the expired key persisted, first with an auth key and then without one.

# Enforcing the lock

How a node obtains the lock, keeps it, and decides which peers to drop.

## Getting and updating the lock

``LockEnforcer`` handles each network map before anything else in the node sees its peers. A node takes part when control gives it the `https://tailscale.com/cap/tailnet-lock` capability, or when it already holds a lock.

When the map says the tailnet is locked and this node has no lock, it asks control for the first update and trusts it. This is the one moment a dishonest control server could supply a false lock; every later update must be signed by a key the lock already trusts. After that, a map with a different head starts an exchange: both sides send a sample of the hashes they have, each finds the newest update they share, and each sends the other what it lacks. ``LockStore/synchronize(isLocked:head:with:now:)`` implements this over the three requests in ``LockControl``.

When control says the lock is off, it must send a disablement secret that the lock accepts. Without one the node keeps enforcing.

A failure leaves the previous lock in force and the next map tries again. If the very first download fails there is nothing to enforce, so all peers stay reachable, as in Go; the node reports this in its status.

Old updates are discarded: a node keeps at least 24 updates and everything newer than two weeks, back to a checkpoint.

## Dropping peers

``LockFilter`` drops a peer whose signature is missing or invalid, and one whose key was replaced. A replaced key keeps a valid signature, so the filter looks for a newer signature that names it, or for a longer rotation chain that starts from the same direct signature. When two chains are equally long, neither is accepted. Verified signatures are remembered until the lock's head changes, so an incremental map verifies only what it changed.

Control can mark a peer as exempt (`UnsignedPeerAPIOnly`). It skips the signature check but gets no routes or capabilities, and a packet filter that would admit it is not used at all.

## Joining

``LockRegistration`` prepares what a node sends when it registers. A pre-signed auth key carries a private key and a credential: the node signs its own node key with them and sends control only the plain auth key. When control reports an expired node key, it returns the old signature, and the node wraps it in a rotation signed by its own network-lock key.

## Storage

A node with a key file stores its lock beside it, in `<key file>.tailnet-lock`, with the same owner-only permissions and atomic replacement. The file names the login that wrote it by its network-lock key, so logging out and in again starts without the old lock. Damaged login data is an error, not another login. Reading and writing share one set of size limits: a lock too large to read back is not saved, the previous file stays, and the node reports `tailnetLockNotSaved`. Any failed save does the same: the node keeps enforcing the lock in memory and saves again at the next map. A node whose application stores its own identity, and the browser client, keep the lock in memory: they trust control's first update again after each start.

## Reference behavior

Followed: Go v1.106.3 `ipn/ipnlocal/tailnet-lock.go`, `tka/sync.go` and `control/controlclient/direct.go`.

### TL2 Unreadable stored lock

- **Go** logs an error when it cannot open the stored lock and runs without one.
- **Swift** stops the node with `tailnetLockUnreadable`, because continuing would silently accept unsigned peers.
- **Bound:** the `.tailnet-lock` file at startup. Deleting the file makes the node trust control's first update again.

### TL3 Response limits

- **Go** reads Tailnet Lock responses of up to 512 MiB.
- **Swift** reads up to 64 MiB, and 1 MiB in the browser. A chain of 2,000 updates is under 1 MiB.

## Validation

`LockSyncTests` and `LockFilterTests` port Go's client tests. `make interop SCENARIO=tailnet-lock` runs a Swift node on a tailnet locked by Go's own node, with Go's `testcontrol` as the server: Go accepts the signatures Swift makes for a pre-signed auth key and for a rotated node key, and both sides drop the replaced key. The Go node then adds and removes a trusted key, and the Swift node follows. Finally the server's history forks: each side sends the updates that the other lacks, and both choose the same branch. `testcontrol` does not serve `sync/send`, so the fixture adds Go's own `tkatest` handler for it. Turning the lock off is covered only by the ported tests.

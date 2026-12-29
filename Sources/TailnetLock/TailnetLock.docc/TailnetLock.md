# ``TailnetLock``

Verify that a tailnet's node keys were signed by a key the tailnet trusts, so the control server alone cannot add a peer.

## Overview

A locked tailnet keeps a chain of signed updates, each an ``AUM`` (Authority Update Message). The first is a checkpoint that lists the trusted keys; later ones add, change or remove keys, and each must be signed by a key trusted at that point. Every update names its parent by hash, so no one can rewrite an earlier one.

``Authority`` owns the updates and the state at the head of the chain. ``Authority/authorize(_:signature:)`` checks a peer's ``NodeKeySignature`` against the currently trusted keys.

``LockEnforcer`` keeps the lock up to date and removes the peers it does not vouch for. The module does no I/O: its owner sends the requests and saves the ``LockStore``. It verifies and certifies this node's own keys only; it cannot turn a lock on, sign other nodes or change trusted keys.

## Topics

- <doc:VerifyingTheChain>
- <doc:EnforcingTheLock>
- ``LockEnforcer``
- ``LockStore``
- ``LockFilter``
- ``LockRegistration``
- ``Authority``
- ``AUM``
- ``AUMHash``
- ``LockState``
- ``LockKey``
- ``NodeKeySignature``
- ``TailnetLockError``

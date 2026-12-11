// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Runtime identity. Discovery keys rotate whenever persisted state is restored.
package struct NodeState: ~Copyable, Sendable {
	package let discoKeys: DiscoKeyPair
	package let machineKeys: MachineKeyPair
	package let networkLockKeys: NetworkLockKeyPair
	package let nodeKeys: NodeKeyPair

	package init() {
		discoKeys = DiscoKeyPair()
		machineKeys = MachineKeyPair()
		networkLockKeys = NetworkLockKeyPair()
		nodeKeys = NodeKeyPair()
	}

	package init(persisted: borrowing PersistState) {
		discoKeys = DiscoKeyPair()
		machineKeys = persisted.machineKey.importKey()
		networkLockKeys = persisted.networkLockKey.importKey()
		nodeKeys = persisted.nodeKey.importKey()
	}

	package init(
		discoKeys: consuming DiscoKeyPair,
		machineKeys: consuming MachineKeyPair,
		networkLockKeys: consuming NetworkLockKeyPair,
		nodeKeys: consuming NodeKeyPair
	) {
		self.discoKeys = discoKeys
		self.machineKeys = machineKeys
		self.networkLockKeys = networkLockKeys
		self.nodeKeys = nodeKeys
	}

	package func clone() -> Self {
		Self(
			discoKeys: discoKeys.clone(),
			machineKeys: machineKeys.clone(),
			networkLockKeys: networkLockKeys.clone(),
			nodeKeys: nodeKeys.clone()
		)
	}

	package var debugDescription: String {
		"NodeState(\(machineKeys.publicKey.description), \(nodeKeys.publicKey.description), \(discoKeys.publicKey.description), \(networkLockKeys.publicKey.description))"
	}
	package var description: String { debugDescription }
}

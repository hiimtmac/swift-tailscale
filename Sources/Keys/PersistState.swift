// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// The device keys retained across runs. Native JSON/storage integration lives in ControlNative.KeyFile.
package struct PersistState: ~Copyable, Sendable {
	package let machineKey: Export<MachineKeyPair>
	package let networkLockKey: Export<NetworkLockKeyPair>
	package let nodeKey: Export<NodeKeyPair>

	package init() {
		machineKey = MachineKeyPair().export()
		networkLockKey = NetworkLockKeyPair().export()
		nodeKey = NodeKeyPair().export()
	}

	package init(node: borrowing NodeState) {
		machineKey = node.machineKeys.export()
		networkLockKey = node.networkLockKeys.export()
		nodeKey = node.nodeKeys.export()
	}

	package init(
		machineKey: consuming Export<MachineKeyPair>,
		networkLockKey: consuming Export<NetworkLockKeyPair>,
		nodeKey: consuming Export<NodeKeyPair>
	) {
		self.machineKey = machineKey
		self.networkLockKey = networkLockKey
		self.nodeKey = nodeKey
	}

	package func clone() -> Self {
		Self(
			machineKey: machineKey.clone(),
			networkLockKey: networkLockKey.clone(),
			nodeKey: nodeKey.clone()
		)
	}

	package var debugDescription: String { "PersistState([redacted])" }
}

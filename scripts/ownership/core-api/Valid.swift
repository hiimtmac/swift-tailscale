// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Tailscale

struct Application {
	func run(authKey: String) async throws {
		let identity = NodeIdentity()
		let saved = try identity.export()
		let restored = try NodeIdentity(serialized: saved.span)
		precondition(restored.nodePublicKey == identity.nodePublicKey)
		precondition(restored.machinePublicKey == identity.machinePublicKey)
		precondition(restored.networkLockPublicKey == identity.networkLockPublicKey)
		let node = try TailscaleNode(identity: restored, authKey: authKey)
		try await withThrowingTaskGroup(of: Void.self) { services in
			defer { services.cancelAll() }
			services.addTask { try await node.run() }
			guard try await node.authorization() == .authorized else {
				await node.shutdown()
				try await services.waitForAll()
				return
			}
			let address = try await node.ipv4Address()
			let selfInfo = try await node.selfNode()
			let resolved = try await node.resolve(selfInfo.fullyQualifiedName(), family: .ipv4)
			// Applications retain the original hostname for TLS and HTTP authority.
			let authority = resolved.hostname
			try await node.withUDPSocket(at: .init(address: address, port: 1234)) { socket in
				let sender = socket.sender
				// Capture copyable capabilities/values in children, not the borrowed owner.
				let local = resolved.endpoint(port: socket.localEndpoint.port)
				async let send: Void = sender.send([1, 2, 3], to: local)
				_ = try await socket.receive()
				try await send
			}
			try await node.withTCPListener(at: .init(address: address, port: 8443)) { listener in
				let acceptor = listener.acceptor
				async let accepted: Void = acceptor.withConnection { stream throws(NodeError) in
					try await stream.finishSending()
				}
				try await node.withTCPConnection(to: authority, port: 8443, family: .ipv4) { stream throws(any Error) in
					let receiver = stream.receiver
					async let bytes = receiver.receive()
					try await stream.finishSending()
					_ = try await bytes
				}
				try await accepted
			}
			var updates = await node.stateUpdates().makeAsyncIterator()
			_ = try await updates.next()
			_ = try await node.shutdown(timeout: .seconds(5))
			try await services.waitForAll()
		}
	}
}

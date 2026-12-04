// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import DataplaneNative
package import Keys
import NIOCore

/// An in-process DERP relay: forwards each packet to the connected node with
/// the destination key, labelled with the sender's key, and drops packets for
/// keys that are not connected, as a DERP server does.
package actor RelayHub {
	private var nodes: [NodePublicKey: (id: Int, continuation: AsyncStream<[DERPDatagram]>.Continuation)] = [:]
	private var nextID = 0
	/// Relay connections served so far, counting reconnections.
	package var connections: Int { nextID }
	package private(set) var forwarded: [(from: NodePublicKey, to: NodePublicKey, bytes: [UInt8])] = []

	package init() {}

	/// The relay connection for the node that owns `key`.
	package nonisolated func connector(for key: String) -> MultiDERP<ContinuousClock>.Connect {
		let key = try! NodePublicKey(text: key)
		return { work throws(MultiDERPError) in
			await self.serve(work, as: key)
		}
	}

	private func register(_ key: NodePublicKey) -> (id: Int, stream: AsyncStream<[DERPDatagram]>) {
		let (stream, continuation) = AsyncStream<[DERPDatagram]>.makeStream()
		nodes[key]?.continuation.finish()
		nextID += 1
		nodes[key] = (nextID, continuation)
		return (nextID, stream)
	}

	/// Removes the connection `id` unless the node has since reconnected.
	private func unregister(_ key: NodePublicKey, id: Int) {
		guard nodes[key]?.id == id else { return }
		nodes.removeValue(forKey: key)?.continuation.finish()
	}

	private func deliver(
		_ batch: [DERPDatagram],
		from source: NodePublicKey
	) {
		for datagram in batch {
			forwarded.append((source, datagram.peer, Array(datagram.payload.readableBytesView)))
			nodes[datagram.peer]?.continuation.yield([DERPDatagram(peer: source, payload: datagram.payload)])
		}
	}

	package var connectedKeys: Set<NodePublicKey> { Set(nodes.keys) }

	/// Ends every relay connection, as a restarting DERP server does; nodes
	/// reconnect through their connectors.
	package func dropAll() {
		for node in nodes.values { node.continuation.finish() }
		nodes.removeAll()
	}

	private func serve(
		_ work: DERPRegionWork,
		as key: NodePublicKey
	) async {
		let (id, incoming) = register(key)
		await work.ready()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				for await batch in work.outbound {
					await self.deliver(batch, from: key)
				}
			}
			group.addTask {
				for await batch in incoming {
					await work.receiveBatch(batch)
				}
			}
			await group.next()
			group.cancelAll()
		}
		unregister(key, id: id)
	}
}

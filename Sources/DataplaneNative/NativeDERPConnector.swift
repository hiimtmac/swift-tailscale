// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Control
package import ControlNative
import Dataplane
import DERP
import DERPNative
package import Keys
import NIOCore
package import NIOSSL
import Transport
import TransportNative

/// Owns the identity; each scoped client gets an explicit key clone. Neither
/// the relay manager nor its copyable callbacks contain exported private bytes.
package actor NativeDERPConnector {
	private let key: NodeKeyPair
	private let trustRoots: NIOSSLTrustRoots
	/// Proxies for every relay connection (Tailcat, from the environment).
	private let proxies: ProxyConfiguration?
	/// Go's opt-in `feature/derpwebsocket`: retry a refused DERP upgrade as a WebSocket.
	private let webSocketFallback: Bool
	/// Regions whose last connection worked only as a WebSocket, which Go's
	/// derphttp client keeps using for reconnects until it fails.
	private var webSocketRegions: Set<Int> = []

	package init(
		key: consuming NodeKeyPair,
		trustRoots: NIOSSLTrustRoots = .default,
		proxies: ProxyConfiguration? = nil,
		webSocketFallback: Bool = false
	) {
		self.key = key
		self.trustRoots = trustRoots
		self.proxies = proxies
		self.webSocketFallback = webSocketFallback
	}

	/// tailscale.com derphttp `Client.connect` with `HookUpgradeWebsocket` set:
	/// after a WebSocket region fails, try DERP's own upgrade; after a refused
	/// DERP upgrade (once TLS succeeded), try a WebSocket.
	package func connect(_ work: DERPRegionWork) async throws(MultiDERPError) {
		let region = work.region.id
		if webSocketFallback, webSocketRegions.contains(region) {
			switch await attempt(work, upgrade: .webSocket) {
			case .ended(let failure):
				if let failure { throw failure }
				return
			case .notEstablished:
				webSocketRegions.remove(region)
			}
		}
		switch await attempt(work, upgrade: .derp) {
		case .ended(let failure):
			if let failure { throw failure }
		case .notEstablished(let failure, let refused):
			guard webSocketFallback, refused else { throw failure }
			switch await attempt(work, upgrade: .webSocket) {
			case .ended(let failure):
				if let failure { throw failure }
			case .notEstablished(let failure, _):
				throw failure
			}
		}
	}

	private enum Outcome {
		/// The relay session ran; its failure, if it ended with one.
		case ended(MultiDERPError?)
		/// The session never started; `refused` for a failed upgrade exchange.
		case notEstablished(MultiDERPError, refused: Bool)
	}

	private func attempt(
		_ work: DERPRegionWork,
		upgrade: DERPUpgrade
	) async -> Outcome {
		var established = false
		do {
			try await DERPRegionTransport.withConnection(
				region: work.region,
				trustRoots: trustRoots,
				proxies: proxies,
				upgrade: upgrade
			) {
				socket throws(ConnectionError) in
				do {
					try await socket.executeThenClose { inbound, outbound in
						var client = try await Client.connect(
							inbound: inbound,
							outbound: outbound,
							keyPair: self.key.clone()
						)
						let sender = client.sender
						established = true
						if upgrade == .webSocket { self.webSocketRegions.insert(work.region.id) }
						await work.ready()
						await work.bound(
							socket.channel.localAddress?.ipAddress.flatMap { try? IPAddressText($0).address }
						)
						try await withThrowingTaskGroup(of: Void.self) { group in
							defer { group.cancelAll() }
							group.addTask {
								do {
									// MultiDERP.send records outbound activity before the handoff.
									for await batch in work.outbound {
										try await sender.send(contentsOf: batch.map { ($0.peer, $0.payload) })
									}
								} catch {
									// Wake the receive owner if its sibling writer fails. The
									// enclosing scope joins both before replacing the connection.
									socket.channel.pipeline.fireErrorCaught(error)
									socket.channel.close(promise: nil)
									throw error
								}
								socket.channel.close(promise: nil)
							}
							while !Task.isCancelled {
								let packets = try await client.receiveAvailable()
								await work.receiveBatch(
									packets.map { DERPDatagram(peer: $0.source, payload: $0.payloadBuffer) }
								)
							}
						}
					}
				} catch {
					throw .io(String(describing: error))
				}
			}
			return .ended(nil)
		} catch {
			if Task.isCancelled { return .ended(.cancelled) }
			let failure = MultiDERPError.connection(String(describing: error))
			if established { return .ended(failure) }
			if case .upgrade = error { return .notEstablished(failure, refused: true) }
			return .notEstablished(failure, refused: false)
		}
	}
}

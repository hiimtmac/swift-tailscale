// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import Netstack

extension BrowserTailnetSession {
	func withTCPConnection<Value: Sendable>(
		host: String,
		port: UInt16,
		family: BrowserAddressFamily,
		operation: @escaping @MainActor @Sendable (borrowing BrowserTCPConnection) async throws(any Error) -> Value
	) async throws(any Error) -> Value {
		try checkRunning()
		guard port > 0 else { throw BrowserClientError.invalidRequest }
		guard destinations.count < configuration.maximumConnections else {
			throw BrowserClientError.connectionLimit
		}
		let destination = try directory.destination(host, family: family)
		streamSerial += 1
		let id = streamSerial
		destinations[id] = destination
		defer { destinations.removeValue(forKey: id); streams.removeValue(forKey: id); reconcileRelays() }
		let scope = try await BrowserDeadline.run(clock: clock, duration: configuration.requestTimeout) {
			while true {
				try self.checkRunning()
				guard self.directory.contains(destination),
					let peer = self.directory.snapshot.peers[destination.peer.id],
					let region = BrowserRelayPolicy.peerRegion(peer)
				else { throw BrowserClientError.peerUnavailable }
				self.requestRelay(region)
				if self.controlReady, self.relays[region] != nil { break }
				await self.stateChanged.wait()
			}
			let stream = try await self.stack.openTCPConnection(
				fromAddress: destination.local.address,
				to: TCPEndpoint(address: destination.remote.address, port: port)
			)
			guard !self.stopped, !Task.isCancelled, self.directory.contains(destination) else {
				await stream.close()
				throw BrowserClientError.peerUnavailable
			}
			return BrowserStreamScope(stream: stream, destination: destination)
		}
		streams[id] = scope
		do {
			let connection = BrowserTCPConnection(scope: scope)
			let value = try await operation(connection)
			await scope.close()
			return value
		} catch {
			await scope.close()
			throw error
		}
	}
}

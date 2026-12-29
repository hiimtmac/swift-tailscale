// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
package import Keys

/// Encodes the lock requests for a transport that sends one body to one path.
package struct LockControlClient: LockControl {
	private let nodeKey: NodePublicKey
	private let request: @Sendable (_ path: String, _ body: [UInt8]) async throws(LockSyncError) -> [UInt8]

	package init(
		nodeKey: NodePublicKey,
		request: @escaping @Sendable (_ path: String, _ body: [UInt8]) async throws(LockSyncError) -> [UInt8]
	) {
		self.nodeKey = nodeKey
		self.request = request
	}

	package func bootstrap(head: AUMHash?) async throws(LockSyncError) -> LockBootstrap {
		var message = TailnetLockRequest(nodeKey: nodeKey)
		message.head = head?.description ?? ""
		let response = try await send(message, to: TailnetLockRequest.Path.bootstrap)
		return LockBootstrap(
			genesis: response.genesis?.bytes ?? [],
			disablementSecret: response.disablementSecret?.bytes ?? []
		)
	}

	package func exchange(
		_ offer: LockOffer
	) async throws(LockSyncError) -> (offer: LockOffer, missing: [[UInt8]]) {
		var message = TailnetLockRequest(nodeKey: nodeKey)
		message.head = offer.head.description
		message.ancestors = offer.ancestors.map(\.description)
		let response = try await send(message, to: TailnetLockRequest.Path.offer)
		var ancestors: [AUMHash] = []
		for text in response.ancestors ?? [] { ancestors.append(try Self.hash(text)) }
		return (
			LockOffer(head: try Self.hash(response.head), ancestors: ancestors),
			(response.missingUpdates ?? []).map(\.bytes)
		)
	}

	package func send(
		_ updates: [AUM],
		head: AUMHash
	) async throws(LockSyncError) -> AUMHash {
		var message = TailnetLockRequest(nodeKey: nodeKey)
		message.head = head.description
		message.missingUpdates = updates.map { JSONBytes($0.serialized()) }
		return try Self.hash(await send(message, to: TailnetLockRequest.Path.send).head)
	}

	private func send(
		_ message: TailnetLockRequest,
		to path: String
	) async throws(LockSyncError) -> TailnetLockResponse {
		let body: [UInt8]
		do {
			body = try ControlJSON.encode(message)
		} catch {
			throw .invalid(.invalidField)
		}
		let response = try await request(path, body)
		do {
			return try ControlJSON.decode(TailnetLockResponse.self, from: response.span)
		} catch {
			throw .invalid(.invalidField)
		}
	}

	private static func hash(_ text: String) throws(LockSyncError) -> AUMHash {
		do {
			return try AUMHash(text: text)
		} catch {
			throw .invalid(error)
		}
	}
}

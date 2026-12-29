// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Keys
import NIOSSL
import PlatformFoundation
import TailnetLock
import Testing

@testable import Control
@testable import Tailscale

/// A Swift node on a tailnet that Go locked (`make interop SCENARIO=tailnet-lock`).
/// The fixture runs Go's pinned testcontrol, a tsnet node that signs keys and one
/// that nobody signed. Go decides on its own whether to accept what Swift signs.
@Suite("Tailnet Lock with pinned testcontrol and Go", .timeLimit(.minutes(3)))
struct TailnetLockLiveTests {
	private struct Fixture: Decodable {
		let control: String
		let ca: String
		let port: UInt16
		let signer: String
		let unsigned: String
		let head: String
		let authKey: String

		enum CodingKeys: String, CodingKey {
			case control, ca, port, signer, unsigned, head
			case authKey = "auth_key"
		}
	}

	private struct Request: Encodable {
		var action: String
		var nodeKey = ""
		var rotationKey = ""
		var signature = Data()

		enum CodingKeys: String, CodingKey {
			case action, signature
			case nodeKey = "node_key"
			case rotationKey = "rotation_key"
		}
	}

	private struct Reply: Decodable {
		let error: String
		let filtered: [String]?
		let head: String
		let sent: Int
	}

	private struct StepTimedOut: Error, CustomStringConvertible {
		let description: String
	}

	/// Numbered request and reply files.
	private actor Driver {
		let directory: String
		private var count = 0

		init(_ directory: String) {
			self.directory = directory
		}

		@discardableResult
		func send(_ request: Request) async throws -> Reply {
			count += 1
			let path = "\(directory)/request-\(count).json"
			try JSONEncoder().encode(request).write(to: URL(filePath: path), options: .atomic)
			guard request.action != "done" else { return Reply(error: "", filtered: nil, head: "", sent: 0) }
			let answer = "\(directory)/reply-\(count).json"
			try await TailnetLockLiveTests.wait("reply to \(request.action)") {
				FileManager.default.fileExists(atPath: answer)
			}
			let reply = try JSONDecoder().decode(Reply.self, from: Data(contentsOf: URL(filePath: answer)))
			#expect(reply.error == "")
			return reply
		}
	}

	private static func wait(
		_ step: String,
		until condition: () async throws -> Bool
	) async throws {
		for _ in 0..<600 {
			if try await condition() { return }
			try await ContinuousClock().sleep(for: .milliseconds(50))
		}
		throw StepTimedOut(description: "\(step) did not happen within 30 s")
	}

	@Test(.enabled(if: ProcessInfo.processInfo.environment["SWIFT_TAILSCALE_LOCK_DIR"] != nil))
	func lockedTailnet() async throws {
		let directory = try #require(ProcessInfo.processInfo.environment["SWIFT_TAILSCALE_LOCK_DIR"])
		let fixture = try JSONDecoder().decode(
			Fixture.self,
			from: Data(contentsOf: URL(filePath: directory + "/ready.json"))
		)
		let driver = Driver(directory)
		let keyFile = directory + "/swift/identity.json"

		// First login, with a pre-signed auth key. Control accepts it only without
		// its signing material.
		let first = try await NodeIdentity(keyFile: keyFile)
		let firstKey = first.nodePublicKey
		let rotationKey = first.networkLockPublicKey
		let joined = try LockRegistration(
			authKey: fixture.authKey,
			nodeKey: first.nodeKey,
			networkLockKey: first.state.networkLockKey.importKey().privateKey
		)
		var signature: [UInt8] = []
		try await Self.withNode(first, fixture: fixture, hostname: "swift-lock-1") { node in
			try await Self.wait("lock from control") { await node.state.tailnetLock?.isEnforced == true }
			let status = try #require(await node.state.tailnetLock)
			#expect(status.head == fixture.head)
			#expect(status.isLockedOut)
			#expect(status.droppedPeers.map(\.reason) == [.missingSignature])
			#expect(status.droppedPeers.first?.name.hasPrefix("go-unsigned") == true)
			#expect(await node.peerInfos.values.map(\.hostname) == ["go-lock-signer"])
			#expect(try await driver.send(Request(action: "filtered")).filtered?.contains(firstKey) == true)
			print("TailnetLock: locked out, and the unsigned Go node is dropped")

			// The signature that the credential made for this node.
			try await driver.send(
				Request(action: "install", nodeKey: firstKey, signature: Data(joined.nodeKeySignature ?? []))
			)
			try await Self.wait("accepted credential") { await node.state.tailnetLock?.isLockedOut == false }
			try await Self.echo(node, fixture)
			print("TailnetLock: Go accepted the pre-signed auth key's signature")

			// A signature by the Go signer that lets this node rotate its own key.
			try await driver.send(Request(action: "sign", nodeKey: firstKey, rotationKey: rotationKey))
			try await Self.wait("direct signature") {
				let current = await node.snapshot?.node?.keySignature?.bytes ?? []
				guard current != joined.nodeKeySignature else { return false }
				signature = current
				return true
			}
			#expect(await node.state.tailnetLock?.isLockedOut == false)
		}

		// A new node key, certified with this node's own network-lock key.
		let second = first.replacingNodeKey()
		let secondKey = second.nodePublicKey
		let rotated = try LockRegistration(
			authKey: nil,
			nodeKey: second.nodeKey,
			networkLockKey: second.state.networkLockKey.importKey().privateKey,
			expiredSignature: signature
		)
		#expect(FileManager.default.fileExists(atPath: keyFile + ".tailnet-lock"))
		try await Self.withNode(second, fixture: fixture, hostname: "swift-lock-2") { node in
			try await Self.wait("stored lock") { await node.state.tailnetLock?.isEnforced == true }
			#expect(await node.state.tailnetLock?.head == fixture.head)
			try await driver.send(
				Request(action: "install", nodeKey: secondKey, signature: Data(rotated.nodeKeySignature ?? []))
			)
			try await Self.wait("accepted rotation") { await node.state.tailnetLock?.isLockedOut == false }
			try await Self.echo(node, fixture)
			// Both sides drop the old key, whose own signature is still valid.
			try await Self.wait("old key dropped by Go") {
				try await driver.send(Request(action: "filtered")).filtered?.contains(firstKey) == true
			}
			print("TailnetLock: Go accepted the rotated key and dropped the old one")

			let unsigned = try #require(
				await node.state.tailnetLock?.droppedPeers.first { $0.reason == .missingSignature }
			)
			try await driver.send(Request(action: "sign", nodeKey: unsigned.nodeKey, rotationKey: rotationKey))
			try await Self.wait("newly signed peer") {
				await node.peerInfos.values.contains { $0.nodeKey == unsigned.nodeKey }
			}
			print("TailnetLock: a peer appears once it is signed")
			try await Self.changeKeys(node, driver, ownKey: secondKey, peerKey: unsigned.nodeKey)
		}
		try await driver.send(Request(action: "done"))
	}

	/// The Go signer changes the trusted keys, and then control's history forks.
	private static func changeKeys(
		_ node: TailscaleNode,
		_ driver: Driver,
		ownKey: String,
		peerKey: String
	) async throws {
		let hasPeer = { await node.peerInfos.values.contains { $0.nodeKey == peerKey } }
		let isDropped = {
			await node.state.tailnetLock?.droppedPeers.contains {
				$0.nodeKey == peerKey && $0.reason == .invalidSignature
			} == true
		}

		// Signed by a key that nobody trusts yet, then trusted.
		try await driver.send(Request(action: "sign-with-added", nodeKey: peerKey))
		try await wait("peer signed by an unknown key") { await isDropped() }
		let added = try await driver.send(Request(action: "add-key")).head
		try await wait("added key") { await node.state.tailnetLock?.head == added }
		try await wait("peer signed by the added key") { await hasPeer() }

		// Its signature is unchanged; only the trust in its key ends.
		let removed = try await driver.send(Request(action: "remove-key")).head
		try await wait("removed key") { await node.state.tailnetLock?.head == removed }
		try await wait("peer signed by the removed key") { await isDropped() }
		#expect(try await driver.send(Request(action: "filtered")).filtered?.contains(peerKey) == true)
		print("TailnetLock: followed Go's added and removed keys")

		// Control loses both updates and holds another, whose signer has more votes.
		let forked = try await driver.send(Request(action: "fork")).head
		#expect(Set([added, removed, forked]).count == 3)
		try await wait("winning branch") { await node.state.tailnetLock?.head == forked }
		try await wait("updates sent to control") {
			try await driver.send(Request(action: "sent", nodeKey: ownKey)).sent == 2
		}
		// The winning branch trusts the added key again.
		try await wait("peer signed on the winning branch") { await hasPeer() }
		#expect(await node.state.tailnetLock?.isLockedOut == false)
		print("TailnetLock: exchanged updates both ways and chose Go's branch")
	}

	private static func withNode(
		_ identity: borrowing NodeIdentity,
		fixture: Fixture,
		hostname: String,
		_ body: (TailscaleNode) async throws -> Void
	) async throws {
		let node = try TailscaleNode(
			configuration: NodeConfiguration(controlURL: fixture.control, hostname: hostname),
			identity: identity.clone(),
			authKey: fixture.authKey
		)
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try await node.run { owner throws(NodeError) in
					try await owner.runNative(clock: ContinuousClock(), trustRoots: .file(fixture.ca))
				}
			}
			try await body(node)
			#expect(try await node.shutdown(timeout: .seconds(30)))
			try await group.waitForAll()
		}
	}

	/// Reaches the Go signer, which also has to accept this node.
	private static func echo(
		_ node: TailscaleNode,
		_ fixture: Fixture
	) async throws {
		let line = Array("swift through the lock\n".utf8)
		try await wait("echo from the Go signer") {
			do {
				return try await node.withTCPConnection(to: fixture.signer, port: fixture.port) {
					stream throws(NodeError) in
					try await stream.writeAll(line)
					var received: [UInt8] = []
					while received.count < line.count, let bytes = try await stream.receive() { received += bytes }
					return received == line
				}
			} catch {
				// The first path may still be forming.
				return false
			}
		}
	}
}

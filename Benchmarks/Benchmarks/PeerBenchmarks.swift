// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Matched by RustReference/standalone/peer_reference.rs. Inputs are normalized outside timing.
import BART
import Benchmark
import Control
import Dataplane
import DataplaneNative
import Keys
import Transport

private func peerInputs(replacement: Bool) -> [PeerNode] {
	(0..<128).map { index in
		let number = index + (replacement ? 128 : 0)
		var node = Control::Node()
		node.id = Int64(index)
		node.stableId = "stable-\(index)"
		node.name = "host\(number).tail.ts.net."
		var key = InlineArray<32, UInt8>(repeating: 1)
		key[0] = UInt8(number)
		node.key = NodePublicKey(bytes: key)
		node.discoKey = DiscoPublicKey(bytes: key)
		node.addresses = [
			try! IPPrefixText("100.64.0.\(number)/32"),
			try! IPPrefixText("fd7a::\(String(number + 1, radix: 16))/128"),
		]
		node.allowedIps = node.addresses + [try! IPPrefixText("10.\(number).0.0/16")]
		return PeerNode(node)
	}
}

private let originalPeers = peerInputs(replacement: false)
private let replacementPeers = peerInputs(replacement: true)
private let lookupKeys = originalPeers.map(\.node.key)
private let lookupAddresses = originalPeers.map { $0.node.addresses[0].ip.address }
private let lookupDatabase: PeerDatabase = {
	var database = PeerDatabase()
	for peer in originalPeers { database.upsert(peer) }
	return database
}()

@inline(never)
private func peerLookups() -> Int {
	var result = 0
	for index in 0..<128 {
		result += Int(lookupDatabase.lookup(.nodeKey(lookupKeys[index]))!.rawValue)
		result += Int(lookupDatabase.lookup(.address(lookupAddresses[index]))!.rawValue)
	}
	return result
}

@inline(never)
private func discoKeys() -> Int {
	var result = 0
	for index in 0..<128 {
		let key = lookupDatabase.discoKey(for: PeerID(UInt32(index)))!
		result += Int(key.bytes[0])
	}
	return result
}

@inline(never)
private func peerReplacement() -> Int {
	var database = PeerDatabase()
	for peer in originalPeers { database.upsert(peer) }
	var result = 0
	for peer in replacementPeers { result += Int(database.upsert(peer).rawValue) }
	for index in 0..<128 {
		result += Int(database.remove(.controlID(Int64(index)))!.id.rawValue)
	}
	return result + database.count
}

/// What one unchanged netmap re-application costs the
/// packet actor at 1,000 peers. Before the keepalive guard every control
/// keepalive, about once a minute, paid this; it is the cost the guard removes.
private func runtimeSnapshot(peers count: Int, homeDERP: Int = 0) -> NetmapSnapshot {
	func node(_ index: Int) -> Control::Node {
		var node = Control::Node()
		node.id = Int64(index)
		node.stableId = "stable-\(index)"
		node.name = "host\(index).tail.ts.net."
		var key = InlineArray<32, UInt8>(repeating: 2)
		key[0] = UInt8(truncatingIfNeeded: index)
		key[1] = UInt8(truncatingIfNeeded: index >> 8)
		node.key = NodePublicKey(bytes: key)
		node.discoKey = DiscoPublicKey(bytes: key)
		let a = UInt8(truncatingIfNeeded: index >> 8)
		let b = UInt8(truncatingIfNeeded: index)
		node.addresses = [try! IPPrefixText("100.64.\(a).\(b)/32")]
		node.allowedIps = node.addresses
		node.homeDerp = homeDERP
		return node
	}
	return NetmapSnapshot(
		node: node(60_000),
		peers: Dictionary(uniqueKeysWithValues: (1...count).map { (Int64($0), node($0)) })
	)
}

private let unchangedNetmap = runtimeSnapshot(peers: 1000)

/// 1,000 relayed peers, so every route rebuild installs each peer's routes.
private let relayedNetmap = runtimeSnapshot(peers: 1000, homeDERP: 1)

extension Runner {
	static func registerPeerBenchmarks() {
		Benchmark(
			"peer.runtimeReapply1000",
			configuration: .init(metrics: [.wallClock, .mallocCountTotal], maxDuration: .seconds(3))
		) { benchmark in
			let runtime = PeerRuntime(
				key: NodePrivateKey(),
				clock: ContinuousClock(),
				overlay: OverlayTransportID(1),
				relayEndpoint: { DiscoAddress.relay($0) }
			)
			await runtime.apply(unchangedNetmap)
			benchmark.startMeasurement()
			for _ in benchmark.scaledIterations { await runtime.apply(unchangedNetmap) }
		}
		// The full route rebuild that one peer's path change also pays
		// (`selectUnderlay` needs a peer-work token, so a relay transport change
		// prices the same rebuild); diagnostic, not guarded.
		Benchmark(
			"peer.routeRebuild1000",
			configuration: .init(metrics: [.wallClock, .mallocCountTotal], maxDuration: .seconds(3))
		) { benchmark in
			let runtime = PeerRuntime(
				key: NodePrivateKey(),
				clock: ContinuousClock(),
				overlay: OverlayTransportID(1),
				relayEndpoint: { DiscoAddress.relay($0) }
			)
			await runtime.apply(relayedNetmap)
			var transport: UInt32 = 10
			benchmark.startMeasurement()
			for _ in benchmark.scaledIterations {
				transport = transport == 10 ? 11 : 10
				await runtime.updateDERPTransports([1: UnderlayTransportID(transport)])
			}
		}
		let config = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]), .mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		precondition(peerLookups() == 16256 && peerReplacement() == 16256 && discoKeys() == 8128)
		Benchmark("peer.lookup128", configuration: config) { _ in blackHole(peerLookups()) }
		Benchmark("peer.replace128", configuration: config) { _ in blackHole(peerReplacement()) }
		Benchmark("peer.discoKey128", configuration: config) { _ in blackHole(discoKeys()) }
	}
}

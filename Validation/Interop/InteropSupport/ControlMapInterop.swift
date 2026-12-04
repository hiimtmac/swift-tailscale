// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import ControlNative
import Keys
import NIOCore
import NIOSSL
import PacketFilter
import PlatformFoundation

enum MapProbeError: Error { case failed }

/// Fixed private material is exclusively for this disposable loopback test.
enum ControlMapInterop {
	static func run(
		controlURL: String,
		trustRoots: String,
		credentialFile: String,
		role: String,
		directory: String
	) async throws(MapProbeError) {
		do {
			let seed: UInt8 = role == "observer" ? 31 : (role == "newpeer" ? 71 : 51)
			let machine = try MachinePrivateKey(bytes: InlineArray<32, UInt8>(repeating: seed))
			let node = try NodePrivateKey(bytes: InlineArray<32, UInt8>(repeating: seed + 1))
			let disco = try DiscoPrivateKey(bytes: InlineArray<32, UInt8>(repeating: seed + 2))
			let lock = try NetworkLockPrivateKey(seed: InlineArray<32, UInt8>(repeating: seed + 3))
			let config = RegistrationConfiguration(
				controlURL: controlURL,
				hostname: role == "update" ? "map-peer" : "map-\(role)"
			)
			let address = try SocketAddress(
				ipAddress: "127.0.0.1",
				port: URL(string: controlURL)!.port!
			)
			if role == "update" {
				let request = try ControlMapPolling.request(
					configuration: config,
					nodeKey: node.publicKey,
					discoKey: disco.publicKey,
					stream: false,
					endpoints: [Endpoint(address: SocketAddressText("127.0.0.1:4242"))],
					preferredDERP: 999
				)
				try await ControlMapPolling.update(
					to: address,
					configuration: config,
					machineKey: machine,
					request: request,
					trustRoots: .file(trustRoots),
					clock: ContinuousClock()
				)
				return
			}
			let authKey = try String(
				decoding: Data(contentsOf: URL(filePath: credentialFile)),
				as: UTF8.self
			)
			let consumer = MapProbeConsumer(role: role, directory: directory)
			let lifecycle = ControlLifecycle(
				request: ControlMapPolling.request(
					configuration: config,
					nodeKey: node.publicKey,
					discoKey: disco.publicKey
				)
			)
			try await lifecycle.run(
				to: role == "observer" ? nil : address,
				configuration: config,
				machineKey: machine,
				networkLockKey: lock.publicKey,
				authKey: authKey,
				trustRoots: .file(trustRoots),
				clock: ContinuousClock()
			) { update in
				if role == "observer", update.replacesPrevious {
					do {
						try await lifecycle.update(
							endpoints: [Endpoint(address: SocketAddressText("127.0.0.1:5252"))],
							preferredDERP: 999
						)
					} catch {
						return false
					}
				}
				return await consumer.receive(
					update.response,
					update.snapshot,
					replacement: update.replacesPrevious
				)
			}
			guard await consumer.completed else { throw MapProbeError.failed }
		} catch {
			// Only typed, body-free transport diagnostics; never print credentials.
			if let error = error as? MapPollingError { print("Map probe: \(error)") }
			if let error = error as? ControlLifecycleError { print("Lifecycle probe: \(error)") }
			throw .failed
		}
	}
}

private actor MapProbeConsumer {
	let role: String
	let directory: String
	var events: Set<String> = []
	var completed = false
	var updateNumber = 0
	var replacements = 0

	init(
		role: String,
		directory: String
	) {
		self.role = role
		self.directory = directory
	}

	func receive(
		_ response: MapResponse,
		_ snapshot: NetmapSnapshot,
		replacement: Bool
	) -> Bool {
		do {
			guard !response.keepAlive else { return true }
			if replacement { replacements += 1 }
			if role == "observer" {
				let progress: [String: [Int64]] = [
					"fullPresent": [response.peers == nil ? 0 : 1],
					"full": response.peers?.map(\.id) ?? [],
					"changed": response.peersChanged?.map(\.id) ?? [],
					"removed": response.peersRemoved ?? [],
					"current": snapshot.peers.keys.sorted(),
					"replacement": [replacement ? 1 : 0],
				]
				updateNumber += 1
				try JSONEncoder().encode(progress).write(
					to: URL(filePath: "\(directory)/progress-\(updateNumber).json")
				)
			}
			guard role == "observer" else {
				try mark("\(role)-ready")
				return true
			}
			if !events.contains("initial"), response.node != nil, response.peers?.count == 1,
				snapshot.peers.count == 1, snapshot.derpMap?.regions[999] != nil
			{
				try mark("initial")
			}
			if snapshot.peers.count == 2, response.peersChanged?.isEmpty == false {
				try mark("incremental")
			}
			if let peer = snapshot.peers.values.first(where: { $0.name.hasPrefix("map-peer.") }) {
				if peer.endpoints.contains(where: { $0.port == 4242 }),
					peer.homeDerp == 999 || peer.legacyDerpString.hasSuffix(":999")
				{
					try mark("endpoint-derp")
				}
			}
			if snapshot.derpMap?.regions[999]?.name == "Reloaded polling relay" {
				try mark("derp-map")
			}
			if let selfIP = snapshot.node?.addresses.first?.ip.address {
				let source = try IPAddressText("100.64.0.2").address
				let packet80 = PacketInfo(src: source, dst: selfIP, ipProto: .tcp, port: 80)
				let packet81 = PacketInfo(src: source, dst: selfIP, ipProto: .tcp, port: 81)
				if snapshot.packetFilter.matches(packet80) { try mark("filter-allowed") }
				if events.contains("filter-allowed"), !snapshot.packetFilter.matches(packet80),
					snapshot.packetFilter.matches(packet81)
				{
					try mark("filter-changed")
					if replacements > 1, replacement, snapshot.peers.isEmpty,
						snapshot.derpMap?.regions[999]?.name == "Reloaded polling relay",
						snapshot.node?.endpoints.contains(where: { $0.port == 5252 }) == true
					{
						try mark("reconnected-empty")
					}
				}
			}
			if events.contains("incremental"), snapshot.peers.count == 1,
				!snapshot.peers.values.contains(where: { $0.name.hasPrefix("map-newpeer.") }),
				response.peersRemoved?.isEmpty == false || response.peers != nil
			{
				try mark("removed")
			}
			let required: Set = [
				"initial", "incremental", "endpoint-derp", "derp-map",
				"filter-allowed", "filter-changed", "removed", "reconnected-empty",
			]
			if events.isSuperset(of: required) {
				let summary = Dictionary(uniqueKeysWithValues: required.map { ($0, true) })
				try JSONEncoder().encode(summary).write(to: URL(filePath: "\(directory)/result.json"))
				completed = true
				return false
			}
			return true
		} catch {
			return false
		}
	}

	private func mark(_ name: String) throws(MapProbeError) {
		guard events.insert(name).inserted else { return }
		do { try Data("ok".utf8).write(to: URL(filePath: "\(directory)/\(name).ready")) } catch {
			throw .failed
		}
	}
}

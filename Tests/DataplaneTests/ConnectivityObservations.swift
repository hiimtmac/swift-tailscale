// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import PlatformFoundation
import Testing
import Transport

actor ConnectivityObservations {
	let directory: String
	var received: [[UInt8]] = []
	var receivedPaths: [[UInt8]: UnderlayTransportID] = [:]
	var locals: [String] = []
	var mapping: String?
	var pongSources: Set<String> = []
	var deliveries: [String] = []
	var hasLocal: Bool { !locals.isEmpty }

	init(directory: String) {
		self.directory = directory
	}

	func packet(
		_ bytes: [UInt8],
		path: UnderlayTransportID
	) {
		// TCP can legitimately repeat an ACK or retransmit identical bytes. Exact
		// application framing verifies delivery once; retain the UDP/raw assertion.
		let isTCP = bytes.count >= 40 && bytes[bytes[0] >> 4 == 4 ? 9 : 6] == 6
		if !isTCP { #expect(!received.contains(bytes), "Duplicate decrypted overlay packet") }
		received.append(bytes)
		receivedPaths[bytes] = path
	}

	func local(_ endpoints: [String]) {
		locals = endpoints
	}

	func mapped(_ address: SocketAddress) {
		if let ip = address.ipAddress, let port = address.port {
			mapping = "\(ip):\(port)"
		}
	}

	func pong(_ source: String) {
		pongSources.insert(source)
	}

	func delivery(
		sequence: UInt8,
		ipv6: Bool,
		path: UnderlayTransportID
	) {
		let line =
			"sequence=\(sequence) overlay=\(ipv6 ? "IPv6" : "IPv4") path=\(path == UnderlayTransportID(1) ? "UDP" : "DERP")"
		deliveries.append(line)
		print("DELIVERED \(line)")
	}

	func finish(scenario: String) throws {
		let report =
			(["scenario=\(scenario)", "mapped=\(mapping ?? "none")"] + deliveries
			+ ["locals=\(locals.sorted())", "pongSources=\(pongSources.sorted())"]).joined(
				separator: "\n"
			)
		try Data(report.utf8).write(
			to: URL(filePath: directory + "/swift-result.txt"),
			options: .atomic
		)
	}
}

// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Foundation
import Tailcat
import Tailscale

/// Host values for the Tailcat core-library run. Its presence selects this run instead
/// of the Headscale matrix; the pinned Go reference peer is the other side of both directions.
struct TailcatProbeConfiguration: Decodable, Sendable {
	/// The Go `peer serve` address; its port 81 echoes.
	let serverAddress: String
	let echoBytes: Int

	static let fileName = "tailcat-config.json"
	/// Written once this app's server is up, for the host's Go `peer dial`.
	static let addressFileName = "tailcat-address.txt"
	/// Written by the host after its client has finished, so the server can shut down.
	static let hostDoneFileName = "tailcat-host-done"

	static func load(from directory: URL) throws(any Error) -> TailcatProbeConfiguration? {
		let file = directory.appending(path: fileName)
		guard FileManager.default.fileExists(atPath: file.path) else { return nil }
		return try JSONDecoder().decode(TailcatProbeConfiguration.self, from: Data(contentsOf: file))
	}
}

/// Runs the Tailcat client against the Go server, then serves the Go client, through the
/// public Tailcat relays. Each direction records its own checks.
@MainActor
struct TailcatScenarios {
	let model: ProbeModel
	let configuration: TailcatProbeConfiguration
	let directory: URL

	func run() async throws(any Error) {
		model.advance(to: "tailcat-client")
		try await runClient()
		model.advance(to: "tailcat-server")
		try await runServer()
	}

	/// Pings the Go server, then sends `echoBytes` to its echo port while reading the echo.
	private func runClient() async throws(any Error) {
		let client = try Client(address: configuration.serverAddress, identity: Identity())
		let payload = Self.payload(count: configuration.echoBytes)
		try await withThrowingTaskGroup(of: Void.self) { services in
			services.addTask { try await client.run() }
			do {
				let latency = try await client.ping()
				model.record(ProbeCheck(name: "tailcat.client.ping", passed: true, detail: "\(latency)"))
				let started = ContinuousClock.now
				let echoed = try await client.withTCPConnection(port: 81) { stream in
					let sender = stream.sender
					let receiver = stream.receiver
					return try await withThrowingTaskGroup(of: [UInt8]?.self) { directions in
						directions.addTask {
							try await sender.writeAll(payload)
							try await sender.finishSending()
							return nil
						}
						directions.addTask {
							var received: [UInt8] = []
							while let chunk = try await receiver.receive() { received += chunk }
							return received
						}
						var echoed: [UInt8] = []
						for try await result in directions {
							if let result { echoed = result }
						}
						return echoed
					}
				}
				let elapsed = started.duration(to: .now)
				model.record(
					ProbeCheck(
						name: "tailcat.client.echo",
						passed: echoed == payload,
						detail: "\(echoed.count) of \(payload.count) bytes echoed intact in \(elapsed)"
					)
				)
			} catch {
				await client.shutdown()
				try? await services.waitForAll()
				throw error
			}
			await client.shutdown()
			try await services.waitForAll()
		}
	}

	/// Serves one request on port 80 as the Go reference server does, for the host's Go client.
	private func runServer() async throws(any Error) {
		let server = Server(configuration: ServerConfiguration(), identity: Identity())
		try await withThrowingTaskGroup(of: Void.self) { services in
			services.addTask { try await server.run() }
			do {
				let address = try await server.address
				try Data(address.utf8).write(
					to: directory.appending(path: TailcatProbeConfiguration.addressFileName),
					options: .atomic
				)
				let (request, client) = try await server.withTCPListener(port: 80) { listener in
					try await listener.withConnection { stream in
						var request: [UInt8] = []
						while let chunk = try await stream.receive() { request += chunk }
						let text = String(decoding: request, as: UTF8.self)
						try await stream.writeAll(Array("swift got: \(text)".utf8))
						try await stream.finishSending()
						return await (text, server.clientPublicKey(for: stream.remoteEndpoint))
					}
				}
				model.record(
					ProbeCheck(
						name: "tailcat.server.request",
						passed: !request.isEmpty && client != nil,
						detail: "request \"\(request)\" from \(client ?? "an unknown client")"
					)
				)
				// Let the Go client finish its path check and drain before shutdown.
				try await waitForHost()
			} catch {
				await server.shutdown()
				try? await services.waitForAll()
				throw error
			}
			await server.shutdown()
			try await services.waitForAll()
		}
	}

	private func waitForHost() async throws(any Error) {
		let done = directory.appending(path: TailcatProbeConfiguration.hostDoneFileName)
		let deadline = ContinuousClock.now + .seconds(60)
		while !FileManager.default.fileExists(atPath: done.path) {
			guard ContinuousClock.now < deadline else { throw ProbeFailure.transitionTimeout("tailcat host") }
			try await Task.sleep(for: .milliseconds(250))
		}
	}

	/// A deterministic, non-repeating-at-power-of-two pattern, so a misplaced chunk cannot match.
	static func payload(count: Int) -> [UInt8] {
		(0..<count).map { UInt8(truncatingIfNeeded: ($0 &* 31) ^ ($0 >> 8)) }
	}
}

// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import FourWaySupport
@_spi(TestSupport) import Tailscale

#if os(macOS)
	import Foundation
	import NIOSSL
#endif

#if ProfileRecorder
	import Logging
	import ProfileRecorderServer
#endif

@main
struct Driver {
	/// The node's ordinary lifecycle. On macOS the disposable local fixture's CA is
	/// passed as the only trust root (the same test entry point the native tests
	/// use), because NIOSSL's default Darwin trust is the system keychain, which
	/// the harness never modifies. Linux isolates the CA in a mount namespace and
	/// external profiles use system trust, so both keep `run()`.
	static func run(_ node: TailscaleNode) async throws {
		#if os(macOS)
			if let path = ProcessInfo.processInfo.environment["SWIFT_TAILSCALE_FOUR_WAY_SWIFT_CA_DER"] {
				let certificate = try NIOSSLCertificate(
					bytes: Array(Data(contentsOf: URL(filePath: path))),
					format: .der
				)
				try await node.runNativeForTesting(clock: ContinuousClock(), trustRoots: .certificates([certificate]))
				return
			}
		#endif
		try await node.run()
	}

	static func main() async throws(DriverError) {
		#if ProfileRecorder
			// Diagnostic only: cancelled and joined when main returns.
			async let _ = profileRecorder()
		#endif
		do {
			let c = try DriverConfiguration.load()
			let clock = ContinuousClock()
			let measurement = TransferMeasurement()
			let start = clock.now
			let node = try TailscaleNode(
				configuration: .init(controlURL: c.control, hostname: "four-way-swift-tailscale", ephemeral: true),
				authKey: c.authKey()
			)
			try await withThrowingTaskGroup(of: Void.self) { group in
				defer { group.cancelAll() }
				group.addTask { try await run(node) }
				do {
					guard try await node.authorization() == .authorized else { throw DriverError.invalidConfiguration }
					let ip = try await node.ipv4Address()
					if c.role == "receive" {
						try await node.withTCPListener(at: .init(address: ip, port: 8000)) { listener in
							try c.write(
								"ready",
								json:
									"{\"ip\":\"\(ip)\",\"pid\":\(DriverConfiguration.processID),\"startup_ns\":\(DriverConfiguration.nanoseconds(start.duration(to: clock.now)))}"
							)
							try await c.wait("start", clock: clock)
							let started = clock.now
							try await withThrowingTaskGroup(of: Void.self) { transfers in
								for index in 0..<c.connections {
									let acceptor = listener.acceptor
									transfers.addTask {
										let opening = clock.now
										try await acceptor.withConnection { stream throws(DriverError) in
											try c.write(
												"connection-\(index)",
												json:
													"{\"elapsed_ns\":\(DriverConfiguration.nanoseconds(opening.duration(to: clock.now)))}"
											)
											try await receive(
												stream: stream,
												configuration: c,
												measurement: measurement
											)
										}
									}
								}
								try await transfers.waitForAll()
							}
							try await result(c, elapsed: started.duration(to: clock.now), measurement: measurement)
						}
					} else {
						try c.write(
							"ready",
							json:
								"{\"ip\":\"\(ip)\",\"pid\":\(DriverConfiguration.processID),\"startup_ns\":\(DriverConfiguration.nanoseconds(start.duration(to: clock.now)))}"
						)
						try await c.wait("start", clock: clock)
						let started = clock.now
						let remote = try IPAddress(c.peer)
						try await withThrowingTaskGroup(of: Void.self) { transfers in
							for index in 0..<c.connections {
								transfers.addTask {
									let opening = clock.now
									try await node.withTCPConnection(to: .init(address: remote, port: 8000)) {
										stream throws(DriverError) in
										try c.write(
											"connection-\(index)",
											json:
												"{\"elapsed_ns\":\(DriverConfiguration.nanoseconds(opening.duration(to: clock.now)))}"
										)
										try await send(stream: stream, configuration: c, measurement: measurement)
									}
								}
							}
							try await transfers.waitForAll()
						}
						try await result(c, elapsed: started.duration(to: clock.now), measurement: measurement)
					}
					try await c.wait("stop", clock: clock)
					await node.shutdown()
					try await group.waitForAll()
				} catch {
					await node.shutdown()
					throw error
				}
			}

		} catch { throw .operation(String(describing: error)) }
	}

	#if ProfileRecorder
		/// Serves in-process samples when `PROFILE_RECORDER_SERVER_URL_PATTERN` is set.
		static func profileRecorder() async {
			let logger = Logger(label: "four-way.profile-recorder")
			do {
				let configuration = try await ProfileRecorderServerConfiguration.parseFromEnvironment()
				await ProfileRecorderServer(configuration: configuration).runIgnoringFailures(logger: logger)
			} catch {
				// Profiling is optional; a bad diagnostic setting must not fail the transfer.
				logger.warning("profile recorder disabled: \(error)")
			}
		}
	#endif

	static func result(
		_ c: DriverConfiguration,
		elapsed: Duration,
		measurement: TransferMeasurement
	) async throws(DriverError) {
		try await c.write(
			"result",
			json:
				"{\"bytes\":\(c.bytes * c.connections),\"elapsed_ns\":\(DriverConfiguration.nanoseconds(elapsed)),\"payload_elapsed_ns\":\(measurement.nanoseconds())}"
		)
	}

	static func send(
		stream: borrowing TCPStream,
		configuration c: DriverConfiguration,
		measurement: TransferMeasurement
	) async throws(DriverError) {
		do {
			let payload = [UInt8](repeating: 90, count: c.chunk)
			for (phase, count) in [c.warmup, c.bytes].enumerated() {
				if phase == 1 { try await measurement.begin(configuration: c) }
				var remaining = count
				while remaining > 0 {
					let n = min(remaining, c.chunk)
					try await stream.writeAll(n == c.chunk ? payload : Array(payload.prefix(n)))
					remaining -= n
				}
			}
			try await stream.finishSending()
			await measurement.finish()
		} catch { throw .operation(String(describing: error)) }
	}

	static func receive(
		stream: borrowing TCPStream,
		configuration c: DriverConfiguration,
		measurement: TransferMeasurement
	) async throws(DriverError) {
		do {
			for (phase, count) in [c.warmup, c.bytes].enumerated() {
				if phase == 1 { try await measurement.begin(configuration: c) }
				var remaining = count
				while remaining > 0 {
					guard let bytes = try await stream.receive(maximumLength: min(c.chunk, remaining)), !bytes.isEmpty
					else { throw DriverError.prematureEOF }
					try c.verify(bytes)
					remaining -= bytes.count
				}
			}
			guard try await stream.receive(maximumLength: 1) == nil else { throw DriverError.payload }
			await measurement.finish()
		} catch { throw .operation(String(describing: error)) }
	}
}

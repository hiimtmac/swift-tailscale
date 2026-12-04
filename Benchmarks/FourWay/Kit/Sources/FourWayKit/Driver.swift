// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

#if canImport(FoundationEssentials)
	import FoundationEssentials
#else
	import Foundation
#endif
import FourWaySupport
import TailscaleKit

@main
struct Driver {
	static func main() async throws(DriverError) {
		do {
			let c = try DriverConfiguration.load()
			let clock = ContinuousClock()
			let measurement = TransferMeasurement()
			let start = clock.now
			let node = try TailscaleNode(
				config: .init(
					hostName: "four-way-kit",
					path: c.directory + "/state",
					authKey: c.authKey(),
					controlURL: c.control,
					ephemeral: true
				),
				logger: nil
			)
			do {
				try await node.up()
				guard let ip = try await node.addrs().ip4, let handle = await node.tailscale else {
					throw DriverError.invalidConfiguration
				}
				if c.role == "receive" {
					let listener = try await Listener(tailscale: handle, proto: .tcp, address: ":8000")
					do {
						try c.write(
							"ready",
							json:
								"{\"ip\":\"\(ip)\",\"pid\":\(DriverConfiguration.processID),\"startup_ns\":\(DriverConfiguration.nanoseconds(start.duration(to: clock.now)))}"
						)
						try await c.wait("start", clock: clock)
						let started = clock.now
						try await withThrowingTaskGroup(of: Void.self) { group in
							for index in 0..<c.connections {
								let opening = clock.now
								let conn = try await listener.accept(timeout: 60)
								try c.write(
									"connection-\(index)",
									json:
										"{\"elapsed_ns\":\(DriverConfiguration.nanoseconds(opening.duration(to: clock.now)))}"
								)
								group.addTask { try await receive(conn, configuration: c, measurement: measurement) }
							}
							try await group.waitForAll()
						}
						try await result(c, elapsed: started.duration(to: clock.now), measurement: measurement)
						await listener.close()
					} catch {
						await listener.close()
						throw error
					}
				} else {
					try c.write(
						"ready",
						json:
							"{\"ip\":\"\(ip)\",\"pid\":\(DriverConfiguration.processID),\"startup_ns\":\(DriverConfiguration.nanoseconds(start.duration(to: clock.now)))}"
					)
					try await c.wait("start", clock: clock)
					let started = clock.now
					try await withThrowingTaskGroup(of: Void.self) { group in
						for index in 0..<c.connections {
							group.addTask {
								try await send(handle: handle, configuration: c, measurement: measurement, index: index)
							}
						}
						try await group.waitForAll()
					}
					try await result(c, elapsed: started.duration(to: clock.now), measurement: measurement)
				}
				try await c.wait("stop", clock: clock)
				try await node.close()
			} catch {
				do { try await node.close() } catch { print("Cleanup failed: \(error)") }
				throw error
			}

		} catch { throw .operation(String(describing: error)) }
	}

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
		handle: TailscaleHandle,
		configuration c: DriverConfiguration,
		measurement: TransferMeasurement,
		index: Int
	) async throws(DriverError) {
		do {
			let clock = ContinuousClock()
			let opening = clock.now
			let conn = try await OutgoingConnection(
				tailscale: handle,
				to: c.peer + ":8000",
				proto: .tcp,
				logger: BlackholeLogger()
			)
			do {
				try await conn.connect()
				try c.write(
					"connection-\(index)",
					json: "{\"elapsed_ns\":\(DriverConfiguration.nanoseconds(opening.duration(to: clock.now)))}"
				)
				let payload = Data(repeating: 90, count: c.chunk)
				for (phase, count) in [c.warmup, c.bytes].enumerated() {
					if phase == 1 { try await measurement.begin(configuration: c) }
					var remaining = count
					while remaining > 0 {
						let n = min(remaining, c.chunk)
						try await conn.send(n == c.chunk ? payload : payload.prefix(n))
						remaining -= n
					}
				}
				await measurement.finish()
				await conn.close()
			} catch {
				await conn.close()
				throw error
			}
		} catch { throw .operation(String(describing: error)) }
	}

	static func receive(
		_ conn: IncomingConnection,
		configuration c: DriverConfiguration,
		measurement: TransferMeasurement
	) async throws(DriverError) {
		do {
			for (phase, count) in [c.warmup, c.bytes].enumerated() {
				if phase == 1 { try await measurement.begin(configuration: c) }
				var remaining = count
				while remaining > 0 {
					let bytes = try await conn.receive(maximumLength: min(c.chunk, remaining), timeout: 60)
					guard !bytes.isEmpty else { throw DriverError.prematureEOF }
					try c.verify(bytes.span)
					remaining -= bytes.count
				}
			}
			guard try await conn.receive(maximumLength: 1, timeout: 60).isEmpty else { throw DriverError.payload }
			await measurement.finish()
			await conn.close()
		} catch {
			await conn.close()
			throw .operation(String(describing: error))
		}
	}
}

// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Release-build Tailcat transfers for scripts/benchmarks/benchmark-tailcat.py,
// matching the bulk, sink and source modes of the Go peer in
// Validation/Interop/TailcatReference/peer.

import Keys
import NIOSSL
import PlatformFoundation
import Tailcat
import Tailscale

enum TailcatInterop {
	struct Failure: Error, CustomStringConvertible {
		let description: String
	}

	/// The relay the benchmark script runs on loopback, as region 900.
	static func region(derpPort: Int, stunPort: Int) -> RelayRegion {
		RelayRegion(
			regionID: 900,
			regionCode: "local",
			nodes: [
				RelayNode(
					name: "900a",
					hostName: "localhost",
					ipv4: "127.0.0.1",
					ipv6: "none",
					stunPort: Int64(stunPort),
					derpPort: Int64(derpPort),
					insecureForTests: true
				)
			]
		)
	}

	static func options(trustRoots: String, derpOnly: Bool) -> RuntimeOptions {
		var options = RuntimeOptions()
		options.trustRoots = .file(trustRoots)
		options.directPaths = !derpOnly
		return options
	}

	/// Byte `index` of the counter stream, the Go peer's `counter`.
	@inline(__always)
	static func counter(_ index: Int) -> UInt8 {
		UInt8(truncatingIfNeeded: UInt32(truncatingIfNeeded: index / 4) >> (8 * (3 - index % 4)))
	}

	/// User and system CPU seconds of this process from `/proc/self/stat`,
	/// the Go peer's source too.
	static func cpu() -> (user: Double, system: Double) {
		guard let stat = try? String(contentsOf: URL(filePath: "/proc/self/stat"), encoding: .utf8),
			let close = stat.lastIndex(of: ")")
		else { return (0, 0) }
		let fields = stat[stat.index(after: close)...].split(separator: " ")
		guard fields.count > 13, let user = Double(fields[11]), let system = Double(fields[12]) else { return (0, 0) }
		return (user / 100, system / 100)
	}

	static func seconds(_ duration: Duration) -> Double {
		Double(duration.components.seconds) + Double(duration.components.attoseconds) * 1e-18
	}

	static func report(start: (user: Double, system: Double), elapsed: Duration) -> String {
		let end = cpu()
		return "seconds=\(seconds(elapsed))\nuser=\(end.user - start.user)\nsystem=\(end.system - start.system)\n"
	}

	static func writeCounter(_ sender: TCPStreamSender, total: Int) async throws {
		var chunk = [UInt8](repeating: 0, count: 256 << 10)
		var sent = 0
		while sent < total {
			let count = min(chunk.count, total - sent)
			if count < chunk.count { chunk.removeLast(chunk.count - count) }
			for index in 0..<count { chunk[index] = counter(sent + index) }
			try await sender.writeAll(chunk)
			sent += count
		}
	}

	/// Reads a counter stream to EOF, verifying every byte; returns the count.
	static func readCounter(_ receiver: TCPStreamReceiver) async throws -> Int {
		var received = 0
		while let chunk = try await receiver.receive() {
			for (offset, byte) in chunk.enumerated() where byte != counter(received + offset) {
				throw Failure(description: "byte \(received + offset) differs")
			}
			received += chunk.count
		}
		return received
	}

	static func write(_ text: String, to path: String) throws {
		try text.write(to: URL(filePath: path + ".tmp"), atomically: false, encoding: .utf8)
		_ = try? FileManager.default.removeItem(atPath: path)
		try FileManager.default.moveItem(atPath: path + ".tmp", toPath: path)
	}

	/// Serves port 80 (reply), 82 (sink) and 83 (source) until killed, each
	/// with concurrent accept loops; writes the address once it is known and
	/// each transfer's usage to `reportFile`.
	static func serve(
		derpPort: Int,
		stunPort: Int,
		trustRoots: String,
		derpOnly: Bool,
		addressFile: String,
		reportFile: String
	) async throws {
		var configuration = ServerConfiguration(relay: .custom(region(derpPort: derpPort, stunPort: stunPort)))
		configuration.options = options(trustRoots: trustRoots, derpOnly: derpOnly)
		let server = Server(configuration: configuration)
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask { try await server.run() }
			try await write(server.address, to: addressFile)
			group.addTask {
				try await server.withTCPListener(port: 80) { listener in
					while true {
						try await listener.withConnection { stream in
							var request: [UInt8] = []
							while let chunk = try await stream.receive() { request += chunk }
							try await stream.writeAll(Array("swift got: ".utf8) + request)
							try await stream.finishSending()
						}
					}
				}
			}
			group.addTask {
				try await server.withTCPListener(port: 82) { listener in
					while true {
						try await listener.withConnection { stream in
							let start = cpu()
							let clock = ContinuousClock()
							let began = clock.now
							let received = try await readCounter(stream.receiver)
							let report =
								"received=\(received)\n"
								+ Self.report(start: start, elapsed: began.duration(to: clock.now))
							try await stream.writeAll(Array(report.utf8))
							try await stream.finishSending()
							try write(report, to: reportFile)
						}
					}
				}
			}
			group.addTask {
				try await server.withTCPListener(port: 83) { listener in
					while true {
						try await listener.withConnection { stream in
							var header: [UInt8] = []
							while header.count < 8,
								let chunk = try await stream.receive(maximumLength: 8 - header.count)
							{
								header += chunk
							}
							guard header.count == 8 else { throw Failure(description: "short length header") }
							let total = header.reduce(0) { $0 << 8 | Int($1) }
							let start = cpu()
							let clock = ContinuousClock()
							let began = clock.now
							try await writeCounter(stream.sender, total: total)
							try await stream.finishSending()
							while try await stream.receive() != nil {}
							try write(
								"sent=\(total)\n" + report(start: start, elapsed: began.duration(to: clock.now)),
								to: reportFile
							)
						}
					}
				}
			}
			try await group.waitForAll()
		}
	}

	/// The Go peer's bulk mode: warms the tunnel, waits for the path, then
	/// times one transfer. `holdFile`, when set, is created once the path is
	/// ready and the transfer waits for `holdFile.go`, so a tracer can attach.
	static func bulk(
		address: String,
		trustRoots: String,
		derpOnly: Bool,
		bytes total: Int,
		send: Bool,
		holdFile: String?
	) async throws {
		var configuration = ClientConfiguration()
		configuration.options = options(trustRoots: trustRoots, derpOnly: derpOnly)
		let client = try Client(address: address, configuration: configuration)
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask { try await client.run() }
			_ = try await client.withTCPConnection(port: 80) { stream in
				try await stream.writeAll(Array("warmup".utf8))
				try await stream.finishSending()
				while try await stream.receive() != nil {}
			}
			let clock = ContinuousClock()
			let deadline = clock.now.advanced(by: .seconds(20))
			var direct = await client.usesDirectPath
			while !derpOnly, !direct, clock.now < deadline {
				try await Task.sleep(for: .milliseconds(250))
				direct = await client.usesDirectPath
			}
			guard direct == !derpOnly else {
				throw Failure(description: "path is not \(derpOnly ? "relay" : "direct")")
			}
			if let holdFile {
				try write("", to: holdFile)
				while !FileManager.default.fileExists(atPath: holdFile + ".go") {
					try await Task.sleep(for: .milliseconds(20))
				}
			}
			let start = cpu()
			let began = clock.now
			let server = try await client.withTCPConnection(port: send ? 82 : 83) { stream in
				if send {
					try await writeCounter(stream.sender, total: total)
					try await stream.finishSending()
					var reply: [UInt8] = []
					while let chunk = try await stream.receive() { reply += chunk }
					return String(decoding: reply, as: UTF8.self)
				}
				let length = (0..<8).map { UInt8(truncatingIfNeeded: total >> (8 * (7 - $0))) }
				try await stream.writeAll(length)
				try await stream.finishSending()
				let received = try await readCounter(stream.receiver)
				guard received == total else { throw Failure(description: "received \(received) of \(total)") }
				return ""
			}
			let elapsed = began.duration(to: clock.now)
			var output =
				"path=\(direct ? "direct" : "relay")\nbytes=\(total)\n" + report(start: start, elapsed: elapsed)
			for line in server.split(separator: "\n") { output += "server_\(line)\n" }
			print(output, terminator: "")
			await client.shutdown()
			try await group.waitForAll()
		}
	}
}

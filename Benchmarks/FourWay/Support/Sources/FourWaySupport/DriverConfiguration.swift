// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

#if canImport(FoundationEssentials)
	import FoundationEssentials
#else
	import Foundation
#endif
import SystemPackage

public enum DriverError: Error {
	case invalidConfiguration, payload, prematureEOF
	case operation(String)
}

public struct DriverConfiguration: Decodable, Sendable {
	public static var processID: Int32 { ProcessInfo.processInfo.processIdentifier }

	public let control: String
	public let auth: String
	public let directory: String
	public let role: String
	public let peer: String
	public let bytes: Int
	public let chunk: Int
	public let connections: Int
	public let warmup: Int

	private enum CodingKeys: String, CodingKey {
		case control = "Control"
		case auth = "Auth"
		case directory = "Directory"
		case role = "Role"
		case peer = "Peer"
		case bytes = "Bytes"
		case chunk = "Chunk"
		case connections = "Connections"
		case warmup = "Warmup"
	}

	public static func load() throws(DriverError) -> Self {
		do {
			guard CommandLine.arguments.count == 2 else { throw DriverError.invalidConfiguration }
			let value = try JSONDecoder().decode(
				Self.self,
				from: Data(contentsOf: URL(filePath: CommandLine.arguments[1]))
			)
			guard value.bytes > 0, value.chunk > 0, value.connections > 0, value.warmup >= 0,
				["send", "receive"].contains(value.role)
			else { throw DriverError.invalidConfiguration }
			return value
		} catch { throw .operation(String(describing: error)) }
	}

	public func authKey() throws(DriverError) -> String {
		do { return try String(contentsOf: URL(filePath: auth), encoding: .utf8) } catch {
			throw .operation(String(describing: error))
		}
	}

	/// Publishes a record the way the Go and Rust drivers do: write a temporary
	/// file, then rename it into place, so the harness never reads a partial
	/// record. Foundation's `String`/`Data` writes call `fsync` on Linux (about
	/// 3 ms per file on the development VM), and connection records are written
	/// inside timed churn batches; the other drivers do not sync, so neither
	/// does this one.
	public func write(
		_ name: String,
		json: String
	) throws(DriverError) {
		let path = directory + "/" + name + ".json"
		do {
			let descriptor = try FileDescriptor.open(
				FilePath(path + ".tmp"),
				.writeOnly,
				options: [.create, .truncate],
				permissions: [.ownerReadWrite]
			)
			try descriptor.closeAfter { _ = try descriptor.writeAll(json.utf8) }
			try FileManager.default.moveItem(atPath: path + ".tmp", toPath: path)
		} catch {
			throw .operation(String(describing: error))
		}
	}

	/// Polls the harness's file barrier off the caller's actor. Drivers call this
	/// from `main`, so an inherited main-actor wait would wake the main run loop
	/// every tick, unlike the Go and Rust drivers' plain runtime timers.
	@concurrent
	public func wait<C: Clock<Duration>>(
		_ name: String,
		clock: C
	) async throws(DriverError) {
		do {
			while !FileManager.default.fileExists(atPath: directory + "/" + name) {
				// 100 ms: barriers are published 200 ms ahead, and idle samples count this poll.
				try await clock.sleep(for: .milliseconds(100))
			}
			if name == "start" || name == "payload" {
				let text = try String(contentsOf: URL(filePath: directory + "/" + name), encoding: .utf8)
				guard let deadline = Int64(text) else { throw DriverError.invalidConfiguration }
				let remaining = Double(deadline) / 1e9 - Date().timeIntervalSince1970
				if remaining > 0 { try await clock.sleep(for: .seconds(remaining)) }
			}
		} catch { throw .operation(String(describing: error)) }
	}

	// Keep every byte check visible to the caller's optimizer: an isolated trial
	// improved checked receive throughput for both Swift drivers. A generic
	// `allSatisfy` still made per-byte iterator witness calls, about 11% of
	// swift-tailscale receive CPU; the branch-free span reduction vectorizes.
	@inlinable
	public func verify(_ bytes: Span<UInt8>) throws(DriverError) {
		var difference: UInt8 = 0
		for index in bytes.indices { difference |= bytes[index] ^ 90 }
		guard difference == 0 else { throw .payload }
	}

	@inlinable
	public func verify(_ bytes: [UInt8]) throws(DriverError) {
		try verify(bytes.span)
	}

	@inlinable
	public func verify(_ bytes: ArraySlice<UInt8>) throws(DriverError) {
		try verify(bytes.span)
	}

	public static func nanoseconds(_ duration: Duration) -> Int64 {
		let c = duration.components
		return c.seconds * 1_000_000_000 + c.attoseconds / 1_000_000_000
	}
}

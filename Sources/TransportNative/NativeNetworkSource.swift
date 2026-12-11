// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility

/// Owns the native descriptor, initial dump and subsequent change stream.
/// Initialization subscribes before dumping so changes during the dump replay
/// afterward. Incomplete or interrupted dumps are never published as snapshots.
struct NativeNetworkSource: NetworkSnapshotSource, ~Copyable {
	let socket: NativeNetworkSocket
	var linux = NetlinkSnapshot()
	/// Consecutive resynchronizations without a completed snapshot.
	var linuxResyncs = 0
	/// The last Linux poll stopped at its read bound with datagrams possibly queued.
	var linuxBacklog = false
	var darwinInitialized = false

	init() throws(NetworkMonitorError) {
		let opened = try NativeNetworkSocket()
		#if os(Linux) || os(Android)
			try opened.request(kind: 0, sequence: 1)
		#elseif canImport(Darwin)
		#else
			throw .unsupportedPlatform
		#endif
		socket = opened
	}

	/// Linux dump replies and a read-bounded backlog do not reach the separate
	/// change signal; Darwin reads nothing but the change signal.
	var needsPolling: Bool {
		#if os(Linux) || os(Android)
			!linux.isInitialized || linuxBacklog
		#else
			false
		#endif
	}

	mutating func poll() throws(NetworkMonitorError) -> NetworkState? {
		#if os(Linux) || os(Android)
			return try pollLinux()
		#elseif canImport(Darwin)
			return try pollDarwin()
		#else
			throw .unsupportedPlatform
		#endif
	}

	private mutating func pollLinux() throws(NetworkMonitorError) -> NetworkState? {
		do {
			linuxBacklog = true
			for _ in 0..<128 {
				var groups: UInt32 = 0
				let bytes = try socket.receive(groups: &groups)
				if bytes.isEmpty {
					linuxBacklog = false
					break
				}
				for message in try NetlinkMessage.parse(bytes.span, isMulticast: groups != 0) {
					if let kind = try linux.ingest(message) {
						try socket.request(kind: kind, sequence: linux.sequence(forKind: kind))
					}
				}
			}
		} catch let error where error.invalidatesNetlinkState && linuxResyncs < 16 {
			// Route churn can interrupt a dump or overflow the receive queue. Go's
			// netmon keeps running; rebuild from a fresh dump rather than stop the
			// node. Approved divergence M1: `TransportNative.docc/HostNetworkMonitoring.md`.
			linuxResyncs += 1
			linux.restart()
			try socket.request(kind: 0, sequence: linux.sequence(forKind: 0))
			return nil
		}
		guard let snapshot = linux.takeSnapshot() else { return nil }
		linuxResyncs = 0
		return snapshot
	}

	private mutating func pollDarwin() throws(NetworkMonitorError) -> NetworkState? {
		var dirty = !darwinInitialized
		for _ in 0..<128 {
			let bytes = try socket.receive()
			if bytes.isEmpty { break }
			var offset = 0
			while offset < bytes.count {
				offset += try BSDMessage.chunkLength(bytes.span.extracting(offset...))
			}
			dirty = true
		}
		guard dirty else { return nil }
		let replacement = try Self.darwinSnapshot()
		darwinInitialized = true
		return replacement
	}

	/// Route notifications can lack their resolved interface. As in Rust/Go,
	/// discard their payload and obtain authoritative sysctl snapshots instead.
	static func darwinSnapshot() throws(NetworkMonitorError) -> NetworkState {
		// NET_RT_DUMP2 (7) routes and NET_RT_IFLIST2 (6) interfaces.
		let routeDump = try NativeNetworkSocket.dump(kind: 7)
		let interfaceDump = try NativeNetworkSocket.dump(kind: 6)
		return try BSDNetworkSnapshot.decode(
			routes: routeDump.span,
			interfaces: interfaceDump.span
		)
	}
}

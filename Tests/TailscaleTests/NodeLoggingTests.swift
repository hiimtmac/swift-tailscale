// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Logging
import Synchronization
import Testing

@testable import Tailscale

@Suite("Node log attribution")
struct NodeLoggingTests {
	@Test("Services log with the node's tailscale.node metadata")
	func metadata() async throws {
		let records = LogRecords()
		let node = try TailscaleNode(configuration: NodeConfiguration(hostname: "attributed"))
		let logger = Logger(label: "test") { _ in CapturingLogHandler(records: records) }
		await withLogger(logger) { _ async in
			try? await node.run { _ throws(NodeError) in
				Logger.current.info("from a node service")
			}
		}
		#expect(records.metadata.contains { $0["tailscale.node"] == .string("attributed") })
	}
}

private final class LogRecords: Sendable {
	private let entries = Mutex<[Logger.Metadata]>([])
	var metadata: [Logger.Metadata] { entries.withLock { $0 } }
	func append(_ metadata: Logger.Metadata) { entries.withLock { $0.append(metadata) } }
}

private struct CapturingLogHandler: LogHandler {
	let records: LogRecords
	var metadata: Logger.Metadata = [:]
	var logLevel: Logger.Level = .trace

	subscript(metadataKey key: String) -> Logger.Metadata.Value? {
		get { metadata[key] }
		set { metadata[key] = newValue }
	}

	func log(event: LogEvent) {
		records.append(metadata.merging(event.metadata ?? [:]) { _, new in new })
	}
}

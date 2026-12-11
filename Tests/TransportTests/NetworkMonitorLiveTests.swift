// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// scripts/interop/live.py run network-monitor owns a temporary interface and coordinates changes.
import BART
import Compatibility
import PlatformFoundation
import Testing
@testable import TransportNative

@testable import Transport

private actor LiveNetworkProgress {
	let directory: String
	let name: String
	let completion: AsyncStream<Void>.Continuation
	var stage = 0

	init(
		directory: String,
		name: String,
		completion: AsyncStream<Void>.Continuation
	) {
		self.directory = directory
		self.name = name
		self.completion = completion
	}

	func record(_ state: NetworkState) {
		let interface = state.interfaces.values.first { $0.name == name }
		let candidates = state.endpointCandidates
		let old = candidates.contains { $0.address == .v4([10, 77, 0, 2]) }
		let new = candidates.contains { $0.address == .v4([10, 77, 0, 3]) }
		let route =
			interface.flatMap { state.routes[$0.id] }?.keys.contains {
				$0.destination == InterfaceAddress(.v4([10, 78, 0, 0]), prefixLength: 24)
			} == true
		let matched: Bool
		switch stage {
		case 0: matched = interface?.up == true && !old && !new
		case 1: matched = old && !new
		case 2: matched = old && route
		case 3: matched = old && !route
		case 4: matched = !old && !new
		case 5: matched = !old && new
		case 6: matched = interface == nil && !old && !new
		case 7: matched = interface?.up == true && !old && !new
		default: return
		}
		guard matched else { return }
		do {
			try Data("observed\n".utf8).write(
				to: URL(filePath: "\(directory)/stage-\(stage)"),
				options: .atomic
			)
		} catch {
			Issue.record("Could not signal live runner: \(error)")
			completion.finish()
			return
		}
		stage += 1
		if stage == 8 {
			completion.yield(())
			completion.finish()
		}
	}
}

@Suite("Host network monitoring — live changes")
struct NetworkMonitorLiveTests {
	@Test(
		"Interface/address/route changes remove stale candidates",
		.enabled(if: ProcessInfo.processInfo.environment["SWIFT_TAILSCALE_NETMON_LIVE_DIR"] != nil)
	)
	func changes() async throws {
		let directory = try #require(ProcessInfo.processInfo.environment["SWIFT_TAILSCALE_NETMON_LIVE_DIR"])
		let name = try #require(ProcessInfo.processInfo.environment["SWIFT_TAILSCALE_NETMON_LIVE_INTERFACE"])
		let (stream, continuation) = AsyncStream<Void>.makeStream()
		let progress = LiveNetworkProgress(directory: directory, name: name, completion: continuation)
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				do {
					try await HostNetworkMonitor.run(clock: ContinuousClock()) { await progress.record($0) }
				} catch {
					if !Task.isCancelled { throw error }
				}
			}
			group.addTask { for await _ in stream { return } }
			group.addTask {
				try await ContinuousClock().sleep(for: .seconds(30))
				throw NetworkMonitorError.interruptedDump
			}
			defer { group.cancelAll() }
			try await group.next()
		}
		#expect(await progress.stage == 8)
	}
}

#if os(macOS)
	@Suite("ts_netmon::bsd::net_table::dump::test")
	struct BSDLiveDumpTests {
		@Test("dump")
		func dump() throws {
			for kind in [Int32(1), 3, 6, 7] {
				let bytes = try NativeNetworkSocket.dump(kind: kind)
				_ = try BSDMessage.parseDump(bytes.span)
			}
		}
	}

	extension BSDMessageTests {
		@Test("dump")
		func liveDump() throws {
			for kind in [Int32(1), 3, 6, 7] {
				let bytes = try NativeNetworkSocket.dump(kind: kind)
				_ = try BSDMessage.parseDump(bytes.span)
			}
		}
	}
#endif

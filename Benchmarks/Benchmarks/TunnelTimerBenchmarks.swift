// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Benchmark
import RuntimeSupport
import Tunnel

@inline(never)
private func timerReceiveDispatch() -> Int {
	var timer = Keepalive(clock: SuspendingClock())
	var count = 0
	for _ in 0..<1024 {
		timer.receivedTransport()
		timer.receivedTransport()
		// The epoch-relative deadline the peer scan merges (2026-11-15); the
		// instant-domain `nextDispatchRange` is now only a boundary conversion.
		blackHole(timer.nextDeadline)
		timer.didSendKeepalive()
		if case .some = timer.nextDeadline { count += 1 }
	}
	return count
}

@inline(never)
private func timerPendingPoll() -> Int {
	var timer = Keepalive(clock: SuspendingClock())
	timer.receivedTransport()
	var count = 0
	for _ in 0..<1024 {
		let due = timer.isDue
		blackHole(due)
		if !due { count += 1 }
	}
	return count
}

extension Runner {
	static func registerTunnelTimerBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]), .mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		precondition(timerReceiveDispatch() == 1024)
		precondition(timerPendingPoll() == 1024)
		Benchmark("tunnelTimers.receiveDispatch", configuration: configuration) { _ in
			blackHole(timerReceiveDispatch())
		}
		Benchmark("tunnelTimers.pendingPoll", configuration: configuration) { _ in
			blackHole(timerPendingPoll())
		}
	}
}

// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Matched by Benchmarks/RuntimeReference/main.rs; 256 events per scheduler.
import Benchmark
import Compatibility
import RuntimeSupport
private let runtimeDatum = SuspendingClock.now
private let runtimeRanges: UniqueArray<TimeRange<SuspendingClock.Instant>> = {
	var ranges = UniqueArray<TimeRange<SuspendingClock.Instant>>()
	for index in 0..<256 {
		let start = runtimeDatum.advanced(by: .milliseconds((index * 73) % 256))
		ranges.append(TimeRange(start: start, end: start.advanced(by: .milliseconds(3))))
	}
	return ranges
}()

private let runtimeDeadlineScheduler: Scheduler<Int, SuspendingClock> = {
	let scheduler = Scheduler<Int, SuspendingClock>(clock: SuspendingClock())
	for index in 0..<256 {
		let start = runtimeDatum.advanced(by: .milliseconds((index * 73) % 256))
		scheduler.addUncancelable(
			TimeRange(start: start, end: start.advanced(by: .milliseconds(300))),
			event: index
		)
	}
	return scheduler
}()

@inline(never)
private func runtimeScheduleDispatch(cancelHalf: Bool) -> Int {
	let scheduler = Scheduler<Int, SuspendingClock>(clock: SuspendingClock())
	for index in 0..<256 {
		if cancelHalf {
			let handle = scheduler.add(runtimeRanges[index], event: index)
			if index % 2 == 0 { handle.cancel() } else { handle.forget() }
		} else {
			scheduler.addUncancelable(runtimeRanges[index], event: index)
		}
	}
	var checksum = 0
	while let next = scheduler.nextDispatch {
		let due = scheduler.dispatch(at: next)
		for index in due.indices { checksum += due[index] }
	}
	return checksum
}

@inline(never)
private func runtimeNextDeadline() -> Int {
	var checksum = 0
	for _ in 0..<1024 {
		let end = runtimeDeadlineScheduler.nextDispatch!
		checksum += Int(runtimeDatum.duration(to: end).components.attoseconds / 1_000_000_000_000_000)
	}
	return checksum
}

extension Runner {
	static func registerRuntimeBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		precondition(runtimeScheduleDispatch(cancelHalf: false) == 32_640)
		precondition(runtimeScheduleDispatch(cancelHalf: true) == 16_384)
		precondition(runtimeNextDeadline() == 307_200)
		Benchmark("runtime.scheduleDispatch256", configuration: configuration) { _ in
			blackHole(runtimeScheduleDispatch(cancelHalf: false))
		}
		Benchmark("runtime.cancelDispatch256", configuration: configuration) { _ in
			blackHole(runtimeScheduleDispatch(cancelHalf: true))
		}
		Benchmark("runtime.nextDeadline256", configuration: configuration) { _ in
			blackHole(runtimeNextDeadline())
		}
	}
}

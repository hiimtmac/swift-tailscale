// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

#if canImport(Dispatch)
	import Dispatch
#endif
import NIOCore
import Synchronization

// The loop relies on a single thread (see `inEventLoop`). Threaded WASI is the
// one browser target that breaks that, so it is rejected at build time. Native
// builds compile it for type checking only; nothing native constructs a loop.
#if os(WASI) && _runtime(_multithreaded)
	#error("The browser event loop requires single-thread ordinary WASI")
#endif

/// A single-thread browser loop. Byte-stream boundaries can drain ready jobs;
/// a joined driver also wakes for new work and deadlines without blocking futures.
/// Clock injection makes ordering, cancellation and deadlines reproducible.
final class BrowserEventLoop<C: Clock<Duration>>: EventLoop {
	private struct Job: Sendable {
		let id: UInt64
		let deadline: NIODeadline
		let run: @Sendable () -> Void
		let cancel: @Sendable () -> Void
	}

	private struct State {
		var nextID: UInt64 = 0
		var jobs: [Job] = []
		var closed = false
		var driverRunning = false
		var wake: AsyncStream<Void>.Continuation?
	}

	private let clock: C
	private let origin: C.Instant
	private let baseline: NIODeadline
	private let state = Mutex(State())

	init(clock: C, baseline: NIODeadline = .now()) {
		self.clock = clock
		origin = clock.now
		self.baseline = baseline
	}

	// Correct only where one thread runs everything: single-thread WASI, enforced
	// above. It does not assert that an arbitrary native thread or a WebWorker is
	// this loop's executor, so the loop must not be driven on a native platform.
	var inEventLoop: Bool { true }

	var now: NIODeadline {
		let elapsed = origin.duration(to: clock.now)
		guard elapsed > .zero else { return baseline }
		let parts = elapsed.components
		// Seconds and attoseconds to nanoseconds: 10^9 ns per second, 10^9 as per nanosecond.
		let (seconds, overflow) = UInt64(parts.seconds).multipliedReportingOverflow(by: 1_000_000_000)
		let (nanos, additionOverflow) = seconds.addingReportingOverflow(UInt64(parts.attoseconds / 1_000_000_000))
		let (uptime, baselineOverflow) = baseline.uptimeNanoseconds.addingReportingOverflow(nanos)
		return overflow || additionOverflow || baselineOverflow ? .distantFuture : .uptimeNanoseconds(uptime)
	}

	func execute(_ task: @escaping @Sendable () -> Void) {
		_ = scheduleTask(deadline: now, task)
	}

	func scheduleTask<T>(
		deadline: NIODeadline,
		_ task: @escaping @Sendable () throws -> T
	) -> Scheduled<T> {
		let promise = makePromise(of: T.self)
		let accepted: UInt64? = state.withLock { state in
			guard !state.closed else { return nil }
			let id = state.nextID
			state.nextID += 1
			state.jobs.append(
				Job(
					id: id,
					deadline: deadline,
					run: {
						do {
							try promise.succeed(task())
						} catch {
							promise.fail(error)
						}
					},
					cancel: { promise.fail(EventLoopError.cancelled) }
				)
			)
			return id
		}
		state.withLock { $0.wake }?.finish()
		guard let id = accepted else {
			promise.fail(EventLoopError.cancelled)
			return Scheduled(promise: promise, cancellationTask: {})
		}
		return Scheduled(
			promise: promise,
			cancellationTask: {
				let wake = self.state.withLock { state in
					state.jobs.removeAll { $0.id == id }
					return state.wake
				}
				wake?.finish()
			}
		)
	}

	func scheduleTask<T>(
		in amount: TimeAmount,
		_ task: @escaping @Sendable () throws -> T
	) -> Scheduled<T> {
		scheduleTask(deadline: now + amount, task)
	}

	func scheduleCallback(
		in amount: TimeAmount,
		handler: some NIOScheduledCallbackHandler & Sendable
	) -> NIOScheduledCallback {
		scheduleCallback(at: now + amount, handler: handler)
	}

	/// Returns false when a runaway job producer exhausts the bounded drain.
	/// No callback runs while the state lock is held: pipeline callbacks reenter.
	@discardableResult
	func run(maximumJobs: Int = 10_000) -> Bool {
		for _ in 0..<maximumJobs {
			let instant = now
			let job: Job? = state.withLock { state in
				guard
					let index = state.jobs.indices.min(by: {
						let first = state.jobs[$0]
						let second = state.jobs[$1]
						return first.deadline == second.deadline
							? first.id < second.id : first.deadline < second.deadline
					}), state.jobs[index].deadline <= instant
				else { return nil }
				return state.jobs.remove(at: index)
			}
			guard let job else { return true }
			job.run()
		}
		return false
	}

	func shutdown() {
		let jobs = state.withLock { state in
			state.closed = true
			let jobs = state.jobs
			state.jobs.removeAll()
			return jobs
		}
		state.withLock { $0.wake }?.finish()
		for job in jobs { job.cancel() }
	}

	/// Keep this inside the connection's task group. Cancelling the group joins
	/// both the current clock sleep and change waiter; every round owns a fresh
	/// stream so cancelling one race cannot poison later wakeups.
	func drive() async throws(BrowserLoopDriverError) {
		let accepted = state.withLock { state in
			guard !state.driverRunning else { return false }
			state.driverRunning = true
			return true
		}
		guard accepted else { throw .alreadyRunning }
		defer {
			state.withLock {
				$0.driverRunning = false; $0.wake = nil
			}
		}
		while !Task.isCancelled {
			guard run() else { throw .runaway }
			let (stream, continuation) = AsyncStream<Void>.makeStream()
			let next = state.withLock { state -> (Bool, NIODeadline?) in
				state.wake = continuation
				return (state.closed, state.jobs.map(\.deadline).min())
			}
			if next.0 { return }
			let current = now
			if let deadline = next.1, deadline <= current { continue }
			let clock = self.clock
			let outcome = await withTaskGroup(of: BrowserLoopWake.self) { group in
				group.addTask {
					var iterator = stream.makeAsyncIterator()
					_ = await iterator.next()
					return .changed
				}
				if let deadline = next.1 {
					let delay = Duration.nanoseconds(
						Int64(clamping: deadline.uptimeNanoseconds - current.uptimeNanoseconds)
					)
					let target = clock.now.advanced(by: delay)
					group.addTask {
						do {
							try await clock.sleep(until: target, tolerance: .zero); return .timer
						} catch is CancellationError { return .changed } catch { return .failed(error) }
					}
				}
				defer { group.cancelAll() }
				return await group.next()!
			}
			state.withLock { $0.wake = nil }
			if case .failed(let error) = outcome { throw .clock(error) }
		}
	}

	func next() -> any EventLoop { self }

	#if canImport(Dispatch)
		// NIO requires this only where Dispatch exists, so never on WASI, the one
		// platform that drives the loop. It cancels pending jobs as `shutdown()` does.
		// The function type needs its own parentheses; SwiftFormat misreads them as redundant.
		// swiftformat:disable:next redundantParens
		func shutdownGracefully(queue: DispatchQueue, _ callback: @escaping @Sendable ((any Error)?) -> Void) {
			shutdown()
			queue.async { callback(nil) }
		}
	#endif

	func _preconditionSafeToSyncShutdown(
		file: StaticString,
		line: UInt
	) {
		preconditionFailure("Browser loops must not block during shutdown", file: file, line: line)
	}
}

private enum BrowserLoopWake: Sendable {
	case changed
	case timer
	case failed(any Error)
}

enum BrowserLoopDriverError: Error {
	case alreadyRunning
	case runaway
	case clock(any Error)
}

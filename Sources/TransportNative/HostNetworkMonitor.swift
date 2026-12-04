// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import PlatformLibc
#if canImport(Darwin) || os(Linux) || os(Android)
	import NIOCore
	import NIOPosix
#endif

/// Scoped native monitoring. Run this in a caller-owned structured child task;
/// returning/throwing closes the descriptor. onUpdate receives owned snapshots.
/// Both platforms wait for socket readiness on NIO's selector instead of polling
/// while idle. Neither blocks an executor thread or creates a detached task.
package enum HostNetworkMonitor {
	/// `interval` is the debounce window after a change and, on Linux, the poll
	/// interval while dump replies are outstanding.
	package static func run<C: Clock<Duration>>(
		clock: C,
		interval: Duration = .milliseconds(50),
		onUpdate: @Sendable (NetworkState) async -> Void
	) async throws(NetworkMonitorError) {
		#if canImport(Darwin)
			try await runRouteSocket(
				NativeNetworkSocket(),
				clock: clock,
				debounce: interval,
				snapshot: { () throws(NetworkMonitorError) in try NativeNetworkSource.darwinSnapshot() },
				onUpdate: onUpdate
			)
		#elseif os(Linux) || os(Android)
			// The change signal subscribes first, so every change the source can
			// see after its dump also reaches the signal.
			let signal = try NativeNetworkSocket()
			try await runNetlink(
				source: NativeNetworkSource(),
				signal: signal,
				reopenSignal: { () throws(NetworkMonitorError) in try NativeNetworkSocket() },
				clock: clock,
				interval: interval,
				onUpdate: onUpdate
			)
		#else
			try await run(
				source: NativeNetworkSource(),
				clock: clock,
				interval: interval,
				onUpdate: onUpdate
			)
		#endif
	}

	static func run<S: NetworkSnapshotSource & ~Copyable, C: Clock<Duration>>(
		source: consuming S,
		clock: C,
		interval: Duration = .milliseconds(50),
		onUpdate: @Sendable (NetworkState) async -> Void
	) async throws(NetworkMonitorError) {
		precondition(interval > .zero)
		var source = source
		var previous: NetworkState?
		while !Task.isCancelled {
			if let snapshot = try source.poll(), snapshot != previous {
				previous = snapshot
				await onUpdate(snapshot)
			}
			do { try await clock.sleep(for: interval) } catch {
				throw Task.isCancelled ? .cancelled : .clockFailure
			}
		}
		throw .cancelled
	}

	#if canImport(Darwin) || os(Linux) || os(Android)
		/// Transfers `socket` to a NIO pipe channel, NIO's selector becoming its
		/// single owner. A bootstrap that fails before creating the channel hands
		/// the descriptor back, but the error does not say whether it did; a leaked
		/// descriptor on that path is safer than closing one that may already be
		/// closed and reused.
		static func readinessChannel(
			_ socket: consuming NativeNetworkSocket
		) async throws(NetworkMonitorError) -> NIOAsyncChannel<ByteBuffer, Never> {
			let descriptor = socket.releaseDescriptor()
			do {
				return try await NIOPipeBootstrap(group: MultiThreadedEventLoopGroup.singleton)
					.channelOption(.recvAllocator, value: FixedSizeRecvByteBufferAllocator(capacity: 262_144))
					.takingOwnershipOfDescriptor(input: descriptor) { channel in
						channel.eventLoop.makeCompletedFuture {
							try NIOAsyncChannel<ByteBuffer, Never>(wrappingChannelSynchronously: channel)
						}
					}
			} catch {
				throw .systemCall(operation: .open, code: (error as? IOError)?.errnoCode ?? EIO)
			}
		}

		static func sleep<C: Clock<Duration>>(_ clock: C, for duration: Duration) async throws(NetworkMonitorError) {
			do { try await clock.sleep(for: duration) } catch {
				throw Task.isCancelled ? .cancelled : .clockFailure
			}
		}
	#endif

	#if os(Linux) || os(Android)
		/// Waits for netlink readiness instead of polling, as tailscale-rs waits on
		/// its rtnetlink connection. `source` keeps its own socket and `recvmsg`
		/// reads, which carry the sender check and multicast groups a pipe channel
		/// loses. `signal`, subscribed to the same groups, belongs to NIO; its bytes
		/// are discarded, so a forged datagram there can only cause one more read of
		/// `source`. Each signal opens a `debounce` window of `interval`, as on
		/// Darwin, before `source` is drained. While `source` awaits dump replies
		/// (startup or an M1 resync) or a backlog, it is polled every `interval`.
		///
		/// NIO closes a pipe channel on any read error, including `ENOBUFS` from an
		/// overflowing signal queue. A lost signal triggers one more read of
		/// `source` and is replaced through `reopenSignal`.
		static func runNetlink<S: NetworkSnapshotSource & ~Copyable, C: Clock<Duration>>(
			source: consuming S,
			signal: consuming NativeNetworkSocket,
			reopenSignal: () throws(NetworkMonitorError) -> NativeNetworkSocket,
			clock: C,
			interval: Duration,
			onUpdate: @Sendable (NetworkState) async -> Void
		) async throws(NetworkMonitorError) {
			precondition(interval > .zero)
			var source = source
			var previous: NetworkState?
			var next: NativeNetworkSocket? = consume signal
			while true {
				let channel = try await readinessChannel(next.take()!)
				do {
					try await channel.executeThenClose { inbound in
						let (changes, ring) = AsyncStream.makeStream(
							of: Void.self,
							bufferingPolicy: .bufferingNewest(1)
						)
						try await withThrowingTaskGroup(of: Void.self) { group in
							group.addTask {
								defer { ring.finish() }
								// Payloads are not trusted or parsed; a read error ends the signal.
								do { for try await _ in inbound { ring.yield() } } catch {}
							}
							var signals = changes.makeAsyncIterator()
							while true {
								if let snapshot = try source.poll(), snapshot != previous {
									previous = snapshot
									await onUpdate(snapshot)
								}
								if !source.needsPolling {
									guard await signals.next() != nil else { break }
								}
								try await sleep(clock, for: interval)
							}
							if Task.isCancelled { throw NetworkMonitorError.cancelled }
							group.cancelAll()
						}
					}
				} catch let error as NetworkMonitorError {
					throw error
				} catch {
					throw Task.isCancelled
						? .cancelled : .systemCall(operation: .receive, code: (error as? IOError)?.errnoCode ?? EIO)
				}
				// The signal ended and changes may have been missed while it was lost;
				// the next channel's first pass reads `source` before waiting.
				next = try reopenSignal()
			}
		}
	#endif

	#if canImport(Darwin)
		/// Waits for route-socket readiness instead of polling, as tailscale-rs waits
		/// with Tokio's `AsyncFd`. The first message opens a `debounce` window (Rust's
		/// 50 ms `fold_debounce`); messages inside it coalesce into at most one more
		/// snapshot. Payloads are only validated: as in Rust and Go, a change triggers
		/// authoritative sysctl dumps through `snapshot`.
		static func runRouteSocket<C: Clock<Duration>>(
			_ socket: consuming NativeNetworkSocket,
			clock: C,
			debounce: Duration,
			snapshot: @Sendable () throws(NetworkMonitorError) -> NetworkState,
			onUpdate: @Sendable (NetworkState) async -> Void
		) async throws(NetworkMonitorError) {
			precondition(debounce > .zero)
			let channel = try await readinessChannel(socket)
			do {
				try await channel.executeThenClose { inbound in
					let (changes, signal) = AsyncStream.makeStream(of: Void.self, bufferingPolicy: .bufferingNewest(1))
					try await withThrowingTaskGroup(of: Void.self) { group in
						group.addTask {
							defer { signal.finish() }
							for try await message in inbound {
								let bytes = Array(message.readableBytesView)
								var offset = 0
								while offset < bytes.count {
									offset += try BSDMessage.chunkLength(bytes.span.extracting(offset...))
								}
								signal.yield()
							}
							// The kernel never ends a route socket; losing it ends monitoring.
							throw NetworkMonitorError.systemCall(operation: .receive, code: ENOTCONN)
						}
						var previous = try snapshot()
						await onUpdate(previous)
						for await _ in changes {
							do { try await clock.sleep(for: debounce) } catch {
								throw Task.isCancelled ? NetworkMonitorError.cancelled : .clockFailure
							}
							let current = try snapshot()
							if current != previous {
								previous = current
								await onUpdate(current)
							}
						}
						if Task.isCancelled { throw NetworkMonitorError.cancelled }
						// The reader finished the stream; surface why.
						try await group.next()
					}
				}
			} catch let error as NetworkMonitorError {
				throw error
			} catch {
				throw Task.isCancelled
					? .cancelled : .systemCall(operation: .receive, code: (error as? IOError)?.errnoCode ?? EIO)
			}
		}
	#endif
}

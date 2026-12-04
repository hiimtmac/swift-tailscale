// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import AsyncAlgorithms
package import Compatibility
package import NIOCore
import NIOPosix
import RuntimeSupport
package import Tunnel

package enum UDPDriver {
	package typealias Datagram = AddressedEnvelope<ByteBuffer>
	/// Inbound elements are ordered per-read batches; see `DatagramReadBatcher`.
	package typealias Socket = NIOAsyncChannel<[Datagram], Datagram>

	/// Datagrams read per readiness event (NIO's default is 4).
	package static let readsPerCycle: UInt = 16

	/// Go magicsock (`socketBufferSize = 7 << 20`) enlarges both UDP buffers.
	/// The kernel's ~208 KiB default drops bursts from several concurrent TCP
	/// windows, stalling receives.
	static let socketBufferSize: SocketOptionValue = 7 << 20

	/// Requests Go's buffer size on a newly bound socket. Like Go, a refusal keeps
	/// the OS default: Darwin rejects sizes above `kern.ipc.maxsockbuf`.
	static func requestSocketBuffers(_ channel: any Channel) {
		guard let options = channel.syncOptions else { return }
		for name in [NIOBSDSocket.Option.so_rcvbuf, .so_sndbuf] {
			do {
				try options.setOption(.socketOption(name), value: socketBufferSize)
			} catch {
				// Tolerated: the default buffer still works, only with less burst headroom.
			}
		}
	}

	/// Kernel UDP segmentation (GSO) splits one buffer into equal datagrams.
	/// Linux allows 64 segments, but one dropped 64-segment buffer can remove a
	/// whole TCP window, leaving no duplicate ACKs and forcing a timeout: 4/40
	/// eight-stream sends stalled ~1 s at 64 versus 0/20 at 16, with equal
	/// throughput.
	// NIO's deprecated udpMaxSegments always returns nil; keep the measured cap directly.
	static let maximumSegments = 16

	/// Builds the datagrams for one destination's ordered packet batch. Runs of
	/// equal-size packets (a shorter one may end a run) share one GSO buffer, as
	/// wireguard-go coalesces sends; the kernel restores the original datagrams.
	/// `switches` applies control's offload mitigations (U6).
	package static func datagrams(
		for packets: borrowing UniqueArray<Packet>,
		to address: SocketAddress,
		offload policy: UDPSegmentationOffload = .shared,
		switches: UDPOffloadSwitches = UDPOffloadSwitches()
	) -> [Datagram] {
		var datagrams: [Datagram] = []
		let offload = policy.enabled && !switches.disablesSegmentation
		let sentinel = offload && switches.appendsSentinelTail
		// Go's `coalesceMessages` reserves one segment and one payload byte for
		// the sentinel, and never coalesces a 1-byte packet that could be confused with it.
		let segments = maximumSegments - (sentinel ? 1 : 0)
		// 65507: largest UDP payload over IPv4 (65535 - 20-byte IP - 8-byte UDP header).
		let payload = 65507 - (sentinel ? 1 : 0)
		let smallestTail = sentinel ? 2 : 1
		datagrams.reserveCapacity(offload ? 1 : packets.count)
		var start = 0
		while start < packets.count {
			let size = packets[start].count
			var end = start + 1
			var shorterTail = false
			if offload, size >= smallestTail {
				let limit = min(segments, payload / size)
				while end < packets.count, end - start < limit, packets[end].count == size { end += 1 }
				if end < packets.count, end - start < limit, packets[end].count < size,
					packets[end].count >= smallestTail
				{
					end += 1
					shorterTail = true
				}
			}
			let appendsSentinel = sentinel && end - start > 1 && !shorterTail
			var buffer = ByteBuffer()
			buffer.reserveCapacity(packets[end - 1].count + (end - start - 1) * size + (appendsSentinel ? 1 : 0))
			#if APPLE_26_SUBSTITUTES
				// The Apple 26 wrapper's subscript cannot extend an element borrow.
				for index in start..<end { buffer.writeBytes(packets.span[index].bytes.bytes) }
			#else
				for index in start..<end { buffer.writeBytes(packets[index].bytes.bytes) }
			#endif
			// Go's `neverGSOEqualTailSentinelPayload`: message type 7 is not a
			// WireGuard message, and one byte is below every message size.
			if appendsSentinel { buffer.writeInteger(UInt8(0x07)) }
			let metadata =
				end - start > 1
				? AddressedEnvelope<ByteBuffer>.Metadata(
					ecnState: .transportNotCapable,
					packetInfo: nil,
					segmentSize: size
				)
				: nil
			datagrams.append(Datagram(remoteAddress: address, data: buffer, metadata: metadata))
			start = end
		}
		return datagrams
	}

	/// Kernel receive aggregation (GRO) delivers several same-flow datagrams as one
	/// buffer with their segment size; `DatagramReadBatcher` splits it again.
	/// wireguard-go enables the same option. Refusal keeps per-datagram reads.
	/// Control can keep it off (U6, `disable-udp-gro`).
	static func requestReceiveOffload(
		_ channel: any Channel,
		enabled: Bool = true
	) {
		guard System.supportsUDPReceiveOffload, let options = channel.syncOptions else { return }
		do {
			try options.setOption(.datagramReceiveOffload, value: enabled)
			try options.setOption(.datagramReceiveSegmentSize, value: true)
		} catch {
			// Tolerated: without aggregation every datagram is read individually.
		}
	}

	/// Installs read batching and wraps a newly bound channel on its event loop.
	package static func wrap(
		_ channel: any Channel,
		receiveAggregation: Bool = true
	) throws -> Socket {
		requestSocketBuffers(channel)
		requestReceiveOffload(channel, enabled: receiveAggregation)
		try channel.pipeline.syncOperations.addHandler(DatagramReadBatcher())
		return try Socket(wrappingChannelSynchronously: channel)
	}

	package static func bind(
		host: String,
		port: Int
	) async throws(UDPDriverError) -> Socket {
		do {
			return try await DatagramBootstrap(group: MultiThreadedEventLoopGroup.singleton)
				.channelOption(
					ChannelOptions.recvAllocator,
					value: FixedSizeRecvByteBufferAllocator(capacity: 65535)
				)
				// Larger read cycles form larger receive batches; see DatagramReadBatcher.
				.channelOption(ChannelOptions.maxMessagesPerRead, value: UDPDriver.readsPerCycle)
				.bind(host: host, port: port) { channel in
					// NIO requires synchronous pipeline installation on its event loop.
					// All subsequent application I/O uses its scoped async interface.
					channel.eventLoop.makeCompletedFuture {
						try wrap(channel)
					}
				}
		} catch {
			throw .io(String(describing: error))
		}
	}

	private enum Event: Sendable {
		case datagram(Datagram)
		case command(UDPCommand)
		case failed(UDPDriverError)
		case stopped
	}

	/// Owns the socket until return. All reader and timer tasks are joined on exit.
	/// Commands and deliveries use rendezvous backpressure; the caller must consume
	/// deliveries concurrently with command submission, including while sends suspend. Closing the command stream terminates the driver.
	package static func run<C: Clock<Duration>>(
		endpoint initial: consuming Endpoint<C>,
		socket: Socket,
		addresses initialAddresses: [PeerID: SocketAddress],
		commands: AsyncChannel<UDPCommand>,
		delivered: AsyncChannel<LocalPacket>,
		clock: C,
		unixTime: @Sendable @escaping () -> Duration
	) async throws(UDPDriverError) {
		var endpoint = consume initial
		var addresses = initialAddresses
		let events = AsyncChannel<Event>()
		defer {
			events.finish()
			commands.finish()
			delivered.finish()
		}
		do {
			try await socket.executeThenClose { inbound, outbound in
				try await withThrowingTaskGroup(of: Void.self) { group in
					group.addTask {
						do {
							for try await batch in inbound {
								for datagram in batch { await events.send(.datagram(datagram)) }
							}
							await events.send(.stopped)
						} catch {
							await events.send(.failed(.io(String(describing: error))))
						}
					}
					group.addTask {
						for await command in commands { await events.send(.command(command)) }
						await events.send(.stopped)
					}
					defer { group.cancelAll() }
					while !Task.isCancelled {
						// Re-read after every state transition. A cancelled channel waiter
						// removes only itself; it does not terminate this event channel.
						let event = await nextEvent(
							events,
							deadline: endpoint.nextDispatchRange?.end,
							clock: clock
						)
						if Task.isCancelled { break }
						try await emit(
							endpoint.dispatchEvents(unixTime: unixTime()),
							addresses: addresses,
							outbound: outbound,
							delivered: delivered
						)
						guard let event else { continue }
						switch event {
						case .stopped, .command(.stop): return
						case .failed(let error): throw error
						case .command(.setAddress(let peer, let address)): addresses[peer] = address
						case .command(.send(let peer, let bytes)):
							var packets = UniqueArray<Packet>()
							packets.append(Packet(bytes.readableBytesUInt8Span))
							try await emit(
								endpoint.send(to: peer, packets: packets, unixTime: unixTime()),
								addresses: addresses,
								outbound: outbound,
								delivered: delivered
							)
						case .datagram(let datagram):
							var packets = UniqueArray<Packet>()
							packets.append(Packet(datagram.data.readableBytesUInt8Span))
							// Underlay routing is caller-owned, as in ts_tunnel. Never learn an
							// address from an unauthenticated header or an unrecognized peer.
							try await emit(
								endpoint.receive(packets, unixTime: unixTime()),
								addresses: addresses,
								outbound: outbound,
								delivered: delivered
							)
						}
					}
					throw UDPDriverError.cancelled
				}
			}
		} catch let error as UDPDriverError {
			throw error
		} catch {
			throw .io(String(describing: error))
		}
	}

	private static func nextEvent<C: Clock<Duration>>(
		_ events: AsyncChannel<Event>,
		deadline: C.Instant?,
		clock: C
	) async -> Event? {
		guard let deadline else {
			var iterator = events.makeAsyncIterator()
			return await iterator.next()
		}
		return await withTaskGroup(of: Event?.self) { group in
			group.addTask {
				var iterator = events.makeAsyncIterator()
				return await iterator.next()
			}
			group.addTask {
				do { try await clock.sleep(until: deadline, tolerance: .zero) } catch {
					if !Task.isCancelled { return .failed(.io(String(describing: error))) }
				}
				return nil
			}
			var event = await group.next() ?? nil
			group.cancelAll()
			// Both can win concurrently. Preserve an event already removed from the
			// channel even when the timer's completion was observed first.
			for await remaining in group { if let remaining { event = remaining } }
			return event
		}
	}

	private static func buffer(_ packet: borrowing Packet) -> ByteBuffer {
		var result = ByteBuffer()
		result.writeBytes(packet.bytes.bytes)
		return result
	}

	private static func emit(
		_ output: consuming EndpointOutput,
		addresses: [PeerID: SocketAddress],
		outbound: NIOAsyncChannelOutboundWriter<Datagram>,
		delivered: AsyncChannel<LocalPacket>
	) async throws(UDPDriverError) {
		do {
			for index in 0..<output.toPeers.count {
				guard let address = addresses[output.toPeers[index].peer] else { continue }
				let bytes = buffer(output.toPeers[index].packet)
				try await outbound.write(Datagram(remoteAddress: address, data: bytes))
			}
			for index in 0..<output.toLocal.count {
				let bytes = buffer(output.toLocal[index].packet)
				await delivered.send(LocalPacket(peer: output.toLocal[index].peer, bytes: bytes))
			}
		} catch {
			throw .io(String(describing: error))
		}
	}
}

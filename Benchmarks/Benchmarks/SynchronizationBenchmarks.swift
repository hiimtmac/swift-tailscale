// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import AsyncAlgorithms
import Benchmark
import Compatibility
import Control
import Dataplane
import DataplaneNative
import Keys
import Netstack
import NIOCore
import Tunnel

/// Real queue and relay activity entry points; network I/O is measured separately.
enum SynchronizationBenchmarks {
	static func register() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .cpuTotal, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 10_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]), .mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		StackIngressBenchmarks.register(configuration: configuration)
		UDPWaiterBenchmarks.register(configuration: configuration)
		Benchmark("sync.udpBatch16x16", configuration: configuration) { _ in
			let count = try await UDPBatchWorkload.run()
			precondition(count == 256 * 128)
			blackHole(count)
		}
		for producers in [1, 4] {
			Benchmark("sync.pipe\(producers)x16x64", configuration: configuration) { _ in
				let result = await pipe(producers: producers)
				precondition(result == producers * 16 * 64 * 64)
				blackHole(result)
			}
		}
		// The relay send path: MultiDERP.send queues without waiting; one
		// connection writer drains the region's queue (D14).
		Benchmark("sync.derpSend1x1024", configuration: configuration) { _ in
			let delivered = await relaySend(batches: 1024)
			precondition(delivered > 0 && delivered <= 1024)
			blackHole(delivered)
		}
		for (regions, producers) in [(1, 1), (1, 4), (4, 4)] {
			Benchmark("sync.derp\(regions)regions\(producers)x1024", configuration: configuration) { _ in
				let result = await activity(regions: regions, producers: producers)
				precondition(result == producers * 1024)
				blackHole(result)
			}
		}
	}

	private static func pipe(producers: Int) async -> Int {
		let (sender, receiver) = PacketPipe.unbounded()
		return await withTaskGroup(of: Int.self) { group in
			for _ in 0..<producers {
				group.addTask {
					let payload = InlineArray<64, UInt8>(repeating: 0x5a)
					for _ in 0..<16 {
						var batch = UniqueArray<Packet>()
						for _ in 0..<64 { batch.append(Packet(payload.span)) }
						try! await sender.send(batch)
					}
					return 0
				}
			}
			group.addTask {
				var count = 0
				var bytes = 0
				while count < producers * 16 * 64 {
					let batch = try! await receiver.receive()!
					for index in batch.indices {
						bytes += checkedByteCount(batch[index])
					}
					count += batch.count
				}
				precondition(count == producers * 16 * 64)
				return bytes
			}
			var result = 0
			for await count in group { result += count }
			await sender.close()
			return result
		}
	}

	private static func checkedByteCount(_ packet: borrowing Packet) -> Int {
		let bytes = packet.bytes
		precondition(bytes.count == 64)
		for index in bytes.indices { precondition(bytes[index] == 0x5a) }
		return bytes.count
	}

	/// Sends `batches` single-packet batches; the last one, never dropped because
	/// a full queue drops its oldest, tells the writer to stop. Returns the
	/// batches the writer received.
	private static func relaySend(batches: Int) async -> Int {
		let manager = MultiDERP(clock: ContinuousClock())
		var map = DerpMap()
		var region = DerpRegion()
		region.id = 1
		map.regions[1] = region
		await manager.update(map: map)
		await manager.selectHome(1)
		let transport = await manager.transports[1]!
		let peer = NodePublicKey(bytes: .init(repeating: 1))
		let (done, finished) = AsyncStream<Int>.makeStream()
		return await withTaskGroup(of: Void.self) { group in
			group.addTask {
				do throws(MultiDERPError) {
					try await manager.run { work throws(MultiDERPError) in
						await work.ready()
						var count = 0
						for await batch in work.outbound {
							count += 1
							if batch[0].payload.readableBytes == 2 {
								finished.yield(count)
								break
							}
						}
					}
				} catch {
					precondition(error == .cancelled)
				}
			}
			let packet = DERPDatagram(peer: peer, payload: ByteBuffer(bytes: [7]))
			for _ in 0..<(batches - 1) { try! await manager.send(contentsOf: [packet], via: transport) }
			try! await manager.send(DERPDatagram(peer: peer, payload: ByteBuffer(bytes: [7, 7])), via: transport)
			var iterator = done.makeAsyncIterator()
			let delivered = await iterator.next()!
			group.cancelAll()
			return delivered
		}
	}

	private static func activity(
		regions count: Int,
		producers: Int
	) async -> Int {
		let manager = MultiDERP(clock: ContinuousClock())
		var map = DerpMap()
		for id in 1...count {
			var region = DerpRegion()
			region.id = id
			map.regions[id] = region
		}
		await manager.update(map: map)
		let (connections, ready) = AsyncStream<DERPRegionWork>.makeStream()
		defer { ready.finish() }
		return await withTaskGroup(of: Int.self) { group in
			group.addTask {
				do throws(MultiDERPError) {
					try await manager.run { work throws(MultiDERPError) in
						await work.ready()
						ready.yield(work)
						for await _ in work.outbound { await work.activity() }
					}
				} catch {
					// Joining the caller-owned runner is part of every workload.
					precondition(error == .cancelled)
				}
				return 0
			}
			var iterator = connections.makeAsyncIterator()
			var work: [DERPRegionWork] = []
			for id in 1...count {
				await manager.selectHome(id)
				await work.append(iterator.next()!)
			}
			for producer in 0..<producers {
				let connection = work[producer % count]
				group.addTask {
					for _ in 0..<1024 { await connection.activity() }
					return 1024
				}
			}
			var result = 0
			for _ in 0..<producers { result += await group.next()! }
			group.cancelAll()
			return result
		}
	}
}

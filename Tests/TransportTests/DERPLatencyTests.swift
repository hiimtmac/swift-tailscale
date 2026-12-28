// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// ts_netcheck::derp_latency at b44db0da2dc2.
import Control
import NIOCore
import NIOPosix
import Testing
@testable import TransportNative

@testable import Transport

@Suite("DERP region measurement", .timeLimit(.minutes(1)))
struct DERPLatencyTests {
	@Test("map")
	func map() async throws {
		let remote = try SocketAddress(ipAddress: "127.0.0.1", port: 443)
		let result = await DERPLatency.measure(
			map: DerpMap.latencyMap([3, 1, 2]),
			clock: NetworkManualClock(),
			probe: { server, _ in
				ServerLatency(latency: .milliseconds(server.regionId == 3 ? 30 : 10), remote: remote)
			}
		)
		#expect(result.map(\.id) == [1, 2, 3])
		#expect(result.map(\.latencyMapKey) == ["1-v4", "2-v4", "3-v4"])
		#expect(result.allSatisfy { $0.connectedRemote == remote })
	}

	@Test("Unavailable servers fall through in order; excluded regions never probe")
	func fallback() async throws {
		let remote = try SocketAddress(ipAddress: "::1", port: 443)
		var map = DerpMap.latencyMap([1, 2, 3])
		map.regions[2]!.noMeasureNoHome = true
		map.regions[3]!.nodes = []
		var first = map.regions[1]!.nodes[0]
		first.hostname = "failed.example"
		map.regions[1]!.nodes.insert(first, at: 0)
		let calls = ProbeCalls()
		let result = await DERPLatency.measure(map: map, clock: NetworkManualClock()) { server, _ in
			await calls.append(server.hostname)
			return server.hostname == "failed.example"
				? nil : ServerLatency(latency: .milliseconds(2), remote: remote)
		}
		#expect(await calls.names == ["failed.example", "region1.example"])
		#expect(result.map(\.id) == [1])
		// Rust deliberately reports -v4 even when the successful connection used IPv6.
		#expect(result.first?.latencyMapKey == "1-v4")
	}

	@Test("Minimum window and success threshold cancel and join slow regions")
	func threshold() async throws {
		let clock = NetworkManualClock()
		let remote = try SocketAddress(ipAddress: "127.0.0.1", port: 443)
		await withTaskGroup(of: [RegionLatency].self) { group in
			group.addTask {
				await DERPLatency.measure(
					map: DerpMap.latencyMap([1, 2]),
					clock: clock,
					configuration: .init(completeThreshold: 1, minimumDuration: .milliseconds(250))
				) { server, _ in
					if server.regionId == 2 {
						do { try await clock.sleep(for: .seconds(60)) } catch {
							return nil
						}
					}
					return ServerLatency(latency: .milliseconds(10), remote: remote)
				}
			}
			// Minimum window, overall deadline, region 2's deadline and its probe.
			#expect(await clock.waitForSleepers(4))
			await clock.advance(by: .milliseconds(250))
			let result = await group.next()
			#expect(result?.map(\.id) == [1])
		}
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("The minimum duration is not a maximum timeout")
	func belowThreshold() async throws {
		let clock = NetworkManualClock()
		let remote = try SocketAddress(ipAddress: "127.0.0.1", port: 443)
		await withTaskGroup(of: [RegionLatency].self) { group in
			group.addTask {
				await DERPLatency.measure(map: DerpMap.latencyMap([1]), clock: clock) { _, _ in
					do { try await clock.sleep(for: .seconds(1)) } catch {
						return nil
					}
					return ServerLatency(latency: .milliseconds(10), remote: remote)
				}
			}
			// Minimum window, overall deadline, region deadline and the probe.
			#expect(await clock.waitForSleepers(4))
			await clock.advance(by: .milliseconds(250))
			await clock.advance(by: .milliseconds(750))
			#expect(await group.next()?.count == 1)
		}
	}

	@Test("Cancellation joins all probes; an empty map completes immediately")
	func cancellation() async {
		let clock = NetworkManualClock()
		#expect(await DERPLatency.measure(map: DerpMap(), clock: clock, probe: { _, _ in nil }).isEmpty)
		await withTaskGroup(of: [RegionLatency].self) { group in
			group.addTask {
				await DERPLatency.measure(map: DerpMap.latencyMap([1]), clock: clock) { _, _ in
					try? await clock.sleep(for: .seconds(60))
					return nil
				}
			}
			#expect(await clock.waitForSleepers(4))
			group.cancelAll()
			#expect(await group.next()?.isEmpty == true)
		}
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("NC2: deadlines default to Go's httpsProbeTimeout and ReportTimeout")
	func goDeadlines() {
		let configuration = DERPLatencyConfiguration()
		#expect(configuration.probeTimeout == .seconds(5))
		#expect(configuration.timeout == .seconds(5))
	}

	@Test("NC2: stalled regions count as no answer at the per-region deadline")
	func regionDeadline() async {
		let clock = NetworkManualClock()
		await withTaskGroup(of: [RegionLatency].self) { group in
			group.addTask {
				await DERPLatency.measure(
					map: DerpMap.latencyMap([1, 2]),
					clock: clock,
					configuration: .init(probeTimeout: .seconds(1), timeout: .seconds(60))
				) { _, _ in
					try? await clock.sleep(for: .seconds(3600))
					return nil
				}
			}
			// Minimum window, overall deadline, and a deadline and a probe per region.
			#expect(await clock.waitForSleepers(6))
			// The overall deadline is never reached: both regions end at one second.
			await clock.advance(by: .seconds(1))
			#expect(await group.next()?.isEmpty == true)
		}
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("NC2: the overall deadline ends a measurement whose regions never answer")
	func overallDeadline() async {
		let clock = NetworkManualClock()
		await withTaskGroup(of: [RegionLatency].self) { group in
			group.addTask {
				await DERPLatency.measure(
					map: DerpMap.latencyMap([1, 2, 3]),
					clock: clock,
					configuration: .init(probeTimeout: .seconds(60), timeout: .seconds(2))
				) { _, _ in
					try? await clock.sleep(for: .seconds(3600))
					return nil
				}
			}
			#expect(await clock.waitForSleepers(8))
			await clock.advance(by: .seconds(2))
			#expect(await group.next()?.isEmpty == true)
		}
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("NC2: a DERP server that accepts TCP and never answers does not hold selection")
	func stalledServer() async throws {
		let listener = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.bind(host: "127.0.0.1", port: 0) { channel in
				channel.eventLoop.makeCompletedFuture {
					try NIOAsyncChannel<ByteBuffer, ByteBuffer>(wrappingChannelSynchronously: channel)
				}
			}
		let address = try #require(listener.channel.localAddress)
		var map = DerpMap.latencyMap([1, 2])
		map.regions[1]!.nodes[0].hostname = "localhost"
		map.regions[1]!.nodes[0].ipv4 = try .fixed(IPAddressText("127.0.0.1"))
		map.regions[1]!.nodes[0].ipv6 = .disabled
		map.regions[1]!.nodes[0].derpPort = UInt16(address.port!)
		let stalledMap = map
		let remote = try SocketAddress(ipAddress: "127.0.0.1", port: 443)
		let clock = NetworkManualClock()
		let (answers, answered) = AsyncStream<Void>.makeStream()
		try await listener.executeThenClose { inbound in
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					// Fewer regions than completeThreshold (3): before NC2 this waited forever.
					let result = await DERPLatency.measure(
						map: stalledMap,
						clock: clock,
						configuration: .init(probeTimeout: .milliseconds(500), timeout: .seconds(30))
					) { server, configuration in
						if server.regionId == 1 {
							return await HTTPSProbe.measure(server: server, configuration: configuration, clock: clock)
						}
						// Minimum window, overall deadline, and both region deadlines.
						await clock.waitForSleepers(4)
						answered.finish()
						return ServerLatency(latency: .milliseconds(10), remote: remote)
					}
					#expect(result.map(\.id) == [2])
				}
				var accepted = inbound.makeAsyncIterator()
				let peer = try #require(try await accepted.next())
				try await peer.executeThenClose { input, _ async throws in
					var bytes = input.makeAsyncIterator()
					// The TLS ClientHello arrives and is never answered.
					#expect(try await bytes.next() != nil)
					// Region 2's answer is recorded once its own deadline is cancelled.
					for await _ in answers {}
					while await clock.pendingSleepCount > 3 { await Task.yield() }
					await clock.advance(by: .milliseconds(500))
					// The region deadline cancels the probe, which closes its socket.
					while try await bytes.next() != nil {}
				}
				try await group.waitForAll()
			}
		}
	}
}

private actor ProbeCalls {
	var names: [String] = []

	func append(_ name: String) {
		names.append(name)
	}
}

extension DerpMap {
	static func latencyMap(_ ids: [Int]) -> DerpMap {
		var map = DerpMap()
		for id in ids {
			var server = DerpServer()
			server.regionId = id
			server.hostname = "region\(id).example"
			var region = DerpRegion()
			region.id = id
			region.nodes = [server]
			map.regions[id] = region
		}
		return map
	}
}

// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
@testable import DataplaneNative
import Testing

@testable import Dataplane

@Suite("DERP activity contention", .timeLimit(.minutes(1)))
struct MultiDERPActivityTests {
	@Test("Concurrent activity keeps the old home alive until its updated idle deadline")
	func concurrentActivity() async {
		let clock = PeerManualClock()
		let relay = MultiDERP(clock: clock)
		let fake = FakeDERP()
		let (connections, opened) = AsyncStream<DERPRegionWork>.makeStream()
		defer { opened.finish() }
		await relay.update(map: DerpMap.relayMap([1, 2]))
		await relay.selectHome(1)
		await withTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				do throws(MultiDERPError) {
					try await relay.run { work throws(MultiDERPError) in
						opened.yield(work)
						try await fake.connect(work)
					}
				} catch {
					#expect(error == .cancelled)
				}
			}
			var iterator = connections.makeAsyncIterator()
			guard let work = await iterator.next() else {
				Issue.record("Missing active region")
				return
			}
			var events = fake.events.makeAsyncIterator()
			#expect(await events.next() == "open:1")
			await clock.advance(by: .seconds(9))
			await withTaskGroup(of: Void.self) { producers in
				for _ in 0..<4 {
					producers.addTask {
						for _ in 0..<2000 { await work.activity() }
					}
				}
			}
			await relay.selectHome(2)
			#expect(await events.next() == "open:2")
			await clock.advance(by: .seconds(9))
			#expect(await relay.phase(1) == .connected)
			await clock.advance(by: .seconds(1))
			#expect(await events.next() == "close:1")
		}
		#expect(await fake.active.isEmpty)
		#expect(await clock.pendingSleepCount == 0)
	}
}

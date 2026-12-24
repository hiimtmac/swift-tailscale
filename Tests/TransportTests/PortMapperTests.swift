// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Schedule and fallback behavior of Go v1.106.3 net/portmapper/portmapper.go.
import BART
import Control
import NIOCore
import NIOPosix
import Synchronization
import Testing
@testable import TransportNative

@Suite("net/portmapper client", .timeLimit(.minutes(1)))
struct PortMapperTests {
	private typealias Mapper = PortMapper<ScriptedGateway, NetworkManualClock>

	/// Runs a mapper on the scripted network, then cancels it and joins its cleanup.
	private func withMapper(
		_ gateway: ScriptedGateway,
		_ body: (Mapper, NetworkManualClock, AsyncStream<PortMappingReport>) async throws -> Void
	) async throws {
		let clock = NetworkManualClock()
		gateway.state.withLock { $0.clock = clock }
		let mapper = PortMapper(internalPort: 41641, transport: gateway, clock: clock)
		await mapper.networkChanged(ScriptedGateway.route)
		let (reports, continuation) = AsyncStream<PortMappingReport>.makeStream()
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: PortMapperError.cancelled) {
					try await mapper.run { report, _ in continuation.yield(report) }
				}
			}
			try await body(mapper, clock, reports)
			group.cancelAll()
		}
	}

	/// Lets the next scheduled check run and waits until the mapper sleeps again.
	private func advance(
		_ clock: NetworkManualClock,
		by duration: Duration
	) async {
		await clock.waitForSleepers(1)
		await clock.advance(by: duration)
		await clock.waitForSleepers(1)
	}

	@Test("NAT-PMP is preferred, renewed at half its lifetime with the same port, and released")
	func natPMP() async throws {
		let gateway = ScriptedGateway { ($0.pmp, $0.pcp) = (.answers, .answers) }
		try await withMapper(gateway) { mapper, clock, reports in
			let external = try SocketAddressText("203.0.113.7:4242")
			#expect(
				await reports.next() == PortMappingReport(external: external, pmp: true, pcp: true, upnp: false)
			)
			let request = NATPMP.mapRequest(internalPort: 41641, externalPort: 0, lifetime: 7200)
			#expect(gateway.state.withLock { $0.count(request) } == 1)
			#expect(gateway.state.withLock { $0.count([2, 1]) } == 0)
			// The gateway is checked every ten minutes and the lease renewed after one hour.
			let renewal = NATPMP.mapRequest(internalPort: 41641, externalPort: 4242, lifetime: 7200)
			for _ in 0..<5 { await advance(clock, by: .seconds(600)) }
			#expect(gateway.state.withLock { $0.count(renewal) } == 0)
			#expect(gateway.state.withLock { $0.count([0, 0]) } == 6)
			await advance(clock, by: .seconds(600))
			#expect(gateway.state.withLock { $0.count(renewal) } == 1)
			await #expect(throws: PortMapperError.alreadyStarted) { try await mapper.run { _, _ in } }
		}
		#expect(
			gateway.state.withLock { $0.released } == [
				NATPMP.mapRequest(internalPort: 41641, externalPort: 0, lifetime: 0)
			]
		)
	}

	@Test("TestPCPIntegration: PCP maps when NAT-PMP is absent; renewal and release repeat its nonce")
	func pcp() async throws {
		let gateway = ScriptedGateway { $0.pcp = .answers }
		try await withMapper(gateway) { _, clock, reports in
			let report = await reports.next()
			#expect(report?.external?.text == "198.51.100.9:4242")
			#expect(report?.pmp == false && report?.pcp == true && report?.upnp == false)
			for _ in 0..<6 { await advance(clock, by: .seconds(600)) }
		}
		let state = gateway.state.withLock { $0 }
		let requests = state.datagrams.filter { $0.starts(with: [2, 1]) } + state.released
		#expect(requests.count == 3)
		#expect(Set(requests.map { Array($0[24..<36]) }).count == 1)
		#expect(requests[1][42..<44] == [0x10, 0x92])
		#expect(requests[2][4..<8] == [0, 0, 0, 0])
		#expect(requests[2][42..<44] == [0, 0])
	}

	@Test("UPnP is used when neither other service answers, and its mapping is deleted")
	func upnp() async throws {
		let gateway = ScriptedGateway {
			$0.description = FixtureResource.text("PortMapping/testRootDesc")
			$0.control = Self.upnpControl
		}
		try await withMapper(gateway) { _, clock, reports in
			let report = await reports.next()
			#expect(report?.external?.ip.text == "123.123.123.123")
			#expect(report?.upnp == true && report?.pmp == false && report?.pcp == false)
			await clock.waitForSleepers(1)
		}
		#expect(
			gateway.state.withLock { $0.actions } == [
				"GetExternalIPAddress", "AddPortMapping", "GetSpecificPortMappingEntry", "DeletePortMapping",
			]
		)
	}

	/// A gateway whose table says every port forwards to `owner`.
	private static func upnpControl(owner: String) -> @Sendable (String, String, XMLElement) -> (Int, String) {
		{ path, action, body in
			action == "GetSpecificPortMappingEntry"
				? (200, ScriptedGateway.entry(client: owner, port: 41641)) : upnpControl(path, action, body)
		}
	}

	private static let upnpControl: @Sendable (String, String, XMLElement) -> (Int, String) = { _, action, _ in
		(
			200,
			FixtureResource.text(
				"PortMapping/"
					+ (action == "GetExternalIPAddress"
						? "testGetExternalIPAddressResponse" : "testAddPortMappingResponse")
			)
		)
	}

	@Test("Control can turn UPnP off")
	func upnpDisabled() async throws {
		let gateway = ScriptedGateway {
			$0.description = FixtureResource.text("PortMapping/testRootDesc")
			$0.control = Self.upnpControl
		}
		let clock = NetworkManualClock()
		let mapper = PortMapper(internalPort: 1, transport: gateway, clock: clock)
		await mapper.allowUPnP(false)
		await mapper.networkChanged(ScriptedGateway.route)
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				try? await mapper.run { report, _ in #expect(report.external == nil && report.upnp == false) }
			}
			await clock.waitForSleepers(1)
			group.cancelAll()
		}
		#expect(gateway.state.withLock { $0.count([UInt8(ascii: "M")]) } == 0)
		#expect(gateway.state.withLock { $0.actions }.isEmpty)
	}

	@Test("A refusal is final for the attempt, as in Go", arguments: [true, false])
	func refusal(pmp: Bool) async throws {
		let gateway = ScriptedGateway {
			$0.pmp = pmp ? .refuses : .silent
			$0.pcp = pmp ? .silent : .refuses
			$0.description = FixtureResource.text("PortMapping/testRootDesc")
			$0.control = Self.upnpControl
		}
		try await withMapper(gateway) { _, clock, reports in
			#expect(await reports.next() == PortMappingReport(pmp: pmp, pcp: !pmp, upnp: true))
			await clock.waitForSleepers(1)
		}
		#expect(gateway.state.withLock { $0.actions }.isEmpty)
		#expect(gateway.state.withLock { $0.released }.isEmpty)
	}

	@Test("A gateway that refuses PCP is reported without it, also from the cached answer")
	func refusedProbe() async throws {
		let gateway = ScriptedGateway {
			$0.pcp = .refuses
			$0.pcpProbeResult = PCP.ResultCode.notAuthorized
		}
		let (seen, sink) = AsyncStream<PortMappingReport>.makeStream()
		try await withMapper(gateway) { _, clock, reports in
			await advance(clock, by: .seconds(20))
			// The second round asked for a mapping again but did not probe again.
			#expect(gateway.state.withLock { $0.count([2, 1]) } == 2)
			#expect(gateway.state.withLock { $0.count([2, 0]) } == 1)
			// A changed result would have been reported before this one.
			gateway.state.withLock { $0.pmp = .answers }
			await advance(clock, by: .seconds(40))
			for _ in 0..<2 { if let report = await reports.next() { sink.yield(report) } }
			sink.finish()
		}
		let all = await seen.reduce(into: []) { $0.append($1) }
		#expect(all.map(\.pcp) == [false, false])
		#expect(all.map(\.pmp) == [false, true])
	}

	@Test("A protocol switch still releases the lease from the earlier protocol", arguments: [true, false])
	func protocolSwitch(answered: Bool) async throws {
		let gateway = ScriptedGateway { $0.pcp = .answers }
		try await withMapper(gateway) { _, clock, reports in
			#expect(await reports.next()?.external?.text == "198.51.100.9:4242")
			gateway.state.withLock {
				$0.pcp = .silent
				$0.pmp = .answers
				$0.dropsMapReplies = !answered
			}
			for _ in 0..<6 { await advance(clock, by: .seconds(600)) }
			#expect(gateway.state.withLock { $0.count([0, 1]) } == 1)
		}
		let released = gateway.state.withLock { $0.released }
		#expect(released.count == 2)
		for prefix in [[0, 1], [2, 1]] as [[UInt8]] {
			#expect(released.contains { $0.starts(with: prefix) })
		}
	}

	@Test("Without any service, checks back off from 20 seconds to 10 minutes")
	func backoff() async throws {
		let gateway = ScriptedGateway()
		try await withMapper(gateway) { _, clock, reports in
			#expect(await reports.next() == PortMappingReport(pmp: false, pcp: false, upnp: false))
			var probes = 1
			for delay in [20, 40, 80, 160, 320, 600, 600] {
				await advance(clock, by: .seconds(delay - 1))
				#expect(gateway.state.withLock { $0.count([0, 0]) } == probes)
				await advance(clock, by: .seconds(1))
				probes += 1
				#expect(gateway.state.withLock { $0.count([0, 0]) } == probes)
			}
		}
	}

	@Test("A gateway whose uptime falls behind restarted, so the mapping is made again")
	func epoch() async throws {
		let gateway = ScriptedGateway { $0.pmp = .answers }
		try await withMapper(gateway) { _, clock, reports in
			#expect(await reports.next()?.external?.port == 4242)
			await clock.waitForSleepers(1)
			gateway.state.withLock {
				$0.restart()
				$0.externalPort = 4343
			}
			// Its uptime is now above the last one seen, but below what it should be.
			await clock.advance(by: .seconds(600))
			#expect(await reports.next()?.external?.port == 4343)
		}
	}

	@Test("A changed public address is adopted at the next check", arguments: [true, false])
	func publicAddressChange(pmp: Bool) async throws {
		let gateway = ScriptedGateway { if pmp { $0.pmp = .answers } else { $0.pcp = .answers } }
		try await withMapper(gateway) { _, clock, reports in
			let first = await reports.next()?.external
			#expect(first?.port == 4242)
			await clock.waitForSleepers(1)
			gateway.state.withLock {
				$0.pmpAddress = [203, 0, 113, 8]
				$0.pcpAddress = [203, 0, 113, 8]
				// PCP announces the change by resetting its counter (RFC 6887 section 8.5).
				if !pmp { $0.restart() }
			}
			await clock.advance(by: .seconds(600))
			#expect(await reports.next()?.external?.text == "203.0.113.8:4242")
		}
	}

	@Test("Behind a second NAT nothing is advertised and nothing is left mapped", arguments: [true, false])
	func secondNAT(pmp: Bool) async throws {
		let gateway = ScriptedGateway {
			if pmp { $0.pmp = .answers } else { $0.pcp = .answers }
			$0.pmpAddress = [100, 64, 0, 9]
			$0.pcpAddress = [192, 168, 0, 9]
		}
		try await withMapper(gateway) { _, clock, reports in
			#expect(await reports.next() == PortMappingReport(pmp: pmp, pcp: !pmp, upnp: false))
			await clock.waitForSleepers(1)
			#expect(gateway.state.withLock { $0.count([0, 1]) } == 0)
			// PCP reveals the address only by mapping, so that mapping is deleted.
			#expect(gateway.state.withLock { $0.released.count } == (pmp ? 0 : 1))
		}
		#expect(gateway.state.withLock { $0.released.count } == (pmp ? 0 : 1))
	}

	@Test(
		"A mapping whose public address becomes unusable is withdrawn at once and deleted",
		arguments: ["pmp 0.0.0.0", "pmp private", "pcp private"]
	)
	func lostPublicAddress(change: String) async throws {
		let pmp = change.hasPrefix("pmp")
		let gateway = ScriptedGateway { if pmp { $0.pmp = .answers } else { $0.pcp = .answers } }
		try await withMapper(gateway) { _, clock, reports in
			#expect(await reports.next()?.external != nil)
			gateway.state.withLock {
				$0.pmpAddress = change == "pmp 0.0.0.0" ? [0, 0, 0, 0] : [192, 168, 0, 9]
				$0.pcpAddress = [192, 168, 0, 9]
			}
			// NAT-PMP shows the address at the ten-minute check, PCP only at renewal
			// after an hour. The lease itself lasts two hours, and no epoch resets.
			for _ in 0..<(pmp ? 1 : 6) { await advance(clock, by: .seconds(600)) }
			#expect(await reports.next() == PortMappingReport(pmp: pmp, pcp: !pmp, upnp: false))
			#expect(gateway.state.withLock { $0.released.count } == 1)
		}
		// Nothing is left for the final cleanup.
		#expect(gateway.state.withLock { $0.released.count } == 1)
	}

	@Test(
		"Stopping while a request is unanswered still deletes what it may have mapped",
		arguments: ["pmp", "pcp", "upnp", "upnp, another device's"]
	)
	func stopDuringRequest(service: String) async throws {
		let gateway = ScriptedGateway {
			$0.stalls = true
			switch service {
			case "pmp": $0.pmp = .answers
			case "pcp": $0.pcp = .answers
			default:
				$0.description = FixtureResource.text("PortMapping/testRootDesc")
				$0.control = Self.upnpControl(owner: service == "upnp" ? "192.168.1.2" : "192.168.1.3")
			}
		}
		try await withMapper(gateway) { _, _, _ in
			while gateway.state.withLock({
				$0.count([0, 1]) + $0.count([2, 1]) == 0 && !$0.actions.contains("AddPortMapping")
			}) { await Task.yield() }
		}
		let state = gateway.state.withLock { $0 }
		if service.hasPrefix("upnp") {
			#expect(state.actions.contains("GetSpecificPortMappingEntry"))
			#expect(state.actions.contains("DeletePortMapping") == (service == "upnp"))
		} else {
			#expect(state.released.count == 1)
			#expect(state.released.first?.starts(with: service == "pmp" ? [0, 1] : [2, 1]) == true)
		}
	}

	@Test("A UPnP port that another device took is left alone and replaced")
	func upnpTaken() async throws {
		let gateway = ScriptedGateway {
			$0.description = FixtureResource.text("PortMapping/testRootDesc")
			$0.control = Self.upnpControl
		}
		try await withMapper(gateway) { _, clock, reports in
			let first = await reports.next()?.external
			await clock.waitForSleepers(1)
			gateway.state.withLock { $0.control = Self.upnpControl(owner: "192.168.1.3") }
			await clock.advance(by: .seconds(600))
			let second = await reports.next()?.external
			#expect(second != nil && second?.port != first?.port)
		}
		let actions = gateway.state.withLock { $0.actions }
		#expect(actions.count { $0 == "AddPortMapping" } == 2)
		#expect(!actions.contains("DeletePortMapping"))
	}

	@Test(
		"A description cannot direct requests away from the gateway",
		arguments: ["<URLBase>http://10.9.9.9:81/</URLBase>", ""]
	)
	func foreignControlURL(base: String) async throws {
		let control = base.isEmpty ? "http://10.9.9.9:81/ctl" : "/ctl"
		let gateway = ScriptedGateway {
			$0.description = """
				<root>\(base)<device><serviceList><service><serviceType>\(UPnPService.Kind.ip1.rawValue)</serviceType>
				<controlURL>\(control)</controlURL></service></serviceList></device></root>
				"""
			$0.control = Self.upnpControl
		}
		try await withMapper(gateway) { _, clock, reports in
			#expect(await reports.next()?.external != nil)
			await clock.waitForSleepers(1)
		}
		#expect(gateway.state.withLock { $0.authorities } == ["192.168.1.1:5000", "192.168.1.1:81"])
	}

	@Test("A UPnP mapping the gateway forgot is made again on the same port")
	func upnpForgotten() async throws {
		let gateway = ScriptedGateway {
			$0.description = FixtureResource.text("PortMapping/testRootDesc")
			$0.control = { path, action, body in
				action == "GetSpecificPortMappingEntry"
					? (500, ScriptedGateway.noEntry) : Self.upnpControl(path, action, body)
			}
		}
		try await withMapper(gateway) { _, clock, reports in
			#expect(await reports.next()?.external != nil)
			await advance(clock, by: .seconds(600))
		}
		#expect(
			gateway.state.withLock { $0.actions } == [
				"GetExternalIPAddress", "AddPortMapping", "GetSpecificPortMappingEntry", "GetExternalIPAddress",
				"AddPortMapping",
				// Already gone, so there is nothing to delete.
				"GetSpecificPortMappingEntry",
			]
		)
	}

	@Test("A UPnP gateway's changed address is adopted without mapping again")
	func upnpAddressChange() async throws {
		let gateway = ScriptedGateway {
			$0.description = FixtureResource.text("PortMapping/testRootDesc")
			$0.control = Self.upnpControl
		}
		try await withMapper(gateway) { _, clock, reports in
			let first = await reports.next()?.external
			await clock.waitForSleepers(1)
			gateway.state.withLock {
				$0.control = { path, action, body in
					let (status, text) = Self.upnpControl(path, action, body)
					return (status, text.replacing("123.123.123.123", with: "123.123.123.124"))
				}
			}
			await clock.advance(by: .seconds(600))
			let second = await reports.next()?.external
			#expect(second?.ip.text == "123.123.123.124")
			#expect(second?.port == first?.port)
		}
		#expect(gateway.state.withLock { $0.actions.count { $0 == "AddPortMapping" } } == 1)
	}

	@Test(
		"At renewal, a private UPnP address withdraws the mapping and a silent gateway keeps it",
		arguments: [true, false]
	)
	func upnpRenewal(answers: Bool) async throws {
		let gateway = ScriptedGateway {
			$0.description = FixtureResource.text("PortMapping/testRootDesc")
			$0.control = Self.upnpControl(owner: "192.168.1.2")
		}
		try await withMapper(gateway) { _, clock, reports in
			#expect(await reports.next()?.external != nil)
			for _ in 0..<5 { await advance(clock, by: .seconds(600)) }
			gateway.state.withLock {
				if answers {
					$0.control = { path, action, body in
						let (status, text) = Self.upnpControl(owner: "192.168.1.2")(path, action, body)
						return (status, text.replacing("123.123.123.123", with: "192.168.0.9"))
					}
				} else {
					$0.isUnreachable = true
				}
			}
			await advance(clock, by: .seconds(600))
			if answers {
				#expect(await reports.next()?.external == nil)
				#expect(gateway.state.withLock { $0.actions.last } == "DeletePortMapping")
				#expect(gateway.state.withLock { $0.actions.count { $0 == "AddPortMapping" } } == 1)
				// A public address brings a new mapping at the next check.
				gateway.state.withLock { $0.control = Self.upnpControl }
				await advance(clock, by: .seconds(20))
				#expect(await reports.nextMapped()?.ip.text == "123.123.123.123")
			} else {
				// The lease lasts another hour; only its end withdraws the address.
				await advance(clock, by: .seconds(3599))
				gateway.state.withLock { $0.isUnreachable = false }
				#expect(!gateway.state.withLock { $0.actions }.contains("DeletePortMapping"))
			}
		}
	}

	@Test("A mapping that cannot be renewed is withdrawn when its lease ends")
	func expiry() async throws {
		let gateway = ScriptedGateway { $0.pmp = .answers }
		try await withMapper(gateway) { _, clock, reports in
			#expect(await reports.next()?.external != nil)
			await clock.waitForSleepers(1)
			gateway.state.withLock { $0.pmp = .silent }
			// The service is reported gone first; the mapping stays until its lease ends.
			await clock.advance(by: .seconds(3600))
			let gone = await reports.next()
			#expect(gone?.pmp == false && gone?.external != nil)
			await clock.waitForSleepers(1)
			await clock.advance(by: .seconds(3600))
			#expect(await reports.next()?.external == nil)
			#expect(gateway.state.withLock { $0.released.count } == 1)
		}
	}

	@Test("A changed gateway releases the old mapping and maps again; a lost one only withdraws")
	func networkChange() async throws {
		let gateway = ScriptedGateway { $0.pmp = .answers }
		try await withMapper(gateway) { mapper, clock, reports in
			#expect(await reports.next()?.external?.port == 4242)
			await clock.waitForSleepers(1)
			gateway.state.withLock { $0.externalPort = 4343 }
			await mapper.networkChanged(
				GatewayRoute(gateway: ScriptedGateway.route.gateway, local: IPAddressText(.v4([192, 168, 1, 3])))
			)
			// The old address is withdrawn at once, before the new gateway has answered.
			#expect(await reports.next() == PortMappingReport(pmp: true, pcp: false, upnp: false))
			#expect(await reports.next()?.external?.port == 4343)
			#expect(gateway.state.withLock { $0.released.count } == 1)
			await mapper.networkChanged(nil)
			#expect(await reports.next()?.external == nil)
			#expect(await reports.next() == PortMappingReport())
			#expect(gateway.state.withLock { $0.released.count } == 1)
		}
	}

	@Test(
		"Another network with the same addresses replaces the mapping without waiting for the next check",
		arguments: [true, false]
	)
	func identicalAddresses(leavesFirst: Bool) async throws {
		func route(_ index: UInt64) -> GatewayRoute {
			GatewayRoute(
				gateway: ScriptedGateway.route.gateway,
				local: ScriptedGateway.route.local,
				interface: InterfaceID(source: .replay, index: index)
			)
		}
		let gateway = ScriptedGateway { $0.pmp = .answers }
		try await withMapper(gateway) { mapper, clock, reports in
			#expect(await reports.next()?.external?.port == 4242)
			await mapper.networkChanged(route(1))
			try #require(await reports.nextMapped() != nil)
			await clock.waitForSleepers(1)
			gateway.state.withLock {
				$0.externalPort = 4343
				$0.datagrams = []
			}
			// The clock stands still from here on.
			if leavesFirst { await mapper.networkChanged(nil) }
			await mapper.networkChanged(route(leavesFirst ? 1 : 2))
			#expect(await reports.next()?.external == nil)
			#expect(await reports.nextMapped()?.port == 4343)
			#expect(gateway.state.withLock { $0.count([0, 0]) } == 1)
		}
	}

	@Test(
		"A network left during a check gets no mapping request; the next one is asked at once",
		arguments: ["probe", "GetSpecificPortMappingEntry"]
	)
	func changeDuringCheck(request: String) async throws {
		let next = GatewayRoute(
			gateway: ScriptedGateway.route.gateway,
			local: ScriptedGateway.route.local,
			interface: InterfaceID(source: .replay, index: 2)
		)
		let probes = request == "probe"
		let gateway = ScriptedGateway {
			if probes { $0.pmp = .answers } else { $0.description = FixtureResource.text("PortMapping/testRootDesc") }
			$0.control = { path, action, body in
				// The gateway lost the mapping, which calls for a new one.
				action == "GetSpecificPortMappingEntry"
					? (500, ScriptedGateway.noEntry) : Self.upnpControl(path, action, body)
			}
		}
		try await withMapper(gateway) { mapper, clock, reports in
			#expect(await reports.next()?.external != nil)
			await clock.waitForSleepers(1)
			let changed = Mutex(false)
			// The hook holds the mapper, which holds the gateway.
			defer { gateway.state.withLock { $0.beforeAnswer = nil } }
			gateway.state.withLock {
				($0.datagrams, $0.actions) = ([], [])
				// NAT-PMP shows a lost mapping by the gateway's restarted uptime.
				$0.restart()
				$0.beforeAnswer = { name in
					guard name == request, changed.withLock({ !exchange(&$0, with: true) }) else { return }
					await mapper.networkChanged(next)
				}
			}
			await clock.advance(by: .seconds(600))
			#expect(await reports.next()?.external == nil)
			try #require(await reports.nextMapped() != nil)
			let state = gateway.state.withLock { $0 }
			#expect(state.count([0, 1]) == (probes ? 1 : 0))
			#expect(state.actions.count { $0 == "AddPortMapping" } == (probes ? 0 : 1))
		}
	}

	@Test("The home gateway is the default route's private gateway with a local address beside it")
	func homeGateway() {
		let id = InterfaceID(source: .replay, index: 0)
		func state(
			gateway: IPAddress,
			_ addresses: [InterfaceAddress]
		) -> NetworkState {
			var state = NetworkState()
			state.apply(.interfaceUpsert(NetworkInterface(id: id, name: "test", up: true)))
			for address in addresses { state.apply(.addressUpsert(id, address)) }
			let everything = InterfaceAddress(.v4([0, 0, 0, 0]), prefixLength: 0)
			state.apply(.routeUpsert(id, NetworkRoute(destination: everything, gateways: [gateway])))
			return state
		}
		let local = InterfaceAddress(.v4([192, 168, 1, 2]), prefixLength: 24)
		let other = InterfaceAddress(.v4([10, 0, 0, 2]), prefixLength: 24)
		#expect(
			state(gateway: .v4([192, 168, 1, 1]), [other, local]).homeGateway
				== GatewayRoute(
					gateway: ScriptedGateway.route.gateway,
					local: ScriptedGateway.route.local,
					interface: id
				)
		)
		#expect(state(gateway: .v4([192, 168, 1, 1]), [other]).homeGateway == nil)
		#expect(state(gateway: .v4([203, 0, 113, 1]), [local]).homeGateway == nil)
		#expect(NetworkState().homeGateway == nil)
	}
}

extension AsyncStream<PortMappingReport> {
	/// The next mapped address, or nil once the stream ends, as at the time limit.
	fileprivate func nextMapped() async -> SocketAddressText? {
		while let report = await next() {
			if let external = report.external { return external }
		}
		return nil
	}

	/// The next buffered or future report, for this suite's one consumer.
	fileprivate func next() async -> Element? {
		var iterator = makeAsyncIterator()
		return await iterator.next()
	}
}

@Suite("Port mapping sockets", .timeLimit(.minutes(1)))
struct NativePortMappingTransportTests {
	@Test("An exchange collects replies until complete, and otherwise until its deadline", arguments: [true, false])
	func exchange(completes: Bool) async throws {
		let server = try await DatagramBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.channelInitializer { $0.pipeline.addHandler(DatagramEcho()) }
			.bind(host: "127.0.0.1", port: 0).get()
		let address = try #require(server.localAddress)
		let transport = NativePortMappingTransport(clock: ContinuousClock())
		let requests = ["one", "two"].map { AddressedEnvelope(remoteAddress: address, data: ByteBuffer(string: $0)) }
		let replies = await transport.exchange(
			requests,
			for: completes ? .seconds(30) : .milliseconds(100),
			settling: .milliseconds(5)
		) { completes && $0.count == 2 }
		#expect(Set(replies.map { String(buffer: $0.data) }) == ["one", "two"])
		#expect(replies.allSatisfy { $0.remoteAddress == address })
		try await server.close()
	}

	@Test(
		"HTTP requests carry the action and their responses are bounded",
		arguments: [100, XMLElement.maximumBytes + 1]
	)
	func http(length: Int) async throws {
		let body = String(repeating: "x", count: length)
		let (received, sink) = AsyncStream<String>.makeStream()
		let server = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.childChannelInitializer { channel in
				channel.pipeline.addHandler(
					HTTPReply(text: "HTTP/1.1 500 Error\r\nContent-Length: \(length)\r\n\r\n" + body, received: sink)
				)
			}
			.bind(host: "127.0.0.1", port: 0).get()
		let url = try #require(UPnPURL("http://127.0.0.1:\(server.localAddress!.port!)/ctl"))
		let request = UPnPAction.externalAddress.request(to: UPnPService(kind: .ip1, controlURL: url))
		let transport = NativePortMappingTransport(clock: ContinuousClock())
		let response = await transport.response(to: request, timeout: .seconds(30))
		#expect(response?.status == (length == 100 ? 500 : nil))
		#expect(response?.body.count == (length == 100 ? 100 : nil))
		var requests = received.makeAsyncIterator()
		let text = try #require(await requests.next())
		#expect(text.hasPrefix("POST /ctl HTTP/1.1\r\nHost: 127.0.0.1:"))
		#expect(
			text.contains(
				"SOAPAction: \"urn:schemas-upnp-org:service:WANIPConnection:1#GetExternalIPAddress\"\r\n"
			)
		)
		// Delivery ignores cancellation, so a node can release its mapping while stopping.
		await withTaskGroup(of: Void.self) { group in
			group.cancelAll()
			group.addTask {
				let response = await transport.deliver(request)
				#expect(response?.status == (length == 100 ? 500 : nil))
				#expect(response?.body.count == (length == 100 ? 100 : nil))
			}
		}
		#expect(await requests.next()?.hasPrefix("POST /ctl") == true)
		try await server.close()
	}

	@Test("A silent or refusing server gives no response")
	func httpFailure() async throws {
		let server = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.bind(host: "127.0.0.1", port: 0).get()
		let url = try #require(UPnPURL("http://127.0.0.1:\(server.localAddress!.port!)/"))
		let transport = NativePortMappingTransport(clock: ContinuousClock())
		let request = PortMappingHTTPRequest(url: url, action: nil)
		#expect(await transport.response(to: request, timeout: .milliseconds(50)) == nil)
		try await server.close()
		#expect(await transport.response(to: request, timeout: .seconds(30)) == nil)
		#expect(await transport.deliver(request) == nil)
	}
}

private final class DatagramEcho: ChannelInboundHandler, Sendable {
	typealias InboundIn = AddressedEnvelope<ByteBuffer>

	func channelRead(
		context: ChannelHandlerContext,
		data: NIOAny
	) {
		context.writeAndFlush(data, promise: nil)
	}
}

/// Answers once a whole small request has arrived.
private final class HTTPReply: ChannelInboundHandler, Sendable {
	typealias InboundIn = ByteBuffer
	typealias OutboundOut = ByteBuffer
	private let text: String
	private let received: AsyncStream<String>.Continuation
	private let request = Mutex("")

	init(
		text: String,
		received: AsyncStream<String>.Continuation
	) {
		self.text = text
		self.received = received
	}

	func channelRead(
		context: ChannelHandlerContext,
		data: NIOAny
	) {
		let bytes = unwrapInboundIn(data)
		let whole = request.withLock {
			$0 += String(buffer: bytes)
			return $0
		}
		guard whole.hasSuffix("</s:Envelope>") else { return }
		received.yield(whole)
		context.writeAndFlush(wrapOutboundOut(ByteBuffer(string: text)), promise: nil)
	}
}

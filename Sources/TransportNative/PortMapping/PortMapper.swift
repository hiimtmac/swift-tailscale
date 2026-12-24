// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART
package import Control
import ControlNative
import NIOCore

/// The home gateway and this host's address on its network, both IPv4.
package struct GatewayRoute: Equatable, Sendable {
	package let gateway: IPAddressText
	package let local: IPAddressText
	/// Two networks can use the same addresses, so the interface tells them apart.
	package let interface: InterfaceID?

	package init(
		gateway: IPAddressText,
		local: IPAddressText,
		interface: InterfaceID? = nil
	) {
		self.gateway = gateway
		self.local = local
		self.interface = interface
	}
}

/// What port mapping has found; the fields control and peers see.
package struct PortMappingReport: Equatable, Sendable {
	/// The address peers can reach this node's UDP port at.
	package var external: SocketAddressText?
	/// Whether each service answered; nil before the first check.
	package var pmp: Bool?
	package var pcp: Bool?
	package var upnp: Bool?

	package init(
		external: SocketAddressText? = nil,
		pmp: Bool? = nil,
		pcp: Bool? = nil,
		upnp: Bool? = nil
	) {
		self.external = external
		self.pmp = pmp
		self.pcp = pcp
		self.upnp = upnp
	}
}

package enum PortMapperError: Error, Equatable, Sendable {
	case alreadyStarted
	case cancelled
	case clockFailed
}

/// Keeps one UDP port mapping on the home gateway with NAT-PMP, PCP or UPnP,
/// after Go v1.106.3 `net/portmapper`. One caller-owned runner probes, maps,
/// renews and releases; network changes wake it. See <doc:PortMapping>.
package actor PortMapper<Transport: PortMappingTransport, C: Clock<Duration>> {
	private enum Lease {
		case pmp
		case pcp
		case upnp(UPnPService, all: [UPnPService])
	}

	private enum BinaryProtocol {
		case pmp
		case pcp
	}

	private struct Mapping {
		let lease: Lease
		var external: SocketAddressText
		var renewAfter: C.Instant
		let goodUntil: C.Instant
		/// The gateway no longer forwards the port, so only a new grant keeps it.
		var isLost = false
	}

	/// A gateway's uptime counter and when it was read.
	private struct Epoch {
		let value: UInt32
		let at: C.Instant
	}

	/// What the gateway last answered. Each answer is trusted for ten minutes.
	private struct Seen {
		var pmp: C.Instant?
		/// A gateway that refuses PCP still speaks it, so the mapping request decides.
		var pcp: (at: C.Instant, isUsable: Bool)?
		var upnp: (at: C.Instant, responses: [UPnPDiscoveryResponse])?
		/// The gateway's own address, as NAT-PMP reports it separately from a mapping.
		var publicAddress: IPAddress?
		var pmpEpoch: Epoch?
		var pcpEpoch: Epoch?
	}

	private let internalPort: UInt16
	private let transport: Transport
	private let clock: C
	private let gatewayPort: Int
	private let searchPort: Int
	private var route: GatewayRoute?
	private var allowsUPnP = true
	private var revision: UInt64 = 0
	private var wake: AsyncStream<Void>.Continuation?
	private var started = false
	// Owned by the runner.
	private var mapped: GatewayRoute?
	private var mappedRevision: UInt64 = 0
	private var mapping: Mapping?
	private var seen = Seen()
	private var retry = PortMapper.firstRetry
	/// Identifies this node's PCP mapping on the current network; every request repeats it.
	private var nonce = PortMapper.newNonce()
	/// Protocols by which the gateway may hold a mapping: the lease in use, one
	/// from before a protocol switch, or one whose answer never arrived.
	private var owed: Set<BinaryProtocol> = []

	/// Go's wait for services one hop away.
	private static var replyTimeout: Duration { .milliseconds(250) }
	private static var trust: Duration { .seconds(600) }
	/// Without a mapping, checks back off from the STUN interval to the trust interval.
	private static var firstRetry: Duration { .seconds(20) }

	private static func newNonce() -> PCP.Nonce { PCP.Nonce { _ in .random(in: .min ... .max) } }

	/// `gatewayPort` and `searchPort` are fixed by the protocols; tests replace them.
	package init(
		internalPort: UInt16,
		transport: Transport,
		clock: C,
		gatewayPort: Int = NATPMP.port,
		searchPort: Int = UPnPDiscoveryResponse.port
	) {
		self.internalPort = internalPort
		self.transport = transport
		self.clock = clock
		self.gatewayPort = gatewayPort
		self.searchPort = searchPort
	}

	/// Follows the host's default route. Nil means no home gateway. Returns the
	/// route's revision, which `run(onReport:)` gives with every report made on it.
	@discardableResult
	package func networkChanged(_ route: GatewayRoute?) -> UInt64 {
		guard self.route != route else { return revision }
		self.route = route
		revision += 1
		wake?.finish()
		return revision
	}

	/// Applies control's `debug-disable-upnp` to later attempts. As in Go, an
	/// existing mapping stays until it expires.
	package func allowUPnP(_ allowed: Bool) {
		allowsUPnP = allowed
	}

	/// Reports each change with the revision of the route it was found on.
	package func run(
		onReport: @Sendable (PortMappingReport, UInt64) async -> Void
	) async throws(PortMapperError) {
		guard !started else { throw .alreadyStarted }
		started = true
		var published = PortMappingReport()
		while !Task.isCancelled {
			let (route, revision) = (self.route, self.revision)
			// Compared by revision: the host may have left and rejoined a network with
			// the same addresses, or another one, before this runner woke.
			if mappedRevision != revision {
				// Nothing reaches this node there any more, and the next answer can take seconds.
				if published.external != nil {
					published.external = nil
					await onReport(published, revision)
				}
				// A gateway that is gone cannot be asked to release anything.
				if self.route != nil { await release() }
				mapping = nil
				owed = []
				guard isCurrent(revision) else { continue }
				nonce = Self.newNonce()
				seen = Seen()
				retry = Self.firstRetry
				mapped = route
				mappedRevision = revision
			}
			var report = PortMappingReport()
			var next: C.Instant?
			if let route = mapped {
				// Every answer can take seconds, and a network left meanwhile gets no
				// further request but the release of what it granted.
				report = await probe(route)
				guard isCurrent(revision) else { continue }
				await verifyUPnP(route)
				guard isCurrent(revision) else { continue }
				if mapping.map({ $0.isLost || clock.now >= $0.renewAfter }) ?? true { await renew(route) }
				// Deleting also covers a permanent UPnP mapping, which outlives its schedule.
				if let mapping, mapping.isLost || clock.now >= mapping.goodUntil { await release() }
				report.external = mapping?.external
				next = nextCheck()
			}
			// A changed network makes this round's result obsolete.
			guard isCurrent(revision) else { continue }
			if report != published {
				published = report
				await onReport(report, revision)
			}
			guard isCurrent(revision) else { continue }
			if let failure = await wait(until: next), !Task.isCancelled {
				await release()
				throw failure
			}
		}
		await release()
		throw .cancelled
	}

	/// Whether the runner may go on with a round begun at `revision`.
	private func isCurrent(_ revision: UInt64) -> Bool {
		!Task.isCancelled && revision == self.revision
	}

	private func nextCheck() -> C.Instant {
		let now = clock.now
		if let mapping, now < mapping.renewAfter {
			retry = Self.firstRetry
			// Ask again within the trust interval, to notice a gateway that lost the mapping.
			return min(mapping.renewAfter, now.advanced(by: Self.trust))
		}
		let next = now.advanced(by: retry)
		retry = min(retry * 2, Self.trust)
		// A mapping that cannot be renewed is withdrawn when it expires.
		return mapping.map { min(next, $0.goodUntil) } ?? next
	}

	private func wait(until deadline: C.Instant?) async -> PortMapperError? {
		let (changes, signal) = AsyncStream<Void>.makeStream()
		wake = signal
		let clock = self.clock
		return await withTaskGroup(of: PortMapperError?.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				for await _ in changes {}
				return nil
			}
			if let deadline {
				group.addTask {
					do {
						try await clock.sleep(until: deadline, tolerance: nil)
						return nil
					} catch {
						return Task.isCancelled ? .cancelled : .clockFailed
					}
				}
			}
			return await group.next() ?? nil
		}
	}

	private func isRecent(_ instant: C.Instant?) -> Bool {
		instant.map { $0.duration(to: clock.now) < Self.trust } ?? false
	}

	// MARK: Probing

	/// Asks which services the gateway offers, skipping those seen recently.
	private func probe(_ route: GatewayRoute) async -> PortMappingReport {
		let recent = (pmp: isRecent(seen.pmp), pcp: isRecent(seen.pcp?.at), upnp: isRecent(seen.upnp?.at))
		var report = PortMappingReport(
			pmp: recent.pmp,
			pcp: recent.pcp && seen.pcp?.isUsable == true,
			upnp: recent.upnp && allowsUPnP
		)
		guard let gateway = try? route.gateway.socketAddress(port: gatewayPort) else { return report }
		var requests: [Transport.Datagram] = []
		if !recent.pmp {
			requests.append(.init(remoteAddress: gateway, data: ByteBuffer(bytes: NATPMP.addressRequest)))
		}
		if !recent.pcp {
			let bytes = PCP.announceRequest(client: route.local.address)
			requests.append(.init(remoteAddress: gateway, data: ByteBuffer(bytes: bytes)))
		}
		if !recent.upnp, allowsUPnP { requests += searches(route) }
		guard !requests.isEmpty else { return report }
		let replies = await transport.exchange(
			requests,
			for: Self.replyTimeout,
			// Collect answers from every gateway rather than choosing the fastest.
			settling: .milliseconds(50)
		) { [allowsUPnP] replies in
			var (pmp, pcp, upnp) = (recent.pmp, recent.pcp, recent.upnp || !allowsUPnP)
			for reply in replies {
				let bytes = reply.data.readableBytesView
				if UPnPDiscoveryResponse.describesGateway(bytes) {
					upnp = true
				} else if reply.remoteAddress == gateway {
					let bytes = Array(bytes)
					if NATPMP.Response(bytes.span)?.result == 0 { pmp = true }
					if PCP.Response(bytes.span) != nil { pcp = true }
				}
			}
			return pmp && pcp && upnp
		}
		var discovered: [UPnPDiscoveryResponse] = []
		for reply in replies {
			let bytes = Array(reply.data.readableBytesView)
			if UPnPDiscoveryResponse.describesGateway(bytes) {
				if discovered.count <= 10, let response = UPnPDiscoveryResponse(datagram: bytes) {
					discovered.append(response)
				}
			} else if reply.remoteAddress == gateway {
				// RFC 6886 and RFC 6887 accept replies only from the gateway.
				if let response = PCP.Response(bytes.span), response.isAnnouncement {
					notePCPEpoch(response.epoch)
					// Go trusts any PCP answer, then lets the mapping request fail.
					let isUsable = response.result == PCP.ResultCode.success
					seen.pcp = (clock.now, isUsable)
					report.pcp = isUsable
				} else if let response = NATPMP.Response(bytes.span), response.result == 0,
					case .publicAddress(let address) = response.reply
				{
					notePMPEpoch(response.epoch)
					notePublicAddress(address)
					seen.pmp = address == nil ? nil : clock.now
					report.pmp = true
				}
			}
		}
		if !discovered.isEmpty {
			seen.upnp = (clock.now, UPnPDiscoveryResponse.ordered(discovered))
			report.upnp = true
		}
		return report
	}

	/// Unicast first: it teaches a stateful host firewall to expect the router's
	/// answer to the multicast searches.
	private func searches(_ route: GatewayRoute) -> [Transport.Datagram] {
		guard let gateway = try? route.gateway.socketAddress(port: searchPort),
			let multicast = try? SocketAddress(
				ipAddress: UPnPDiscoveryResponse.multicastAddress,
				port: searchPort
			)
		else { return [] }
		return [
			.init(remoteAddress: gateway, data: ByteBuffer(bytes: UPnPDiscoveryResponse.searchAll)),
			.init(remoteAddress: multicast, data: ByteBuffer(bytes: UPnPDiscoveryResponse.searchAll)),
			.init(remoteAddress: multicast, data: ByteBuffer(bytes: UPnPDiscoveryResponse.searchGateways)),
		]
	}

	/// Marks the mapping lost when the gateway's uptime is lower than RFC 6886
	/// section 3.6 expects: it restarted and may have forgotten the mapping.
	private func notePMPEpoch(_ value: UInt32) {
		let epoch = Epoch(value: value, at: clock.now)
		defer { seen.pmpEpoch = epoch }
		guard case .pmp = mapping?.lease, let last = seen.pmpEpoch else { return }
		let elapsed = last.at.duration(to: epoch.at).components.seconds
		if Int64(value) + 2 < Int64(last.value) + elapsed * 7 / 8 { mapping?.isLost = true }
	}

	/// RFC 6887 section 8.5. A gateway whose public address changes also resets this counter.
	private func notePCPEpoch(_ value: UInt32) {
		let epoch = Epoch(value: value, at: clock.now)
		defer { seen.pcpEpoch = epoch }
		guard case .pcp = mapping?.lease, let last = seen.pcpEpoch else { return }
		let client = last.at.duration(to: epoch.at).components.seconds
		let server = Int64(value) - Int64(last.value)
		if server < -1 || client + 2 < server - server / 16 || server + 2 < client - client / 16 {
			mapping?.isLost = true
		}
	}

	/// The gateway's public address can change under a NAT-PMP mapping, which names only a port.
	private func notePublicAddress(_ address: IPAddress?) {
		seen.publicAddress = address
		guard case .pmp = mapping?.lease, let port = mapping?.external.port else { return }
		guard let address else {
			// 0.0.0.0: the gateway has no public address now.
			mapping?.isLost = true
			return
		}
		adopt(IPAddressText(address), port: port)
	}

	private func adopt(
		_ address: IPAddressText,
		port: UInt16
	) {
		mapping?.external = SocketAddressText(ip: address, port: port)
		if !address.isPublic { mapping?.isLost = true }
	}

	/// UPnP has no uptime counter, so ask whether the mapping still exists. This
	/// comes before a renewal too: a failed renewal alone does not tell a lost
	/// mapping or public address from a gateway that is only slow.
	private func verifyUPnP(_ route: GatewayRoute) async {
		guard let current = mapping, case .upnp(let service, _) = current.lease else { return }
		switch await gateway(route).check(externalPort: current.external.port, on: service) {
		case .missing: mapping?.isLost = true
		// The port is another device's now: nothing here is ours to renew or delete.
		case .taken: mapping = nil
		// A restarted gateway may have moved its control URL. Renewal finds the
		// new one; until the lease ends, a gateway that is only slow keeps its mapping.
		case .unreachable: mapping?.renewAfter = clock.now
		case .present(let address?):
			if let address = try? IPAddressText(address) { adopt(address, port: current.external.port) }
		case .present(nil): break
		}
	}

	private func gateway(_ route: GatewayRoute) -> UPnPGateway<Transport, C> {
		UPnPGateway(
			transport: transport,
			clock: clock,
			// Go's five-second limit for one attempt.
			deadline: clock.now.advanced(by: .seconds(5)),
			route: route,
			internalPort: internalPort
		)
	}

	// MARK: Mapping

	/// Creates a mapping or extends the current one, keeping the current one on failure.
	private func renew(_ route: GatewayRoute) async {
		let hasPMP = isRecent(seen.pmp)
		let hasPCP = isRecent(seen.pcp?.at)
		if hasPMP || hasPCP {
			switch hasPMP ? await mapWithPMP(route) : await mapWithPCP(route) {
			case .mapped(let mapping):
				await replace(with: mapping)
				return
			// Go does not turn to UPnP when the gateway refuses.
			case .refused: return
			case .unanswered: break
			}
		}
		guard allowsUPnP, isCurrent(mappedRevision) else { return }
		if let mapping = await map(through: gateway(route)) { await replace(with: mapping) }
	}

	/// Adopts a new grant, deleting a UPnP mapping that it does not renew.
	private func replace(with new: Mapping) async {
		let old = mapping
		mapping = new
		guard let old, case .upnp(let service, _) = old.lease else { return }
		if case .upnp = new.lease, new.external.port == old.external.port { return }
		if let mapped { await gateway(mapped).unmap(externalPort: old.external.port, on: service) }
	}

	private enum Outcome {
		case mapped(Mapping)
		case refused
		case unanswered
	}

	private func mapWithPMP(_ route: GatewayRoute) async -> Outcome {
		guard let gateway = try? route.gateway.socketAddress(port: gatewayPort),
			let publicAddress = seen.publicAddress.map({ IPAddressText($0) })
		else { return .unanswered }
		// Behind a second NAT, a mapping on this gateway does not reach the internet.
		guard publicAddress.isPublic else { return .refused }
		let wasOwed = owed.contains(.pmp)
		owed.insert(.pmp)
		let request = NATPMP.mapRequest(
			internalPort: internalPort,
			externalPort: mapping?.external.port ?? 0,
			lifetime: NATPMP.lifetime
		)
		let answer: @Sendable (Transport.Datagram) -> NATPMP.Response? = { reply in
			guard reply.remoteAddress == gateway,
				let response = NATPMP.Response(Array(reply.data.readableBytesView).span)
			else { return nil }
			if response.result != 0 { return response }
			guard case .mapped(_, let port, _) = response.reply, port != 0 else { return nil }
			return response
		}
		let replies = await transport.exchange(
			[.init(remoteAddress: gateway, data: ByteBuffer(bytes: request))],
			for: Self.replyTimeout,
			settling: .zero
		) { $0.contains { answer($0) != nil } }
		guard let response = replies.lazy.compactMap(answer).first else { return .unanswered }
		guard response.result == 0, case .mapped(_, let port, let lifetime) = response.reply, lifetime > 0 else {
			if !wasOwed { owed.remove(.pmp) }
			return .refused
		}
		return .mapped(
			lease(.pmp, SocketAddressText(ip: publicAddress, port: port), lifetime)
		)
	}

	private func mapWithPCP(_ route: GatewayRoute) async -> Outcome {
		guard let gateway = try? route.gateway.socketAddress(port: gatewayPort) else { return .unanswered }
		let nonce = self.nonce
		let wasOwed = owed.contains(.pcp)
		owed.insert(.pcp)
		let request = PCP.mapRequest(
			client: route.local.address,
			internalPort: internalPort,
			externalPort: mapping?.external.port ?? 0,
			lifetime: NATPMP.lifetime,
			nonce: nonce
		)
		let answer: @Sendable (Transport.Datagram) -> PCP.MapResponse? = { reply in
			guard reply.remoteAddress == gateway,
				let response = PCP.MapResponse(Array(reply.data.readableBytesView).span),
				nonce.indices.allSatisfy({ response.nonce[$0] == nonce[$0] })
			else { return nil }
			return response
		}
		let replies = await transport.exchange(
			[.init(remoteAddress: gateway, data: ByteBuffer(bytes: request))],
			for: Self.replyTimeout,
			settling: .zero
		) { $0.contains { answer($0) != nil } }
		guard let response = replies.lazy.compactMap(answer).first else { return .unanswered }
		guard response.header.result == PCP.ResultCode.success, response.header.lifetime > 0,
			response.externalPort != 0
		else {
			if !wasOwed { owed.remove(.pcp) }
			return .refused
		}
		let address = IPAddressText(response.externalAddress)
		guard address.isPublic else {
			// PCP names the address only with the mapping, which is useless behind a second NAT.
			await transport.send(.init(remoteAddress: gateway, data: ByteBuffer(bytes: pcpRelease(route))))
			owed.remove(.pcp)
			// The nonce and port are the current mapping's, so that was deleted too.
			if case .pcp = mapping?.lease { mapping?.isLost = true }
			return .refused
		}
		return .mapped(
			lease(.pcp, SocketAddressText(ip: address, port: response.externalPort), response.header.lifetime)
		)
	}

	private func pcpRelease(_ route: GatewayRoute) -> [UInt8] {
		PCP.mapRequest(
			client: route.local.address,
			internalPort: internalPort,
			externalPort: 0,
			externalAddress: .v4([0, 0, 0, 0]),
			lifetime: 0,
			nonce: nonce
		)
	}

	private func map(through gateway: UPnPGateway<Transport, C>) async -> Mapping? {
		let previousPort = mapping?.external.port
		// The device that holds the current mapping can renew it.
		if case .upnp(_, let services) = mapping?.lease,
			let mapping = await map(services, through: gateway, previousPort: previousPort)
		{
			return mapping
		}
		for response in seen.upnp?.responses ?? [] {
			guard isCurrent(mappedRevision) else { return nil }
			do {
				let services = try await gateway.services(at: response)
				if let mapping = await map(services, through: gateway, previousPort: previousPort) {
					return mapping
				}
			} catch {
				// Another device may still offer a mapping.
			}
		}
		return nil
	}

	private func map(
		_ services: [UPnPService],
		through gateway: UPnPGateway<Transport, C>,
		previousPort: UInt16?
	) async -> Mapping? {
		do {
			let (external, service) = try await gateway.map(
				services,
				previousPort: previousPort,
				lifetime: NATPMP.lifetime
			)
			// A permanent mapping is also checked and recreated on this schedule.
			return lease(.upnp(service, all: services), external, NATPMP.lifetime)
		} catch {
			return nil
		}
	}

	private func lease(
		_ lease: Lease,
		_ external: SocketAddressText,
		_ lifetime: UInt32
	) -> Mapping {
		let now = clock.now
		return Mapping(
			lease: lease,
			external: external,
			renewAfter: now.advanced(by: .seconds(lifetime) / 2),
			goodUntil: now.advanced(by: .seconds(lifetime))
		)
	}

	/// Asks the gateway to delete every mapping it may hold for this node.
	private func release() async {
		guard let route = mapped else { return }
		let (lease, port, requests) = (mapping?.lease, mapping?.external.port, owed)
		mapping = nil
		owed = []
		if case .upnp(let service, _) = lease, let port {
			await gateway(route).unmap(externalPort: port, on: service)
		}
		guard let gateway = try? route.gateway.socketAddress(port: gatewayPort) else { return }
		if requests.contains(.pmp) {
			let bytes = NATPMP.mapRequest(internalPort: internalPort, externalPort: 0, lifetime: 0)
			await transport.send(.init(remoteAddress: gateway, data: ByteBuffer(bytes: bytes)))
		}
		if requests.contains(.pcp) {
			await transport.send(.init(remoteAddress: gateway, data: ByteBuffer(bytes: pcpRelease(route))))
		}
	}
}

extension IPAddressText {
	package init(_ address: IPAddress) {
		let number = (0..<address.byteCount).reduce(UInt128(0)) { ($0 << 8) | UInt128(address[$1]) }
		self.init(number: number, isIPv4: address.isIPv4)
	}
}

extension NetworkState {
	/// The default IPv4 route's gateway when both it and this host's address on
	/// its network are private, as on a home network. Go's `LikelyHomeRouterIP`.
	package var homeGateway: GatewayRoute? {
		guard let interface = defaultIPv4 else { return nil }
		let gateways = (routes[interface] ?? [:])
			.filter { $0.key.destination.prefixLength == 0 && $0.key.destination.address.isIPv4 }
			.sorted { $0.value < $1.value }
			.flatMap(\.key.gateways)
			.map { IPAddressText($0) }
		guard let gateway = gateways.first(where: { $0.isIPv4 && $0.isPrivate }) else { return nil }
		let local = (addresses[interface] ?? [])
			.filter(\.address.isIPv4)
			.map { (address: IPAddressText($0.address), shift: 32 - UInt32($0.prefixLength)) }
			.filter { $0.address.isPrivate && $0.address.number >> $0.shift == gateway.number >> $0.shift }
			.map(\.address)
			.min { $0.number < $1.number }
		return local.map { GatewayRoute(gateway: gateway, local: $0, interface: interface) }
	}
}

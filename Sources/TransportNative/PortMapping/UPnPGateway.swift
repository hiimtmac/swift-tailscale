// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control

/// Creates and deletes mappings through a gateway's UPnP services, after Go
/// v1.106.3 `net/portmapper/upnp.go`. See <doc:PortMapping>.
package struct UPnPGateway<Transport: PortMappingTransport, C: Clock<Duration>>: Sendable {
	let transport: Transport
	let clock: C
	/// One attempt's requests share this limit, Go's five-second context.
	let deadline: C.Instant
	/// The router's address, this host's address beside it, and the port to map.
	let router: String
	let client: String
	let internalPort: UInt16

	package init(
		transport: Transport,
		clock: C,
		deadline: C.Instant,
		route: GatewayRoute,
		internalPort: UInt16
	) {
		self.transport = transport
		self.clock = clock
		self.deadline = deadline
		router = route.gateway.text
		client = route.local.text
		self.internalPort = internalPort
	}

	/// The mapping services behind a discovery response.
	package func services(at response: UPnPDiscoveryResponse) async throws(UPnPError) -> [UPnPService] {
		guard var location = UPnPURL(response.location) else { throw .invalidResponse }
		// A router with several addresses may name one that is not the gateway's.
		location.host = router
		// Some router firmware answers only after more than a second.
		let request = PortMappingHTTPRequest(url: location, action: nil)
		let timeout = try remaining(atMost: .seconds(3))
		guard let reply = await transport.response(to: request, timeout: timeout) else {
			throw .unreachable
		}
		guard reply.status == 200 else { throw .invalidResponse }
		do {
			return try UPnPService.services(in: reply.body.span, from: location)
		} catch {
			throw .invalidResponse
		}
	}

	package struct Selection: Sendable {
		package let service: UPnPService
		/// Set when selection already asked the service for it.
		package let externalAddress: IPAddressText?
	}

	/// Picks the service most likely to give a reachable mapping: connected with
	/// a public address, then connected with a private one, then connected, then any.
	package func select(from services: [UPnPService]) async -> Selection? {
		guard let first = services.first else { return nil }
		guard services.count > 1 else { return Selection(service: first, externalAddress: nil) }
		var connected: [Selection] = []
		for service in services {
			guard let status = try? await perform(.status, on: service).first("NewConnectionStatus")?.text,
				status == "Connected" || status == "Up"
			else { continue }
			let address = (try? await perform(.externalAddress, on: service)).flatMap(Self.externalAddress)
			let selection = Selection(service: service, externalAddress: address)
			if let address, address.isPublic { return selection }
			connected.append(selection)
		}
		return connected.first { $0.externalAddress != nil } ?? connected.first
			?? Selection(service: first, externalAddress: nil)
	}

	/// Maps a UDP port and returns the external address and the service to
	/// delete the mapping with.
	package func map(
		_ services: [UPnPService],
		previousPort: UInt16?,
		lifetime: UInt32
	) async throws(UPnPError) -> (external: SocketAddressText, service: UPnPService) {
		guard let selection = await select(from: services) else { throw .noService }
		let service = selection.service
		// Learn the address first: a mapping created before a failure here would
		// be forgotten, and some routers only create permanent ones.
		let address: IPAddressText
		if let known = selection.externalAddress {
			address = known
		} else {
			guard let known = Self.externalAddress(in: try await perform(.externalAddress, on: service)) else {
				throw .invalidResponse
			}
			address = known
		}
		// Behind a second NAT, a mapping on this gateway does not reach the internet.
		guard address.isPublic else { throw .unusableAddress }
		do {
			let port = try await add(service, previousPort, lifetime)
			return (SocketAddressText(ip: address, port: port), service)
		} catch .fault(code: 402), .fault(code: 725) {
			// Invalid arguments, or only permanent leases supported.
			let port = try await add(service, previousPort, 0)
			return (SocketAddressText(ip: address, port: port), service)
		}
	}

	private func add(
		_ service: UPnPService,
		_ previousPort: UInt16?,
		_ lifetime: UInt32
	) async throws(UPnPError) -> UInt16 {
		// External port zero would forward every port, and some routers refuse
		// privileged ones, so always name a port of 1024 or above.
		let requested = previousPort.flatMap { $0 >= 1024 ? $0 : nil } ?? .random(in: 1024..<65535)
		let choosesPort = service.kind == .ip2
		// Past the deadline nothing is sent, so there is nothing to delete below.
		_ = try remaining(atMost: .seconds(5))
		let result: XMLElement
		do {
			result = try await perform(
				.map(
					externalPort: requested,
					internalPort: internalPort,
					client: client,
					lifetime: lifetime,
					choosesPort: choosesPort
				),
				on: service
			)
		} catch {
			// Without a clear refusal the gateway may have made the mapping, perhaps
			// a permanent one. Delete it if it is there and ours, unless it renews
			// the one in use. A version 2 gateway may have picked a port we cannot
			// know; that mapping ends with its lease.
			if error == .unreachable || error == .invalidResponse, requested != previousPort {
				await unmap(externalPort: requested, on: service, granted: false)
			}
			throw error
		}
		guard choosesPort else { return requested }
		guard let port = (result.first("NewReservedPort")?.text).flatMap({ UInt16($0) }), port != 0 else {
			throw .invalidResponse
		}
		return port
	}

	/// Synchronous, because an async function should not hand over a 128-bit address
	/// directly; see docs/KNOWN-ISSUES.md, "async wide arguments".
	private static func externalAddress(in result: XMLElement) -> IPAddressText? {
		(result.first("NewExternalIPAddress")?.text).flatMap { try? IPAddressText($0) }
	}

	package enum Check: Equatable, Sendable {
		/// The gateway still forwards the port, or cannot say; with its public address when it gives one.
		case present(address: String?)
		case missing
		/// The port now belongs to another device or to another port of this one.
		case taken
		case unreachable
	}

	private enum Owner {
		case thisNode
		case anotherClient
		/// The gateway cannot look entries up, or its entry does not say.
		case unknown
	}

	/// Whose port a mapping entry forwards to.
	private func owner(of entry: XMLElement) -> Owner {
		guard let owner = entry.first("NewInternalClient")?.text, let port = entry.first("NewInternalPort")?.text else {
			return .unknown
		}
		return owner == client && port == String(internalPort) ? .thisNode : .anotherClient
	}

	/// Deletes a UDP mapping of this node, completing despite task cancellation.
	///
	/// UPnP deletes by external port alone, so the entry is looked up first and
	/// another device's is left alone. When the gateway cannot say whose it is,
	/// only a mapping it `granted` is deleted.
	package func unmap(
		externalPort: UInt16,
		on service: UPnPService,
		granted: Bool = true
	) async {
		let reply = await transport.deliver(UPnPAction.entry(externalPort: externalPort).request(to: service))
		var owner = Owner.unknown
		if let reply {
			do throws(UPnPError) {
				owner = self.owner(of: try UPnPAction.result(status: reply.status, body: reply.body.span))
			} catch .fault(code: 714) {
				// NoSuchEntryInArray: there is nothing to delete.
				return
			} catch {
				// The gateway does not support the lookup.
			}
		}
		switch owner {
		case .anotherClient: return
		case .unknown where !granted: return
		case .thisNode, .unknown: break
		}
		_ = await transport.deliver(UPnPAction.unmap(externalPort: externalPort).request(to: service))
	}

	/// Whether the gateway still forwards `externalPort` to this node.
	package func check(
		externalPort: UInt16,
		on service: UPnPService
	) async -> Check {
		do throws(UPnPError) {
			let entry = try await perform(.entry(externalPort: externalPort), on: service)
			// An entry without an owner proves nothing either way.
			if case .anotherClient = owner(of: entry) { return .taken }
			if entry.first("NewEnabled")?.text == "0" { return .missing }
		} catch .unreachable {
			return .unreachable
		} catch .fault(code: 714) {
			// NoSuchEntryInArray.
			return .missing
		} catch {
			// The action is optional in practice; keep what cannot be checked.
		}
		let result = try? await perform(.externalAddress, on: service)
		return .present(address: result?.first("NewExternalIPAddress")?.text)
	}

	private func perform(
		_ action: UPnPAction,
		on service: UPnPService
	) async throws(UPnPError) -> XMLElement {
		let timeout = try remaining(atMost: .seconds(5))
		guard let reply = await transport.response(to: action.request(to: service), timeout: timeout) else {
			throw .unreachable
		}
		return try UPnPAction.result(status: reply.status, body: reply.body.span)
	}

	/// The time a request may take. Throws once the attempt's deadline has passed
	/// or its task is cancelled, so no further service or device is asked.
	private func remaining(atMost limit: Duration) throws(UPnPError) -> Duration {
		let left = clock.now.duration(to: deadline)
		guard left > .zero, !Task.isCancelled else { throw .unreachable }
		return min(limit, left)
	}
}

extension IPAddressText {
	/// Whether the internet can route to this address. Excludes the unspecified,
	/// loopback, private, link-local, multicast and reserved ranges, and carriers'
	/// shared addresses (RFC 6598).
	package var isPublic: Bool {
		guard isIPv4 else { return number >> 125 == 1 }
		return number >> 24 != 0 && number >> 24 != 127 && number >> 16 != 0xa9fe && number >> 22 != 0x191
			&& number >> 29 != 7 && !isPrivate
	}

	/// RFC 1918 and RFC 4193 addresses, Go's `netip.Addr.IsPrivate`.
	package var isPrivate: Bool {
		guard isIPv4 else { return number >> 121 == 0xfc >> 1 }
		return number >> 24 == 10 || number >> 20 == 0xac1 || number >> 16 == 0xc0a8
	}
}

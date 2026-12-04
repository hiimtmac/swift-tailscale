// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Event conversion follows ts_netmon::linux at tailscale-rs v0.7.1 (a2a56c41); safe rtnetlink ABI decoder.
import BART

/// Linux netlink and rtnetlink ABI values used by the decoder.
private enum ABI {
	/// `struct nlmsghdr`.
	static let messageHeaderByteCount = 16
	/// `struct nlattr` and `struct rtattr`.
	static let attributeHeaderByteCount = 4
	static let error: UInt16 = 2  // NLMSG_ERROR
	static let done: UInt16 = 3  // NLMSG_DONE
	static let overrun: UInt16 = 4  // NLMSG_OVERRUN
	static let newLink: UInt16 = 16  // RTM_NEWLINK
	static let deleteLink: UInt16 = 17  // RTM_DELLINK
	static let newAddress: UInt16 = 20  // RTM_NEWADDR
	static let deleteAddress: UInt16 = 21  // RTM_DELADDR
	static let newRoute: UInt16 = 24  // RTM_NEWROUTE
	static let deleteRoute: UInt16 = 25  // RTM_DELROUTE
	static let dumpInterrupted: UInt16 = 0x10  // NLM_F_DUMP_INTR
	/// Clears NLA_F_NESTED and NLA_F_NET_BYTEORDER.
	static let attributeTypeMask: UInt16 = 0x3fff
	/// An error code that cannot be negated is reported as EIO.
	static let ioError: Int32 = 5  // EIO
	static let inet: UInt8 = 2  // AF_INET
	static let inet6: UInt8 = 10  // AF_INET6
	static let ethernet: UInt16 = 1  // ARPHRD_ETHER
	static let interfaceUp: UInt32 = 1  // IFF_UP
	static let unicastRoute: UInt8 = 1  // RTN_UNICAST
	static let localRoute: UInt8 = 2  // RTN_LOCAL
	static let linkAddress: UInt16 = 1  // IFLA_ADDRESS
	static let linkName: UInt16 = 3  // IFLA_IFNAME
	static let linkMTU: UInt16 = 4  // IFLA_MTU
	static let addressValue: UInt16 = 1  // IFA_ADDRESS
	static let routeDestination: UInt16 = 1  // RTA_DST
	static let routeOutputInterface: UInt16 = 4  // RTA_OIF
	static let routeGateway: UInt16 = 5  // RTA_GATEWAY
	static let routePriority: UInt16 = 6  // RTA_PRIORITY
	static let routeVia: UInt16 = 18  // RTA_VIA
}

/// The rtnetlink object a message describes.
private enum ObjectKind {
	case link, address, route

	init?(messageType: UInt16) {
		switch messageType {
		case ABI.newLink, ABI.deleteLink: self = .link
		case ABI.newAddress, ABI.deleteAddress: self = .address
		case ABI.newRoute, ABI.deleteRoute: self = .route
		default: return nil
		}
	}

	/// The fixed header before attributes: `ifinfomsg`, `ifaddrmsg` or `rtmsg`.
	var fixedByteCount: Int {
		switch self {
		case .link: 16
		case .address: 8
		case .route: 12
		}
	}
}

enum NetlinkMessage: Equatable, Sendable {
	case event(NetworkEvent, sequence: UInt32)
	case done(sequence: UInt32, interrupted: Bool)

	static func parse(
		_ bytes: Span<UInt8>,
		isMulticast: Bool = false
	) throws(NetworkMonitorError) -> [Self] {
		var messages: [Self] = []
		var offset = 0
		while offset < bytes.count {
			guard bytes.count - offset >= ABI.messageHeaderByteCount else { throw .malformedMessage }
			let input = bytes.extracting(offset...)
			let length = Int(input.bytes.load(fromByteOffset: 0, as: UInt32.self))
			guard length >= ABI.messageHeaderByteCount, length <= input.count else { throw .malformedMessage }
			let type = input.bytes.load(fromByteOffset: 4, as: UInt16.self)
			let flags = input.bytes.load(fromByteOffset: 6, as: UInt16.self)
			let sequence = input.bytes.load(fromByteOffset: 8, as: UInt32.self)
			let body = input.extracting(ABI.messageHeaderByteCount..<length)
			switch type {
			case ABI.error:
				guard body.count >= 4 else { throw .malformedMessage }
				let code = body.bytes.load(fromByteOffset: 0, as: Int32.self)
				guard code == 0 else {
					throw .systemCall(operation: .receive, code: code == .min ? ABI.ioError : abs(code))
				}
			case ABI.done:
				guard body.isEmpty || body.count >= 4 else { throw .malformedMessage }
				if body.count >= 4 {
					let code = body.bytes.load(fromByteOffset: 0, as: Int32.self)
					guard code == 0 else {
						throw .systemCall(operation: .dump, code: code == .min ? ABI.ioError : abs(code))
					}
				}
				messages.append(.done(sequence: sequence, interrupted: flags & ABI.dumpInterrupted != 0))
			case ABI.overrun: throw .interruptedDump
			default:
				guard let kind = ObjectKind(messageType: type) else { break }
				guard flags & ABI.dumpInterrupted == 0 else { throw .interruptedDump }
				if let event = try event(type: type, kind: kind, body: body) {
					// Kernel multicast may carry another process's request sequence.
					// The socket's sender group metadata, not a zero header sequence,
					// distinguishes it from our unicast dump replies.
					messages.append(.event(event, sequence: isMulticast ? 0 : sequence))
				}
			}
			let aligned = (length + 3) & ~3
			guard aligned <= input.count || length == input.count else { throw .malformedMessage }
			offset += min(aligned, input.count)
		}
		return messages
	}

	private static func event(
		type: UInt16,
		kind objectKind: ObjectKind,
		body: Span<UInt8>
	) throws(NetworkMonitorError) -> NetworkEvent? {
		let fixed = objectKind.fixedByteCount
		guard body.count >= fixed else { throw .malformedMessage }
		var name: String?
		var mtu: UInt32?
		var hardware: [UInt8]?
		var ip: IPAddress?
		var gateway: IPAddress?
		var index: UInt32?
		var metric: UInt64 = 0
		if objectKind != .route { index = body.bytes.load(fromByteOffset: 4, as: UInt32.self) }
		let family = body[0]
		if objectKind == .route {
			// body[7] is rtm_type; body[1] is the destination prefix length.
			guard body[7] == ABI.unicastRoute || body[7] == ABI.localRoute else { return nil }
			if body[1] == 0 {
				if family == ABI.inet { ip = .v4(.init(repeating: 0)) }
				if family == ABI.inet6 { ip = .v6(.init(repeating: 0)) }
			}
		}
		var offset = fixed
		while offset < body.count {
			guard body.count - offset >= ABI.attributeHeaderByteCount else { throw .malformedMessage }
			let attr = body.extracting(offset...)
			let length = Int(attr.bytes.load(fromByteOffset: 0, as: UInt16.self))
			guard length >= ABI.attributeHeaderByteCount, length <= attr.count else { throw .malformedMessage }
			let kind = attr.bytes.load(fromByteOffset: 2, as: UInt16.self) & ABI.attributeTypeMask
			let value = attr.extracting(ABI.attributeHeaderByteCount..<length)
			switch objectKind {
			case .link:
				switch kind {
				case ABI.linkAddress:
					// ifi_type: hardware addresses are kept for Ethernet links only.
					if body.bytes.load(fromByteOffset: 2, as: UInt16.self) == ABI.ethernet, value.count == 6 {
						hardware = (0..<value.count).map { value[$0] }
					}
				case ABI.linkName:
					guard !value.isEmpty, value[value.count - 1] == 0 else { throw .malformedMessage }
					name = String(
						decoding: (0..<(value.count - 1)).map { value[$0] },
						as: UTF8.self
					)
				case ABI.linkMTU:
					guard value.count == 4 else { throw .malformedMessage }
					mtu = value.bytes.load(fromByteOffset: 0, as: UInt32.self)
				default: break
				}
			case .address:
				if kind == ABI.addressValue { ip = try address(value, family: family) }
			case .route:
				switch kind {
				case ABI.routeDestination: ip = try address(value, family: family)
				case ABI.routeOutputInterface, ABI.routePriority:
					guard value.count == 4 else { throw .malformedMessage }
					let number = value.bytes.load(fromByteOffset: 0, as: UInt32.self)
					if kind == ABI.routeOutputInterface { index = number } else { metric = UInt64(number) }
				case ABI.routeGateway: gateway = try address(value, family: family)
				case ABI.routeVia: return nil  // Cross-family gateways are skipped by the reference.
				default: break
				}
			}
			let aligned = (length + 3) & ~3
			guard aligned <= attr.count || length == attr.count else { throw .malformedMessage }
			offset += min(aligned, attr.count)
		}
		guard let index else { return nil }
		let id = InterfaceID(source: .linux, index: UInt64(index))
		if type == ABI.deleteLink { return .interfaceRemoved(id) }
		if type == ABI.newLink {
			guard let name else { return nil }
			return .interfaceUpsert(
				NetworkInterface(
					id: id,
					name: name,
					// ifi_flags
					up: body.bytes.load(fromByteOffset: 8, as: UInt32.self) & ABI.interfaceUp != 0,
					mtu: mtu,
					hardwareAddress: hardware
				)
			)
		}
		guard let ip else { return nil }
		let prefix = body[1]
		guard Int(prefix) <= ip.byteCount * 8 else { throw .malformedMessage }
		let address = InterfaceAddress(ip, prefixLength: prefix)
		if type == ABI.newAddress { return .addressUpsert(id, address) }
		if type == ABI.deleteAddress { return .addressRemoved(id, address) }
		let route = NetworkRoute(
			destination: address,
			gateways: gateway.map { [$0] } ?? [],
			metric: metric
		)
		return type == ABI.newRoute ? .routeUpsert(id, route) : .routeRemoved(id, route)
	}

	private static func address(
		_ bytes: Span<UInt8>,
		family: UInt8
	) throws(NetworkMonitorError) -> IPAddress? {
		switch family {
		case ABI.inet:
			guard bytes.count == 4 else { throw .malformedMessage }
			return .v4(InlineArray<4, UInt8> { bytes[$0] })
		case ABI.inet6:
			guard bytes.count == 16 else { throw .malformedMessage }
			return .v6(InlineArray<16, UInt8> { bytes[$0] })
		default: return nil
		}
	}
}

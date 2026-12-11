// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// RFC 1035 messages for the A/AAAA lookups a node forwards while an exit node
// is selected, with RFC 6891 EDNS(0). As golang.org/x/net dns/dnsmessage, which
// Go's resolver uses, a name is at most 255 octets and a label may not contain
// '.'. Compression pointers must point backward, which also bounds them; x/net
// instead allows ten pointers in either direction.
package import BART

/// The record types a forwarded lookup asks for and follows.
package enum DNSRecordType: UInt16, Sendable {
	case a = 1
	case cname = 5
	case aaaa = 28
	case opt = 41
}

/// A failure to build a query or to read a reply.
package enum DNSMessageError: Error, Equatable {
	/// The name cannot be sent: an empty or over-long label, or a non-ASCII byte.
	case invalidName
	/// The reply is truncated, malformed, or does not answer the query.
	case malformed
}

/// One standard query with recursion desired and an EDNS(0) buffer size.
package struct DNSQuery: Sendable, Equatable {
	/// Go's resolver advertises 1232 bytes, the DNS flag day 2020 value.
	package static let udpPayloadSize: UInt16 = 1232

	package let id: UInt16
	/// Lowercased, without a trailing dot.
	package let name: String
	package let type: DNSRecordType

	package init(id: UInt16, name: String, type: DNSRecordType) throws(DNSMessageError) {
		var name = name[...]
		if name.last == "." { name.removeLast() }
		let labels = name.split(separator: ".", omittingEmptySubsequences: false)
		guard !name.isEmpty, name.utf8.count <= 253,
			labels.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 63 && $0.utf8.allSatisfy { $0 > 0x20 && $0 < 0x7F } })
		else { throw .invalidName }
		self.id = id
		self.name = name.lowercased()
		self.type = type
	}

	/// The wire form: header, one question and an OPT record.
	package var bytes: [UInt8] {
		var out: [UInt8] = []
		out.reserveCapacity(name.utf8.count + 30)
		out.appendUInt16(id)
		out.appendUInt16(0x0100)  // standard query, RD
		out.appendUInt16(1)  // QDCOUNT
		out.appendUInt16(0)  // ANCOUNT
		out.appendUInt16(0)  // NSCOUNT
		out.appendUInt16(1)  // ARCOUNT: OPT
		for label in name.split(separator: ".") {
			out.append(UInt8(label.utf8.count))
			out.append(contentsOf: label.utf8)
		}
		out.append(0)
		out.appendUInt16(type.rawValue)
		out.appendUInt16(1)  // IN
		// OPT: root owner, class = payload size, TTL = extended RCODE/version/flags.
		out.append(0)
		out.appendUInt16(DNSRecordType.opt.rawValue)
		out.appendUInt16(Self.udpPayloadSize)
		out.append(contentsOf: [0, 0, 0, 0])
		out.appendUInt16(0)
		return out
	}
}

/// The parts of a reply a lookup uses.
package struct DNSResponse: Sendable, Equatable {
	package enum Code: Equatable, Sendable {
		case noError
		case nameError
		/// Any other RCODE, such as SERVFAIL or REFUSED.
		case failure(UInt16)
	}

	package struct Record: Equatable, Sendable {
		/// Lowercased, without a trailing dot.
		package let name: String
		package let type: UInt16
		package let ttl: UInt32
		/// An address for A/AAAA, a lowercased target for CNAME, otherwise nil.
		package let address: IPAddress?
		package let target: String?

		package init(name: String, type: UInt16, ttl: UInt32, address: IPAddress?, target: String?) {
			self.name = name
			self.type = type
			self.ttl = ttl
			self.address = address
			self.target = target
		}
	}

	package let id: UInt16
	package let truncated: Bool
	package let code: Code
	package let answers: [Record]

	/// A reply built in memory, as a resolver test double returns one.
	package init(id: UInt16, truncated: Bool = false, code: Code, answers: [Record]) {
		self.id = id
		self.truncated = truncated
		self.code = code
		self.answers = answers
	}

	/// Parses `bytes` as the reply to `query`: same ID, a response, and the
	/// same question.
	package init(_ bytes: [UInt8], answering query: DNSQuery) throws(DNSMessageError) {
		var reader = DNSReader(bytes: bytes)
		id = try reader.uint16()
		let flags = try reader.uint16()
		let questions = try reader.uint16()
		let answerCount = try reader.uint16()
		_ = try reader.uint16()
		_ = try reader.uint16()
		// RFC 1035 §4.1.1 flags: 0x8000 QR (a response), 0x7800 OPCODE (0, a query),
		// 0x0200 TC (truncated), 0x000F RCODE.
		guard id == query.id, flags & 0x8000 != 0, flags & 0x7800 == 0 else { throw .malformed }
		truncated = flags & 0x0200 != 0
		switch flags & 0x000F {
		case 0: code = .noError
		case 3: code = .nameError
		case let other: code = .failure(other)
		}
		// A truncated reply may omit the question; the caller retries over TCP.
		if truncated, questions == 0 {
			answers = []
			return
		}
		guard questions == 1 else { throw .malformed }
		let name = try reader.name()
		let type = try reader.uint16()
		let klass = try reader.uint16()
		guard name == query.name, type == query.type.rawValue, klass == 1 else { throw .malformed }
		var answers: [Record] = []
		for _ in 0..<answerCount {
			let owner = try reader.name()
			let type = try reader.uint16()
			let klass = try reader.uint16()
			let ttl = try reader.uint32()
			let length = try Int(reader.uint16())
			let start = reader.offset
			guard start + length <= bytes.count else { throw .malformed }
			var address: IPAddress?
			var target: String?
			if klass == 1 {
				switch DNSRecordType(rawValue: type) {
				case .a:
					guard length == 4 else { throw .malformed }
					address = .v4(InlineArray { bytes[start + $0] })
				case .aaaa:
					guard length == 16 else { throw .malformed }
					address = .v6(InlineArray { bytes[start + $0] })
				case .cname:
					target = try reader.name()
					guard reader.offset == start + length else { throw .malformed }
				default: break
				}
			}
			reader.offset = start + length
			answers.append(Record(name: owner, type: klass == 1 ? type : 0, ttl: ttl, address: address, target: target))
		}
		self.answers = answers
	}

	/// The addresses answering the query, following CNAME records from the
	/// queried name, and the lowest TTL along the chain. Records for other
	/// owners are ignored, as Go's resolver ignores them.
	package func addresses(for query: DNSQuery) -> (addresses: [IPAddress], ttl: UInt32) {
		var name = query.name
		var ttl = UInt32.max
		var visited: Set<String> = [name]
		while true {
			let matching = answers.filter { $0.name == name && $0.type == query.type.rawValue }
			if !matching.isEmpty {
				return (matching.compactMap(\.address), matching.map(\.ttl).reduce(ttl, min))
			}
			guard let alias = answers.first(where: { $0.name == name && $0.type == DNSRecordType.cname.rawValue }),
				let target = alias.target, visited.insert(target).inserted, visited.count <= 16
			else { return ([], ttl == .max ? 0 : ttl) }
			ttl = min(ttl, alias.ttl)
			name = target
		}
	}
}

private struct DNSReader {
	let bytes: [UInt8]
	var offset = 0

	mutating func uint16() throws(DNSMessageError) -> UInt16 {
		guard offset + 2 <= bytes.count else { throw .malformed }
		defer { offset += 2 }
		return UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
	}

	mutating func uint32() throws(DNSMessageError) -> UInt32 {
		try UInt32(uint16()) << 16 | UInt32(uint16())
	}

	/// A possibly compressed name, lowercased without a trailing dot. Each
	/// pointer must point before the previous one, so parsing terminates.
	mutating func name() throws(DNSMessageError) -> String {
		var labels: [String] = []
		var position = offset
		var resume: Int?
		var limit = position
		var length = 0
		while true {
			guard position < bytes.count else { throw .malformed }
			let count = Int(bytes[position])
			// RFC 1035 §4.1.4: top bits 00 start a label of that length, 11 a 14-bit pointer.
			switch count & 0xC0 {
			case 0x00:
				if count == 0 {
					offset = resume ?? position + 1
					return labels.joined(separator: ".")
				}
				guard position + 1 + count <= bytes.count else { throw .malformed }
				length += count + 1
				guard length <= 255 else { throw .malformed }
				// A '.' inside a label would make two names compare equal.
				let label = bytes[(position + 1)..<(position + 1 + count)]
				guard !label.contains(UInt8(ascii: ".")) else { throw .malformed }
				labels.append(
					String(decoding: bytes[(position + 1)..<(position + 1 + count)], as: UTF8.self).lowercased()
				)
				position += 1 + count
			case 0xC0:
				guard position + 1 < bytes.count else { throw .malformed }
				let pointer = (count & 0x3F) << 8 | Int(bytes[position + 1])
				guard pointer < limit else { throw .malformed }
				if resume == nil { resume = position + 2 }
				limit = pointer
				position = pointer
			default:
				throw .malformed
			}
		}
	}
}

extension [UInt8] {
	fileprivate mutating func appendUInt16(_ value: UInt16) {
		append(UInt8(value >> 8))
		append(UInt8(value & 0xFF))
	}
}

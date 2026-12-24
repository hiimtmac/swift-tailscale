// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A small bounded reader for the XML that UPnP gateways send: device
/// descriptions and SOAP responses. It keeps local element names and text, and
/// checks but discards attributes and namespace prefixes. The input comes from
/// any device on the local network, so size, depth and element count are
/// limited, and document type declarations and custom entities are rejected.
/// See <doc:PortMapping#Reading-gateway-XML>.
package struct XMLElement: Equatable, Sendable {
	package let name: String
	/// Character data directly inside this element, without surrounding whitespace.
	package private(set) var text = ""
	package private(set) var children: [XMLElement] = []

	package static let maximumBytes = 256 * 1024
	package static let maximumDepth = 32
	package static let maximumElements = 4096

	/// Reads the document's root element. Like Go's `xml.Decoder.Decode`, it
	/// ignores whatever follows the root's end tag.
	package init(document: Span<UInt8>) throws(XMLReaderError) {
		guard document.count <= Self.maximumBytes else { throw .limitExceeded }
		var reader = XMLReader(document)
		self = try reader.root()
		try reader.checkText()
	}

	fileprivate init(name: String) {
		self.name = name
	}

	package func first(_ name: String) -> XMLElement? {
		children.first { $0.name == name }
	}

	fileprivate mutating func finish(text: String) {
		self.text = text
	}

	fileprivate mutating func append(_ child: XMLElement) {
		children.append(child)
	}
}

package enum XMLReaderError: Error, Equatable, Sendable {
	case malformed
	case limitExceeded
	/// A document type declaration, custom entity or non-UTF-8 encoding.
	case unsupported
}

/// One forward pass with an explicit stack, so nesting cannot exhaust the thread's stack.
private struct XMLReader: ~Escapable {
	private struct Open {
		var element: XMLElement
		/// The name as written, prefix included, which the end tag must repeat.
		let tag: String
		var text: [UInt8] = []
	}

	private let bytes: Span<UInt8>
	private var position = 0
	private var count = 0

	@_lifetime(copy bytes)
	init(_ bytes: Span<UInt8>) {
		self.bytes = bytes
	}

	/// Comments and attribute values are skipped without decoding, but everything
	/// up to the root's end must still be UTF-8.
	func checkText() throws(XMLReaderError) {
		do { _ = try UTF8Span(validating: bytes.extracting(..<position)) } catch { throw .malformed }
	}

	@_lifetime(self: copy self)
	mutating func root() throws(XMLReaderError) -> XMLElement {
		var stack: [Open] = []
		_ = take("\u{feff}")
		while position < bytes.count {
			if bytes[position] != UInt8(ascii: "<") {
				let text = try characters()
				if stack.isEmpty {
					guard text.allSatisfy(\.isXMLSpace) else { throw .malformed }
				} else {
					stack[stack.count - 1].text += text
				}
			} else if take("<!--") {
				_ = try through("-->")
			} else if take("<![CDATA[") {
				let text = try through("]]>")
				guard !stack.isEmpty else { throw .malformed }
				stack[stack.count - 1].text += text
			} else if take("<?") {
				try checkEncoding(through("?>"))
			} else if take("<!") {
				throw .unsupported
			} else if take("</") {
				let tag = try name()
				skipSpace()
				guard take(">"), let open = stack.popLast(), open.tag == tag else { throw .malformed }
				if let root = try close(open, in: &stack) { return root }
			} else {
				position += 1
				let tag = try name()
				count += 1
				guard count <= XMLElement.maximumElements, stack.count < XMLElement.maximumDepth else {
					throw .limitExceeded
				}
				let empty = try attributes()
				let local = tag.split(separator: ":", omittingEmptySubsequences: false).last.map(String.init) ?? tag
				let open = Open(element: XMLElement(name: local), tag: tag)
				if empty {
					if let root = try close(open, in: &stack) { return root }
				} else {
					stack.append(open)
				}
			}
		}
		throw .malformed
	}

	/// Attaches a finished element to its parent, or returns it as the root.
	private func close(
		_ open: Open,
		in stack: inout [Open]
	) throws(XMLReaderError) -> XMLElement? {
		var element = open.element
		element.finish(text: try string(open.text.trimmingXMLSpace))
		guard !stack.isEmpty else { return element }
		stack[stack.count - 1].element.append(element)
		return nil
	}

	/// Checks and skips attributes. True when the tag closes itself. A value is
	/// never used, so references in it are neither replaced nor checked: routers
	/// put URLs with a bare `&` there.
	@_lifetime(self: copy self)
	private mutating func attributes() throws(XMLReaderError) -> Bool {
		while true {
			let spaced = skipSpace()
			if take("/>") { return true }
			if take(">") { return false }
			guard spaced else { throw .malformed }
			_ = try name()
			skipSpace()
			guard take("=") else { throw .malformed }
			skipSpace()
			guard position < bytes.count, [UInt8(ascii: "\""), UInt8(ascii: "'")].contains(bytes[position]) else {
				throw .malformed
			}
			let quote = bytes[position]
			position += 1
			while position < bytes.count, bytes[position] != quote {
				guard bytes[position] != UInt8(ascii: "<") else { throw .malformed }
				position += 1
			}
			guard position < bytes.count else { throw .malformed }
			position += 1
		}
	}

	/// Text up to the next markup, with references replaced.
	@_lifetime(self: copy self)
	private mutating func characters() throws(XMLReaderError) -> [UInt8] {
		var result: [UInt8] = []
		while position < bytes.count, bytes[position] != UInt8(ascii: "<") {
			if bytes[position] == UInt8(ascii: "&") {
				position += 1
				result += try reference()
			} else {
				result.append(bytes[position])
				position += 1
			}
		}
		return result
	}

	/// The text after `&`: one of XML's five entities or a character number.
	@_lifetime(self: copy self)
	private mutating func reference() throws(XMLReaderError) -> [UInt8] {
		let start = position
		// The longest valid reference is #x10FFFF; allow some leading zeroes.
		while position < bytes.count, position - start < 16, bytes[position] != UInt8(ascii: ";") { position += 1 }
		let text = try string(copy(start..<position))
		guard take(";") else { throw .malformed }
		switch text {
		case "lt": return [UInt8(ascii: "<")]
		case "gt": return [UInt8(ascii: ">")]
		case "amp": return [UInt8(ascii: "&")]
		case "quot": return [UInt8(ascii: "\"")]
		case "apos": return [UInt8(ascii: "'")]
		default: break
		}
		guard text.hasPrefix("#") else { throw .unsupported }
		let hexadecimal = text.hasPrefix("#x")
		let digits = text.dropFirst(hexadecimal ? 2 : 1)
		guard digits.utf8.first != UInt8(ascii: "+"), digits.utf8.first != UInt8(ascii: "-"),
			let number = UInt32(digits, radix: hexadecimal ? 16 : 10), number != 0,
			let scalar = Unicode.Scalar(number)
		else { throw .malformed }
		return Array(String(Character(scalar)).utf8)
	}

	@_lifetime(self: copy self)
	private mutating func name() throws(XMLReaderError) -> String {
		let start = position
		while position < bytes.count, bytes[position].isXMLName { position += 1 }
		// Names begin with a letter, an underscore, a colon or a non-ASCII character.
		guard position > start, !(UInt8(ascii: "-")...UInt8(ascii: "9")).contains(bytes[start]) else {
			throw .malformed
		}
		return try string(copy(start..<position))
	}

	/// Go decodes only UTF-8 without a configured character set reader.
	private func checkEncoding(_ instruction: [UInt8]) throws(XMLReaderError) {
		let text = try string(instruction)
		// `<?xml-stylesheet ...?>` and other instructions have no encoding.
		guard text.hasPrefix("xml"), text.utf8.dropFirst(3).first?.isXMLSpace == true else { return }
		// Pseudo-attributes: a name, `=` with optional space around it, a quoted value.
		var rest = text.utf8.dropFirst(3)
		while true {
			rest = rest.drop(while: \.isXMLSpace)
			guard !rest.isEmpty else { return }
			let name = rest.prefix(while: \.isXMLName)
			rest = rest.dropFirst(name.count).drop(while: \.isXMLSpace)
			guard !name.isEmpty, rest.popFirst() == UInt8(ascii: "=") else { throw .malformed }
			rest = rest.drop(while: \.isXMLSpace)
			guard let quote = rest.popFirst(), quote == UInt8(ascii: "\"") || quote == UInt8(ascii: "'"),
				let end = rest.firstIndex(of: quote)
			else { throw .malformed }
			let value = rest[..<end]
			rest = rest[rest.index(after: end)...]
			if name.elementsEqual("encoding".utf8), String(Substring(value)).lowercased() != "utf-8" {
				throw .unsupported
			}
		}
	}

	/// The bytes before `end`, moving past it.
	@_lifetime(self: copy self)
	private mutating func through(_ end: StaticString) throws(XMLReaderError) -> [UInt8] {
		let start = position
		while position < bytes.count {
			let stop = position
			if take(end) { return copy(start..<stop) }
			position += 1
		}
		throw .malformed
	}

	@_lifetime(self: copy self)
	private mutating func take(_ literal: StaticString) -> Bool {
		let text = literal.description.utf8
		guard bytes.count - position >= text.count else { return false }
		var index = position
		for byte in text {
			guard bytes[index] == byte else { return false }
			index += 1
		}
		position = index
		return true
	}

	@discardableResult
	@_lifetime(self: copy self)
	private mutating func skipSpace() -> Bool {
		let start = position
		while position < bytes.count, bytes[position].isXMLSpace { position += 1 }
		return position > start
	}

	private func copy(_ range: Range<Int>) -> [UInt8] {
		range.map { bytes[$0] }
	}

	private func string(_ bytes: some Collection<UInt8>) throws(XMLReaderError) -> String {
		guard let text = String(validating: bytes, as: UTF8.self) else { throw .malformed }
		return text
	}
}

extension UInt8 {
	fileprivate var isXMLSpace: Bool { self == 0x20 || self == 0x09 || self == 0x0a || self == 0x0d }

	/// ASCII name characters, and every non-ASCII byte; UTF-8 is validated later.
	fileprivate var isXMLName: Bool {
		switch self {
		case UInt8(ascii: "a")...UInt8(ascii: "z"), UInt8(ascii: "A")...UInt8(ascii: "Z"),
			UInt8(ascii: "0")...UInt8(ascii: "9"), UInt8(ascii: "_"), UInt8(ascii: ":"), UInt8(ascii: "-"),
			UInt8(ascii: "."), 0x80...:
			true
		default: false
		}
	}
}

extension [UInt8] {
	fileprivate var trimmingXMLSpace: ArraySlice<UInt8> {
		guard let first = firstIndex(where: { !$0.isXMLSpace }), let last = lastIndex(where: { !$0.isXMLSpace }) else {
			return []
		}
		return self[first...last]
	}
}

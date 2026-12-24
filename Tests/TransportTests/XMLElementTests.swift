// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
@testable import TransportNative

@Suite("Gateway XML")
struct XMLElementTests {
	private func parse(_ text: String) throws(XMLReaderError) -> XMLElement {
		try XMLElement(document: Array(text.utf8).span)
	}

	@Test("Names lose their prefix; text joins across markup and is trimmed")
	func structure() throws {
		let root = try parse(
			"\u{feff}<?xml version='1.0' encoding=\"UTF-8\"?>\n<!-- a < b -->\n<s:a xmlns:s=\"urn:x\" k = 'v>' >"
				+ " one <!-- x --><b/>&amp;<![CDATA[ <two> ]]> <c d='1'>  </c ><b>3</b></s:a> trailing <"
		)
		#expect(root.name == "a")
		#expect(root.text == "one & <two>")
		#expect(root.children.map(\.name) == ["b", "c", "b"])
		#expect(root.first("b")?.text == "")
		#expect(root.children[2].text == "3")
		#expect(root.first("c")?.text == "")
		#expect(root.first("missing") == nil)
	}

	@Test("Predefined and numeric references are replaced; é stays whole")
	func references() throws {
		#expect(try parse("<a>&lt;&gt;&quot;&apos;&#65;&#x42;&#x1F600;é</a>").text == "<>\"'AB😀é")
	}

	@Test(
		"Malformed documents fail",
		arguments: [
			"", "text", "<a>", "<a></b>", "<a:x></b:x>", "</a>", "<a", "<a b></a>", "<a b=c></a>", "<a b='1></a>",
			"<a b='<'></a>", "<a b='1'c='2'/>", "<1a/>", "<a>&amp</a>", "<a>&#0;</a>", "<a>&#xD800;</a>",
			"<a>&#+5;</a>",
			"<a>&#;</a>", "<a><!-- </a>", "<a><![CDATA[</a>", "x<a/>", "< a/>", "<a/ >", "<?xml",
		]
	)
	func malformed(text: String) {
		#expect(throws: XMLReaderError.malformed) { try parse(text) }
	}

	@Test(
		"Document types, custom entities and other encodings are refused",
		arguments: [
			"<!DOCTYPE a [<!ENTITY x 'y'>]><a>&x;</a>", "<a>&x;</a>", "<?xml version='1.0' encoding='ISO-8859-1'?><a/>",
			"<?xml version='1.0' encoding = 'ISO-8859-1'?><a/>",
			"<?xml\tversion='1.0'\n\tencoding\n=\t\"latin1\" ?><a/>",
		]
	)
	func unsupported(text: String) {
		#expect(throws: XMLReaderError.unsupported) { try parse(text) }
	}

	@Test(
		"Invalid UTF-8 fails wherever it is",
		arguments: [
			("<a>", "</a>"), ("<!-- ", " --><a/>"), ("<a><!-- ", " --></a>"), ("<a b='", "'/>"), ("<?x ", "?><a/>"),
			("<a><![CDATA[", "]]></a>"), ("<a", "/>"),
		]
	)
	func encoding(before: String, after: String) throws {
		let bytes = Array(before.utf8) + [0xc3] + Array(after.utf8)
		#expect(throws: XMLReaderError.malformed) { try XMLElement(document: bytes.span) }
		_ = try parse(before + "é" + after)
	}

	@Test(
		"A UTF-8 declaration is accepted however it is spaced; other instructions are skipped",
		arguments: [
			"<?xml version = '1.0' encoding = 'utf-8' standalone='yes' ?><a/>", "<?xml\nversion='1.0'?><a/>",
			"<?xml-stylesheet encoding='latin1'?><a/>", "<?other encoding='latin1'?><a/>",
			"<?xml version='encoding=latin1'?><a/>",
		]
	)
	func declaration(text: String) throws {
		#expect(try parse(text).name == "a")
	}

	@Test("References in attribute values are skipped unread, since the value is dropped")
	func attributeReferences() throws {
		#expect(try parse("<a u='http://192.168.1.1/?x=1&y=2' v='&unknown;'>&amp;</a>").text == "&")
	}

	@Test("Size, depth and element count are bounded")
	func limits() throws {
		let depth = XMLElement.maximumDepth
		func nested(_ count: Int) -> String {
			String(repeating: "<a>", count: count) + String(repeating: "</a>", count: count)
		}
		_ = try parse(nested(depth))
		#expect(throws: XMLReaderError.limitExceeded) { try parse(nested(depth + 1)) }
		func wide(_ count: Int) -> String { "<a>" + String(repeating: "<b/>", count: count) + "</a>" }
		#expect(try parse(wide(XMLElement.maximumElements - 1)).children.count == XMLElement.maximumElements - 1)
		#expect(throws: XMLReaderError.limitExceeded) { try parse(wide(XMLElement.maximumElements)) }
		let padding = String(repeating: " ", count: XMLElement.maximumBytes - 4)
		_ = try parse(padding + "<a/>")
		#expect(throws: XMLReaderError.limitExceeded) { try parse(padding + " <a/>") }
	}
}

// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import TransportNative

// Go v1.106.3 net/portmapper/fuzz_test.go covers these parsers; the XML reader is this package's own.
extension ParserFuzz {
	static func portMapping(_ bytes: Span<UInt8>) {
		if let response = NATPMP.Response(bytes) {
			precondition(bytes[0] == 0 && response.epoch == dword(bytes, 4))
			switch response.reply {
			case .publicAddress: precondition(bytes.count == 12)
			case .mapped(let internalPort, let externalPort, let lifetime):
				precondition(bytes.count == 16 && lifetime == dword(bytes, 12))
				precondition(internalPort == word(bytes, 8) && externalPort == word(bytes, 10))
			case .other: break
			}
		}
		if let response = PCP.Response(bytes) {
			precondition(bytes.count >= 24 && bytes[0] == 2)
			precondition(response.lifetime == dword(bytes, 4) && response.epoch == dword(bytes, 8))
		}
		if let response = PCP.MapResponse(bytes) {
			precondition(bytes.count >= 60 && response.externalPort == word(bytes, 42))
		}
		_ = UPnPDiscoveryResponse(datagram: (0..<bytes.count).map { bytes[$0] })
		do throws(XMLReaderError) {
			let root = try XMLElement(document: bytes)
			precondition(depth(root) <= XMLElement.maximumDepth && !root.name.isEmpty)
		} catch {}
	}

	private static func depth(_ element: XMLElement) -> Int {
		1 + (element.children.map(depth).max() ?? 0)
	}
}

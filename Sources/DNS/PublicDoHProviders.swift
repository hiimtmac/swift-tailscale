// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// The table is generated from the active addDoH calls in Go’s order.
package import BART
import Control

/// Well-known public DNS-over-HTTPS providers and their addresses, so an
/// `https://` resolver is reached without resolving its own name.
package enum PublicDoHProviders {
	/// One provider per line: its base URL, then its addresses.
	private static let table = """
		https://cloudflare-dns.com/dns-query 1.1.1.1 1.0.0.1 2606:4700:4700::1111 2606:4700:4700::1001
		https://security.cloudflare-dns.com/dns-query 1.1.1.2 1.0.0.2 2606:4700:4700::1112 2606:4700:4700::1002
		https://family.cloudflare-dns.com/dns-query 1.1.1.3 1.0.0.3 2606:4700:4700::1113 2606:4700:4700::1003
		https://dns.google/dns-query 8.8.8.8 8.8.4.4 2001:4860:4860::8888 2001:4860:4860::8844
		https://dns.quad9.net/dns-query 9.9.9.9 149.112.112.112 2620:fe::fe 2620:fe::9
		https://dns11.quad9.net/dns-query 9.9.9.11 149.112.112.11 2620:fe::11 2620:fe::fe:11
		https://dns10.quad9.net/dns-query 9.9.9.10 149.112.112.10 2620:fe::10 2620:fe::fe:10
		https://dns.mullvad.net/dns-query 194.242.2.2 2a07:e340::2
		https://adblock.dns.mullvad.net/dns-query 194.242.2.3 2a07:e340::3
		https://base.dns.mullvad.net/dns-query 194.242.2.4 2a07:e340::4
		https://extended.dns.mullvad.net/dns-query 194.242.2.5 2a07:e340::5
		https://family.dns.mullvad.net/dns-query 194.242.2.6 2a07:e340::6
		https://all.dns.mullvad.net/dns-query 194.242.2.9 2a07:e340::9
		https://wikimedia-dns.org/dns-query 185.71.138.138 2001:67c:930::1
		https://freedns.controld.com/p0 76.76.2.0 76.76.10.0 2606:1a40:: 2606:1a40:1::
		https://freedns.controld.com/p1 76.76.2.1 76.76.10.1 2606:1a40::1 2606:1a40:1::1
		https://freedns.controld.com/p2 76.76.2.2 76.76.10.2 2606:1a40::2 2606:1a40:1::2
		https://freedns.controld.com/p3 76.76.2.3 76.76.10.3 2606:1a40::3 2606:1a40:1::3
		https://freedns.controld.com/family 76.76.2.4 76.76.10.4 2606:1a40::4 2606:1a40:1::4
		https://private.canadianshield.cira.ca/dns-query 149.112.121.10 149.112.122.10 2620:10a:80bb::10 2620:10a:80bc::10
		https://protected.canadianshield.cira.ca/dns-query 149.112.121.20 149.112.122.20 2620:10a:80bb::20 2620:10a:80bc::20
		https://family.canadianshield.cira.ca/dns-query 149.112.121.30 149.112.122.30 2620:10a:80bb::30 2620:10a:80bc::30
		"""

	private static let byBase: [String: [IPAddress]] = {
		var result: [String: [IPAddress]] = [:]
		for line in table.split(separator: "\n") {
			let fields = line.split(separator: " ")
			guard let base = fields.first else { continue }
			// The table is fixed text; every address parses.
			result[String(base)] = fields.dropFirst().compactMap { try? IPAddressText(String($0)).address }
		}
		return result
	}()

	/// Go's `DoHIPsOfBase`: the table, then NextDNS profiles (anycast addresses,
	/// with the profile ID in the low IPv6 bytes) and Control D.
	package static func addresses(ofBase base: String) -> [IPAddress] {
		if let known = byBase[base], !known.isEmpty { return known }
		if base.hasPrefix(nextDNSBase) {
			var profile = base.dropFirst(nextDNSBase.count)
			if let end = profile.firstIndex(where: { $0 == "/" || $0 == "?" }) { profile = profile[..<end] }
			if let id = hexBytes(profile), !id.isEmpty, id.count <= 12 {
				return [
					.v4([45, 90, 28, 0]), .v4([45, 90, 30, 0]),
					nextDNSv6(prefix: [0x2A, 0x07, 0xA8, 0xC0], id: id),
					nextDNSv6(prefix: [0x2A, 0x07, 0xA8, 0xC1], id: id),
				]
			}
		}
		if base.hasPrefix("https://dns.controld.com/") {
			return ["76.76.2.22", "76.76.10.22", "2606:1a40::22", "2606:1a40:1::22"].compactMap {
				try? IPAddressText($0).address
			}
		}
		return []
	}

	private static let ofAddress: [IPAddress: String] = {
		var result: [IPAddress: String] = [:]
		for (base, addresses) in byBase {
			for address in addresses { result[address] = base }
		}
		return result
	}()

	/// Go's `DoHEndpointFromIP`: the DoH base URL a well-known resolver
	/// address also serves, and whether it serves only DoH (no port 53).
	/// NextDNS's 2a07:a8c0::/33 and 2a07:a8c1::/33 encode the profile ID in
	/// the address bytes after the /32 prefix. Control D's ID-encoded
	/// addresses are plain port-53 resolvers, so they are not upgraded.
	package static func endpoint(of address: IPAddress) -> (base: String, dohOnly: Bool)? {
		if let base = ofAddress[address] { return (base, false) }
		// 2a07:a8c0::/33 or 2a07:a8c1::/33: 32 fixed bits, then a clear high bit.
		guard case .v6(let bytes) = address, bytes[0] == 0x2A, bytes[1] == 0x07, bytes[2] == 0xA8,
			bytes[3] & 0xFE == 0xC0, bytes[4] & 0x80 == 0
		else { return nil }
		// Bytes 4..<16, leading zero bytes dropped, as two hex digits each.
		let id = (4..<16).map { bytes[$0] }.drop { $0 == 0 }
		let hex = id.map { byte in
			let text = String(byte, radix: 16)
			return text.count == 1 ? "0" + text : text
		}
		return (nextDNSBase + hex.joined(), true)
	}

	private static let nextDNSBase = "https://dns.nextdns.io/"

	private static func nextDNSv6(prefix: [UInt8], id: [UInt8]) -> IPAddress {
		var bytes = InlineArray<16, UInt8>(repeating: 0)
		for (index, byte) in prefix.enumerated() { bytes[index] = byte }
		for (index, byte) in id.enumerated() { bytes[16 - id.count + index] = byte }
		return .v6(bytes)
	}

	/// Go's `hex.DecodeString`: pairs of ASCII hex digits, nothing else.
	private static func hexBytes(_ text: Substring) -> [UInt8]? {
		let digits = Array(text.utf8)
		guard digits.count % 2 == 0 else { return nil }
		var bytes: [UInt8] = []
		for pair in stride(from: 0, to: digits.count, by: 2) {
			guard let high = hexValue(digits[pair]), let low = hexValue(digits[pair + 1]) else { return nil }
			bytes.append(high << 4 | low)
		}
		return bytes
	}

	private static func hexValue(_ digit: UInt8) -> UInt8? {
		switch digit {
		case UInt8(ascii: "0")...UInt8(ascii: "9"): digit - UInt8(ascii: "0")
		case UInt8(ascii: "a")...UInt8(ascii: "f"): digit - UInt8(ascii: "a") + 10
		case UInt8(ascii: "A")...UInt8(ascii: "F"): digit - UInt8(ascii: "A") + 10
		default: nil
		}
	}
}

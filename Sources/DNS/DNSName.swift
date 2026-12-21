// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale.com v1.106.3 util/dnsname/dnsname.go (ToFQDN).

/// DNS name validation as Go's `dnsname` package does it.
package enum DNSName {
	/// Go's `dnsname.ToFQDN`: `name` without one leading and one trailing dot,
	/// its case kept; the root (`""` or `"."`) is the empty string. Nil for a
	/// name longer than 253 bytes, a label that is empty or longer than 63
	/// bytes, or a space or control character, which Go rejects so control
	/// cannot inject OS resolver configuration lines.
	package static func validated(_ name: String) -> String? {
		var bytes = Array(name.utf8)
		if bytes.first == UInt8(ascii: ".") { bytes.removeFirst() }
		if bytes.last == UInt8(ascii: ".") { bytes.removeLast() }
		guard !bytes.isEmpty else { return "" }
		guard bytes.count < 254, !bytes.contains(where: { $0 <= 0x20 || $0 == 0x7f }) else { return nil }
		// Go checks every label but the last; a last label over 63 bytes is not
		// a valid name either.
		let labels = bytes.split(separator: UInt8(ascii: "."), omittingEmptySubsequences: false)
		guard !labels.contains(where: { $0.isEmpty || $0.count > 63 }) else { return nil }
		return String(decoding: bytes, as: UTF8.self)
	}
}

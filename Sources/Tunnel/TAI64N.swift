// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// WireGuard's intentionally UTC-based TAI64N approximation, used as an ordered
/// anti-replay counter, never as a remote wall-clock reading.
package struct TAI64N: Comparable, Sendable {
	package let seconds: UInt64
	package let nanoseconds: UInt32
	// TAI64 label 2^62, plus WireGuard's fixed 10-second TAI offset.
	private static let base: UInt64 = 0x4000_0000_0000_000a

	package init(
		seconds: UInt64,
		nanoseconds: UInt32
	) {
		self.seconds = seconds
		self.nanoseconds = nanoseconds
	}

	/// Wall time is supplied by the caller, independently of the monotonic Clock
	/// used for deadlines. Negative fractional times are normalized before masking.
	package init(unixTime: Duration) {
		let parts = unixTime.components
		let negativeFraction = parts.attoseconds < 0
		let whole = parts.seconds - (negativeFraction ? 1 : 0)
		seconds = Self.base &+ UInt64(bitPattern: whole)
		let nanos = parts.attoseconds / 1_000_000_000 + (negativeFraction ? 1_000_000_000 : 0)
		// wireguard-go whitening: clear the low 24 bits (about 16.8 ms granularity).
		nanoseconds = UInt32(nanos) & 0xff00_0000
	}

	package init(bytes: InlineArray<12, UInt8>) {
		seconds = bytes.span.bytes.load(fromByteOffset: 0, as: UInt64.self).bigEndian
		nanoseconds = bytes.span.bytes.load(fromByteOffset: 8, as: UInt32.self).bigEndian
	}

	package var bytes: InlineArray<12, UInt8> {
		InlineArray { i in
			i < 8
				? UInt8(truncatingIfNeeded: seconds >> ((7 - i) * 8))
				: UInt8(truncatingIfNeeded: nanoseconds >> ((11 - i) * 8))
		}
	}

	package func clamped(after minimum: Self) -> Self {
		guard self <= minimum else { return self }
		let (nanos, carry) = minimum.nanoseconds.addingReportingOverflow(0x0100_0000)
		return Self(seconds: minimum.seconds + (carry ? 1 : 0), nanoseconds: nanos & 0xff00_0000)
	}

	package static func < (
		lhs: Self,
		rhs: Self
	) -> Bool {
		lhs.seconds < rhs.seconds || (lhs.seconds == rhs.seconds && lhs.nanoseconds < rhs.nanoseconds)
	}
}

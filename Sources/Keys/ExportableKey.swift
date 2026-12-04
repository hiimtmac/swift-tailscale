// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package protocol ExportableKey: ~Copyable, Sendable {
	static var textPrefix: String { get }

	init(text: String) throws(KeyParseError)

	associatedtype RawBytes

	init(bytes: RawBytes) throws(KeyImportError)

	func copyBytes() -> RawBytes

	func clone() -> Self

	func withBytes<Result: ~Copyable, E: Error>(
		_ body: (Span<UInt8>) throws(E) -> Result
	) throws(E) -> Result

	var debugDescription: String { get }
}

extension ExportableKey where Self: ~Copyable {
	package func export() -> Export<Self> {
		Export(clone())
	}
}

/// Audit marker for the native Crypto storage's final-owner erasure contract.
/// Source and optimized cleanup checks live in scripts/checks/check-key-erasure.sh.
/// This conformance alone is not evidence of erasure.
protocol ZeroizeOnDrop: ~Copyable {}

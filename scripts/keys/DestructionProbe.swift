// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Compile-only caller used by check-key-erasure.sh; not a product API.
package func keyDestructionProbe(_ input: InlineArray<32, UInt8>) throws(KeyImportError) -> UInt8 {
	let key = try NodePrivateKey(bytes: input)
	return key.withBytes { $0[0] }
}

package func exportDestructionProbe(_ input: InlineArray<32, UInt8>) throws(KeyImportError) -> UInt8 {
	let exported = try Export<NodePrivateKey>(bytes: input)
	return exported.withBytes { $0[31] }
}

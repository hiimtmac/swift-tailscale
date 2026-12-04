// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs v0.6.1, ts_keys/src/lib.rs and src/macros.rs.

import Testing

@testable import Keys

@Suite("ts_keys::tests")
struct KeyReferenceTests {
	@Test("test_zeroize")
	func zeroize() {
		func assertImplements<Key: ZeroizeOnDrop & ~Copyable>(_: Key.Type) {}

		assertImplements(DiscoPrivateKey.self)
		assertImplements(MachinePrivateKey.self)
		assertImplements(NetworkLockPrivateKey.self)
		assertImplements(NodePrivateKey.self)
	}
}

@Suite("Keys::private_storage")
struct PrivateKeyTests {
	@Test("clone_outlives_its_source")
	func cloneLifetime() throws {
		func makeClone() throws(KeyImportError) -> NodePrivateKey {
			let key = try NodePrivateKey(bytes: InlineArray { UInt8($0 * 7) })
			return key.clone()
		}

		let key = try makeClone()
		key.withBytes { bytes in
			for i in 0..<32 { #expect(bytes[i] == UInt8(i * 7)) }
		}
	}

	@Test("import_copies_input_and_clone_retains_immutable_native_storage")
	func ownership() throws {
		func requireSendable<Key: Sendable & ~Copyable>(_ key: borrowing Key) {}

		var input = InlineArray<32, UInt8>(repeating: 0xA5)
		let key = try NodePrivateKey(bytes: input)
		input[0] = 0
		let cloned = key.clone()
		requireSendable(key)
		requireSendable(cloned)
		let same = key == cloned
		#expect(same)
		key.withBytes { bytes in
			#expect(bytes.count == 32)
			#expect(bytes[0] == 0xA5)
		}
		cloned.withBytes { bytes in #expect(bytes[31] == 0xA5) }
	}

	@Test("move_and_return_preserve_secret")
	func move() throws {
		func transfer(_ key: consuming NodePrivateKey) -> NodePrivateKey {
			key
		}

		let key = try transfer(NodePrivateKey(bytes: InlineArray(repeating: 7)))
		key.withBytes { bytes in
			#expect(bytes[0] == 7)
			#expect(bytes[31] == 7)
		}
	}

	@Test("private_diagnostics_are_redacted")
	func redaction() throws {
		let disco = try DiscoPrivateKey(bytes: InlineArray(repeating: 0xA5))
		let machine = try MachinePrivateKey(bytes: InlineArray(repeating: 0xA5))
		let lock = try NetworkLockPrivateKey(seed: InlineArray(repeating: 0xA5))
		let node = try NodePrivateKey(bytes: InlineArray(repeating: 0xA5))
		#expect(disco.description == "privkey:[redacted]")
		#expect(machine.debugDescription == "privkey:[redacted]")
		#expect(lock.description == "nlpriv:[redacted]")
		#expect(node.debugDescription == "privkey:[redacted]")
	}

	@Test("all_bytes_participate_in_equality", arguments: 0..<32)
	func equality(index: Int) throws {
		let input = InlineArray<32, UInt8>(repeating: 0)
		var changed = input
		changed[index] = 1
		let lhs = try NodePrivateKey(bytes: input)
		let rhs = try NodePrivateKey(bytes: changed)
		let equal = lhs == rhs
		#expect(!equal)
	}

	@Test("scoped_borrows_preserve_typed_errors_and_noncopyable_results")
	func scopedBorrow() throws {
		enum ReadFailure: Error { case stopped }
		struct ReadResult: ~Copyable { let first: UInt8 }
		let key = try NodePrivateKey(bytes: InlineArray(repeating: 19))
		let result = key.withBytes { ReadResult(first: $0[0]) }
		#expect(result.first == 19)
		do {
			try key.withBytes { _ throws(ReadFailure) in throw .stopped }
			Issue.record("expected the reader's error")
		} catch {
			#expect(error == .stopped)
		}
		let retained = key.withBytes { $0[31] }
		#expect(retained == 19)
	}

	@Test("explicit_export_and_import_retain_native_storage")
	func exportImport() throws {
		func makeExport() throws(KeyImportError) -> Export<NodePrivateKey> {
			let key = try NodePrivateKey(bytes: InlineArray(repeating: 42))
			return key.export()
		}

		let exported = try makeExport()
		let imported = exported.importKey()
		imported.withBytes { bytes in
			#expect(bytes[0] == 42)
			#expect(bytes[31] == 42)
		}
		#expect(exported.debugDescription == "privkey:[redacted]")
		exported.withBytes { bytes in #expect(bytes[0] == 42) }
	}
}

// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from Go v1.106.3 tka/sig_test.go (TestDecodeWrappedAuthkey, TestResignNKS).
import Keys
import PlatformFoundation
import Testing

@testable import TailnetLock

@Suite("tka signing")
final class SigningTests {
	private let trusted = NetworkLockPrivateKey()
	private let node = NetworkLockPrivateKey()

	private func bytes(_ key: NetworkLockPublicKey) -> [UInt8] {
		let bytes = key.copyBytes()
		return (0..<32).map { bytes[$0] }
	}

	private func authority() throws -> Authority {
		let state = LockState(
			disablementValues: [Array(repeating: 0, count: 32)],
			keys: [LockKey(votes: 1, publicKey: bytes(trusted.publicKey))]
		)
		var genesis = AUM(kind: .checkpoint, state: state)
		genesis.signatures = [
			AUM.Signature(
				keyID: bytes(trusted.publicKey),
				signature: try trusted.signature(for: genesis.signatureDigest.bytes)
			)
		]
		return try Authority(bootstrap: genesis)
	}

	private func direct(_ nodeKey: NodePublicKey) throws -> NodeKeySignature {
		var signature = NodeKeySignature(
			kind: NodeKeySignature.Kind.direct,
			publicKey: NodeKeySignature.binary(nodeKey),
			keyID: bytes(trusted.publicKey),
			wrappingPublicKey: bytes(node.publicKey)
		)
		signature.signature = try trusted.signature(for: signature.signatureDigest.bytes)
		return signature
	}

	@Test("TestResignNKS: every rotation is authorized, and long chains are trimmed")
	func resign() throws {
		let authority = try authority()
		let original = NodeKeyPair().publicKey
		var signature = try direct(original).serialized()
		var previous = [original]
		for count in 1...20 {
			let next = NodeKeyPair().publicKey
			signature = try NodeKeySignature.resigning(signature, for: next, with: node)
			let rotation = try #require(try authority.authorize(next, signature: signature.span))
			// Go keeps the newest keys and the original: at most 15 in all.
			let expected = previous.count > 15 ? Array(previous[..<14]) + [original] : previous
			#expect(rotation.previousNodeKeys == expected, "rotation \(count)")
			#expect(rotation.initial.kind == NodeKeySignature.Kind.direct)
			previous = [next] + expected
			// The same key needs no new signature.
			#expect(try NodeKeySignature.resigning(signature, for: next, with: node) == signature)
		}
	}

	@Test("A rotation signed by another node's key is refused")
	func wrongKey() throws {
		let (old, new) = (NodeKeyPair().publicKey, NodeKeyPair().publicKey)
		let signature = try NodeKeySignature.resigning(
			direct(old).serialized(),
			for: new,
			with: NetworkLockPrivateKey()
		)
		#expect(throws: TailnetLockError.invalidSignature) {
			try authority().authorize(new, signature: signature.span)
		}
	}

	private static let goWrapped =
		"tskey-auth-k7UagY1CNTRL-ZZZZZ--TLpAEDA1ggnXuw4/fWnNWUwcoOjLemhOvml1juMl5lhLmY5sBUsj8EWEAfL2gdeD9g8VDw5tgcxCiHGlEb67BgU2DlFzZApi4LheLJraA+pYjTGChVhpZz1iyiBPD+U2qxDQAbM3+WFY0EBlggxmVqG53Hu0Rg+KmHJFMlUhfgzo+AQP6+Kk9GzvJJOs4-k36RdoSFqaoARfQo0UncHAV0t3YTqrkD5r/z2jTrE43GZWobnce7RGD4qYckUyVSF+DOj4BA/r4qT0bO8kk6zg"

	@Test("TestDecodeWrappedAuthkey")
	func decodeWrapped() throws {
		let wrapped = try #require(WrappedAuthKey(Self.goWrapped))
		#expect(wrapped.authKey == "tskey-auth-k7UagY1CNTRL-ZZZZZ")
		let signer = LockKey(votes: 1, publicKey: wrapped.credential.keyID)
		try signer.verify(wrapped.credential.signature, digest: wrapped.credential.signatureDigest)
		// The private half matches: it signs for the key the credential names.
		let nodeKey = NodeKeyPair().publicKey
		let signed = try wrapped.sign(nodeKey)
		let signature = try NodeKeySignature(serialized: signed.span)
		try signature.verify(nodeKey: NodeKeySignature.binary(nodeKey), trusted: signer)
	}

	@Test(
		"Ordinary and malformed keys are used as they stand",
		arguments: [
			"tskey-32mjsdkdsffds9o87dsfkjlh", "", "tskey--TL", "tskey--TLoAE", "tskey--TLoAE-",
			"tskey--TL!!-AAAA", "tskey--TLpAED-AAAA", "tskey--TLoAE=-AAAA",
		]
	)
	func unwrapped(_ text: String) throws {
		#expect(WrappedAuthKey(text) == nil)
		let registration = try LockRegistration(
			authKey: text,
			nodeKey: NodeKeyPair().publicKey,
			networkLockKey: node
		)
		#expect(registration.authKey == text && registration.nodeKeySignature == nil)
	}

	@Test("Registration prefers an expired key's signature to the auth key's credential")
	func registration() throws {
		let (old, new) = (NodeKeyPair().publicKey, NodeKeyPair().publicKey)
		let fresh = try LockRegistration(authKey: Self.goWrapped, nodeKey: new, networkLockKey: node)
		#expect(fresh.authKey == "tskey-auth-k7UagY1CNTRL-ZZZZZ")
		let freshSignature = try #require(fresh.nodeKeySignature)
		let credential = try NodeKeySignature(serialized: freshSignature.span)
		#expect(credential.nested?.kind == NodeKeySignature.Kind.credential)

		let rotated = try LockRegistration(
			authKey: Self.goWrapped,
			nodeKey: new,
			networkLockKey: node,
			expiredSignature: direct(old).serialized()
		)
		let signature = try #require(rotated.nodeKeySignature)
		#expect(try authority().authorize(new, signature: signature.span)?.previousNodeKeys == [old])

		let failed = try LockRegistration(
			authKey: nil,
			nodeKey: new,
			networkLockKey: node,
			expiredSignature: [0xff]
		)
		#expect(failed.nodeKeySignature == nil && failed.resigningFailure != nil)
	}

	@Test("A pair whose public half does not match its seed refuses to sign")
	func inconsistentPair() throws {
		var bytes = node.copyBytes()
		bytes[63] ^= 1
		let key = try NetworkLockPrivateKey(bytes: bytes)
		#expect(throws: KeyImportError.invalidKeyMaterial) { try key.signature(for: [1]) }
	}

	@Test("A wrapped signature that is not a credential fails instead of registering unsigned")
	func notACredential() throws {
		let signature = Data(try direct(NodeKeyPair().publicKey).serialized()).base64EncodedString()
		let exported = node.copyBytes()
		let secret = Data((0..<64).map { exported[$0] }).base64EncodedString()
		let text = "tskey-auth-x--TL\(signature)-\(secret)".replacing("=", with: "")
		#expect(throws: TailnetLockError.malformedSignature("not a credential")) {
			try LockRegistration(authKey: text, nodeKey: NodeKeyPair().publicKey, networkLockKey: node)
		}
	}
}

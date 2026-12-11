// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from Go Tailcat e00cdde: tailcat_test.go (TestAddrPresharedKey's JSON
// round trip) plus the pinned Go json.Unmarshal/Marshal identity fixture.

import Keys
import PlatformFoundation
import Testing

@testable import Tailcat

@Suite("tailcat identity")
struct IdentityTests {
	@Test("Go identity JSON loads and re-exports byte-for-byte as Go does")
	func goFixture() throws {
		let rows = fixtureRows(identityCases)
		#expect(rows.count == 11)
		for row in rows {
			let input = hexBytes(row[0])
			let result = row[1].split(separator: ";", omittingEmptySubsequences: false)
			let parsed = Result { () throws(TailcatError) in
				let identity = try Identity(json: input)
				return (identity.json(), identity.discoPublicKey)
			}
			switch (result.first, parsed) {
			case ("err", .failure):
				break
			case ("ok", .success(let (exported, disco))):
				// Swift derives the stored public keys from the private key; Go
				// keeps a stored zero disco key (and replaces it when serving).
				let expected = String(decoding: hexBytes(result[3]), as: UTF8.self)
					.replacing("discokey:" + String(repeating: "0", count: 64), with: disco)
				#expect(String(decoding: exported, as: UTF8.self) == expected)
			case ("ok", .failure) where result[1].hasSuffix(String(repeating: "0", count: 64)):
				// Go treats a missing or zero private key as "generate one"; Swift
				// rejects the damaged identity instead (documented divergence).
				break
			default:
				Issue.record("\(String(decoding: input, as: UTF8.self)): Go \(result.first ?? ""), Swift \(parsed)")
			}
		}
	}

	@Test("TestAddrPresharedKey: the pre-shared key survives the JSON round trip in psk: form")
	func presharedKeyJSON() throws {
		let identity = Identity()
		let json = identity.json()
		#expect(String(decoding: json, as: UTF8.self).contains("\"PresharedKey\":\"psk:"))
		let back = try Identity(json: json)
		#expect(back.presharedKey == identity.presharedKey)
		#expect(back.publicKey == identity.publicKey)
		#expect(back.discoPublicKey == identity.discoPublicKey)
	}

	@Test("A new identity records RegionID -1, as Go's genkey does")
	func newIdentityRegion() {
		let identity = Identity()
		let relay = identity.relay
		let hasKey = identity.hasPresharedKey
		let json = String(decoding: identity.json(), as: UTF8.self)
		#expect(relay == .automatic)
		#expect(hasKey)
		#expect(json.contains("\"RegionID\":-1"))
	}

	@Test("A server requiring a pre-shared key generates one for an identity without it, as Go's Server.Start")
	func missingPresharedKey() async {
		let bare = Identity(key: NodeKeyPair(), presharedKey: .zero)
		let bareHasKey = bare.hasPresharedKey
		#expect(!bareHasKey)
		let server = Server(configuration: ServerConfiguration(usesPresharedKey: true), identity: bare)
		#expect(await server.runtime.presharedKey != .zero)
		// By default the server follows the identity, as Go's serve --key does.
		let following = Server(configuration: ServerConfiguration(), identity: bare)
		#expect(await following.runtime.presharedKey == .zero)
		let disabled = Server(
			configuration: ServerConfiguration(usesPresharedKey: false),
			identity: Identity(key: NodeKeyPair(), presharedKey: .zero)
		)
		#expect(await disabled.runtime.presharedKey == .zero)
	}

	@Test("A10: the server uses the identity's relay unless the configuration sets one")
	func identityRelay() async {
		let region = RelayRegion(regionID: 7, nodes: [RelayNode(hostName: "derp.example.com")])
		let identity = Identity(key: NodeKeyPair(), presharedKey: .random(), regions: [region])
		let following = Server(configuration: ServerConfiguration(), identity: identity)
		#expect(await following.runtime.relay.regions.map(\.regionID) == [7])
		let fixed = Server(configuration: ServerConfiguration(relay: .region(id: 3)), identity: identity)
		let fixedRelay = await fixed.runtime.relay
		#expect(fixedRelay.regions.isEmpty && fixedRelay.regionID == 3)
		let automatic = Server(configuration: ServerConfiguration(), identity: Identity())
		let automaticRelay = await automatic.runtime.relay
		#expect(automaticRelay.regions.isEmpty && automaticRelay.regionID == -1)
	}

	@Test("A13: a missing identity file is identityNotFound")
	func missingFile() async {
		let path = FileManager.default.temporaryDirectory.appending(path: "tailcat-missing-\(UUID()).json").path
		await #expect(throws: TailcatError.identityNotFound) { _ = try await Identity(contentsOfFile: path) }
	}

	@Test("B1: address reports the failure that ended run(), not only that the server stopped")
	func addressReportsRunFailure() async {
		let server = Server(configuration: ServerConfiguration(derpMapURL: "ftp://example.com/map"))
		await #expect(throws: TailcatError.derpMapUnavailable) { try await server.run() }
		await #expect(throws: TailcatError.derpMapUnavailable) { try await server.address }
	}

	@Test("Saved identities restart with the same address and refuse silent overwrite")
	func persistence() async throws {
		let directory = FileManager.default.temporaryDirectory.appending(path: "tailcat-identity-\(UUID())")
		defer { try? FileManager.default.removeItem(at: directory) }
		let path = directory.appending(path: "keys/server.private.json").path
		let region = RelayRegion(regionID: 7, nodes: [RelayNode(hostName: "derp.example.com")])
		let identity = Identity(key: NodeKeyPair(), presharedKey: .random(), regions: [region])
		try await identity.write(toFile: path)
		let attributes = try FileManager.default.attributesOfItem(atPath: path)
		#expect((attributes[.posixPermissions] as? Int) == 0o600)
		await #expect(throws: TailcatError.identityExists) { try await Identity().write(toFile: path) }

		let loaded = try await Identity(contentsOfFile: path)
		#expect(loaded.publicKey == identity.publicKey)
		#expect(loaded.relay == .custom(region))
		#expect(identity.serverAddress(region: region) == loaded.serverAddress(region: region))

		let replacement = Identity()
		try await replacement.write(toFile: path, overwrite: true)
		#expect(try await Identity(contentsOfFile: path).publicKey == replacement.publicKey)
	}

	@Test("Malformed identity files are rejected without echoing secrets")
	func malformed() async throws {
		let secret = "psk:" + String(repeating: "ab", count: 31) + "zz"
		for text in [
			"", "[]", "{\"Private\":\"privkey:00\"}",
			"{\"Private\":\"privkey:" + String(repeating: "11", count: 32)
				+ "\",\"Public\":{\"PresharedKey\":\"\(secret)\"}}",
		] {
			#expect(throws: TailcatError.invalidIdentity) { _ = try Identity(json: Array(text.utf8)) }
		}
		#expect(!"\(TailcatError.invalidIdentity)".contains("ab"))
		await #expect(throws: TailcatError.self) {
			_ = try await Identity(contentsOfFile: "/nonexistent/tailcat.private.json")
		}
	}

	@Test("TestGenkeyPSK: genkey's identities carry a pre-shared key in the file and address unless disabled")
	func genkeyPresharedKey() throws {
		for wanted in [true, false] {
			let identity = Identity(relay: .region(id: 1), presharedKey: wanted)
			let info = try ConnectionInfo(parsing: Address(text: identity.address))
			#expect(!info.presharedKey.isZero == wanted)
			#expect(info.regionID == 1)
			#expect(info.serverPublicKey.description == identity.publicKey)
			let back = try Identity(json: identity.json())
			#expect(back.hasPresharedKey == wanted)
			#expect(back.address == identity.address)
		}
	}

	@Test("genkey's relay choices round-trip through Go's identity JSON and the address")
	func genkeyRelays() throws {
		let custom = RelayRegion(nodes: [RelayNode(hostName: "derp.example.com")])
		for relay in [RelaySelection.automatic, .region(id: 9), .custom(custom)] {
			let identity = Identity(relay: relay)
			#expect(identity.relay == relay)
			let back = try Identity(json: identity.json())
			#expect(back.relay == relay)
			let info = try ConnectionInfo(parsing: Address(text: identity.address))
			switch relay {
			case .automatic: #expect(info.regionID == -1 && info.regions.isEmpty)
			case .region(let id): #expect(info.regionID == id && info.regions.isEmpty)
			case .custom:
				#expect(info.regionID == 0 && info.regions.map(\.nodes.first?.hostName) == ["derp.example.com"])
			}
		}
		// A client identity (genkey --client) records no relay: Go's NewPrivateKey
		// leaves RegionID 0, which its JSON omits.
		let client = Identity(relay: nil)
		#expect(client.relay == nil)
		#expect(!String(decoding: client.json(), as: UTF8.self).contains("RegionID"))
	}
}

// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
@testable import ControlNative
import Crypto
import NIOCore
import NIOHTTP1
import PlatformFoundation
@_spi(AdapterSupport) @testable import TailscaleHTTPS
import Testing
import X509

@Suite("Native ACME DNS-01", .timeLimit(.minutes(1)))
struct ACMESessionTests {
	@Test("Retry-After rejects impossible HTTP dates instead of normalizing them")
	func retryDates() throws(any Error) {
		let now = try Date.ISO8601FormatStyle().parse("2026-10-31T00:00:00Z")
		for (header, expected) in [
			("120", Duration.seconds(120)),
			("Sat, 31 Oct 2026 00:02:00 GMT", .seconds(120)),
			("Sat, 32 Oct 2026 00:02:00 GMT", nil),
			("Sat, 31 Feb 2027 00:02:00 GMT", nil),
			("Sat, 31 Oct 2026 25:02:00 GMT", nil),
			("Sat, 31 Oct 2026 x:00:02:00 GMT", nil),
			("Bad, 31 Oct 2026 00:02:00 GMT", nil),
		] as [(String, Duration?)] {
			let response = CertificateHTTP.Response(
				status: 429,
				headers: HTTPHeaders([("Retry-After", header)]),
				body: ByteBuffer()
			)
			#expect(ACMESession<ContinuousClock>.retryAfter(response, now: now) == expected)
		}
	}

	@Test("ARI uses a five-second injected deadline and joins the cancelled request")
	func renewalDeadline() async throws(any Error) {
		let clock = CertificateClock()
		let session = ACMESession(clock: clock, accountKey: P256.Signing.PrivateKey(), now: { clock.date }) {
			_,
			_,
			_ throws(ManagedHTTPSError) in
			do {
				try await clock.sleep(for: .seconds(3600))
			} catch {
				throw .cancelled
			}
			throw .invalidResponse
		}
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: ManagedHTTPSError.timedOut) {
					try await session.renewalTime(
						identifier: "key.serial",
						directoryURL: "https://ca.invalid/directory",
						random: { 0.5 }
					)
				}
			}
			#expect(await clock.waitForSleepers(2))
			await clock.advance(by: .seconds(5))
		}
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("ARI suggested windows select a bounded renewal instant", arguments: [false, true])
	func renewalInformation(invalid: Bool) async throws(any Error) {
		let session = ACMESession(clock: ContinuousClock(), accountKey: P256.Signing.PrivateKey(), now: { Date() }) {
			url,
			method,
			body throws(ManagedHTTPSError) in
			#expect(method == .GET)
			#expect(body == nil)
			let json: String
			if url.hasSuffix("/directory") {
				json =
					"{\"newNonce\":\"https://ca.invalid/nonce\",\"newAccount\":\"https://ca.invalid/account\",\"newOrder\":\"https://ca.invalid/order\",\"renewalInfo\":\"https://ca.invalid/renewal\"}"
			} else {
				#expect(url == "https://ca.invalid/renewal/key.serial")
				let fraction = invalid ? "" : ".250"
				json =
					"{\"suggestedWindow\":{\"start\":\"2026-10-31T00:00:00\(fraction)Z\",\"end\":\"2026-10-31T00:\(invalid ? "00" : "04"):00\(fraction)Z\"}}"
			}
			return .init(status: 200, headers: HTTPHeaders(), body: ByteBuffer(string: json))
		}
		if invalid {
			await #expect(throws: ManagedHTTPSError.invalidResponse) {
				try await session.renewalTime(
					identifier: "key.serial",
					directoryURL: "https://ca.invalid/directory",
					random: { 0.25 }
				)
			}
		} else {
			let selected = try await session.renewalTime(
				identifier: "key.serial",
				directoryURL: "https://ca.invalid/directory",
				random: { 0.25 }
			)
			#expect(try selected == (Date.ISO8601FormatStyle().parse("2026-10-31T00:01:00Z")).addingTimeInterval(0.25))
		}
	}

	// Go #21810: SetDNS returns before the CA can see the record.
	@Test("New and renewed orders wait for published TXT records", arguments: [false, true])
	func dnsPropagation(renewal: Bool) async throws(any Error) {
		let clock = CertificateClock()
		let ca = try FixtureAuthority(now: { clock.date }, dnsVisibilityDelay: 30)
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try await Self.issueWithDNSWait(ca, clock: clock, replacing: renewal ? "key.serial" : nil)
			}
			group.addTask {
				guard await clock.waitForSleepers(1) else { return }
				#expect(await ca.record != nil)
				await clock.advance(by: .seconds(30))
			}
			while try await group.next() != nil {}
		}
		#expect(await ca.issued == 1)
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("Cancelling while DNS propagates stops issuance before challenge acknowledgement")
	func cancelDNSPropagation() async throws(any Error) {
		let clock = CertificateClock()
		let ca = try FixtureAuthority(now: { clock.date }, dnsVisibilityDelay: 30)
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try await Self.issueWithDNSWait(ca, clock: clock, replacing: nil)
			}
			group.addTask {
				guard await clock.waitForSleepers(1) else { return }
				#expect(await ca.record != nil)
			}
			_ = try await group.next()
			group.cancelAll()
			await #expect(throws: ManagedHTTPSError.cancelled) { _ = try await group.next() }
		}
		#expect(await !ca.challengeAccepted)
		#expect(await ca.issued == 0)
		#expect(await clock.pendingSleepCount == 0)
	}

	private static func issueWithDNSWait(
		_ ca: FixtureAuthority,
		clock: CertificateClock,
		replacing identifier: String?
	) async throws(ManagedHTTPSError) {
		var session = ACMESession(
			clock: clock,
			accountKey: P256.Signing.PrivateKey(),
			now: { clock.date },
			dnsPropagationDelay: .seconds(30)
		) { url, method, body throws(ManagedHTTPSError) in
			try await ca.request(url: url, method: method, body: body)
		}
		_ = try await session.issue(
			name: "node.ts.net",
			directoryURL: FixtureAuthority.base + "/directory",
			replacing: identifier
		) {
			await ca.publish($0)
		}
	}

	@Test("signed account/order/challenge/CSR/certificate exchange", arguments: [false, true])
	func issuance(badNonce: Bool) async throws(any Error) {
		let ca = try FixtureAuthority()
		await ca.configure(badNonceOnce: badNonce)
		var session = ACMESession(clock: ContinuousClock(), accountKey: P256.Signing.PrivateKey(), now: { Date() }) {
			url,
			method,
			body throws(ManagedHTTPSError) in
			try await ca.request(url: url, method: method, body: body)
		}
		let material = try await session.issue(
			name: "node.ts.net",
			directoryURL: FixtureAuthority.base + "/directory",
			replacing: nil
		) {
			await ca.publish($0)
		}
		_ = try await material.validate(name: "node.ts.net", now: Date(), roots: .store(CertificateStore([ca.root])))
		#expect(await ca.issued == 1)
		await #expect(throws: ManagedHTTPSError.invalidCertificate) {
			try await material.validate(name: "wrong.ts.net", now: Date(), roots: .store(CertificateStore([ca.root])))
		}
		await #expect(throws: ManagedHTTPSError.invalidCertificate) {
			try await material.validate(name: "node.ts.net", now: Date(), roots: .store(CertificateStore()))
		}
		await #expect(throws: ManagedHTTPSError.invalidCertificate) {
			try await material.validate(
				name: "node.ts.net",
				now: Date().addingTimeInterval(300),
				roots: .store(CertificateStore([ca.root]))
			)
		}
		let mismatched = CertificateMaterial(
			keyPEM: P256.Signing.PrivateKey().pemRepresentation,
			chainPEM: material.chainPEM
		)
		await #expect(throws: ManagedHTTPSError.invalidCertificate) {
			try await mismatched.validate(name: "node.ts.net", now: Date(), roots: .store(CertificateStore([ca.root])))
		}
		#if canImport(Security)
			// The Apple verifier consults system trust: the fixture CA is not an anchor.
			await #expect(throws: ManagedHTTPSError.invalidCertificate) {
				try await material.validate(name: "node.ts.net", now: Date(), roots: .platform)
			}
			#expect(CertificateTrust.platformTrustFailure([], name: "node.ts.net", now: Date()) != nil)
		#endif
	}

	@Test("each rejected certificate check is identified for diagnostics")
	func validationFailureChecks() async throws(any Error) {
		let ca = try FixtureAuthority()
		var session = ACMESession(clock: ContinuousClock(), accountKey: P256.Signing.PrivateKey(), now: { Date() }) {
			url,
			method,
			body throws(ManagedHTTPSError) in
			try await ca.request(url: url, method: method, body: body)
		}
		let material = try await session.issue(
			name: "node.ts.net",
			directoryURL: FixtureAuthority.base + "/directory",
			replacing: nil
		) {
			await ca.publish($0)
		}
		let trusted = CertificateTrust.store(CertificateStore([ca.root]))
		func failedCheck(
			_ material: CertificateMaterial,
			name: String = "node.ts.net",
			now: Date = Date(),
			roots: CertificateTrust? = nil
		) async -> CertificateMaterial.ValidationFailure.Check? {
			do {
				_ = try await material.check(name: name, now: now, roots: roots ?? trusted)
				return nil
			} catch {
				return error.check
			}
		}
		#expect(await failedCheck(material) == nil)
		#expect(await failedCheck(material, name: "wrong.ts.net") == .trust)
		#expect(await failedCheck(material, roots: .store(CertificateStore())) == .trust)
		// A host clock behind the authority sees a fresh certificate as not yet valid.
		#expect(await failedCheck(material, now: Date().addingTimeInterval(-3600)) == .trust)
		// Freshly issued, the same lagging clock is tolerated; hostname and trust still apply.
		func freshCheck(
			name: String = "node.ts.net",
			roots: CertificateTrust? = nil
		) async -> CertificateMaterial.ValidationFailure.Check? {
			do {
				_ = try await material.check(
					name: name,
					now: Date().addingTimeInterval(-3600),
					roots: roots ?? trusted,
					freshlyIssued: true
				)
				return nil
			} catch {
				return error.check
			}
		}
		#expect(await freshCheck() == nil)
		#expect(await freshCheck(name: "wrong.ts.net") == .trust)
		#expect(await freshCheck(roots: .store(CertificateStore())) == .trust)
		#expect(await failedCheck(material, now: Date().addingTimeInterval(300)) == .trust)
		let otherKey = P256.Signing.PrivateKey().pemRepresentation
		#expect(await failedCheck(CertificateMaterial(keyPEM: otherKey, chainPEM: material.chainPEM)) == .keyMismatch)
		#expect(await failedCheck(CertificateMaterial(keyPEM: "not a key", chainPEM: material.chainPEM)) == .privateKey)
		#expect(await failedCheck(CertificateMaterial(keyPEM: material.keyPEM, chainPEM: "")) == .chainEncoding)
		#expect(
			await failedCheck(CertificateMaterial(keyPEM: material.keyPEM, chainPEM: material.keyPEM)) == .chainEncoding
		)
		do {
			_ = try await material.check(name: "wrong.ts.net", now: Date(), roots: trusted)
		} catch {
			// The reason carries the verifier's policy failure and never key material.
			#expect(!error.reason.isEmpty)
			#expect(!error.reason.contains("PRIVATE KEY"))
		}
	}

	@Test("an unrelated authorization cannot publish a DNS record")
	func rejectsIdentifier() async throws(any Error) {
		let ca = try FixtureAuthority()
		await ca.configure(invalidIdentifier: true)
		var session = ACMESession(clock: ContinuousClock(), accountKey: P256.Signing.PrivateKey(), now: { Date() }) {
			url,
			method,
			body throws(ManagedHTTPSError) in
			try await ca.request(url: url, method: method, body: body)
		}
		await #expect(throws: ManagedHTTPSError.invalidResponse) {
			try await session.issue(
				name: "node.ts.net",
				directoryURL: FixtureAuthority.base + "/directory",
				replacing: nil
			) { _ in
				Issue.record("Unrelated authorization reached DNS publication")
			}
		}
		#expect(await ca.issued == 0)
	}

	@Test("rate-limit errors retain Retry-After")
	func rateLimited() async throws(any Error) {
		let ca = try FixtureAuthority()
		await ca.configure(failOrders: true)
		var session = ACMESession(clock: ContinuousClock(), accountKey: P256.Signing.PrivateKey(), now: { Date() }) {
			url,
			method,
			body throws(ManagedHTTPSError) in
			try await ca.request(url: url, method: method, body: body)
		}
		await #expect(
			throws: ManagedHTTPSError.acme(
				status: 429,
				problem: "urn:ietf:params:acme:error:rateLimited",
				retryAfter: .seconds(120)
			)
		) {
			try await session.issue(
				name: "node.ts.net",
				directoryURL: FixtureAuthority.base + "/directory",
				replacing: nil
			) { _ in }
		}
	}

	@Test("untrusted JSON and challenge tokens are bounded")
	func rejectsMalformed() {
		for token in ["", "a.b", "a b", "token\n", String(repeating: "a", count: 513)] {
			#expect(!ACMESession<ContinuousClock>.validToken(token))
		}
		for json in ["{}false", "{", "{\"newNonce\":1}", "[]", "null"] {
			#expect(throws: ManagedHTTPSError.invalidResponse) {
				try ACMECoding.decode(ACMEWire.Directory.self, from: Array(json.utf8))
			}
		}
	}
}

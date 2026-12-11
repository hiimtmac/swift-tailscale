// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
package import ControlNative
import Crypto
import Serialization
import SerializationJSON
package import NIOCore
package import NIOHTTP1
import PlatformFoundation

/// One structured issuance owns nonce/account state. Never shared across awaits.
package struct ACMESession<C: Clock<Duration>> {
	package typealias Request =
		@Sendable (String, HTTPMethod, ByteBuffer?) async throws(ManagedHTTPSError) -> CertificateHTTP.Response
	let clock: C
	let accountKey: P256.Signing.PrivateKey
	let request: Request
	let now: @Sendable () -> Date
	private let dnsPropagationDelay: Duration
	private var directory: ACMEWire.Directory?
	private var nonce: String?
	private var accountURL: String?

	init(
		clock: C,
		accountKey: P256.Signing.PrivateKey,
		now: @escaping @Sendable () -> Date,
		dnsPropagationDelay: Duration = .zero,
		request: @escaping Request
	) {
		self.clock = clock
		self.accountKey = accountKey
		self.now = now
		self.dnsPropagationDelay = dnsPropagationDelay
		self.request = request
	}

	mutating func issue(
		name: String,
		directoryURL: String,
		replacing identifier: String?,
		publishDNS: @Sendable (String) async throws(ManagedHTTPSError) -> Void
	) async throws(ManagedHTTPSError) -> CertificateMaterial {
		let discovery = try await get(directoryURL)
		let directory = try decode(ACMEWire.Directory.self, discovery)
		self.directory = directory
		self.accountURL = nil
		let registration = try await post(
			directory.newAccount,
			payload: ACMECoding.encode(ACMEWire.AccountRequest(termsOfServiceAgreed: true))
		)
		guard try decode(ACMEWire.Account.self, registration).status == "valid",
			let accountURL = registration.headers.first(name: "Location")
		else { throw .invalidResponse }
		self.accountURL = accountURL
		let identifiers = [ACMEWire.Identifier(type: "dns", value: name)]
		let replaces = directory.renewalInfo == nil ? nil : identifier
		let created: CertificateHTTP.Response
		do {
			created = try await post(
				directory.newOrder,
				payload: ACMECoding.encode(ACMEWire.OrderRequest(identifiers: identifiers, replaces: replaces))
			)
		} catch .acme(let status, _, _) where replaces != nil && (400..<500).contains(status) && status != 429 {
			// A CA rejects `replaces` for a certificate it already considers
			// replaced (an issuance finalized there but lost here) or issued to
			// another account. RFC 9773 makes the field advisory: order once
			// without it, as Go v1.106.0 does (4fad6e5a3; MH5 retired). Rate
			// limits are not retried.
			created = try await post(
				directory.newOrder,
				payload: ACMECoding.encode(ACMEWire.OrderRequest(identifiers: identifiers, replaces: nil))
			)
		}
		guard let orderURL = created.headers.first(name: "Location") else { throw .invalidResponse }
		var order = try decode(ACMEWire.Order.self, created)
		guard order.identifiers == identifiers, order.authorizations.count == 1,
			["pending", "ready"].contains(order.status)
		else { throw .invalidResponse }
		for url in order.authorizations {
			let authorization = try await decode(ACMEWire.Authorization.self, post(url, payload: []))
			guard authorization.identifier == identifiers[0], authorization.wildcard != true else {
				throw .invalidResponse
			}
			if authorization.status == "valid" { continue }
			guard authorization.status == "pending",
				let challenge = authorization.challenges.first(where: { $0.type == "dns-01" }),
				Self.validToken(challenge.token)
			else { throw .invalidResponse }
			let keyAuthorization = challenge.token + "." + ACMECoding.thumbprint(accountKey)
			let record = ACMECoding.base64(SHA256.hash(data: Array(keyAuthorization.utf8)))
			try await publishDNS(record)
			// Go #21810: control can acknowledge publication before the CA sees the TXT record.
			if dnsPropagationDelay > .zero {
				do {
					try await clock.sleep(for: dnsPropagationDelay)
				} catch {
					throw .cancelled
				}
			}
			_ = try await post(challenge.url, payload: Array("{}".utf8))
		}
		order = try await waitForOrder(url: orderURL, identifiers: identifiers, target: "ready")
		let certificateKey = P256.Signing.PrivateKey()
		let csr = try CertificateCryptography.request(name: name, key: certificateKey)
		let finalized = try await post(
			order.finalize,
			payload: ACMECoding.encode(ACMEWire.Finalize(csr: ACMECoding.base64(csr)))
		)
		order = try decode(ACMEWire.Order.self, finalized)
		guard order.identifiers == identifiers else { throw .invalidResponse }
		if order.status != "valid" {
			order = try await waitForOrder(url: orderURL, identifiers: identifiers, target: "valid")
		}
		guard let certificateURL = order.certificate else { throw .invalidResponse }
		let response = try await post(certificateURL, payload: [])
		return CertificateMaterial(
			keyPEM: certificateKey.pemRepresentation,
			chainPEM: String(decoding: response.body.readableBytesView, as: UTF8.self)
		)
	}

	func renewalTime(
		identifier: String,
		directoryURL: String,
		random: @escaping @Sendable () -> Double
	) async throws(ManagedHTTPSError) -> Date {
		do {
			return try await withThrowingTaskGroup(of: Date.self) { group in
				defer { group.cancelAll() }
				group.addTask {
					var session = self
					return try await session.fetchRenewalTime(
						identifier: identifier,
						directoryURL: directoryURL,
						random: random
					)
				}
				group.addTask {
					// Go feature/acme bounds the renewal-information fetch to 5 s.
					try await clock.sleep(for: .seconds(5))
					throw ManagedHTTPSError.timedOut
				}
				guard let result = try await group.next() else { throw ManagedHTTPSError.cancelled }
				return result
			}
		} catch let error as ManagedHTTPSError {
			throw error
		} catch {
			throw .cancelled
		}
	}

	private mutating func fetchRenewalTime(
		identifier: String,
		directoryURL: String,
		random: @Sendable () -> Double
	) async throws(ManagedHTTPSError) -> Date {
		let directory = try await decode(ACMEWire.Directory.self, get(directoryURL))
		guard let base = directory.renewalInfo else { throw .invalidResponse }
		let response = try await get(base + (base.hasSuffix("/") ? "" : "/") + identifier)
		let info = try decode(ACMEWire.RenewalInfo.self, response)
		do {
			let start = try Self.parseTimestamp(info.suggestedWindow.start)
			let end = try Self.parseTimestamp(info.suggestedWindow.end)
			guard end > start else { throw ManagedHTTPSError.invalidResponse }
			let sample = random()
			guard sample >= 0, sample < 1 else { throw ManagedHTTPSError.invalidResponse }
			return start.addingTimeInterval(end.timeIntervalSince(start) * sample)
		} catch {
			throw .invalidResponse
		}
	}

	private static func parseTimestamp(_ value: String) throws(any Error) -> Date {
		do {
			return try Date.ISO8601FormatStyle(includingFractionalSeconds: true).parse(value)
		} catch {
			// RFC 3339 permits both whole and fractional seconds.
			return try Date.ISO8601FormatStyle().parse(value)
		}
	}

	private mutating func waitForOrder(
		url: String,
		identifiers: [ACMEWire.Identifier],
		target: String
	) async throws(ManagedHTTPSError) -> ACMEWire.Order {
		for _ in 0..<120 {
			let response = try await post(url, payload: [])
			let order = try decode(ACMEWire.Order.self, response)
			guard order.identifiers == identifiers else { throw .invalidResponse }
			if order.status == target { return order }
			guard ["pending", "processing", "ready"].contains(order.status) else { throw .invalidResponse }
			do {
				try await clock.sleep(for: Self.retryAfter(response, now: now()) ?? .seconds(2))
			} catch {
				throw .cancelled
			}
		}
		throw .timedOut
	}

	private mutating func get(_ url: String) async throws(ManagedHTTPSError) -> CertificateHTTP.Response {
		let response = try await request(url, .GET, nil)
		try accept(response)
		return response
	}

	private mutating func post(
		_ url: String,
		payload: [UInt8]
	) async throws(ManagedHTTPSError) -> CertificateHTTP.Response {
		for attempt in 0..<3 {
			guard !Task.isCancelled else { throw .cancelled }
			if nonce == nil {
				guard let directory else { throw .invalidResponse }
				let response = try await request(directory.newNonce, .HEAD, nil)
				try accept(response)
			}
			guard let nonce = self.nonce, Self.validToken(nonce) else { throw .invalidResponse }
			self.nonce = nil
			let header = ACMEWire.Protected(
				alg: "ES256",
				nonce: nonce,
				url: url,
				kid: accountURL,
				jwk: accountURL == nil ? ACMECoding.jwk(accountKey) : nil
			)
			let protected = try ACMECoding.base64(ACMECoding.encode(header))
			let payload = ACMECoding.base64(payload)
			let signature: String
			do {
				signature = try ACMECoding.base64(
					accountKey.signature(for: Array((protected + "." + payload).utf8)).rawRepresentation
				)
			} catch {
				throw .invalidResponse
			}
			let body = try ACMECoding.encode(
				ACMEWire.Signed(protected: protected, payload: payload, signature: signature)
			)
			let response = try await request(url, .POST, ByteBuffer(bytes: body))
			do throws(ManagedHTTPSError) {
				try accept(response)
				return response
			} catch .acme(_, "urn:ietf:params:acme:error:badNonce", _) where attempt < 2 {
				// RFC 8555: sign again with the fresh nonce, with a bounded retry count.
				continue
			}
		}
		throw .invalidResponse
	}

	private mutating func accept(_ response: CertificateHTTP.Response) throws(ManagedHTTPSError) {
		nonce = response.headers.first(name: "Replay-Nonce")
		guard (200..<300).contains(response.status) else {
			let problem: String
			do {
				problem = try decode(ACMEWire.Problem.self, response).type
			} catch {
				// A non-JSON HTTP error is still an HTTP failure; never log its body.
				problem = "http"
			}
			throw .acme(status: response.status, problem: problem, retryAfter: Self.retryAfter(response, now: now()))
		}
	}

	private func decode<Value: JSONDeserializable>(
		_ type: Value.Type,
		_ response: CertificateHTTP.Response
	) throws(ManagedHTTPSError) -> Value {
		try ACMECoding.decode(type, from: Array(response.body.readableBytesView))
	}

	static func validToken(_ value: String) -> Bool {
		!value.isEmpty && value.utf8.count <= 512
			&& value.utf8.allSatisfy {
				// Base64url alphabet (RFC 4648 §5): A-Z, a-z, 0-9, "-" and "_".
				(65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 45 || $0 == 95
			}
	}

	static func retryAfter(
		_ response: CertificateHTTP.Response,
		now: Date
	) -> Duration? {
		guard let value = response.headers.first(name: "Retry-After") else { return nil }
		// Delta-seconds form; delays are clamped to 1 s through 30 days (2,592,000 s).
		if let seconds = Int64(value), seconds >= 0 { return .seconds(min(max(1, seconds), 2_592_000)) }
		// IMF-fixdate, the HTTP-date spelling required by RFC 9110.
		let fields = value.split(separator: " ")
		guard fields.count == 6, fields[5] == "GMT", let day = Int(fields[1]), let year = Int(fields[3]),
			["Mon,", "Tue,", "Wed,", "Thu,", "Fri,", "Sat,", "Sun,"].contains(String(fields[0])),
			(1...31).contains(day), (0...9999).contains(year),
			let month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].firstIndex(
				of: String(fields[2])
			)
		else { return nil }
		let timeFields = fields[4].split(separator: ":", omittingEmptySubsequences: false)
		let time = timeFields.compactMap { Int($0) }
		guard timeFields.count == 3, time.count == 3,
			(0...23).contains(time[0]), (0...59).contains(time[1]), (0...59).contains(time[2])
		else { return nil }
		var calendar = Calendar(identifier: .gregorian)
		calendar.timeZone = TimeZone(secondsFromGMT: 0)!
		guard
			let date = calendar.date(
				from: DateComponents(
					year: year,
					month: month + 1,
					day: day,
					hour: time[0],
					minute: time[1],
					second: time[2]
				)
			)
		else { return nil }
		// Calendar construction normalizes impossible dates; HTTP parsing must
		// reject them instead of scheduling a retry in a different month.
		guard calendar.component(.year, from: date) == year,
			calendar.component(.month, from: date) == month + 1,
			calendar.component(.day, from: date) == day
		else { return nil }
		return .seconds(min(max(1, date.timeIntervalSince(now)), 2_592_000))
	}
}

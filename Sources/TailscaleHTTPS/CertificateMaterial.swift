// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Crypto
import Logging
import NIOSSL
import PlatformFoundation
import SwiftASN1
@_spi(FixedExpiryValidationTime) import X509

/// PEM exists only at the acquisition/persistence boundary. Published TLS state
/// owns NIOSSL key handles; neither descriptions nor errors expose private bytes.
struct CertificateMaterial: Sendable {
	let keyPEM: String
	let chainPEM: String

	/// Validates the chain and key before they are persisted or served. Every
	/// failure is `invalidCertificate`; the failing check is logged, without
	/// key material, so a rejected issuance can be attributed.
	///
	/// A `freshlyIssued` certificate was signed by the authority moments ago, so a
	/// host clock behind its issuance time is the host's error: trust is evaluated
	/// at ``issuanceTime(_:)`` instead. Go never checks a fresh certificate's time;
	/// cached certificates are still checked against `now`, as Go's certificate
	/// store does.
	func validate(
		name: String,
		now: Date,
		roots: CertificateTrust,
		freshlyIssued: Bool = false,
		logger: Logger = .current
	) async throws(ManagedHTTPSError) -> CertificateSnapshot {
		do {
			return try await check(name: name, now: now, roots: roots, freshlyIssued: freshlyIssued, logger: logger)
		} catch {
			logger.debug(
				"Certificate validation failed",
				metadata: ["name": "\(name)", "check": "\(error.check)", "reason": "\(error.reason)"]
			)
			throw .invalidCertificate
		}
	}

	/// The check that rejected a certificate, for diagnostics.
	struct ValidationFailure: Error, Equatable {
		enum Check: String, Equatable {
			case chainEncoding, privateKey, keyMismatch, lifetime, trust, tlsContext
		}

		let check: Check
		let reason: String

		init(_ check: Check, _ reason: String) {
			self.check = check
			self.reason = reason
		}

		init(_ check: Check, _ error: any Error) {
			self.init(check, String(describing: error))
		}
	}

	/// The earliest instant a just-issued certificate is valid everywhere: its
	/// `notBefore`, or 2 s after its latest embedded Certificate Transparency
	/// timestamp. Apple's TLS policy rejects a certificate whose SCT is not yet in
	/// the past (rounded up to the next second), so a host clock a second behind
	/// the authority rejects a certificate Let's Encrypt logged moments earlier.
	static func issuanceTime(_ leaf: Certificate) -> Date {
		guard let latest = signedCertificateTimestamps(leaf).max() else { return leaf.notValidBefore }
		return max(leaf.notValidBefore, latest.addingTimeInterval(2))
	}

	/// RFC 6962 §3.3 embedded SCTs: a DER OCTET STRING holding a TLS
	/// `SignedCertificateTimestampList`. Each entry starts with a version byte, a
	/// 32-byte log ID and a 64-bit millisecond timestamp. Malformed lists yield no
	/// timestamps; platform trust still evaluates CT itself.
	static func signedCertificateTimestamps(_ leaf: Certificate) -> [Date] {
		let identifier: ASN1ObjectIdentifier = [1, 3, 6, 1, 4, 1, 11129, 2, 4, 2]
		guard let `extension` = leaf.extensions.first(where: { $0.oid == identifier }),
			let list = try? ASN1OctetString(derEncoded: `extension`.value).bytes
		else { return [] }
		func integer(_ bytes: ArraySlice<UInt8>) -> UInt64 {
			bytes.reduce(0) { $0 << 8 | UInt64($1) }
		}
		guard list.count >= 2, Int(integer(list.prefix(2))) == list.count - 2 else { return [] }
		var timestamps: [Date] = []
		var offset = list.startIndex + 2
		while offset < list.endIndex {
			guard list.endIndex - offset >= 2 else { return [] }
			let length = Int(integer(list[offset..<(offset + 2)]))
			let start = offset + 2
			guard length >= 41, list.endIndex - start >= length else { return [] }
			let milliseconds = integer(list[(start + 33)..<(start + 41)])
			timestamps.append(Date(timeIntervalSince1970: Double(milliseconds) / 1000))
			offset = start + length
		}
		return timestamps
	}

	func check(
		name: String,
		now: Date,
		roots: CertificateTrust,
		freshlyIssued: Bool = false,
		logger: Logger = .current
	) async throws(ValidationFailure) -> CertificateSnapshot {
		let documents: [PEMDocument]
		let certificates: [Certificate]
		do {
			documents = try PEMDocument.parseMultiple(pemString: chainPEM)
			guard !documents.isEmpty, documents.count <= 10, documents.allSatisfy({ $0.discriminator == "CERTIFICATE" })
			else {
				throw ValidationFailure(.chainEncoding, "Expected 1-10 CERTIFICATE documents, got \(documents.count)")
			}
			certificates = try documents.map { try Certificate(derEncoded: $0.derBytes) }
		} catch let error as ValidationFailure {
			throw error
		} catch {
			throw ValidationFailure(.chainEncoding, error)
		}
		let leaf = certificates[0]
		let key: P256.Signing.PrivateKey
		do {
			key = try P256.Signing.PrivateKey(pemRepresentation: keyPEM)
		} catch {
			throw ValidationFailure(.privateKey, error)
		}
		guard leaf.publicKey == Certificate.PublicKey(key.publicKey) else {
			throw ValidationFailure(.keyMismatch, "Leaf public key does not match the private key")
		}
		var now = now
		if freshlyIssued, case let issued = Self.issuanceTime(leaf), now < issued {
			logger.info(
				"Host clock is behind a freshly issued certificate",
				metadata: ["name": "\(name)", "behindSeconds": "\(issued.timeIntervalSince(now))"]
			)
			now = issued
		}
		switch roots {
		case .store(let store):
			var verifier = Verifier(rootCertificates: store) {
				RFC5280Policy(fixedExpiryValidationTime: now)
				ServerIdentityPolicy(serverHostname: name, serverIP: nil)
				ServerCertificateUsage()
			}
			let result = await verifier.validate(
				leaf: leaf,
				intermediates: CertificateStore(certificates.dropFirst())
			)
			if case .couldNotValidate(let failures) = result {
				let reasons = failures.prefix(4).map { "\($0.policyFailureReason)" }
				throw ValidationFailure(
					.trust,
					reasons.isEmpty ? "No chain to a trusted root" : reasons.joined(separator: "; ")
				)
			}
		#if canImport(Security)
			case .platform:
				if let failure = CertificateTrust.platformTrustFailure(documents.map(\.derBytes), name: name, now: now)
				{
					throw ValidationFailure(.trust, failure)
				}
		#endif
		}
		let renewAt: Date
		do {
			renewAt = try CertificateCryptography.renewalTime(
				notBefore: leaf.notValidBefore,
				notAfter: leaf.notValidAfter
			)
		} catch {
			throw ValidationFailure(.lifetime, "notAfter precedes notBefore")
		}
		do {
			let chain = try NIOSSLCertificate.fromPEMBytes(Array(chainPEM.utf8)).map {
				NIOSSLCertificateSource.certificate($0)
			}
			let privateKey = try NIOSSLPrivateKey(bytes: Array(keyPEM.utf8), format: .pem)
			var configuration = TLSConfiguration.makeServerConfiguration(
				certificateChain: chain,
				privateKey: .privateKey(privateKey)
			)
			// NIOSSL defaults to TLS 1.0; Go's crypto/tls serves TLS 1.2 and later.
			configuration.minimumTLSVersion = .tlsv12
			let plain = try NIOSSLContext(configuration: configuration)
			configuration.applicationProtocols = ["http/1.1"]
			let http = try NIOSSLContext(configuration: configuration)
			configuration.applicationProtocols = ["h2"]
			let grpc = try NIOSSLContext(configuration: configuration)
			let identifier = try leaf.extensions.authorityKeyIdentifier?.keyIdentifier.map {
				// Go uses big.Int.Bytes(): unsigned magnitude, without DER sign padding.
				ACMECoding.base64($0) + "." + ACMECoding.base64(leaf.serialNumber.bytes.drop(while: { $0 == 0 }))
			}
			return CertificateSnapshot(
				http: http,
				grpc: grpc,
				plain: plain,
				chain: chain,
				privateKey: privateKey,
				expires: leaf.notValidAfter,
				renewAt: renewAt,
				identifier: identifier
			)
		} catch {
			throw ValidationFailure(.tlsContext, error)
		}
	}
}

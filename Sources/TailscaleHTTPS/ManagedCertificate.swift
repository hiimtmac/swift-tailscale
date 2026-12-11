// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import ControlNative
import Crypto
public import Logging
public import NIOSSL
package import PlatformFoundation
import Synchronization
public import Tailscale
import X509

/// Acquires and renews one exact control-authorized hostname. Share this service
/// between server adapters, and run it as a structured sibling of those servers.
/// The caller owns the node and gives this service exclusive use of its storage.
public actor ManagedCertificate {
	/// Let's Encrypt's production ACME directory, the initializers' default. Stored
	/// state is keyed by the exact directory URL, so pass this when reading state
	/// saved with the default.
	public static let letsEncryptDirectoryURL = "https://acme-v02.api.letsencrypt.org/directory"

	public nonisolated let hostname: String
	private let storage: any ManagedCertificateStorage
	private let directoryURL: String
	private let validateName: @Sendable () async throws(ManagedHTTPSError) -> String
	private let publishDNS: @Sendable (String) async throws(ManagedHTTPSError) -> Void
	private let dnsPropagationDelay: Duration
	/// The node's proxies, which Go's ACME client also uses (net/http's
	/// `ProxyFromEnvironment`).
	private let proxies: @Sendable () async -> ProxyConfiguration?
	private let logger: Logger
	private var started = false
	private var ended = false
	/// The failure that ended ``run()``, reported to ``ready()`` waiters.
	private var failure: ManagedHTTPSError?
	private var waiters: [UInt64: AsyncStream<Void>.Continuation] = [:]
	private var nextWaiter: UInt64 = 0
	private nonisolated let published = Mutex<CertificateSnapshot?>(nil)
	private nonisolated let wallTime: @Sendable () -> Date
	public private(set) var lastRenewalError: ManagedHTTPSError?

	/// Uses Let's Encrypt's production ACME directory by default and accepts its
	/// terms of service, matching Go. Issued names enter public certificate logs.
	/// Another `directoryURL` must issue publicly trusted certificates: each
	/// issued chain is validated against the system's trust roots, so a staging
	/// or private CA completes issuance and then fails with `invalidCertificate`.
	/// Keeps its state in a ``ManagedCertificateDirectory`` at `storageDirectory`,
	/// whose parent must exist; it is created owner-only if absent.
	/// Renewal progress is logged to `logger`, by default the calling task's `Logger.current`.
	public init(
		node: TailscaleNode,
		hostname: String,
		storageDirectory: String,
		directoryURL: String = ManagedCertificate.letsEncryptDirectoryURL,
		logger: Logger = .current
	) throws(ManagedHTTPSError) {
		try self.init(
			node: node,
			hostname: hostname,
			storage: ManagedCertificateDirectory(path: storageDirectory, logger: logger),
			directoryURL: directoryURL,
			logger: logger
		)
	}

	/// Keeps the account key and certificate in `storage`, for example an
	/// application's Keychain storage, instead of a directory. Otherwise the same
	/// as ``init(node:hostname:storageDirectory:directoryURL:logger:)``.
	public init(
		node: TailscaleNode,
		hostname: String,
		storage: some ManagedCertificateStorage,
		directoryURL: String = ManagedCertificate.letsEncryptDirectoryURL,
		logger: Logger = .current
	) throws(ManagedHTTPSError) {
		guard Self.validDirectoryURL(directoryURL) else { throw .invalidConfiguration }
		self.hostname = hostname.hasSuffix(".") ? String(hostname.dropLast()) : hostname
		self.storage = storage
		self.directoryURL = directoryURL
		self.logger = logger
		self.wallTime = { Date() }
		self.dnsPropagationDelay = .seconds(30)
		self.proxies = { await node.proxyConfiguration }
		// controlUnavailable covers several control failures; keep the cause in debug logs.
		self.validateName = { () async throws(ManagedHTTPSError) in
			do throws(CertificateControlError) {
				return try await node.certificateDomain(hostname)
			} catch {
				logger.debug("Certificate name check failed", metadata: ["error": "\(error)"])
				throw Self.controlError(error)
			}
		}
		self.publishDNS = { value throws(ManagedHTTPSError) in
			do throws(CertificateControlError) {
				try await node.setCertificateDNS(name: hostname, value: value)
			} catch {
				logger.debug("Certificate DNS publication failed", metadata: ["error": "\(error)"])
				throw Self.controlError(error)
			}
		}
	}

	/// Manages the certificate for this node's own name: the first of
	/// `node.certificateDomains()`, as Go's `tsnet` `ListenTLS` uses. Waits for
	/// the node's network map, so the node must already be running in a sibling
	/// task; throws `httpsDisabled` when the tailnet offers no certificate names.
	public init(
		node: TailscaleNode,
		storageDirectory: String,
		directoryURL: String = ManagedCertificate.letsEncryptDirectoryURL,
		logger: Logger = .current
	) async throws(ManagedHTTPSError) {
		try await self.init(
			node: node,
			storage: ManagedCertificateDirectory(path: storageDirectory, logger: logger),
			directoryURL: directoryURL,
			logger: logger
		)
	}

	/// Manages the certificate for this node's own name, keeping its state in
	/// `storage`. Otherwise the same as ``init(node:storageDirectory:directoryURL:logger:)``.
	public init(
		node: TailscaleNode,
		storage: some ManagedCertificateStorage,
		directoryURL: String = ManagedCertificate.letsEncryptDirectoryURL,
		logger: Logger = .current
	) async throws(ManagedHTTPSError) {
		let domains: [String]
		do {
			domains = try await node.certificateDomains()
		} catch {
			switch error {
			case .cancelled: throw .cancelled
			case .stopped: throw .stopped
			default:
				logger.debug("Certificate name lookup failed", metadata: ["error": "\(error)"])
				throw .controlUnavailable
			}
		}
		guard let hostname = domains.first else { throw .httpsDisabled }
		try self.init(
			node: node,
			hostname: hostname,
			storage: storage,
			directoryURL: directoryURL,
			logger: logger
		)
	}

	package init(
		hostname: String,
		storageDirectory: String,
		directoryURL: String,
		now: @escaping @Sendable () -> Date,
		validateName: @escaping @Sendable () async throws(ManagedHTTPSError) -> String,
		publishDNS: @escaping @Sendable (String) async throws(ManagedHTTPSError) -> Void
	) {
		self.init(
			hostname: hostname,
			storage: ManagedCertificateDirectory(validatedPath: storageDirectory, logger: .current),
			directoryURL: directoryURL,
			now: now,
			validateName: validateName,
			publishDNS: publishDNS
		)
	}

	package init(
		hostname: String,
		storage: some ManagedCertificateStorage,
		directoryURL: String,
		now: @escaping @Sendable () -> Date,
		validateName: @escaping @Sendable () async throws(ManagedHTTPSError) -> String,
		publishDNS: @escaping @Sendable (String) async throws(ManagedHTTPSError) -> Void
	) {
		self.hostname = hostname
		self.storage = storage
		self.directoryURL = directoryURL
		self.logger = .current
		self.wallTime = now
		self.dnsPropagationDelay = .zero
		self.proxies = { nil }
		self.validateName = validateName
		self.publishDNS = publishDNS
	}

	/// Initial acquisition failures throw. Renewal failures retain a currently
	/// valid certificate and retry; expired certificates reject new handshakes.
	public func run() async throws(ManagedHTTPSError) {
		#if os(Linux) || canImport(Security)
			#if os(Linux)
				let trust = CertificateTrust.store(.systemTrustRoots)
			#else
				let trust = CertificateTrust.platform
			#endif
			let clock = ContinuousClock()
			let proxies = await proxies()
			let logger = logger
			try await run(clock: clock, roots: trust) { url, method, body throws(ManagedHTTPSError) in
				do throws(RegistrationError) {
					return try await CertificateHTTP.request(
						url: url,
						method: method,
						body: body,
						clock: clock,
						proxies: proxies
					)
				} catch {
					if Task.isCancelled { throw .cancelled }
					if error == .timedOut { throw .timedOut }
					logger.debug("ACME request failed", metadata: ["url": "\(url)", "error": "\(error)"])
					throw .transport
				}
			}
		#else
			guard !started else { throw .alreadyStarted }
			started = true
			ended = true
			for waiter in waiters.values { waiter.finish() }
			waiters.removeAll()
			throw .unsupportedPlatform
		#endif
	}

	/// Waits for the first validated, persisted certificate. Cancellation removes
	/// only this waiter; it does not stop certificate management or the node.
	/// After ``run()`` ends, throws the failure that ended it, or `stopped`.
	public func ready() async throws(ManagedHTTPSError) {
		while true {
			guard !Task.isCancelled else { throw .cancelled }
			guard !ended else { throw failure ?? .stopped }
			if published.withLock({ $0 != nil }) { return }
			let id = nextWaiter
			nextWaiter += 1
			let (stream, continuation) = AsyncStream<Void>.makeStream()
			waiters[id] = continuation
			var iterator = stream.makeAsyncIterator()
			_ = await iterator.next()
			waiters.removeValue(forKey: id)?.finish()
		}
	}

	/// Snapshot acquisition is synchronous and short; TLS handshakes retain their
	/// existing context while subsequent connections receive the renewed one.
	@_spi(AdapterSupport) public nonisolated func context(http2: Bool) throws(ManagedHTTPSError) -> NIOSSLContext {
		try context(http2 ? .http2 : .http1)
	}

	@_spi(AdapterSupport) public enum ApplicationProtocol {
		case none, http1, http2
	}

	@_spi(AdapterSupport) public nonisolated func context(
		_ applicationProtocol: ApplicationProtocol
	) throws(ManagedHTTPSError) -> NIOSSLContext {
		let snapshot = published.withLock { $0 }
		guard let snapshot else { throw .notReady }
		guard wallTime() < snapshot.expires else { throw .invalidCertificate }
		switch applicationProtocol {
		case .none: return snapshot.plain
		case .http1: return snapshot.http
		case .http2: return snapshot.grpc
		}
	}

	/// The current chain and key, for TLS stacks that load credentials for each
	/// handshake rather than taking a context. Nil before the first certificate
	/// and after expiry, when the stack keeps its previous credentials.
	@_spi(AdapterSupport) public nonisolated func credentials() -> (
		chain: [NIOSSLCertificateSource], privateKey: NIOSSLPrivateKey
	)? {
		guard let snapshot = published.withLock({ $0 }), wallTime() < snapshot.expires else { return nil }
		return (snapshot.chain, snapshot.privateKey)
	}

	package func run<C: Clock<Duration>>(
		clock: C,
		roots: CertificateTrust,
		request: @escaping ACMESession<C>.Request
	) async throws(ManagedHTTPSError) {
		guard !started else { throw .alreadyStarted }
		started = true
		defer {
			ended = true
			published.withLock { $0 = nil }
			for waiter in waiters.values { waiter.finish() }
			waiters.removeAll()
		}
		do {
			guard !Task.isCancelled else { throw ManagedHTTPSError.cancelled }
			guard try await validateName() == hostname else { throw ManagedHTTPSError.ineligibleName }
			try await manage(clock: clock, roots: roots, request: request)
		} catch let error as ManagedHTTPSError {
			// Before `defer` wakes `ready()` waiters; cancellation reads as `stopped`.
			if error != .cancelled { failure = error }
			throw error
		} catch is CancellationError {
			throw .cancelled
		} catch {
			logger.debug("Certificate storage failed", metadata: ["error": "\(error)"])
			failure = .storage
			throw .storage
		}
	}

	private func manage<C: Clock<Duration>>(
		clock: C,
		roots: CertificateTrust,
		request: @escaping ACMESession<C>.Request
	) async throws(any Error) {
		try await storage.prepare()
		let key = try await accountKey()
		var session = ACMESession(
			clock: clock,
			accountKey: key,
			now: wallTime,
			dnsPropagationDelay: dnsPropagationDelay,
			request: request
		)
		var current: CertificateSnapshot?
		if let cached = try await storage.credentials(hostname: hostname, directoryURL: directoryURL) {
			do {
				let material = CertificateMaterial(keyPEM: cached.privateKeyPEM, chainPEM: cached.certificateChainPEM)
				current = try await material.validate(name: hostname, now: wallTime(), roots: roots, logger: logger)
			} catch {
				// Go renews a cache entry whose chain/key/name/time is invalid.
				logger.info("Cached certificate requires replacement")
			}
		}
		if var cached = current {
			await updateRenewalTime(&cached, session: session)
			current = cached
			publish(cached)
		}
		var retryDelay = Duration.seconds(60)
		// Issued and validated but not yet saved: a failed save retries the save
		// with the same certificate rather than ordering another, so a failing
		// storage provider cannot exhaust the authority's duplicate limit.
		var unsaved: (material: CertificateMaterial, snapshot: CertificateSnapshot)?
		while true {
			guard !Task.isCancelled else { throw ManagedHTTPSError.cancelled }
			if let current, wallTime() <= current.renewAt {
				// Cap wall-clock sleeps so clock corrections and revoked
				// eligibility are observed without relying on traffic.
				try await clock.sleep(for: .seconds(min(3600, max(1, current.renewAt.timeIntervalSince(wallTime())))))
				do throws(ManagedHTTPSError) {
					guard try await validateName() == hostname else { throw .ineligibleName }
					lastRenewalError = nil
				} catch {
					// Like a failed renewal, a transient control failure keeps the
					// valid certificate; the next capped sleep rechecks it.
					guard !Task.isCancelled, error != .cancelled else { throw ManagedHTTPSError.cancelled }
					if Self.endsManagement(error) { throw error }
					lastRenewalError = error
					logger.debug("Certificate eligibility check failed", metadata: ["error": "\(error)"])
				}
				continue
			}
			do {
				guard try await validateName() == hostname else { throw ManagedHTTPSError.ineligibleName }
				let material: CertificateMaterial
				var replacement: CertificateSnapshot
				if let pending = unsaved, wallTime() < pending.snapshot.expires {
					logger.debug("Retrying certificate save", metadata: ["name": "\(hostname)"])
					(material, replacement) = pending
				} else {
					logger.debug("Requesting certificate", metadata: ["name": "\(hostname)"])
					material = try await session.issue(
						name: hostname,
						directoryURL: directoryURL,
						// An expired certificate is no longer replaced in RFC 9773's sense.
						replacing: current.flatMap { $0.expires > wallTime() ? $0.identifier : nil },
						publishDNS: publishDNS
					)
					replacement = try await material.validate(
						name: hostname,
						now: wallTime(),
						roots: roots,
						freshlyIssued: true,
						logger: logger
					)
					unsaved = (material, replacement)
				}
				guard try await validateName() == hostname else { throw ManagedHTTPSError.ineligibleName }
				try await storage.saveCredentials(
					ManagedCertificateCredentials(
						privateKeyPEM: material.keyPEM,
						certificateChainPEM: material.chainPEM
					),
					hostname: hostname,
					directoryURL: directoryURL
				)
				unsaved = nil
				await updateRenewalTime(&replacement, session: session)
				guard !Task.isCancelled else { throw ManagedHTTPSError.cancelled }
				// A CA may recommend immediate renewal. Bound repeated successful
				// issuance too, rather than spinning on an already-past ARI window.
				replacement.renewAt = max(replacement.renewAt, wallTime().addingTimeInterval(60))
				current = replacement
				publish(replacement)
				logger.debug(
					"Certificate issued",
					metadata: ["name": "\(hostname)", "expires": "\(replacement.expires)"]
				)
				lastRenewalError = nil
				retryDelay = .seconds(60)
			} catch let error as ManagedHTTPSError {
				guard !Task.isCancelled, error != .cancelled else { throw ManagedHTTPSError.cancelled }
				if Self.endsManagement(error) { throw error }
				guard current != nil else { throw error }
				lastRenewalError = error
				logger.info("Certificate renewal failed", metadata: ["error": "\(error)"])
				let delay: Duration
				if case .acme(_, _, let retry) = error, let retry {
					delay = max(retryDelay, retry)
				} else {
					delay = retryDelay
				}
				try await clock.sleep(for: delay)
				retryDelay = min(retryDelay * 2, .seconds(3600))
			}
		}
	}

	/// The stored account key for this authority, or a new one saved before use.
	private func accountKey() async throws(ManagedHTTPSError) -> P256.Signing.PrivateKey {
		if let stored = try await storage.accountKey(directoryURL: directoryURL) {
			do {
				return try P256.Signing.PrivateKey(pemRepresentation: stored.pemRepresentation)
			} catch {
				throw .storage
			}
		}
		let key = P256.Signing.PrivateKey()
		try await storage.saveAccountKey(
			ManagedCertificateAccountKey(pemRepresentation: key.pemRepresentation),
			directoryURL: directoryURL
		)
		return key
	}

	private func updateRenewalTime<C: Clock<Duration>>(
		_ snapshot: inout CertificateSnapshot,
		session: ACMESession<C>
	) async {
		guard let identifier = snapshot.identifier else { return }
		do {
			snapshot.renewAt = try await session.renewalTime(
				identifier: identifier,
				directoryURL: directoryURL,
				random: { Double.random(in: 0..<1) }
			)
		} catch {
			// The owning loop observes cancellation; other failures keep Go's
			// two-thirds lifetime fallback, including when reopening a cache.
			if !Task.isCancelled {
				logger.info("ACME renewal information unavailable; using certificate lifetime")
			}
		}
	}

	private func publish(_ value: CertificateSnapshot) {
		published.withLock { $0 = value }
		for waiter in waiters.values { waiter.finish() }
	}

	private static func validDirectoryURL(_ text: String) -> Bool {
		guard let url = URL(string: text, encodingInvalidCharacters: false), url.scheme == "https",
			url.host()?.isEmpty == false, url.user() == nil, url.password() == nil, url.fragment() == nil
		else { return false }
		return true
	}

	/// Revoked eligibility and a stopped node are permanent; other failures are
	/// retried while the current certificate remains.
	private static func endsManagement(_ error: ManagedHTTPSError) -> Bool {
		switch error {
		case .ineligibleName, .magicDNSDisabled, .httpsDisabled, .stopped: true
		default: false
		}
	}

	private static func controlError(_ error: CertificateControlError) -> ManagedHTTPSError {
		switch error {
		case .cancelled: .cancelled
		case .stopped: .stopped
		case .magicDNSDisabled: .magicDNSDisabled
		case .httpsDisabled: .httpsDisabled
		case .invalidDomain: .ineligibleName
		default: .controlUnavailable
		}
	}
}

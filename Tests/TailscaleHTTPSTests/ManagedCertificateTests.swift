// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import NIOFileSystem
import NIOSSL
import PlatformFoundation
import SwiftASN1
import Synchronization
@_spi(AdapterSupport) @testable import TailscaleHTTPS
import Testing
import X509

@Suite("Managed HTTPS lifecycle", .timeLimit(.minutes(1)))
struct ManagedCertificateTests {
	@Test("an already-past ARI window cannot cause an issuance loop")
	func pastRenewalWindow() async throws(any Error) {
		let clock = CertificateClock()
		let ca = try FixtureAuthority(now: { clock.date })
		await ca.configure(pastRenewalWindow: true)
		let path = "/tmp/swift-tailscale-https-\(UUID().uuidString)"
		let manager = makeManager(path: path, clock: clock, ca: ca)
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask { try await run(manager, clock: clock, ca: ca) }
			try await manager.ready()
			#expect(await clock.waitForSleepers(1))
			#expect(await ca.issued == 1)
			group.cancelAll()
		}
		try await remove(path)
	}

	@Test("a rejected ARI replacement is ordered once without replaces instead of retried forever")
	func rejectedReplaces() async throws(any Error) {
		let clock = CertificateClock()
		let ca = try FixtureAuthority(now: { clock.date })
		await ca.configure(pastRenewalWindow: true, rejectReplaces: true)
		let path = "/tmp/swift-tailscale-https-\(UUID().uuidString)"
		let manager = makeManager(path: path, clock: clock, ca: ca)
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask { try await run(manager, clock: clock, ca: ca) }
			try await manager.ready()
			#expect(await ca.issued == 1)
			#expect(await clock.waitForSleepers(1))
			await clock.advance(by: .seconds(61))
			#expect(await clock.waitForSleepers(1))
			#expect(await ca.rejectedReplaces == 1)
			#expect(await ca.issued == 2)
			group.cancelAll()
		}
		try await remove(path)
	}

	@Test("a host clock behind the authority still accepts its freshly issued certificate")
	func laggingHostClock() async throws(any Error) {
		let clock = CertificateClock()
		let ca = try FixtureAuthority(now: { clock.date })
		let path = "/tmp/swift-tailscale-https-\(UUID().uuidString)"
		// A VM clock frozen across a two-hour pause, before timed corrects it.
		let manager = ManagedCertificate(
			hostname: "node.ts.net",
			storageDirectory: path,
			directoryURL: FixtureAuthority.base + "/directory",
			now: { clock.date.addingTimeInterval(-7200) },
			validateName: { "node.ts.net" },
			publishDNS: { await ca.publish($0) }
		)
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask { try await run(manager, clock: clock, ca: ca) }
			try await manager.ready()
			#expect(await ca.issued == 1)
			group.cancelAll()
		}
		try await remove(path)
	}

	@Test("initial failure releases readiness waiters without publishing TLS")
	func initialFailure() async throws(any Error) {
		let clock = CertificateClock()
		let ca = try FixtureAuthority(now: { clock.date })
		await ca.configure(failOrders: true)
		let path = "/tmp/swift-tailscale-https-\(UUID().uuidString)"
		let manager = makeManager(path: path, clock: clock, ca: ca)
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				do throws(ManagedHTTPSError) {
					try await run(manager, clock: clock, ca: ca)
					Issue.record("Initial issuance unexpectedly succeeded")
				} catch {
					#expect(
						error
							== .acme(
								status: 429,
								problem: "urn:ietf:params:acme:error:rateLimited",
								retryAfter: .seconds(120)
							)
					)
				}
			}
			// B2: readiness reports the failure that ended run(), not only that it stopped.
			await #expect(
				throws: ManagedHTTPSError.acme(
					status: 429,
					problem: "urn:ietf:params:acme:error:rateLimited",
					retryAfter: .seconds(120)
				)
			) { try await manager.ready() }
		}
		#expect(throws: ManagedHTTPSError.notReady) { try manager.context(http2: false) }
		try await remove(path)
	}

	@Test("revoked eligibility withdraws the shared certificate")
	func revokedEligibility() async throws(any Error) {
		let clock = CertificateClock()
		let ca = try FixtureAuthority(now: { clock.date })
		let eligible = Mutex(true)
		let path = "/tmp/swift-tailscale-https-\(UUID().uuidString)"
		let manager = ManagedCertificate(
			hostname: "node.ts.net",
			storageDirectory: path,
			directoryURL: FixtureAuthority.base + "/directory",
			now: { clock.date },
			validateName: { () throws(ManagedHTTPSError) in
				guard eligible.withLock({ $0 }) else { throw .ineligibleName }
				return "node.ts.net"
			},
			publishDNS: { await ca.publish($0) }
		)
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				await #expect(throws: ManagedHTTPSError.ineligibleName) { try await run(manager, clock: clock, ca: ca) }
			}
			try await manager.ready()
			#expect(await clock.waitForSleepers(1))
			eligible.withLock { $0 = false }
			await clock.advance(by: .seconds(61))
			try await group.waitForAll()
		}
		#expect(throws: ManagedHTTPSError.notReady) { try manager.context(http2: false) }
		try await remove(path)
	}

	@Test("a transient control failure in the eligibility recheck keeps and renews the certificate")
	func transientEligibilityFailure() async throws(any Error) {
		let clock = CertificateClock()
		let ca = try FixtureAuthority(now: { clock.date })
		let failure = Mutex<ManagedHTTPSError?>(nil)
		let path = "/tmp/swift-tailscale-https-\(UUID().uuidString)"
		let manager = makeManager(path: path, clock: clock, ca: ca) { () throws(ManagedHTTPSError) in
			if let error = failure.withLock({ $0 }) { throw error }
			return "node.ts.net"
		}
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask { try await run(manager, clock: clock, ca: ca) }
			try await manager.ready()
			let original = try manager.context(http2: false)
			#expect(await clock.waitForSleepers(1))
			failure.withLock { $0 = .controlUnavailable }
			await clock.advance(by: .seconds(61))
			// The recheck and the renewal attempt both fail; management continues.
			#expect(await clock.waitForSleepers(1))
			#expect(await manager.lastRenewalError == .controlUnavailable)
			#expect(try manager.context(http2: false) === original)
			#expect(await ca.issued == 1)
			failure.withLock { $0 = nil }
			await clock.advance(by: .seconds(60))
			#expect(await clock.waitForSleepers(1))
			#expect(await ca.issued == 2)
			#expect(await manager.lastRenewalError == nil)
			#expect(try manager.context(http2: false) !== original)
			group.cancelAll()
		}
		try await remove(path)
	}

	@Test("a stopped node ends management and withdraws the certificate", arguments: [true, false])
	func stoppedNode(duringRecheck: Bool) async throws(any Error) {
		let clock = CertificateClock()
		let ca = try FixtureAuthority(now: { clock.date })
		let stopped = Mutex(!duringRecheck)
		let path = "/tmp/swift-tailscale-https-\(UUID().uuidString)"
		let manager = makeManager(path: path, clock: clock, ca: ca) { () throws(ManagedHTTPSError) in
			guard !stopped.withLock({ $0 }) else { throw .stopped }
			return "node.ts.net"
		}
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				await #expect(throws: ManagedHTTPSError.stopped) { try await run(manager, clock: clock, ca: ca) }
			}
			if duringRecheck {
				try await manager.ready()
				#expect(await clock.waitForSleepers(1))
				stopped.withLock { $0 = true }
				await clock.advance(by: .seconds(61))
			}
			try await group.waitForAll()
		}
		#expect(throws: ManagedHTTPSError.notReady) { try manager.context(http2: false) }
		#expect(await ca.issued == (duringRecheck ? 1 : 0))
		try await remove(path)
	}

	@Test("an application storage provider receives, reloads and replaces the state")
	func applicationStorage() async throws(any Error) {
		let clock = CertificateClock()
		let ca = try FixtureAuthority(now: { clock.date })
		let storage = MemoryCertificateStorage()
		let root = try NIOSSLCertificate(bytes: Array(ca.root.serializeAsPEM().pemString.utf8), format: .pem)
		func manager() -> ManagedCertificate {
			ManagedCertificate(
				hostname: "node.ts.net",
				storage: storage,
				directoryURL: FixtureAuthority.base + "/directory",
				now: { clock.date },
				validateName: { "node.ts.net" },
				publishDNS: { await ca.publish($0) }
			)
		}
		let first = manager()
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask { try await run(first, clock: clock, ca: ca) }
			try await first.ready()
			#expect(
				await storage.operations == [
					"prepare", "accountKey", "saveAccountKey", "credentials", "saveCredentials",
				]
			)
			let issued = try #require(await storage.savedCredentials.last)
			// Audit 2.3: managed contexts refuse TLS 1.0 and 1.1, as Go's crypto/tls does.
			let served = try first.context(http2: false)
			#expect(try TLSHandshakeProbe.completes(server: served, root: root, maximum: .tlsv12))
			#expect(try !TLSHandshakeProbe.completes(server: served, root: root, maximum: .tlsv11))
			#expect(
				try TLSHandshakeProbe.peerCertificate(server: first.context(http2: false), root: root)
					== (NIOSSLCertificate.fromPEMBytes(Array(issued.certificateChainPEM.utf8)).first)
			)
			#expect(await clock.waitForSleepers(1))
			await clock.advance(by: .seconds(61))
			#expect(await clock.waitForSleepers(1))
			#expect(await ca.issued == 2)
			#expect(await storage.savedCredentials.count == 2)
			group.cancelAll()
		}
		let restarted = manager()
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask { try await run(restarted, clock: clock, ca: ca) }
			try await restarted.ready()
			// The stored account key and renewed certificate are reused; nothing is issued or saved.
			#expect(await ca.issued == 2)
			#expect(await storage.savedAccountKeys == 1)
			#expect(await storage.savedCredentials.count == 2)
			group.cancelAll()
		}
	}

	@Test("B3: a failed save after a renewal retries the save with the same certificate, not a new order")
	func failedSaveRetriesSave() async throws(any Error) {
		let clock = CertificateClock()
		let ca = try FixtureAuthority(now: { clock.date })
		let storage = MemoryCertificateStorage()
		let manager = ManagedCertificate(
			hostname: "node.ts.net",
			storage: storage,
			directoryURL: FixtureAuthority.base + "/directory",
			now: { clock.date },
			validateName: { "node.ts.net" },
			publishDNS: { await ca.publish($0) }
		)
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask { try await run(manager, clock: clock, ca: ca) }
			try await manager.ready()
			let original = try manager.context(http2: false)
			await storage.failSaves(.storage)
			#expect(await clock.waitForSleepers(1))
			await clock.advance(by: .seconds(61))
			#expect(await clock.waitForSleepers(1))
			#expect(await ca.issued == 2)
			#expect(await storage.failedSaves == 1)
			#expect(await manager.lastRenewalError == .storage)
			#expect(try manager.context(http2: false) === original)
			await storage.failSaves(nil)
			await clock.advance(by: .seconds(60))
			#expect(await clock.waitForSleepers(1))
			#expect(await ca.issued == 2)
			#expect(await storage.savedCredentials.count == 2)
			#expect(await manager.lastRenewalError == nil)
			#expect(try manager.context(http2: false) !== original)
			group.cancelAll()
		}
	}

	@Test("storage failures and unreadable account keys end management", arguments: ["prepare", "corrupt"])
	func storageFailure(mode: String) async throws(any Error) {
		let clock = CertificateClock()
		let ca = try FixtureAuthority(now: { clock.date })
		let storage = MemoryCertificateStorage()
		if mode == "prepare" {
			await storage.fail(.insecureStorage)
		} else {
			await storage.saveAccountKey(.init(pemRepresentation: "invalid key"), directoryURL: "")
		}
		let manager = ManagedCertificate(
			hostname: "node.ts.net",
			storage: storage,
			directoryURL: FixtureAuthority.base + "/directory",
			now: { clock.date },
			validateName: { "node.ts.net" },
			publishDNS: { await ca.publish($0) }
		)
		await #expect(throws: mode == "prepare" ? ManagedHTTPSError.insecureStorage : .storage) {
			try await run(manager, clock: clock, ca: ca)
		}
		#expect(await ca.issued == 0)
		#expect(throws: ManagedHTTPSError.notReady) { try manager.context(http2: false) }
	}

	@Test("renewal publishes new contexts; restart reuses persisted account and certificate")
	func renewalAndRestart() async throws(any Error) {
		let clock = CertificateClock()
		let ca = try FixtureAuthority(now: { clock.date })
		let path = "/tmp/swift-tailscale-https-\(UUID().uuidString)"
		let manager = makeManager(path: path, clock: clock, ca: ca)
		let root = try NIOSSLCertificate(bytes: Array(ca.root.serializeAsPEM().pemString.utf8), format: .pem)
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask { try await run(manager, clock: clock, ca: ca) }
			try await manager.ready()
			let firstHTTP = try manager.context(http2: false)
			let firstGRPC = try manager.context(http2: true)
			let firstPeer = try TLSHandshakeProbe.peerCertificate(server: firstHTTP, root: root)
			#expect(
				try TLSHandshakeProbe.peerCertificate(server: firstGRPC, root: root, protocolName: "h2") == firstPeer
			)
			#expect(await ca.issued == 1)
			try await ManagedTLSConnectionProbe.verify(manager: manager, root: root)
			let renew: @Sendable () async throws(any Error) -> NIOSSLCertificate = {
				#expect(await clock.waitForSleepers(1))
				await clock.advance(by: .seconds(61))
				#expect(await clock.waitForSleepers(1))
				#expect(await ca.issued == 2)
				return try TLSHandshakeProbe.peerCertificate(server: manager.context(http2: false), root: root)
			}
			_ = try await renew()

			#expect(try manager.context(http2: false) !== firstHTTP)
			#expect(try manager.context(http2: true) !== firstGRPC)
			let renewedPeer = try TLSHandshakeProbe.peerCertificate(server: manager.context(http2: false), root: root)
			#expect(renewedPeer != firstPeer)
			#expect(
				try TLSHandshakeProbe.peerCertificate(
					server: manager.context(http2: true),
					root: root,
					protocolName: "h2"
				) == renewedPeer
			)
			group.cancelAll()
		}
		#expect(throws: ManagedHTTPSError.notReady) { try manager.context(http2: false) }
		#expect(await clock.pendingSleepCount == 0)
		let restarted = makeManager(path: path, clock: clock, ca: ca)
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask { try await run(restarted, clock: clock, ca: ca) }
			try await restarted.ready()
			#expect(await ca.issued == 2)
			#expect(await ca.accountRegistrations == 2)
			await #expect(throws: ManagedHTTPSError.alreadyStarted) {
				try await run(restarted, clock: clock, ca: ca)
			}
			group.cancelAll()
		}
		try await remove(path)
	}

	@Test("failed renewal retains a valid context, honors backoff, and rejects expiry")
	func failedRenewal() async throws(any Error) {
		let clock = CertificateClock()
		let ca = try FixtureAuthority(now: { clock.date })
		let path = "/tmp/swift-tailscale-https-\(UUID().uuidString)"
		let manager = makeManager(path: path, clock: clock, ca: ca)
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask { try await run(manager, clock: clock, ca: ca) }
			try await manager.ready()
			let original = try manager.context(http2: false)
			await ca.configure(failOrders: true)
			#expect(await clock.waitForSleepers(1))
			await clock.advance(by: .seconds(61))
			#expect(await clock.waitForSleepers(1))
			#expect(
				await manager.lastRenewalError
					== .acme(status: 429, problem: "urn:ietf:params:acme:error:rateLimited", retryAfter: .seconds(120))
			)
			#expect(try manager.context(http2: false) === original)
			await clock.advance(by: .seconds(61))
			#expect(throws: ManagedHTTPSError.invalidCertificate) { try manager.context(http2: false) }
			#expect(await ca.issued == 1)
			await ca.configure()
			await clock.advance(by: .seconds(60))
			#expect(await clock.waitForSleepers(1))
			#expect(await ca.issued == 2)
			#expect(await manager.lastRenewalError == nil)
			#expect(try manager.context(http2: false) !== original)
			group.cancelAll()
		}
		try await remove(path)
	}

	@Test("cancellation joins a pending ACME challenge and readiness waiters")
	func cancellation() async throws(any Error) {
		let clock = CertificateClock()
		let ca = try FixtureAuthority(now: { clock.date })
		await ca.configure(pendingForever: true)
		let path = "/tmp/swift-tailscale-https-\(UUID().uuidString)"
		let manager = makeManager(path: path, clock: clock, ca: ca)
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask { try await run(manager, clock: clock, ca: ca) }
			group.addTask {
				do throws(ManagedHTTPSError) {
					try await manager.ready()
					Issue.record("Pending challenge became ready")
				} catch {
					#expect(error == .cancelled || error == .stopped)
				}
			}
			#expect(await clock.waitForSleepers(1))
			group.cancelAll()
			try await group.waitForAll()
		}
		#expect(await ca.issued == 0)
		#expect(await clock.pendingSleepCount == 0)
		#expect(throws: ManagedHTTPSError.notReady) { try manager.context(http2: false) }
		try await remove(path)
	}

	private func makeManager(
		path: String,
		clock: CertificateClock,
		ca: FixtureAuthority,
		validateName: @escaping @Sendable () async throws(ManagedHTTPSError) -> String = { "node.ts.net" }
	) -> ManagedCertificate {
		ManagedCertificate(
			hostname: "node.ts.net",
			storageDirectory: path,
			directoryURL: FixtureAuthority.base + "/directory",
			now: { clock.date },
			validateName: validateName,
			publishDNS: { await ca.publish($0) }
		)
	}

	private func run(
		_ manager: ManagedCertificate,
		clock: CertificateClock,
		ca: FixtureAuthority
	) async throws(ManagedHTTPSError) {
		do throws(ManagedHTTPSError) {
			try await manager.run(clock: clock, roots: .store(CertificateStore([ca.root]))) {
				url,
				method,
				body throws(ManagedHTTPSError) in
				try await ca.request(url: url, method: method, body: body)
			}
		} catch .cancelled where Task.isCancelled {
			// The owning test deliberately joins cooperative cancellation.
		}
	}

	private func remove(_ path: String) async throws(any Error) {
		try await withFileSystem(numberOfThreads: 1) { fileSystem in
			_ = try await fileSystem.removeItem(at: FilePath(path), strategy: .sequential)
		}
	}
}

/// Application storage without a file system: one value per account and hostname.
private actor MemoryCertificateStorage: ManagedCertificateStorage {
	private(set) var operations: [String] = []
	private(set) var savedAccountKeys = 0
	private(set) var savedCredentials: [ManagedCertificateCredentials] = []
	private var accountKeys: [String: ManagedCertificateAccountKey] = [:]
	private var failure: ManagedHTTPSError?
	private var saveFailure: ManagedHTTPSError?
	private(set) var failedSaves = 0

	func fail(_ error: ManagedHTTPSError) {
		failure = error
	}

	func failSaves(_ error: ManagedHTTPSError?) {
		saveFailure = error
	}

	func prepare() throws(ManagedHTTPSError) {
		operations.append("prepare")
		if let failure { throw failure }
	}

	func accountKey(directoryURL: String) -> ManagedCertificateAccountKey? {
		operations.append("accountKey")
		// The corrupt-key case stores one key for every authority.
		return accountKeys[directoryURL] ?? accountKeys[""]
	}

	func saveAccountKey(
		_ key: ManagedCertificateAccountKey,
		directoryURL: String
	) {
		operations.append("saveAccountKey")
		savedAccountKeys += 1
		accountKeys[directoryURL] = key
	}

	func credentials(
		hostname: String,
		directoryURL: String
	) -> ManagedCertificateCredentials? {
		operations.append("credentials")
		return savedCredentials.last
	}

	func saveCredentials(
		_ credentials: ManagedCertificateCredentials,
		hostname: String,
		directoryURL: String
	) throws(ManagedHTTPSError) {
		operations.append("saveCredentials")
		if let saveFailure {
			failedSaves += 1
			throw saveFailure
		}
		savedCredentials.append(credentials)
	}
}

// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOFileSystem
public import NIOSSL
import PlatformFoundation
import SwiftASN1
@_spi(AdapterSupport) public import TailscaleHTTPS
import Testing
import X509

/// Development-only issuance fixture. The callback owns its adapter server;
/// scope exit cancels and joins issuance before removing its storage directory.
public enum ManagedCertificateTestSupport {
	public static func withRenewal(
		body:
			@escaping @Sendable (
				ManagedCertificate, NIOSSLCertificate, @escaping @Sendable () async throws(any Error) -> Void
			) async throws(any Error) -> Void
	) async throws(any Error) {
		let clock = CertificateClock()
		let ca = try FixtureAuthority(now: { clock.date })
		let path = "/tmp/swift-tailscale-adapter-https-" + UUID().uuidString
		let manager = ManagedCertificate(
			hostname: "node.ts.net",
			storageDirectory: path,
			directoryURL: FixtureAuthority.base + "/directory",
			now: { clock.date },
			validateName: { "node.ts.net" },
			publishDNS: { await ca.publish($0) }
		)
		let root = try NIOSSLCertificate(bytes: Array(ca.root.serializeAsPEM().pemString.utf8), format: .pem)
		do {
			try await withThrowingTaskGroup(of: Void.self) { group in
				defer { group.cancelAll() }
				group.addTask {
					do throws(ManagedHTTPSError) {
						try await manager.run(clock: clock, roots: .store(CertificateStore([ca.root]))) {
							url,
							method,
							body throws(ManagedHTTPSError) in
							try await ca.request(url: url, method: method, body: body)
						}
					} catch .cancelled where Task.isCancelled {
						// The fixture joins its deliberately cancelled issuance owner.
					}
				}
				try await body(manager, root) {
					#expect(await clock.waitForSleepers(1))
					await clock.advance(by: .seconds(61))
					#expect(await clock.waitForSleepers(1))
					#expect(await ca.issued == 2)
				}
			}
		} catch {
			try await remove(path)
			throw error
		}
		try await remove(path)
	}
	private static func remove(_ path: String) async throws(any Error) {
		try await withFileSystem(numberOfThreads: 1) { fileSystem in
			_ = try await fileSystem.removeItem(at: FilePath(path), strategy: .sequential)
		}
	}
}

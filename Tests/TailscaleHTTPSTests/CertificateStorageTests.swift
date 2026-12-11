// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Crypto
import Logging
import NIOCore
import NIOFileSystem
import PlatformFoundation
@_spi(AdapterSupport) @testable import TailscaleHTTPS
import Testing

@Suite("Certificate persistence", .timeLimit(.minutes(1)))
struct CertificateStorageTests {
	static let authority = "https://ca.invalid/directory"

	@Test(
		"existing account files reject symlinks, broad permissions and corrupt keys",
		arguments: ["symlink", "permissions", "corrupt"]
	)
	func hostileAccount(mode: String) async throws(any Error) {
		try await withFileSystem(numberOfThreads: 1) { fs in
			let path = FilePath("/tmp/swift-tailscale-https-\(UUID().uuidString)")
			let store = try ManagedCertificateDirectory(path: path.string, logger: Logger(label: "https-test"))
			try await store.prepare()
			let key = ManagedCertificateAccountKey(pemRepresentation: P256.Signing.PrivateKey().pemRepresentation)
			try await store.saveAccountKey(key, directoryURL: Self.authority)
			try await fs.withDirectoryHandle(atPath: path) { directory in
				var entries = directory.listContents().makeAsyncIterator()
				let entry = try #require(await entries.next())
				if mode == "symlink" {
					let destination = path.appending("original.pem")
					try await fs.moveItem(at: entry.path, to: destination)
					try await fs.createSymbolicLink(at: entry.path, withDestination: destination)
				} else {
					try await fs.withFileHandle(
						forWritingAt: entry.path,
						options: .modifyFile(createIfNecessary: false)
					) { file in
						if mode == "permissions" {
							try await file.replacePermissions(.init(rawValue: 0o644))
						} else {
							try await file.resize(to: .bytes(0))
							try await file.write(contentsOf: Array("invalid key".utf8), toAbsoluteOffset: 0)
						}
					}
				}
			}
			switch mode {
			case "permissions":
				await #expect(throws: ManagedHTTPSError.insecureStorage) {
					try await store.accountKey(directoryURL: Self.authority)
				}
			case "symlink":
				await #expect(throws: ManagedHTTPSError.storage) {
					try await store.accountKey(directoryURL: Self.authority)
				}
			default:
				// The directory returns the bytes; the manager rejects a key that does not parse.
				let stored = try #require(await store.accountKey(directoryURL: Self.authority))
				#expect(stored.pemRepresentation == "invalid key")
				#expect(throws: (any Error).self) {
					try P256.Signing.PrivateKey(pemRepresentation: stored.pemRepresentation)
				}
			}
			try await fs.removeItem(at: path, strategy: .sequential)
		}
	}

	@Test("account and paired generations are owner-only and survive reopening")
	func roundTrip() async throws(any Error) {
		try await withFileSystem(numberOfThreads: 1) { fs in
			let path = FilePath("/tmp/swift-tailscale-https-\(UUID().uuidString)")
			let store = try ManagedCertificateDirectory(path: path.string, logger: Logger(label: "https-test"))
			try await store.prepare()
			#expect(try await store.credentials(hostname: "node.ts.net", directoryURL: Self.authority) == nil)
			#expect(try await store.accountKey(directoryURL: Self.authority) == nil)
			let first = P256.Signing.PrivateKey()
			try await store.saveAccountKey(
				.init(pemRepresentation: first.pemRepresentation),
				directoryURL: Self.authority
			)
			// An existing account key is never replaced.
			await #expect(throws: ManagedHTTPSError.storage) {
				try await store.saveAccountKey(
					.init(pemRepresentation: P256.Signing.PrivateKey().pemRepresentation),
					directoryURL: Self.authority
				)
			}
			let reopened = try ManagedCertificateDirectory(path: path.string, logger: Logger(label: "https-test"))
			#expect(
				try await reopened.accountKey(directoryURL: Self.authority)?.pemRepresentation
					== first.pemRepresentation
			)
			#expect(try await reopened.accountKey(directoryURL: "https://staging.invalid/directory") == nil)
			let credentials = ManagedCertificateCredentials(
				privateKeyPEM: first.pemRepresentation,
				certificateChainPEM:
					"-----BEGIN CERTIFICATE-----\nsynthetic persistence bytes\n-----END CERTIFICATE-----"
			)
			try await store.saveCredentials(credentials, hostname: "node.ts.net", directoryURL: Self.authority)
			try await store.saveCredentials(credentials, hostname: "node.ts.net", directoryURL: Self.authority)
			let loaded = try #require(await reopened.credentials(hostname: "node.ts.net", directoryURL: Self.authority))
			#expect(loaded.privateKeyPEM == credentials.privateKeyPEM + "\n")
			#expect(loaded.certificateChainPEM == credentials.certificateChainPEM)
			#expect(try await store.credentials(hostname: "other.ts.net", directoryURL: Self.authority) == nil)
			try await fs.withDirectoryHandle(atPath: path) { directory in
				#expect(try await directory.info().permissions.rawValue == 0o700)
				var count = 0
				for try await entry in directory.listContents() {
					count += 1
					let info = try #require(await fs.info(forFileAt: entry.path, infoAboutSymbolicLink: true))
					#expect(info.type == .regular)
					#expect(info.permissions.rawValue == 0o600)
				}
				#expect(count == 2)
			}
			try await fs.removeItem(at: path, strategy: .sequential)
		}
	}

	@Test("the directory keeps the file layout of releases before the storage protocol")
	func existingLayout() async throws(any Error) {
		try await withFileSystem(numberOfThreads: 1) { fs in
			let path = FilePath("/tmp/swift-tailscale-https-\(UUID().uuidString)")
			let store = try ManagedCertificateDirectory(path: path.string, logger: Logger(label: "https-test"))
			try await store.prepare()
			let key = P256.Signing.PrivateKey().pemRepresentation
			try await store.saveAccountKey(.init(pemRepresentation: key), directoryURL: Self.authority)
			let chain = "-----BEGIN CERTIFICATE-----\nsynthetic\n-----END CERTIFICATE-----\n"
			try await store.saveCredentials(
				.init(privateKeyPEM: key, certificateChainPEM: chain),
				hostname: "node.ts.net",
				directoryURL: Self.authority
			)
			func hash(_ text: String) -> String {
				ACMECoding.base64(SHA256.hash(data: Array(text.utf8)))
			}
			let account = path.appending("account-" + hash(Self.authority) + ".pem")
			let certificate = path.appending("certificate-" + hash(Self.authority + "\nnode.ts.net") + "-1.pem")
			let accountBytes = try await fs.withFileHandle(forReadingAt: account) { file in
				try await file.readToEnd(maximumSizeAllowed: .bytes(1024 * 1024))
			}
			let certificateBytes = try await fs.withFileHandle(forReadingAt: certificate) { file in
				try await file.readToEnd(maximumSizeAllowed: .bytes(1024 * 1024))
			}
			#expect(String(buffer: accountBytes) == key)
			#expect(String(buffer: certificateBytes) == key + "\n" + chain)
			try await fs.removeItem(at: path, strategy: .sequential)
		}
	}

	@Test("insecure directories are rejected without changing permissions")
	func insecureDirectory() async throws(any Error) {
		try await withFileSystem(numberOfThreads: 1) { fs in
			let path = FilePath("/tmp/swift-tailscale-https-\(UUID().uuidString)")
			try await fs.createDirectory(
				at: path,
				withIntermediateDirectories: false,
				permissions: .init(rawValue: 0o755)
			)
			let store = try ManagedCertificateDirectory(path: path.string, logger: Logger(label: "https-test"))
			await #expect(throws: ManagedHTTPSError.insecureStorage) { try await store.prepare() }
			#expect(try await fs.info(forFileAt: path, infoAboutSymbolicLink: true)?.permissions.rawValue == 0o755)
			try await fs.removeItem(at: path)
		}
	}

	@Test("an empty directory path is a configuration error")
	func emptyPath() {
		#expect(throws: ManagedHTTPSError.invalidConfiguration) { try ManagedCertificateDirectory(path: "") }
	}

	@Test("stored values redact their private keys")
	func redaction() throws(any Error) {
		let pem = P256.Signing.PrivateKey().pemRepresentation
		let key = ManagedCertificateAccountKey(pemRepresentation: pem)
		let credentials = ManagedCertificateCredentials(privateKeyPEM: pem, certificateChainPEM: "chain")
		for text in [
			"\(key)", String(reflecting: key), "\(credentials)", String(reflecting: credentials),
			"\(Mirror(reflecting: credentials).children.map(\.value))",
		] {
			#expect(!text.contains("PRIVATE KEY"))
		}
		let chain = "-----BEGIN CERTIFICATE-----\nc\n-----END CERTIFICATE-----"
		let combined = ManagedCertificateCredentials(privateKeyPEM: pem, certificateChainPEM: chain).pemRepresentation
		let restored = try ManagedCertificateCredentials(pemRepresentation: combined)
		#expect(restored.privateKeyPEM == pem + "\n")
		#expect(restored.certificateChainPEM == chain)
		#expect(throws: ManagedHTTPSError.storage) { try ManagedCertificateCredentials(pemRepresentation: pem) }
	}
}

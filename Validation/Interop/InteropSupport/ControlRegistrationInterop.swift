// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import ControlNative
import Keys
import NIOCore
import NIOSSL
import PlatformFoundation

enum RegistrationProbeError: Error {
	case failed, interactiveFailed, rejectionFailed
	case hosted(HostedRegistrationProbe.Failure)
}

enum ControlRegistrationInterop {
	private struct Summary: Encodable {
		let hostname: String
		let nodeKey: String
		let machineKey: String
		let registrations: Int
		let ephemeral: Bool
		let untrustedTLSRejected: Bool
		let interactiveAuthRequired: Bool
		let keyRejected: Bool
	}

	static func run(
		hosted: Bool,
		controlURL: String,
		trustRoots: String,
		credentialFile: String,
		hostname: String?
	) async throws(RegistrationProbeError) {
		if hosted {
			do {
				try await HostedRegistrationProbe.run(
					credentialFile: controlURL,
					identityFile: trustRoots,
					hostname: credentialFile,
					clock: ContinuousClock()
				)
			} catch {
				throw .hosted(error)
			}
			return
		}
		let hostname = hostname!
		let roots = trustRoots
		do {
			let credential = try Data(contentsOf: URL(filePath: credentialFile))
			let authKey = String(decoding: credential, as: UTF8.self)
			let port = URL(string: controlURL)?.port ?? 443
			let address = try SocketAddress(ipAddress: "127.0.0.1", port: port)
			let machine = MachinePrivateKey()
			let node = NodePrivateKey()
			let networkLock = NetworkLockPrivateKey()
			let config = RegistrationConfiguration(
				controlURL: controlURL,
				hostname: hostname,
				clientName: "registration-interop",
				// No requested tags: under CR6 they are sent as Hostinfo.RequestTags,
				// as in Go, and Headscale 0.29 rejects any tag the tailnet policy does
				// not grant (this fixture has none). The node takes the key's tag.
				tags: []
			)
			var rejectedUntrustedTLS = false
			do {
				_ = try await ControlRegistration.register(
					to: address,
					configuration: config,
					machineKey: machine,
					nodeKey: node.publicKey,
					networkLockKey: networkLock.publicKey,
					authKey: authKey,
					clock: ContinuousClock(),
					timeout: .seconds(10)
				)
			} catch RegistrationError.transport {
				rejectedUntrustedTLS = true
			}
			guard rejectedUntrustedTLS else { throw RegistrationProbeError.failed }
			for index in 0..<2 {
				var attempt = config
				if index == 1 { attempt.controlURL = controlURL.replacing("localhost", with: "127.0.0.1") }
				let authorization = ControlAuthorization()
				let registrationConfig = attempt
				let response = try await authorization.run { followup async throws(RegistrationError) in
					try await ControlRegistration.register(
						to: address,
						configuration: registrationConfig,
						machineKey: machine,
						nodeKey: node.publicKey,
						networkLockKey: networkLock.publicKey,
						authKey: authKey,
						followup: followup,
						trustRoots: .file(roots),
						clock: ContinuousClock()
					)
				}
				guard response.machineAuthorized, try await authorization.response() == .authorized else {
					throw RegistrationProbeError.failed
				}
			}
			try await interactive(address: address, configuration: config, ca: roots)
			try await rejectedKey(
				address: address,
				configuration: config,
				ca: roots
			)
			let summary = Summary(
				hostname: hostname,
				nodeKey: node.publicKey.description,
				machineKey: machine.publicKey.description,
				registrations: 2,
				ephemeral: config.ephemeral,
				untrustedTLSRejected: rejectedUntrustedTLS,
				interactiveAuthRequired: true,
				keyRejected: true
			)
			let encoded = try JSONEncoder().encode(summary)
			print(String(decoding: encoded, as: UTF8.self))
		} catch let error as RegistrationProbeError {
			throw error
		} catch {
			// Credential and response bodies are deliberately absent from diagnostics.
			throw .failed
		}
	}

	private static func interactive(
		address: SocketAddress,
		configuration: RegistrationConfiguration,
		ca: String
	) async throws(RegistrationProbeError) {
		do {
			let authorization = ControlAuthorization()
			try await withThrowingTaskGroup(of: Void.self) { group in
				defer { group.cancelAll() }
				group.addTask {
					let machine = MachinePrivateKey()
					let node = NodePrivateKey()
					let lock = NetworkLockPrivateKey()
					do {
						_ = try await authorization.run { followup async throws(RegistrationError) in
							try await ControlRegistration.register(
								to: address,
								configuration: configuration,
								machineKey: machine,
								nodeKey: node.publicKey,
								networkLockKey: lock.publicKey,
								followup: followup,
								trustRoots: .file(ca),
								clock: ContinuousClock()
							)
						}
						throw RegistrationProbeError.failed
					} catch RegistrationError.cancelled {}
				}
				guard case .interactiveAuthRequired(let url) = try await authorization.response(),
					URL(string: url)?.host == "localhost"
				else { throw RegistrationProbeError.failed }
				// Ending this scope cancels the pending interactive followup and closes its connection.
			}
			do {
				_ = try await authorization.response()
				throw RegistrationProbeError.failed
			} catch RegistrationError.cancelled {}
		} catch {
			throw .interactiveFailed
		}
	}

	private static func rejectedKey(
		address: SocketAddress,
		configuration: RegistrationConfiguration,
		ca: String
	) async throws(RegistrationProbeError) {
		do {
			let machine = MachinePrivateKey()
			let node = NodePrivateKey()
			let lock = NetworkLockPrivateKey()
			let authorization = ControlAuthorization()
			do {
				_ = try await authorization.run { followup async throws(RegistrationError) in
					try await ControlRegistration.register(
						to: address,
						configuration: configuration,
						machineKey: machine,
						nodeKey: node.publicKey,
						networkLockKey: lock.publicKey,
						authKey: "invalid-test-only-auth-key",
						followup: followup,
						trustRoots: .file(ca),
						clock: ContinuousClock()
					)
				}
				throw RegistrationProbeError.failed
			} catch RegistrationError.machineNotAuthorized(authURL: nil) {
				guard try await authorization.response() == .keyRejected else {
					throw RegistrationProbeError.failed
				}
			}
		} catch let error as RegistrationProbeError {
			throw error
		} catch {
			throw .rejectionFailed
		}
	}
}

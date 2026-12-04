// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import ControlNative
import Keys
import PlatformFoundation

/// An opt-in hosted acceptance probe. Only public self-node fields leave this actor.
actor HostedRegistrationProbe {
	enum Failure: Error {
		case credentials, identity, timedOut, unauthorized, missingNode, lifecycle, output
		case invalidNode(field: String)
		case connection(RegistrationError)
		case map(MapPollingError)

		static func connectionFailure(_ error: RegistrationError) -> Self {
			// Interactive URLs can carry authorization tokens. Never include them in diagnostics.
			if case .machineNotAuthorized = error { return .unauthorized }
			return .connection(error)
		}

		static func lifecycleFailure(_ error: ControlLifecycleError) -> Self {
			switch error {
			case .registration(let registration): return connectionFailure(registration)
			case .alreadyStarted, .cancelled: return .lifecycle
			}
		}
	}

	private struct Summary: Encodable {
		let controlURL: String
		let hostname: String
		let nodeID: Int64
		let stableID: String
		let nodeKey: String
		let machineKey: String
		let mapMachineKeyPresent: Bool
		let addresses: [String]
		let authorized: Bool
		let authKeySupplied: Bool
		let ephemeral: Bool
	}

	private var authorized = false
	private var node: Control::Node?

	static func run<C: Clock<Duration>>(
		credentialFile: String,
		identityFile: String,
		hostname: String,
		clock: C
	) async throws(Failure) {
		do {
			// Child scopes own their keys and connections. The clock also bounds an
			// interactive authorization or a map stream that never yields a self node.
			try await withThrowingTaskGroup(of: Void.self) { group in
				defer { group.cancelAll() }
				group.addTask {
					try await register(
						credentialFile: credentialFile,
						identityFile: identityFile,
						hostname: hostname,
						clock: clock
					)
				}
				group.addTask {
					try await clock.sleep(for: .seconds(60))
					throw Failure.timedOut
				}
				try await group.next()
			}
		} catch let failure as Failure {
			throw failure
		} catch {
			throw .lifecycle
		}
	}

	private static func register<C: Clock<Duration>>(
		credentialFile: String,
		identityFile: String,
		hostname: String,
		clock: C
	) async throws(Failure) {
		let authKey: String?
		if credentialFile == "-" {
			authKey = nil
		} else {
			do {
				let bytes = try Data(contentsOf: URL(filePath: credentialFile))
				let words = String(decoding: bytes, as: UTF8.self).split(whereSeparator: \.isWhitespace)
				guard words.count == 1, let text = words.first, text.hasPrefix("tskey-auth-") else {
					throw Failure.credentials
				}
				authKey = String(text)
			} catch {
				throw .credentials
			}
		}
		let configuration: NodeConfiguration
		do {
			var loaded = try await NodeConfiguration(keyFile: identityFile)
			loaded.registration.hostname = hostname
			loaded.registration.clientName = "hosted-registration-9.7"
			configuration = consume loaded
		} catch {
			throw .identity
		}
		let state = NodeState(persisted: configuration.keyState)
		let observer = HostedRegistrationProbe()
		let lifecycle = ControlLifecycle(
			request: ControlMapPolling.request(
				configuration: configuration.registration,
				nodeKey: state.nodeKeys.publicKey,
				discoKey: state.discoKeys.publicKey
			)
		)
		do {
			try await lifecycle.run(
				configuration: configuration.registration,
				machineKey: state.machineKeys.privateKey,
				networkLockKey: state.networkLockKeys.publicKey,
				authKey: authKey,
				clock: clock,
				onAuthorization: { await observer.receive($0) },
				onUpdate: { await observer.receive($0) }
			)
		} catch {
			throw .lifecycleFailure(error)
		}
		let node = try await observer.result()
		guard node.id != 0 else { throw .invalidNode(field: "id") }
		guard !node.stableId.isEmpty else { throw .invalidNode(field: "stableId") }
		guard !node.addresses.isEmpty else { throw .invalidNode(field: "addresses") }
		guard node.key == state.nodeKeys.publicKey else { throw .invalidNode(field: "nodeKey") }
		// Rust models Machine as optional; Go/Swift decode absence as the zero key.
		// The Noise handshake authenticates our machine even when the map omits it.
		let hasMachineKey = node.machine != MachinePublicKey(bytes: InlineArray(repeating: 0))
		guard !hasMachineKey || node.machine == state.machineKeys.publicKey else {
			throw .invalidNode(field: "machineKey")
		}
		guard node.hostInfo.hostname == hostname else { throw .invalidNode(field: "hostname") }
		guard node.machineAuthorized else { throw .invalidNode(field: "machineAuthorized") }
		guard !node.expired else { throw .invalidNode(field: "expired") }
		let summary = Summary(
			controlURL: configuration.registration.controlURL,
			hostname: hostname,
			nodeID: node.id,
			stableID: node.stableId,
			nodeKey: node.key.description,
			machineKey: state.machineKeys.publicKey.description,
			mapMachineKeyPresent: hasMachineKey,
			addresses: node.addresses.map(\.text),
			authorized: true,
			authKeySupplied: authKey != nil,
			ephemeral: configuration.registration.ephemeral
		)
		do {
			try print(String(decoding: JSONEncoder().encode(summary), as: UTF8.self))
		} catch {
			throw .output
		}
	}

	private func receive(_ response: AuthResponse) {
		if case .authorized = response { authorized = true }
	}

	private func receive(_ update: ControlLifecycleUpdate) -> Bool {
		guard !update.response.keepAlive, let node = update.snapshot.node else { return true }
		self.node = node
		return false
	}

	private func result() throws(Failure) -> Control::Node {
		guard authorized else { throw .unauthorized }
		guard let node else { throw .missingNode }
		return node
	}
}

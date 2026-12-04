// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Unstable repository-only scenarios. Production implementation types stay package-scoped.
package enum InteropProbe {
	package static func tunnel(responder: Bool) async throws(InteropFailure) {
		do { try await TunnelInterop.run(responder: responder) } catch {
			throw InteropFailure(error)
		}
	}

	package static func derp(
		port: Int,
		roots: String,
		peer: String
	) async throws(InteropFailure) {
		do { try await DERPInterop.run(port: port, roots: roots, peer: peer) } catch {
			throw InteropFailure(error)
		}
	}

	package static func controlNoise(
		port: Int,
		serverKey: String
	) async throws(InteropFailure) {
		do { try await ControlNoiseInterop.run(port: port, serverKey: serverKey) } catch {
			throw InteropFailure(error)
		}
	}

	package static func registration(
		hosted: Bool,
		controlURL: String,
		trustRoots: String,
		credentialFile: String,
		hostname: String?
	) async throws(InteropFailure) {
		do {
			try await ControlRegistrationInterop.run(
				hosted: hosted,
				controlURL: controlURL,
				trustRoots: trustRoots,
				credentialFile: credentialFile,
				hostname: hostname
			)
		} catch {
			throw InteropFailure(error)
		}
	}

	package static func controlMap(
		controlURL: String,
		trustRoots: String,
		credentialFile: String,
		role: String,
		directory: String
	) async throws(InteropFailure) {
		do {
			try await ControlMapInterop.run(
				controlURL: controlURL,
				trustRoots: trustRoots,
				credentialFile: credentialFile,
				role: role,
				directory: directory
			)
		} catch {
			throw InteropFailure(error)
		}
	}

	package static func discoCrypto(
		seal: Bool,
		secretText: String,
		peerOrPacket: String,
		message: String?,
		nonce: String?
	) throws(InteropFailure) {
		do {
			try DiscoCryptoInterop.run(
				seal: seal,
				secretText: secretText,
				peerOrPacket: peerOrPacket,
				message: message,
				nonce: nonce
			)
		} catch {
			throw InteropFailure(error)
		}
	}

	package static func netstackDevice(
		tcp: Bool,
		applications: Bool
	) async throws(InteropFailure) {
		do { try await NetstackDeviceInterop.run(clock: ContinuousClock(), tcp: tcp, applications: applications) } catch
		{
			throw InteropFailure(error)
		}
	}

	package static func multiDERP(
		first: Int,
		second: Int,
		roots: String
	) async throws(InteropFailure) {
		do { try await MultiDERPInterop.run(first: first, second: second, roots: roots) } catch {
			throw InteropFailure(error)
		}
	}

	package static func tailcatServe(
		derpPort: Int,
		stunPort: Int,
		trustRoots: String,
		derpOnly: Bool,
		addressFile: String,
		reportFile: String
	) async throws(InteropFailure) {
		do {
			try await TailcatInterop.serve(
				derpPort: derpPort,
				stunPort: stunPort,
				trustRoots: trustRoots,
				derpOnly: derpOnly,
				addressFile: addressFile,
				reportFile: reportFile
			)
		} catch {
			throw InteropFailure(error)
		}
	}

	package static func tailcatBulk(
		address: String,
		trustRoots: String,
		derpOnly: Bool,
		bytes: Int,
		send: Bool,
		holdFile: String?
	) async throws(InteropFailure) {
		do {
			try await TailcatInterop.bulk(
				address: address,
				trustRoots: trustRoots,
				derpOnly: derpOnly,
				bytes: bytes,
				send: send,
				holdFile: holdFile
			)
		} catch {
			throw InteropFailure(error)
		}
	}
}

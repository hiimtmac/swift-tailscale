// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@_spi(BrowserSupport)
public struct BrowserHostFailure: Error, Sendable {
	public let message: String
	public init(message: String) { self.message = message }
}

/// Browser resources are owned by the JavaScript adapter. Core sees only bounded
/// bytes, text, handles and joined operations. Key parsing stays in core;
/// serialized private keys cross only the deliberate persistence boundary.
@_spi(BrowserSupport)
@MainActor
public protocol BrowserHostProvider: Sendable {
	var isOnline: Bool { get }
	func diagnose(_ stage: String)
	func sleep(until: ContinuousClock.Instant) async throws(any Error)
	func waitForNetworkChange() async
	func fetchText(_ url: String) async throws(BrowserHostFailure) -> String
	func openControl(url: String, handshake: String) async throws(BrowserHostFailure) -> Int
	func open(_ url: String, subprotocol: String) async throws(BrowserHostFailure) -> Int
	func read(_ id: Int, maximum: Int, idle: Bool) async throws(BrowserHostFailure) -> [UInt8]
	func write(_ id: Int, bytes: [UInt8]) async throws(BrowserHostFailure)
	func release(_ id: Int)
	func cancelPendingOperations()
	func acquireLease(scope: String) async throws(BrowserHostFailure) -> Int
	func releaseLease(_ id: Int) async throws(BrowserHostFailure)
	func readIdentity(scope: String) throws(BrowserHostFailure) -> String
	func createIdentity(scope: String, value: String) throws(BrowserHostFailure)
	func removeIdentity(scope: String) throws(BrowserHostFailure)
}

extension BrowserHostProvider {
	func read(_ id: Int, maximum: Int) async throws(BrowserHostFailure) -> [UInt8] {
		try await read(id, maximum: maximum, idle: false)
	}
}

@MainActor
enum BrowserCoreHost {
	// One provider per Wasm instance, matching the adapter's host registry. Install
	// before entering BrowserRuntime; every session uses the same registry.
	static var installedProvider: any BrowserHostProvider?
	static var provider: any BrowserHostProvider {
		get {
			guard let installedProvider else {
				preconditionFailure("Install the browser host before entering BrowserRuntime")
			}
			return installedProvider
		}
		set { installedProvider = newValue }
	}
	static var transport: any BrowserHostProvider { provider }
	static var isOnline: Bool { provider.isOnline }
	static let leases = Leases()
	static let networkChanged = NetworkChanges()
	struct Leases {
		func acquire(scope: String) async throws(BrowserHostFailure) -> Int {
			try await provider.acquireLease(scope: scope)
		}
		func release(_ id: Int) async throws(BrowserHostFailure) { try await provider.releaseLease(id) }
	}
	struct NetworkChanges {
		func wait() async { await provider.waitForNetworkChange() }
	}
}

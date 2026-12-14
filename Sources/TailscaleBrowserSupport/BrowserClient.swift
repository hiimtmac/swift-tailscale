// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

private enum BrowserClientOutcome<Value: Sendable>: Sendable {
	case completed(Value)
	case cancelled
}

@_spi(BrowserSupport)
public enum BrowserRuntime {
	@MainActor public static func install(_ provider: any BrowserHostProvider) {
		BrowserCoreHost.provider = provider
	}

	/// Set while a node or identity removal owns this page. The claim is taken
	/// synchronously, before installing the operation's provider, so a refused
	/// operation never replaces the provider of one suspended in its lease.
	@MainActor private static var pageClaimed = false

	/// Claims the page and installs `provider` for one operation. The previous
	/// provider returns afterward, so a caller's storage is not retained.
	@MainActor
	private static func withPageClaim<Value>(
		provider: any BrowserHostProvider,
		_ body: () async throws(any Error) -> Value
	) async throws(any Error) -> Value {
		guard !pageClaimed else { throw BrowserClientError.identityInUse }
		pageClaimed = true
		let previous = BrowserCoreHost.installedProvider
		BrowserCoreHost.provider = provider
		defer {
			BrowserCoreHost.installedProvider = previous
			pageClaimed = false
		}
		return try await body()
	}

	/// One origin owns its persisted node identity at a time. All socket,
	/// recovery and application workers are joined before releasing that lease.
	/// `provider` serves only this node; one node or identity removal runs per
	/// page at a time, and a second fails with `identityInUse`.
	@MainActor
	public static func withNode<Value: Sendable>(
		authKey: String = "",
		configuration: BrowserConfiguration = BrowserConfiguration(),
		provider: any BrowserHostProvider,
		operation: @escaping @MainActor @Sendable (BrowserNode) async throws(any Error) -> Value
	) async throws(any Error) -> Value {
		try configuration.validate()
		try Task.checkCancellation()
		return try await withPageClaim(provider: provider) { () async throws(any Error) -> Value in
			try await withLease(authKey: authKey, configuration: configuration, operation: operation)
		}
	}

	@MainActor
	private static func withLease<Value: Sendable>(
		authKey: String,
		configuration: BrowserConfiguration,
		operation: @escaping @MainActor @Sendable (BrowserNode) async throws(any Error) -> Value
	) async throws(any Error) -> Value {
		let lease: Int
		do { lease = try await BrowserCoreHost.provider.acquireLease(scope: configuration.identityScope) } catch {
			throw BrowserClientError.connectionFailed
		}
		guard lease != 0 else { throw BrowserClientError.identityInUse }
		let value: Value
		do {
			value = try await runOwnedNode(authKey: authKey, configuration: configuration, operation: operation)
		} catch {
			do { try await BrowserCoreHost.provider.releaseLease(lease) } catch {
				// Preserve the initiating node/application error after joined cleanup.
			}
			throw error
		}
		// Released once: a failed release after success is reported, not retried.
		try await BrowserCoreHost.provider.releaseLease(lease)
		return value
	}

	@MainActor
	private static func runOwnedNode<Value: Sendable>(
		authKey: String,
		configuration: BrowserConfiguration,
		operation: @escaping @MainActor @Sendable (BrowserNode) async throws(any Error) -> Value
	) async throws(any Error) -> Value {
		try await withThrowingTaskGroup(of: BrowserClientOutcome<Value>.self) { group in
			let (cancellation, keepAlive) = AsyncStream<Void>.makeStream()
			defer { keepAlive.finish(); group.cancelAll() }
			group.addTask {
				var iterator = cancellation.makeAsyncIterator()
				_ = await iterator.next()
				await cancelTransports()
				return .cancelled
			}
			group.addTask {
				try await .completed(runNode(authKey: authKey, configuration: configuration, operation: operation))
			}
			guard let outcome = try await group.next(), case .completed(let value) = outcome else {
				throw BrowserClientError.cancelled
			}
			return value
		}
	}

	@MainActor
	private static func cancelTransports() {
		BrowserCoreHost.transport.cancelPendingOperations()
	}

	@MainActor
	private static func runNode<Value: Sendable>(
		authKey: String,
		configuration: BrowserConfiguration,
		operation: @escaping @MainActor @Sendable (BrowserNode) async throws(any Error) -> Value
	) async throws(any Error) -> Value {
		let session: BrowserTailnetSession
		do {
			session = try await BrowserTailnetSession.connect(authKey: authKey, configuration: configuration)
		} catch {
			throw Task.isCancelled ? BrowserClientError.cancelled : error
		}
		defer { session.stop() }
		return try await session.run { session in try await operation(BrowserNode(session: session)) }
	}

	/// Deletes this configuration's saved identity so the next connection enrolls
	/// a new node, for example after the old one was removed from the tailnet.
	/// Fails with `identityInUse` while any document runs a node with it, or
	/// while this page runs any node. Pass the `provider` the node used.
	@MainActor
	public static func forgetIdentity(
		configuration: BrowserConfiguration = BrowserConfiguration(),
		provider: any BrowserHostProvider
	) async throws(BrowserClientError) {
		try configuration.validate()
		do {
			try await withPageClaim(provider: provider) { () async throws(any Error) in
				try await removeIdentity(configuration: configuration)
			}
		} catch let error as BrowserClientError { throw error } catch { throw .connectionFailed }
	}

	@MainActor
	private static func removeIdentity(configuration: BrowserConfiguration) async throws(BrowserClientError) {
		let lease: Int
		do { lease = try await BrowserCoreHost.provider.acquireLease(scope: configuration.identityScope) } catch {
			throw .connectionFailed
		}
		guard lease != 0 else { throw .identityInUse }
		var failed = false
		do { try BrowserCoreHost.provider.removeIdentity(scope: configuration.identityScope) } catch {
			failed = true
		}
		do { try await BrowserCoreHost.provider.releaseLease(lease) } catch { failed = true }
		if failed { throw .connectionFailed }
	}

	/// Convenience for an application with one default HTTPS peer. The node
	/// implementation also supports multiple peers and streaming connections.
	@MainActor
	public static func withConnection<Value: Sendable>(
		authKey: String = "",
		peerHostname: String,
		configuration: BrowserConfiguration = BrowserConfiguration(),
		provider: any BrowserHostProvider,
		operation: @escaping @MainActor @Sendable (BrowserConnection) async throws(any Error) -> Value
	) async throws(any Error) -> Value {
		try await withNode(authKey: authKey, configuration: configuration, provider: provider) { node in
			try await operation(node.connection(to: peerHostname))
		}
	}
}

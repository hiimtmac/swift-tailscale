// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A node capability valid inside BrowserClient.withNode. Peer connections
/// share its identity, control session and routing state. Recovery never
/// invokes application operations a second time.
@MainActor
public final class BrowserNode {
	let session: BrowserTailnetSession
	public var nodeID: Int64 { session.nodeID }
	public var isConnected: Bool { session.running && !session.stopped && session.controlReady }

	init(session: BrowserTailnetSession) { self.session = session }

	public func close() { session.stop() }

	/// Reconnect transports after an explicit application network transition.
	/// Existing streams may fail; their writes are never resubmitted here.
	public func reconnect() {
		session.control?.stop()
		for relay in session.relays.values { relay.stop() }
	}

	public func connection(to hostname: String) throws(BrowserClientError) -> BrowserConnection {
		try session.checkRunning()
		_ = try session.directory.destination(hostname, family: .automatic)
		return BrowserConnection(node: self, hostname: hostname)
	}

	public func withTCPConnection<Value: Sendable>(
		to host: String,
		port: UInt16,
		addressFamily: BrowserAddressFamily = .automatic,
		operation: @escaping @MainActor @Sendable (borrowing BrowserTCPConnection) async throws(any Error) -> Value
	) async throws(any Error) -> Value {
		try await session.withTCPConnection(host: host, port: port, family: addressFamily, operation: operation)
	}

	public func request(
		to hostname: String,
		port: UInt16 = 443,
		addressFamily: BrowserAddressFamily = .automatic,
		method: BrowserHTTPMethod = .get,
		path: String,
		headers: [BrowserHTTPHeader] = [],
		body: [UInt8] = []
	) async throws(BrowserClientError) -> BrowserHTTPResponse {
		guard body.count <= 65_536 else { throw .invalidRequest }
		let collector = BrowserResponseBuffer(
			limit: session.configuration.maximumBufferedResponseBytes,
			upload: body
		)
		do {
			try BrowserHTTPValidation.validate(hostname: hostname, path: path, bodyLength: body.count)
			try BrowserHTTPValidation.validate(headers: headers)
			// A buffered response is bounded in size, so it keeps a total deadline.
			let head = try await BrowserDeadline.run(
				clock: session.clock,
				duration: session.configuration.requestTimeout
			) {
				try await self.exchange(
					to: hostname,
					port: port,
					addressFamily: addressFamily,
					method: method,
					path: path,
					headers: headers,
					bodyLength: body.count,
					nextBodyChunk: { collector.takeUpload() },
					receiveHead: { _ in },
					receive: { try collector.append($0) }
				)
			}
			return BrowserHTTPResponse(status: head.status, headers: head.headers, body: collector.bytes)
		} catch let error as BrowserClientError { throw error } catch {
			throw Task.isCancelled ? .cancelled : .requestFailed
		}
	}

	/// Stream an HTTPS exchange. Each upload/download chunk is at most 64 KiB.
	/// Awaiting receive applies backpressure; total response size is unbounded.
	/// Nil bodyLength selects chunked upload. No redirect or retry is implicit.
	/// `requestTimeout` bounds the time without network progress, so a long
	/// download or event stream continues while data keeps arriving.
	public func streamResponse(
		to hostname: String,
		port: UInt16 = 443,
		addressFamily: BrowserAddressFamily = .automatic,
		method: BrowserHTTPMethod = .get,
		path: String,
		headers: [BrowserHTTPHeader] = [],
		bodyLength: Int? = 0,
		nextBodyChunk: @escaping @MainActor @Sendable () async throws(any Error) -> [UInt8]? = { nil },
		receiveHead: @escaping @MainActor @Sendable (BrowserHTTPResponseHead) async throws(any Error) -> Void = {
			_ in
		},
		receive: @escaping @MainActor @Sendable ([UInt8]) async throws(any Error) -> Void
	) async throws(any Error) -> BrowserHTTPResponseHead {
		try BrowserHTTPValidation.validate(hostname: hostname, path: path, bodyLength: bodyLength)
		try BrowserHTTPValidation.validate(headers: headers)
		let deadline = BrowserProgressDeadline(clock: session.clock, timeout: session.configuration.requestTimeout)
		return try await deadline.run {
			try await self.exchange(
				to: hostname,
				port: port,
				addressFamily: addressFamily,
				method: method,
				path: path,
				headers: headers,
				bodyLength: bodyLength,
				nextBodyChunk: { () async throws(any Error) in
					let chunk = try await deadline.paused { () async throws(any Error) in try await nextBodyChunk()
					}
					deadline.progress()
					return chunk
				},
				receiveHead: { head async throws(any Error) in
					deadline.progress()
					try await deadline.paused { () async throws(any Error) in try await receiveHead(head) }
				},
				receive: { chunk async throws(any Error) in
					deadline.progress()
					try await deadline.paused { () async throws(any Error) in try await receive(chunk) }
				}
			)
		}
	}

	/// One HTTPS exchange over a fresh TCP stream; the caller owns its deadline.
	private func exchange(
		to hostname: String,
		port: UInt16,
		addressFamily: BrowserAddressFamily,
		method: BrowserHTTPMethod,
		path: String,
		headers: [BrowserHTTPHeader],
		bodyLength: Int?,
		nextBodyChunk: @escaping @MainActor @Sendable () async throws(any Error) -> [UInt8]?,
		receiveHead: @escaping @MainActor @Sendable (BrowserHTTPResponseHead) async throws(any Error) -> Void,
		receive: @escaping @MainActor @Sendable ([UInt8]) async throws(any Error) -> Void
	) async throws(any Error) -> BrowserHTTPResponseHead {
		try await withTCPConnection(to: hostname, port: port, addressFamily: addressFamily) { connection in
			try await BrowserHTTPSClient.stream(
				hostname: BrowserPeerDirectory.normalizedName(hostname),
				port: port,
				method: method,
				path: path,
				headers: headers,
				bodyLength: bodyLength,
				nextBodyChunk: nextBodyChunk,
				peer: connection.scope.destination.remote,
				sender: connection.scope.sender,
				receiver: connection.scope.receiver,
				clock: self.session.clock,
				trustRoots: self.session.configuration.trustRoots,
				receiveHead: receiveHead,
				receiveBody: receive
			)
		}
	}
}

@MainActor
private final class BrowserResponseBuffer {
	let limit: Int
	var bytes: [UInt8] = []
	var upload: [UInt8]?

	init(
		limit: Int,
		upload: [UInt8]
	) { self.limit = limit; self.upload = upload }

	func takeUpload() -> [UInt8]? { defer { upload = nil }; return upload?.isEmpty == false ? upload : nil }

	func append(_ chunk: [UInt8]) throws(BrowserClientError) {
		guard chunk.count <= limit - bytes.count else { throw .responseTooLarge }
		bytes += chunk
	}
}

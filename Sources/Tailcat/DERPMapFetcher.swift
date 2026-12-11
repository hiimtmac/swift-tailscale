// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import ControlNative
import JSONSupport
import Serialization
import SerializationJSON
import NIOCore
import NIOHTTP1
import NIOPosix
package import NIOSSL
import TransportNative

/// Fetches the JSON DERP map Tailcat uses to resolve region IDs, with Go's
/// policy: a cached map younger than an hour is used without network traffic,
/// an older one is revalidated with `If-None-Match`, and a stored map of any age
/// is the fallback when a fetch fails or exceeds ten seconds. The cache is
/// process-wide and in memory, like Go's default.
package actor DERPMapFetcher {
	package enum Mode: String, Sendable {
		case client
		case server
	}

	package static let shared = DERPMapFetcher()
	static let maximumAge = Duration.seconds(3600)
	/// Go's fetch bound.
	package static let defaultTimeout = Duration.seconds(10)
	static let maximumBytes = 8 << 20

	private struct Entry {
		let data: [UInt8]
		let etag: String
		let storedAt: ContinuousClock.Instant
	}

	private var entries: [String: Entry] = [:]
	private let clock = ContinuousClock()
	private let timeout: Duration

	/// Tests pass a longer `timeout`, so a loaded machine's scheduling delay
	/// is not mistaken for a slow server.
	package init(timeout: Duration = DERPMapFetcher.defaultTimeout) {
		self.timeout = timeout
	}

	/// The regions of the map at `url`, keyed by region ID.
	package func regions(
		at url: String,
		mode: Mode,
		trustRoots: NIOSSLTrustRoots = .default,
		proxies: ProxyConfiguration? = nil
	) async throws(TailcatError) -> [Int64: RelayRegion] {
		var stale: [Int64: RelayRegion]?
		var etag = ""
		if let entry = entries[url], let decoded = Self.decode(entry.data) {
			if entry.storedAt.duration(to: clock.now) < Self.maximumAge {
				return decoded
			}
			stale = decoded
			etag = entry.etag
		}
		let response: HTTPGet.Response
		do {
			response = try await HTTPGet.fetch(
				url,
				headers: [("Tailcat-Mode", mode.rawValue)] + (etag.isEmpty ? [] : [("If-None-Match", etag)]),
				maximumBytes: Self.maximumBytes,
				trustRoots: trustRoots,
				proxies: proxies,
				clock: clock,
				timeout: timeout
			)
		} catch {
			if let stale { return stale }
			throw error
		}
		if response.status == 304, let stale, let entry = entries[url] {
			// Still valid: store it again to restart the freshness window.
			entries[url] = Entry(data: entry.data, etag: entry.etag, storedAt: clock.now)
			return stale
		}
		guard response.status == 200, let decoded = Self.decode(response.body) else {
			if let stale { return stale }
			throw .derpMapUnavailable
		}
		entries[url] = Entry(data: response.body, etag: response.etag ?? "", storedAt: clock.now)
		return decoded
	}

	/// Go's `json.Unmarshal` of a `tailcfg.DERPMap`, keeping only the region
	/// fields addresses carry. Nil for empty or invalid JSON, as `decodeDERPMap`.
	static func decode(_ bytes: [UInt8]) -> [Int64: RelayRegion]? {
		guard !bytes.isEmpty else { return nil }
		do {
			try GoJSONSyntax.validatePunctuation(bytes.span)
			return try JSONDeserializer().deserialize(DERPMapFile.self, from: bytes.span.bytes).regions
		} catch {
			return nil
		}
	}
}

private struct DERPMapFile: JSONDeserializable {
	var regions: [Int64: RelayRegion] = [:]

	static func deserialize<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D
	) throws(DeserializationError) -> Self {
		var file = Self()
		if try decoder.deserializeNil() { return file }
		try decoder.deserializeStruct { object throws(DeserializationError) in
			var isRegions = false
			try object.deserializeEachField { key throws(DeserializationError) in
				isRegions = key.matches(GoJSONField("regions"))
			} andValue: { (value: consuming _) throws(DeserializationError) in
				guard isRegions else {
					_ = try value.deserialize(JSONIgnoredValue.self)
					return
				}
				if try value.deserializeNil() { return }
				try value.deserializeStruct { regions throws(DeserializationError) in
					try regions.deserializeEachKeyAndValue {
						(key: String, region: consuming _) throws(DeserializationError) -> Bool in
						// Go decodes the map key as the region ID's integer text.
						let id = try CheckedJSONInteger<Int64>.decodeKey(key)
						if try region.deserializeNil() {
							file.regions.removeValue(forKey: id)
						} else {
							file.regions[id] = try RelayRegion.decodeGoJSON(from: region, skippingNullNodes: true)
						}
						return false
					}
				}
			}
		}
		return file
	}
}

/// A minimal HTTP/1.1 GET over TCP or TLS for the DERP map: one request per
/// connection, bounded body, with the injected clock owning the deadline.
enum HTTPGet {
	struct Response {
		let status: Int
		let etag: String?
		let body: [UInt8]
	}

	struct Target {
		let usesTLS: Bool
		let host: String
		let port: Int
		let path: String

		/// `http` or `https` URLs with a host, an optional port and path.
		init?(_ url: String) {
			let scheme: Bool
			var rest: Substring
			if url.hasPrefix("https://") {
				scheme = true
				rest = url.dropFirst(8)
			} else if url.hasPrefix("http://") {
				scheme = false
				rest = url.dropFirst(7)
			} else {
				return nil
			}
			let authority = rest.prefix { $0 != "/" && $0 != "?" && $0 != "#" }
			rest = rest.dropFirst(authority.count)
			let pathEnd = rest.firstIndex(of: "#") ?? rest.endIndex
			// Origin form: a query or fragment with no path still gets "/", as Go sends.
			let target = String(rest[..<pathEnd])
			path = target.hasPrefix("/") ? target : "/" + target
			var host = authority[...]
			var port = scheme ? 443 : 80
			if host.hasPrefix("[") {
				guard let close = host.firstIndex(of: "]") else { return nil }
				let after = host[host.index(after: close)...]
				host = host[host.index(after: host.startIndex)..<close]
				if !after.isEmpty {
					guard after.first == ":", let value = Int(after.dropFirst()) else { return nil }
					port = value
				}
			} else if let colon = host.lastIndex(of: ":") {
				guard let value = Int(host[host.index(after: colon)...]) else { return nil }
				port = value
				host = host[..<colon]
			}
			guard !host.isEmpty, !authority.contains("@"), (1...65535).contains(port) else { return nil }
			usesTLS = scheme
			self.host = String(host)
			self.port = port
		}

		var authority: String {
			let name = host.contains(":") ? "[\(host)]" : host
			return port == (usesTLS ? 443 : 80) ? name : "\(name):\(port)"
		}
	}

	static func fetch<C: Clock<Duration>>(
		_ url: String,
		headers: [(String, String)],
		maximumBytes: Int,
		trustRoots: NIOSSLTrustRoots,
		proxies: ProxyConfiguration? = nil,
		clock: C,
		timeout: Duration
	) async throws(TailcatError) -> Response {
		guard let target = Target(url) else { throw .derpMapUnavailable }
		let deadline = clock.now.advanced(by: timeout)
		do {
			return try await withThrowingTaskGroup(of: Response.self) { group in
				defer { group.cancelAll() }
				group.addTask {
					try await request(
						target,
						headers: headers,
						maximumBytes: maximumBytes,
						trustRoots: trustRoots,
						proxies: proxies
					)
				}
				group.addTask {
					try await clock.sleep(until: deadline, tolerance: .zero)
					throw TailcatError.derpMapUnavailable
				}
				return try await group.next()!
			}
		} catch {
			throw .derpMapUnavailable
		}
	}

	private static func request(
		_ target: Target,
		headers: [(String, String)],
		maximumBytes: Int,
		trustRoots: NIOSSLTrustRoots,
		proxies: ProxyConfiguration?
	) async throws -> Response {
		var tls: NIOSSLContext?
		if target.usesTLS {
			var configuration = TLSConfiguration.makeClientConfiguration()
			// Go crypto/tls clients require TLS 1.2; NIOSSL defaults to TLS 1.0.
			configuration.minimumTLSVersion = .tlsv12
			configuration.trustRoots = trustRoots
			configuration.applicationProtocols = ["http/1.1"]
			configuration.shutdownTimeout = .nanoseconds(0)
			tls = try NIOSSLContext(configuration: configuration)
		}
		let context = tls
		// Go's http.DefaultClient (ProxyFromEnvironment): https targets through a
		// CONNECT tunnel, http targets as absolute-form requests to the proxy.
		let proxy = proxies?.httpProxy(scheme: target.usesTLS ? "https" : "http", host: target.host, port: target.port)
		let uri: String
		let channel: NIOAsyncChannel<HTTPClientResponsePart, HTTPClientRequestPart>
		if let proxy {
			channel = try await proxiedChannel(target, through: proxy, tls: context)
			uri = target.usesTLS ? target.path : "http://\(target.authority)\(target.path)"
		} else {
			uri = target.path
			channel = try await directChannel(target, tls: context)
		}
		return try await exchange(
			on: channel,
			target: target,
			uri: uri,
			headers: headers
				+ (target.usesTLS ? [] : proxy?.basicAuthorization.map { [("Proxy-Authorization", $0)] } ?? []),
			maximumBytes: maximumBytes
		)
	}

	private static func directChannel(
		_ target: Target,
		tls context: NIOSSLContext?
	) async throws -> NIOAsyncChannel<HTTPClientResponsePart, HTTPClientRequestPart> {
		try await ClientBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.connect(host: target.host, port: target.port) { channel in
				channel.eventLoop.makeCompletedFuture {
					if let context {
						try channel.pipeline.syncOperations.addHandler(
							NIOSSLClientHandler(context: context, serverHostname: target.host)
						)
					}
					try channel.pipeline.syncOperations.addHTTPClientHandlers()
					return try NIOAsyncChannel<HTTPClientResponsePart, HTTPClientRequestPart>(
						wrappingChannelSynchronously: channel
					)
				}
			}
	}

	private static func proxiedChannel(
		_ target: Target,
		through proxy: ProxyURL,
		tls context: NIOSSLContext?
	) async throws -> NIOAsyncChannel<HTTPClientResponsePart, HTTPClientRequestPart> {
		var proxyTLS: NIOSSLContext?
		if proxy.scheme == "https" {
			var configuration = TLSConfiguration.makeClientConfiguration()
			// Go crypto/tls clients require TLS 1.2; NIOSSL defaults to TLS 1.0.
			configuration.minimumTLSVersion = .tlsv12
			configuration.shutdownTimeout = .nanoseconds(0)
			proxyTLS = try NIOSSLContext(configuration: configuration)
		}
		let outer = proxyTLS
		let channel = try await ClientBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.channelInitializer { channel in
				channel.eventLoop.makeCompletedFuture {
					if let outer {
						try channel.pipeline.syncOperations.addHandler(
							NIOSSLClientHandler(context: outer, serverHostname: proxy.host)
						)
					}
				}
			}
			.connect(host: proxy.host, port: proxy.effectivePort).get()
		do {
			if target.usesTLS {
				// Go's Transport tunnels to the canonical host:port.
				let name = target.host.contains(":") ? "[\(target.host)]" : target.host
				try await channel.eventLoop.submit {
					try ProxyTunnel.installConnect(on: channel, target: "\(name):\(target.port)", proxy: proxy)
				}.get().get()
			}
			return try await channel.eventLoop.submit {
				if let context {
					try channel.pipeline.syncOperations.addHandler(
						NIOSSLClientHandler(context: context, serverHostname: target.host)
					)
				}
				try channel.pipeline.syncOperations.addHTTPClientHandlers()
				return try NIOAsyncChannel<HTTPClientResponsePart, HTTPClientRequestPart>(
					wrappingChannelSynchronously: channel
				)
			}.get()
		} catch {
			channel.close(promise: nil)
			throw error
		}
	}

	private static func exchange(
		on channel: NIOAsyncChannel<HTTPClientResponsePart, HTTPClientRequestPart>,
		target: Target,
		uri: String,
		headers: [(String, String)],
		maximumBytes: Int
	) async throws -> Response {
		try await channel.executeThenClose { inbound, outbound in
			var fields = HTTPHeaders([("Host", target.authority), ("Connection", "close")])
			for (name, value) in headers { fields.add(name: name, value: value) }
			// One write, as Go sends the request: a server that answers and closes
			// once it has the head cannot fail a separate end write.
			try await outbound.write(contentsOf: [
				.head(HTTPRequestHead(version: .http1_1, method: .GET, uri: uri, headers: fields)),
				.end(nil),
			])
			var status: Int?
			var etag: String?
			var body: [UInt8] = []
			for try await part in inbound {
				switch part {
				case .head(let head):
					// Skip informational responses; the final head follows.
					guard head.status.code >= 200 else { continue }
					status = Int(head.status.code)
					etag = head.headers.first(name: "ETag")
				case .body(let buffer):
					guard body.count + buffer.readableBytes <= maximumBytes else {
						throw TailcatError.derpMapUnavailable
					}
					body += buffer.readableBytesView
				case .end:
					guard let status else { throw TailcatError.derpMapUnavailable }
					return Response(status: status, etag: etag, body: body)
				}
			}
			throw TailcatError.derpMapUnavailable
		}
	}
}

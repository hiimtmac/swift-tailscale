// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Control
import NIOCore
import Synchronization
@testable import TransportNative

/// A home gateway without sockets, Go's `TestIGD`. Exchanges return at once
/// with whatever the gateway would have sent, so a manual clock drives only
/// the mapper's own schedule.
final class ScriptedGateway: PortMappingTransport {
	enum Service: Sendable {
		case silent
		case answers
		/// Answers the probe, then refuses to map.
		case refuses
	}

	struct State: Sendable {
		var pmp = Service.silent
		var pcp = Service.silent
		/// The device description; nil does not answer searches.
		var description: String?
		var pmpAddress: [UInt8] = [203, 0, 113, 7]
		var pcpAddress: [UInt8] = [198, 51, 100, 9]
		/// The result code of PCP's probe.
		var pcpProbeResult: UInt8 = 0
		/// Applies mapping requests without answering them.
		var dropsMapReplies = false
		/// When the gateway started, on `clock`; its replies carry the time since.
		var started: Duration = .seconds(-100)
		var clock: NetworkManualClock?
		/// Receives a mapping request but never answers, until the caller gives up.
		var stalls = false
		/// Answers no HTTP request.
		var isUnreachable = false
		var lifetime: UInt32 = 7200
		var externalPort: UInt16 = 4242
		/// The response for a control path and action.
		var control: @Sendable (_ path: String, _ action: String, _ body: XMLElement) -> (Int, String) = { _, _, _ in
			(404, "")
		}
		/// Runs before a probe ("probe") or a UPnP action (its name) is answered.
		var beforeAnswer: (@Sendable (String) async -> Void)?
		// What the gateway received.
		var datagrams: [[UInt8]] = []
		var actions: [String] = []
		/// How many device descriptions were asked for.
		var descriptions = 0
		var released: [[UInt8]] = []
		/// Where HTTP requests went, as host and port.
		var authorities: Set<String> = []

		var epoch: UInt32 { UInt32(((clock?.now.offset ?? .zero) - started).components.seconds) }

		mutating func restart() { started = clock?.now.offset ?? .zero }

		func count(_ prefix: [UInt8]) -> Int { datagrams.count { $0.starts(with: prefix) } }
	}

	static let route = GatewayRoute(
		gateway: IPAddressText(.v4([192, 168, 1, 1])),
		local: IPAddressText(.v4([192, 168, 1, 2]))
	)
	let state: Mutex<State>

	init(_ configure: (inout State) -> Void = { _ in }) {
		var state = State()
		configure(&state)
		self.state = Mutex(state)
	}

	func exchange(
		_ requests: [Datagram],
		for duration: Duration,
		settling: Duration,
		until isComplete: @escaping @Sendable ([Datagram]) -> Bool
	) async -> [Datagram] {
		if requests.contains(where: { $0.data.readableBytesView.elementsEqual(NATPMP.addressRequest) }) {
			await state.withLock { $0.beforeAnswer }?("probe")
		}
		let replies = state.withLock { state in
			requests.flatMap { request -> [Datagram] in
				let bytes = Array(request.data.readableBytesView)
				state.datagrams.append(bytes)
				return state.replies(to: bytes).map {
					Datagram(
						remoteAddress: try! SocketAddress(ipAddress: "192.168.1.1", port: request.remoteAddress.port!),
						data: ByteBuffer(bytes: $0)
					)
				}
			}
		}
		let maps = requests.contains { $0.data.readableBytesView.dropFirst().first == 1 }
		if maps, state.withLock({ $0.dropsMapReplies }) { return [] }
		return await stall(if: maps) ? [] : replies
	}

	private func stall(if maps: Bool) async -> Bool {
		guard maps, state.withLock({ $0.stalls }) else { return false }
		try? await Task.sleep(for: .seconds(60))
		return true
	}

	func send(_ datagram: Datagram) async {
		state.withLock { $0.released.append(Array(datagram.data.readableBytesView)) }
	}

	func response(
		to request: PortMappingHTTPRequest,
		timeout: Duration
	) async -> PortMappingHTTPResponse? {
		await announce(request)
		let response = answer(request)
		return await stall(if: request.action?.header.contains("#AddPortMapping") ?? false) ? nil : response
	}

	func deliver(_ request: PortMappingHTTPRequest) async -> PortMappingHTTPResponse? {
		await announce(request)
		return answer(request)
	}

	private func announce(_ request: PortMappingHTTPRequest) async {
		guard let name = request.action?.header.split(separator: "#").last?.filter(\.isLetter) else { return }
		await state.withLock { $0.beforeAnswer }?(name)
	}

	private func answer(_ request: PortMappingHTTPRequest) -> PortMappingHTTPResponse? {
		state.withLock { state in
			state.authorities.insert(request.url.authority)
			if state.isUnreachable { return nil }
			guard let action = request.action else {
				state.descriptions += 1
				guard request.url.authority.hasPrefix("192.168.1.1:"), let text = state.description else { return nil }
				return PortMappingHTTPResponse(status: 200, body: Array(text.utf8))
			}
			let body = try! XMLElement(document: action.body.span).first("Body")!.children[0]
			state.actions.append(body.name)
			let (status, text) = state.control(request.url.target, body.name, body)
			return PortMappingHTTPResponse(status: status, body: Array(text.utf8))
		}
	}
}

extension ScriptedGateway {
	static let noEntry = FixtureResource.text("PortMapping/testAddPortMappingPermanentLease")
		.replacing("725", with: "714")

	/// The answer to `GetSpecificPortMappingEntry` for a port forwarded to `client`.
	static func entry(
		client: String,
		port: UInt16
	) -> String {
		"""
		<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetSpecificPortMappingEntryResponse>
		<NewInternalPort>\(port)</NewInternalPort><NewInternalClient>\(client)</NewInternalClient>
		<NewEnabled>1</NewEnabled></u:GetSpecificPortMappingEntryResponse></s:Body></s:Envelope>
		"""
	}
}

extension ScriptedGateway.State {
	fileprivate func replies(to bytes: [UInt8]) -> [[UInt8]] {
		func word(_ value: UInt32) -> [UInt8] { (0..<4).map { UInt8(truncatingIfNeeded: value >> (24 - 8 * $0)) } }
		let port = [UInt8(externalPort >> 8), UInt8(externalPort & 0xff)]
		switch (bytes[0], bytes[1]) {
		case (0, 0) where bytes.count == 2 && pmp != .silent:
			return [[0, 128, 0, 0] + word(epoch) + pmpAddress]
		case (0, 1) where pmp == .answers:
			return [[0, 129, 0, 0] + word(epoch) + bytes[4..<6] + port + word(lifetime)]
		case (0, 1) where pmp == .refuses:
			return [[0, 129, 0, 2] + word(epoch) + bytes[4..<6] + [0, 0] + word(0)]
		case (2, 0) where pcp != .silent:
			return [[2, 128, 0, pcpProbeResult] + word(0) + word(epoch) + [UInt8](repeating: 0, count: 12)]
		case (2, 1) where pcp != .silent:
			let header: [UInt8] = [2, 129, 0, pcp == .refuses ? 2 : 0] + word(lifetime) + word(epoch)
			let mapped: [UInt8] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff] + pcpAddress
			return [header + [UInt8](repeating: 0, count: 12) + bytes[24..<42] + port + mapped]
		case (UInt8(ascii: "M"), _) where description != nil && bytes == UPnPDiscoveryResponse.searchAll:
			return [
				Array(
					("HTTP/1.1 200 OK\r\nUSN: uuid:bee7052b::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
						+ "SERVER: Test\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n").utf8
				)
			]
		default: return []
		}
	}
}

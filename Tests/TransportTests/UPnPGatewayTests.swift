// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Cases and router responses from Go v1.106.3 net/portmapper/{upnp_test,select_test}.go.
// Resources/PortMapping holds that revision's string constants under their Go names.
import Control
import Synchronization
import Testing
@testable import TransportNative

private func fixture(_ name: String) -> String { FixtureResource.text("PortMapping/" + name) }
private let status = fixture("testGetStatusInfoResponse")
private let address = fixture("testGetExternalIPAddressResponse")
private let added = fixture("testAddPortMappingResponse")

@Suite("net/portmapper UPnP")
struct UPnPGatewayTests {
	private let location = UPnPURL("http://192.168.1.1:5000/rootDesc.xml")!

	private func services(_ name: String) throws -> [UPnPService] {
		try UPnPService.services(
			in: Array(fixture(name).replacing("@SERVERURL@", with: "http://192.168.1.1:5000").utf8).span,
			from: location
		)
	}

	private func client(_ gateway: ScriptedGateway) -> UPnPGateway<ScriptedGateway, ContinuousClock> {
		UPnPGateway(
			transport: gateway,
			clock: ContinuousClock(),
			deadline: .now + .seconds(60),
			route: ScriptedGateway.route,
			internalPort: 12345
		)
	}

	@Test(
		"TestGetUPnPClient",
		arguments: [
			("googleWifiRootDescXML", UPnPService.Kind.ip2), ("pfSenseRootDescXML", .ip1),
			("mikrotikRootDescXML", .ip1),
			("huaweiRootDescXML", .legacyPPP1), ("noSupportedServicesRootDesc", nil),
		] as [(String, UPnPService.Kind?)]
	)
	func supportedServices(
		name: String,
		kind: UPnPService.Kind?
	) async throws {
		let found = try services(name)
		#expect(found.first?.kind == kind)
		#expect(await client(ScriptedGateway()).select(from: found)?.service == found.first)
	}

	@Test("URLBase sets the port and path, but requests stay on the gateway")
	func urlBase() throws {
		let text = """
			<root><URLBase>http://10.0.0.1:81/x</URLBase><device><serviceList><service>
			<serviceType>\(UPnPService.Kind.ip1.rawValue)</serviceType><controlURL>c</controlURL></service></serviceList></device></root>
			"""
		let found = try UPnPService.services(in: Array(text.utf8).span, from: location)
		#expect(found == [UPnPService(kind: .ip1, controlURL: UPnPURL("http://192.168.1.1:81/c")!)])
	}

	private static let first = "/upnp/control/yomkmsnooi/wanipconn-1"
	private static let second = "/upnp/control/xstnsgeuyh/wanipconn-7"

	@Test(
		"TestSelectBestService",
		arguments: [
			("first_device_disconnected", "testGetStatusInfoResponseDisconnected", "", "ok", second),
			(
				"prefer_public_external_IP", "testGetStatusInfoResponse", "testGetExternalIPAddressResponsePrivate",
				"ok", second
			),
			(
				"all_private_external_IPs", "testGetStatusInfoResponse", "testGetExternalIPAddressResponsePrivate",
				"private", first
			),
			("nothing_connected", "testGetStatusInfoResponseDisconnected", "", "disconnected", first),
			("GetStatusInfo_errors", "", "", "error", first),
			(
				"GetExternalIPAddress_bad_ip", "testGetStatusInfoResponse", "testGetExternalIPAddressResponseInvalid",
				"ok", second
			),
		]
	)
	func selection(
		name: String,
		firstStatus: String,
		firstAddress: String,
		other: String,
		expected: String
	) async throws {
		func text(_ name: String) -> (Int, String) { name.isEmpty ? (500, "internal error") : (200, fixture(name)) }
		let ones = (status: text(firstStatus), address: text(firstAddress))
		let otherStatus =
			switch other {
			case "error": (404, "not found")
			case "disconnected": text("testGetStatusInfoResponseDisconnected")
			default: (200, status)
			}
		let otherAddress = other == "private" ? text("testGetExternalIPAddressResponsePrivate") : (200, address)
		let gateway = ScriptedGateway {
			$0.control = { path, action, _ in
				switch (path == Self.first, action) {
				case (true, "GetStatusInfo"): ones.status
				case (true, _): ones.address
				case (false, "GetStatusInfo"): otherStatus
				case (false, _): otherAddress
				}
			}
		}
		let found = try services("testSelectRootDesc")
		#expect(found.map(\.controlURL.target) == [Self.first, Self.second])
		#expect(await client(gateway).select(from: found)?.service.controlURL.target == expected, "\(name)")
	}

	@Test(
		"TestGetUPnPPortMapping_LeaseDuration: refused leases become permanent, after one address request",
		arguments: ["testAddPortMappingPermanentLease", "testAddPortMappingPermanentLease_InvalidArgs"],
		["testRootDesc", "mikrotikRootDescXML"]
	)
	func permanentLease(
		refusal: String,
		description: String
	) async throws {
		let refused = fixture(refusal)
		let gateway = ScriptedGateway {
			$0.control = { _, action, body in
				switch action {
				case "GetStatusInfo": return (200, status)
				case "GetExternalIPAddress": return (200, address)
				case "AddPortMapping":
					#expect(body.first("NewProtocol")?.text == "UDP")
					#expect(body.first("NewInternalPort")?.text == "12345")
					#expect(body.first("NewInternalClient")?.text == "192.168.1.2")
					#expect(body.first("NewExternalPort")?.text == "4000")
					return body.first("NewLeaseDuration")?.text == "0" ? (200, added) : (500, refused)
				default: return (404, "")
				}
			}
		}
		let mapped = try await client(gateway).map(
			services(description),
			previousPort: 4000,
			lifetime: 7200
		)
		#expect(mapped.external.text == "123.123.123.123:4000")
		let actions = gateway.state.withLock { $0.actions }
		#expect(actions.filter { $0 == "AddPortMapping" }.count == 2)
		// A MikroTik lease is permanent, so nothing that can fail may follow it.
		#expect(actions.last == "AddPortMapping")
		#expect(actions.filter { $0 == "GetExternalIPAddress" }.count == 1)
	}

	@Test("TestGetUPnPPortMapping_Legacy")
	func legacy() async throws {
		let gateway = ScriptedGateway {
			$0.control = { path, action, _ in
				guard path == "/ctrlt/WANPPPConnection_1" else { return (404, "") }
				return switch action {
				case "AddPortMapping": (200, fixture("testLegacyAddPortMappingResponse"))
				case "GetExternalIPAddress": (200, fixture("testLegacyGetExternalIPAddressResponse"))
				default: (404, "")
				}
			}
		}
		let mapped = try await client(gateway).map(
			services("huaweiRootDescXML"),
			previousPort: nil,
			lifetime: 7200
		)
		#expect(mapped.external.ip.text == "123.123.123.123")
		#expect(mapped.external.port >= 1024)
		#expect(mapped.service.kind == .legacyPPP1)
	}

	@Test(
		"TestGetUPnPPortMapping_Invalid: no mapping is made for an unusable address",
		arguments: ["0.0.0.0", "127.0.0.1", "10.0.0.1", "100.64.0.1", "169.254.1.1"]
	)
	func unusableAddress(text: String) async throws {
		let reply = address.replacing("123.123.123.123", with: text)
		let gateway = ScriptedGateway {
			$0.control = { _, action, _ in (200, action == "GetExternalIPAddress" ? reply : added) }
		}
		let found = try services("huaweiRootDescXML")
		await #expect(throws: UPnPError.unusableAddress) {
			_ = try await client(gateway).map(
				found,
				previousPort: nil,
				lifetime: 7200
			)
		}
		#expect(gateway.state.withLock { $0.actions } == ["GetExternalIPAddress"])
	}

	@Test(
		"An unclear answer to a mapping request deletes only a mapping known to be ours, and never a renewal",
		arguments: ["ours", "another device's", "another port's", "missing", "unknown"]
	)
	func unclearAnswer(entry: String) async throws {
		let gateway = ScriptedGateway {
			$0.control = { _, action, _ in
				switch action {
				case "AddPortMapping": (200, "?")
				case "GetSpecificPortMappingEntry": Self.lookup(entry)
				default: (200, address)
				}
			}
		}
		let found = try services("testRootDesc")
		for previous in [nil, 4000] as [UInt16?] {
			await #expect(throws: UPnPError.invalidResponse) {
				_ = try await client(gateway).map(found, previousPort: previous, lifetime: 7200)
			}
		}
		#expect(
			gateway.state.withLock { $0.actions } == ["GetExternalIPAddress", "AddPortMapping"]
				+ ["GetSpecificPortMappingEntry"] + (entry == "ours" ? ["DeletePortMapping"] : [])
				+ ["GetExternalIPAddress", "AddPortMapping"]
		)
	}

	private static func lookup(_ entry: String) -> (Int, String) {
		switch entry {
		case "ours": (200, ScriptedGateway.entry(client: "192.168.1.2", port: 12345))
		case "another device's": (200, ScriptedGateway.entry(client: "192.168.1.3", port: 12345))
		case "another port's": (200, ScriptedGateway.entry(client: "192.168.1.2", port: 12346))
		case "missing": (500, ScriptedGateway.noEntry)
		default: (401, "")
		}
	}

	@Test(
		"Releasing a granted mapping deletes it unless the gateway says it is not ours",
		arguments: [
			("ours", true), ("another device's", false), ("another port's", false), ("missing", false),
			("unknown", true),
		]
	)
	func release(
		entry: String,
		deletes: Bool
	) async throws {
		let gateway = ScriptedGateway {
			$0.control = { _, action, _ in
				action == "GetSpecificPortMappingEntry" ? Self.lookup(entry) : (200, added)
			}
		}
		let service = try #require(try services("testRootDesc").first)
		await client(gateway).unmap(externalPort: 4000, on: service)
		#expect(gateway.state.withLock { $0.actions.contains("DeletePortMapping") } == deletes)
	}

	@Test("Once the attempt's time is used up, no other service or device is asked", arguments: [1, 2, 3])
	func deadline(requests: Int) async throws {
		let clock = SteppedClock()
		let gateway = ScriptedGateway {
			$0.description = fixture("testSelectRootDesc")
			$0.control = { _, action, _ in
				// Each answer takes its share of the attempt's time.
				clock.advance(by: .seconds(6) / requests)
				return switch action {
				case "GetStatusInfo": (200, fixture("testGetStatusInfoResponseDisconnected"))
				case "GetExternalIPAddress": (200, address)
				default: (200, added)
				}
			}
		}
		let client = UPnPGateway(
			transport: gateway,
			clock: clock,
			deadline: clock.now.advanced(by: .seconds(6)),
			route: ScriptedGateway.route,
			internalPort: 12345
		)
		// Two disconnected services, then the first one's address, then its mapping.
		await #expect(throws: UPnPError.unreachable) {
			_ = try await client.map(services("testSelectRootDesc"), previousPort: nil, lifetime: 7200)
		}
		#expect(
			gateway.state.withLock { $0.actions }
				== Array(["GetStatusInfo", "GetStatusInfo", "GetExternalIPAddress"].prefix(requests))
		)
		let text =
			"HTTP/1.1 200 OK\r\nUSN: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
			+ "LOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n"
		let device = try #require(UPnPDiscoveryResponse(datagram: Array(text.utf8)))
		await #expect(throws: UPnPError.unreachable) { _ = try await client.services(at: device) }
		#expect(gateway.state.withLock { $0.descriptions } == 0)
	}

	@Test("Public addresses are those the internet can route to")
	func publicAddresses() throws {
		for text in ["203.0.113.7", "8.8.8.8", "100.128.0.1", "172.32.0.1", "2001:db8::1"] {
			#expect(try IPAddressText(text).isPublic, "\(text)")
		}
		for text in [
			"0.0.0.0", "10.1.1.1", "100.64.0.1", "100.127.255.255", "127.0.0.1", "169.254.0.1", "172.16.0.1",
			"192.168.1.1", "224.0.0.1", "255.255.255.255", "::", "::1", "fd00::1", "fe80::1",
		] {
			#expect(try !IPAddressText(text).isPublic, "\(text)")
		}
	}

	@Test("A version 2 gateway may choose another port")
	func reservedPort() async throws {
		let reserved = """
			<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:AddAnyPortMappingResponse>
			<NewReservedPort>5555</NewReservedPort></u:AddAnyPortMappingResponse></s:Body></s:Envelope>
			"""
		let gateway = ScriptedGateway {
			$0.control = { _, action, _ in action == "AddAnyPortMapping" ? (200, reserved) : (200, address) }
		}
		let mapped = try await client(gateway).map(
			services("googleWifiRootDescXML"),
			previousPort: 80,
			lifetime: 7200
		)
		#expect(mapped.external.port == 5555)
	}

	@Test("A request is one SOAP envelope as goupnp writes it")
	func request() {
		let text = String(decoding: UPnPAction.unmap(externalPort: 9).body(for: .ip1), as: UTF8.self)
		#expect(
			text == "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
				+ "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
				+ "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>"
				+ "<u:DeletePortMapping xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">"
				+ "<NewRemoteHost></NewRemoteHost><NewExternalPort>9</NewExternalPort><NewProtocol>UDP</NewProtocol>"
				+ "</u:DeletePortMapping></s:Body></s:Envelope>"
		)
	}

	@Test("Faults carry the UPnP code; other failures are invalid")
	func results() {
		let refused = Array(fixture("testAddPortMappingPermanentLease").utf8)
		#expect(throws: UPnPError.fault(code: 725)) { try UPnPAction.result(status: 500, body: refused.span) }
		let ok = Array(added.utf8)
		#expect(throws: UPnPError.invalidResponse) { try UPnPAction.result(status: 500, body: ok.span) }
		#expect(throws: UPnPError.invalidResponse) { try UPnPAction.result(status: 200, body: [UInt8]().span) }
	}
}

/// Time that moves only when a scripted answer takes some.
private final class SteppedClock: Clock {
	private let offset = Atomic<Duration>(.zero)
	var now: NetworkManualClock.Instant { .init(offset: offset.load(ordering: .relaxed)) }
	var minimumResolution: Duration { .nanoseconds(1) }

	func advance(by duration: Duration) {
		offset.store(offset.load(ordering: .relaxed) + duration, ordering: .relaxed)
	}

	func sleep(until deadline: NetworkManualClock.Instant, tolerance: Duration?) async throws {}
}

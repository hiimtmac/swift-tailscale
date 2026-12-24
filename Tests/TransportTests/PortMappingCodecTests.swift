// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Vectors from Go v1.106.3 net/portmapper/{pcp_test,fuzz_test,upnp_test}.go.
import BART
import Control
import Testing
@testable import TransportNative

@Suite("net/portmapper codecs")
struct PortMappingCodecTests {
	static let example: [UInt8] = [
		2, 129, 0, 0, 0, 0, 28, 32, 0, 2, 155, 237, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 129, 112, 9, 24, 241, 208, 251,
		45, 157, 76, 10, 188, 17, 0, 0, 0, 4, 210, 4, 210, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 135, 180, 175, 246,
	]

	@Test("TestParsePCPMapResponse")
	func pcpMapResponse() throws {
		let parsed = PCP.MapResponse(Self.example.span)
		let response = try #require(parsed)
		#expect(response.externalAddress == .v4([135, 180, 175, 246]))
		#expect(response.externalPort == 1234)
		#expect((0..<12).map { response.nonce[$0] } == Array(Self.example[24..<36]))
		#expect(response.header == PCP.Response(Self.example.span))
		#expect(response.header.lifetime == 7200)
		#expect(response.header.epoch == 0x29bed)
	}

	@Test("PCP responses that are short or of another version are rejected; IPv6 is kept")
	func pcpBoundaries() throws {
		#expect(PCP.MapResponse(Self.example.span.extracting(..<59)) == nil)
		#expect(PCP.Response(Self.example.span.extracting(..<23)) == nil)
		#expect(PCP.Response(Self.example.span.extracting(..<24)) != nil)
		var other = Self.example
		other[0] = 1
		#expect(PCP.MapResponse(other.span) == nil)
		var six = Self.example
		six.replaceSubrange(44..<60, with: [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
		let response = PCP.MapResponse(six.span)
		#expect(response?.externalAddress.isIPv4 == false)
	}

	@Test("PCP requests have RFC 6887's layout")
	func pcpRequests() {
		let client = IPAddress.v4([192, 168, 1, 2])
		let mapped: [UInt8] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]
		#expect(PCP.announceRequest(client: client) == [2, 0, 0, 0, 0, 0, 0, 0] + mapped + [192, 168, 1, 2])
		let request = PCP.mapRequest(
			client: client,
			internalPort: 0x1234,
			externalPort: 0x5678,
			lifetime: 7200,
			nonce: .init { UInt8($0) }
		)
		let nonce: [UInt8] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
		let header: [UInt8] = [2, 1, 0, 0, 0, 0, 0x1c, 0x20] + mapped + [192, 168, 1, 2]
		#expect(request == header + nonce + [17, 0, 0, 0, 0x12, 0x34, 0x56, 0x78] + mapped + [0, 0, 0, 0])
	}

	@Test("NAT-PMP requests and responses")
	func natPMP() {
		#expect(
			NATPMP.mapRequest(internalPort: 0x1234, externalPort: 0x5678, lifetime: 7200)
				== [0, 1, 0, 0, 0x12, 0x34, 0x56, 0x78, 0, 0, 0x1c, 0x20]
		)
		let address: [UInt8] = [0, 128, 0, 0, 0, 0, 0, 9, 203, 0, 113, 7]
		#expect(NATPMP.Response(address.span)?.reply == .publicAddress(.v4([203, 0, 113, 7])))
		#expect(NATPMP.Response(address.span)?.epoch == 9)
		let unknown: [UInt8] = [0, 128, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0]
		#expect(NATPMP.Response(unknown.span)?.reply == .publicAddress(nil))
		let mapped: [UInt8] = [0, 129, 0, 0, 0, 0, 0, 9, 0x12, 0x34, 0x56, 0x78, 0, 0, 0x1c, 0x20]
		#expect(
			NATPMP.Response(mapped.span)?.reply == .mapped(internalPort: 0x1234, externalPort: 0x5678, lifetime: 7200)
		)
		#expect(NATPMP.Response(mapped.span.extracting(..<15)) == nil)
		#expect(NATPMP.Response((address + [0]).span) == nil)
		#expect(NATPMP.Response(address.span.extracting(..<11)) == nil)
		#expect(NATPMP.Response(Self.example.span) == nil)
	}

	@Test(
		"TestParseUPnPDiscoResponse",
		arguments: [
			(
				"SERVER: Linux/5.4.0-1034-gcp UPnP/1.1 MiniUPnPd/1.9\r\nLOCATION: http://192.168.86.1:5000/rootDesc.xml\r\n"
					+ "OPT: \"http://schemas.upnp.org/upnp/1/0/\"; ns=01\r\n01-NLS: 1\r\n",
				"http://192.168.86.1:5000/rootDesc.xml", "Linux/5.4.0-1034-gcp UPnP/1.1 MiniUPnPd/1.9"
			),
			(
				"DATE: Tue, 14 Dec 2021 07:51:29 GMT\r\nLOCATION: http://192.168.0.1:49153/69692b70/gatedesc0b.xml\r\n"
					+ "SERVER: \r\nUser-Agent: redsonic\r\n",
				"http://192.168.0.1:49153/69692b70/gatedesc0b.xml", ""
			),
			(
				"LOCATION: http://192.168.1.1:49652/49652gatedesc.xml\r\n"
					+ "SERVER: Linux/4.4.240, UPnP/1.0, Portable SDK for UPnP devices/1.12.1\r\n",
				"http://192.168.1.1:49652/49652gatedesc.xml",
				"Linux/4.4.240, UPnP/1.0, Portable SDK for UPnP devices/1.12.1"
			),
		]
	)
	func discovery(
		headers: String,
		location: String,
		server: String
	) throws {
		let name = "uuid:a9708184::urn:schemas-upnp-org:device:InternetGatewayDevice:2"
		let text = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nEXT:\r\nUSN: \(name)\r\n\(headers)\r\n"
		let response = try #require(UPnPDiscoveryResponse(datagram: Array(text.utf8)))
		#expect(response == UPnPDiscoveryResponse(location: location, server: server, uniqueName: name))
		#expect(UPnPDiscoveryResponse.describesGateway(Array(text.utf8)))
	}

	@Test(
		"Other datagrams are not discovery responses",
		arguments: ["", "NOTIFY * HTTP/1.1\r\n\r\n", "HTTP/1.1 200 OK\r\nbad\r\n\r\n"]
	)
	func invalidDiscovery(text: String) {
		#expect(UPnPDiscoveryResponse(datagram: Array(text.utf8)) == nil)
	}

	@Test("TestProcessUPnPResponses")
	func discoveryOrder() {
		func response(
			_ host: String,
			_ version: Int
		) -> UPnPDiscoveryResponse {
			UPnPDiscoveryResponse(
				location: "http://\(host):2828/control.xml",
				server: "Tailscale-Test/1.0 UPnP/1.1 MiniUPnPd/2.2.1",
				uniqueName: "uuid:bee7052b::urn:schemas-upnp-org:device:InternetGatewayDevice:\(version)"
			)
		}
		let one = response("192.168.1.1", 1)
		#expect(UPnPDiscoveryResponse.ordered([one]) == [one])
		let two = response("192.168.1.1", 2)
		#expect(UPnPDiscoveryResponse.ordered([one, two]) == [two])
		let elsewhere = response("192.168.100.1", 2)
		#expect(UPnPDiscoveryResponse.ordered([one, elsewhere]) == [elsewhere, one])
	}

	@Test("Control URLs keep a numeric host and stay on the request line")
	func urls() throws {
		let base = try #require(UPnPURL("http://192.168.1.1:5000/rootDesc.xml"))
		#expect(base.authority == "192.168.1.1:5000")
		#expect(base.target == "/rootDesc.xml")
		#expect(base.resolving("/ctl/IPConn")?.target == "/ctl/IPConn")
		#expect(base.resolving("ctl/IPConn")?.target == "/ctl/IPConn")
		#expect(base.resolving("http://10.0.0.1/x")?.authority == "10.0.0.1:80")
		#expect(base.resolving("//10.0.0.1:81/x")?.authority == "10.0.0.1:81")
		#expect(UPnPURL("http://192.168.1.1")?.target == "/")
		for text in [
			"https://192.168.1.1/", "http://router.local/", "http://192.168.1.1:0/", "http://a@192.168.1.1/",
			"http://192.168.1.1/a b", "http://192.168.1.1/\r\nX: y", "192.168.1.1/", "",
		] {
			#expect(UPnPURL(text) == nil, "\(text)")
		}
		#expect(base.resolving("/a\r\nX: y") == nil)
	}
}

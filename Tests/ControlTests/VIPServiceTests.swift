// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Expected hashes, bodies and validity were printed by the pinned Go toolchain
// running tailscale.com v1.106.3's `tailcfg.ServiceName.Validate` and
// `vipServiceHash`'s encoding of `tailcfg.VIPService` and
// `C2NVIPServicesResponse` on the same values.
@testable import Control
@testable import ControlNative
import NIOHTTP1
import Testing

@Suite("Tailscale Service advertisement")
struct VIPServiceTests {
	static let cases: [(name: String, services: [VIPService], hash: String, body: String)] = [
		("empty", [], "", #"{"ServicesHash":""}"#),
		(
			"advertised",
			[VIPService(name: "svc:abc", active: true), VIPService(name: "svc:def", active: true)],
			"f1dddc74a73dfa7ed6da5fba9c35a0c45489ba458655879045f7e54d66aa59e6",
			#"{"VIPServices":[{"Name":"svc:abc","Ports":null,"Active":true},{"Name":"svc:def","Ports":null,"Active":true}],"ServicesHash":"f1dddc74a73dfa7ed6da5fba9c35a0c45489ba458655879045f7e54d66aa59e6"}"#
		),
		(
			"one",
			[VIPService(name: "svc:echo", tcpPorts: [7000...7000], active: true)],
			"748c7338f0e3915ea00bede92cfb7c80e9606b3605b050f60d6da18dae89248e",
			#"{"VIPServices":[{"Name":"svc:echo","Ports":["tcp:7000"],"Active":true}],"ServicesHash":"748c7338f0e3915ea00bede92cfb7c80e9606b3605b050f60d6da18dae89248e"}"#
		),
		(
			"ranges",
			[
				VIPService(name: "svc:abc", tcpPorts: [80...82, 1212...1214], active: true),
				VIPService(name: "svc:old", active: false),
			],
			"af1dcfc52d8e20af3c4ccca21664344e4136b8f10338e2bbe1e494e3da83b0ea",
			#"{"VIPServices":[{"Name":"svc:abc","Ports":["tcp:80-82","tcp:1212-1214"],"Active":true},{"Name":"svc:old","Ports":null,"Active":false}],"ServicesHash":"af1dcfc52d8e20af3c4ccca21664344e4136b8f10338e2bbe1e494e3da83b0ea"}"#
		),
	]

	@Test("vipServiceHash and the GET /vip-services body", arguments: 0..<4)
	func hashAndBody(index: Int) {
		let expected = Self.cases[index]
		#expect(expected.services.servicesHash == expected.hash, "\(expected.name)")
		#expect(expected.services.c2nResponseJSON == expected.body + "\n", "\(expected.name)")
	}

	@Test("ServiceName.Validate")
	func names() {
		let cases: [(String, Bool)] = [
			("svc:echo", true), ("echo", false), ("svc:", false), ("svc:-a", false), ("svc:a-", false),
			("svc:a", true), ("svc:A1", true), ("svc:a_b", false), ("svc:a.b", false),
			("svc:" + String(repeating: "a", count: 63), true), ("svc:" + String(repeating: "a", count: 64), false),
			("svc:é", false),
		]
		for (name, valid) in cases { #expect(VIPService.isValidName(name) == valid, "\(name)") }
	}

	@Test("TestGetVIPServices: TCP ports merge into ranges")
	func ranges() {
		#expect(VIPService.ranges(of: [80]) == [80...80])
		#expect(VIPService.ranges(of: [82, 80, 81]) == [80...82])
		#expect(VIPService.ranges(of: [1214, 80, 81, 1212, 82, 1213, 81]) == [80...82, 1212...1214])
		#expect(VIPService.ranges(of: [0, 65535, 65534]) == [65534...65535])
	}

	@Test("The service-host capability maps names to addresses; anything but one valid value maps none")
	func serviceHost() throws {
		var node = Node()
		let value = try RawJSON(#"{"svc:echo":["100.120.0.7","fd7a:115c:a1e0:5::7"],"svc:web":["100.120.0.8"]}"#)
		node.capMap.values["service-host"] = [value]
		#expect(
			node.serviceHostAddresses["svc:echo"] == [
				try IPAddressText("100.120.0.7"), try IPAddressText("fd7a:115c:a1e0:5::7"),
			]
		)
		#expect(node.serviceAddressNames.count == 3)
		#expect(node.serviceAddressNames[try IPAddressText("100.120.0.8").address] == "svc:web")
		node.capMap.values["service-host"] = [value, value]
		#expect(node.serviceHostAddresses.isEmpty)
		node.capMap.values["service-host"] = [try RawJSON(#"{"svc:echo":["not an address"]}"#)]
		#expect(node.serviceHostAddresses.isEmpty)
		node.capMap.values["service-host"] = nil
		#expect(node.serviceAddressNames.isEmpty)
	}

	@Test("GET /vip-services answers JSON; another method gets 405")
	func c2nHandler() async throws {
		var router = C2NRouter.standard
		let services = [VIPService(name: "svc:echo", tcpPorts: [7000...7000], active: true)]
		router.registerVIPServices { services }
		let get = try C2NRequest(parsing: Array("GET /vip-services HTTP/1.1\r\nHost: unused\r\n\r\n".utf8))
		let response = await router.handle(get)
		#expect(response.status == 200)
		#expect(response.headers["Content-Type"] == ["application/json"])
		#expect(String(decoding: response.body, as: UTF8.self) == services.c2nResponseJSON)
		let post = try C2NRequest(parsing: Array("POST /vip-services HTTP/1.1\r\nHost: unused\r\n\r\n".utf8))
		#expect(await router.handle(post).status == 405)
	}

	@Test("A Services hash is kept for registration even when its caller is cancelled")
	func hashKept() async {
		let lifecycle = ControlLifecycle(request: MapRequest())
		try? await lifecycle.updateServicesHash("abc")
		#expect(await lifecycle.registrationHostInfo?.servicesHash == "abc")
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				withUnsafeCurrentTask { $0?.cancel() }
				await #expect(throws: MapPollingError.cancelled) { try await lifecycle.updateServicesHash("") }
			}
		}
		#expect(await lifecycle.registrationHostInfo?.servicesHash == "")
	}
}

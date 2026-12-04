// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Reference: ts_derp::{dial,TlsValidationConfig} at b44db0da2dc2.
import Control
import Testing
@testable import TransportNative

@testable import Transport

@Suite("HTTPS probe reachability policy")
struct HTTPSProbePolicyTests {
	@Test("Certificate identity defaults and override; a pin keeps the hostname as the server name (D16)")
	func identity() {
		var server = DerpServer()
		server.hostname = "example.com"
		#expect(HTTPSProbe.certificateName(server) == "example.com")
		#expect(HTTPSProbe.certificatePin(server) == nil)
		server.certName = "cert.example.com"
		#expect(HTTPSProbe.certificateName(server) == "cert.example.com")
		#expect(HTTPSProbe.certificatePin(server) == nil)
		// Go's tlsServerName sends the hostname and SetConfigExpectedCertHash compares
		// the pin text exactly: no trimming, and any length (a wrong one never matches).
		for pin in ["bad", " \n" + String(repeating: "ab", count: 64), String(repeating: "ab", count: 32)] {
			server.certName = "sha256-raw:" + pin
			#expect(HTTPSProbe.certificateName(server) == "example.com")
			#expect(HTTPSProbe.certificatePin(server) == pin)
		}
	}

	@Test(
		"Invalid authorities never reach HTTP",
		arguments: ["", "host\r\nInjected: x", "host/path", "host:443", "a\0b"]
	)
	func name(_ name: String) {
		#expect(!HTTPSProbe.validName(name))
	}

	@Test("STUN-only and disabled servers cannot become home")
	func unavailable() async {
		var map = DerpMap.latencyMap([1, 2])
		map.regions[1]!.nodes[0].stunOnly = true
		map.regions[2]!.nodes[0].ipv4 = .disabled
		map.regions[2]!.nodes[0].ipv6 = .disabled
		let result = await DERPLatency.measure(map: map, clock: NetworkManualClock()) { _, _ in
			Issue.record("An unavailable server was probed")
			return nil
		}
		#expect(result.isEmpty)
	}

	@Test("Zero samples never dial a server")
	func zero() async {
		let result = await DERPLatency.measure(
			map: DerpMap.latencyMap([1]),
			clock: NetworkManualClock(),
			configuration: .init(https: .init(sampleCount: 0))
		) { _, _ in
			Issue.record("Zero samples opened a connection")
			return nil
		}
		#expect(result.isEmpty)
	}
}

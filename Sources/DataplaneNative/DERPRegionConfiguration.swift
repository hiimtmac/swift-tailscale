// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Compare ts_derp::Region and ServerConnInfo, rather than unrelated JSON metadata.
import Control
import Dataplane
import Transport
import TransportNative

struct DERPRegionConfiguration: Equatable, Sendable {
	let value: DerpRegion

	static func == (
		lhs: Self,
		rhs: Self
	) -> Bool {
		let a = lhs.value
		let b = rhs.value
		return a.name == b.name && a.code == b.code && a.noMeasureNoHome == b.noMeasureNoHome
			&& a.nodes.count == b.nodes.count
			&& zip(a.nodes, b.nodes).allSatisfy { x, y in
				x.hostname == y.hostname && x.ipv4 == y.ipv4 && x.ipv6 == y.ipv6
					&& sameCertificate(x, y)
					&& (x.derpPort == 0 ? 443 : x.derpPort) == (y.derpPort == 0 ? 443 : y.derpPort)
					&& x.stunPort == y.stunPort && x.stunOnly == y.stunOnly && x.canPort80 == y.canPort80
			}
	}

	private static func sameCertificate(
		_ a: DerpServer,
		_ b: DerpServer
	) -> Bool {
		// D16: a changed pin is a changed identity, compared exactly as it is verified.
		HTTPSProbe.certificateName(a) == HTTPSProbe.certificateName(b)
			&& HTTPSProbe.certificatePin(a) == HTTPSProbe.certificatePin(b)
	}
}

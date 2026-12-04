// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Behavioral probes for ts_netstack_smoltcp::netcore::{Config,Netstack::direct_set_ips}.
import BART
import Testing

@testable import Netstack

@Suite("ts_netstack_smoltcp::netcore interface configuration")
struct InterfaceConfigurationTests {
	@Test("Default configuration and effective runtime limits")
	func defaults() {
		let config = NetstackConfiguration()
		#expect(config.mtu == 1280)
		#expect(!config.loopback)
		#expect(config.commandCapacity == 32)
		#expect(config.addressCapacity == 2)
		#expect(config.udpBufferSize == 4096 && config.udpMessageCount == 32)
		#expect(config.tcpBufferSize == 16384)
		#expect(config.rawBufferSize == 4096 && config.rawMessageCount == 32)
		// Approved bounds the reference leaves unbounded (N10, N11).
		#expect(config.inputPacketLimit == 1024 && config.outputPacketHighWater == 512)
		#expect(config.tcpListenBacklog == 128 && config.tcpSynACKRetries == 6)
		#expect(config.tcpOrphanRetries == nil && config.tcpOrphanFinWait2Seconds == nil)
		// N14 bounds are node policy; the default keeps smoltcp's unlimited retries.
		#expect(config.tcpRetransmissionRetries == nil && config.tcpConnectRetries == nil)
		#expect(config.tcpAcceptedKeepalive == nil)
		let node = NetstackConfiguration.nodeRuntime
		#expect(node.tcpRetransmissionRetries == 15 && node.tcpConnectRetries == 6)
		#expect(node.tcpAcceptedKeepalive == .goNetstack)
	}

	@Test("direct_set_ips clears then stores a prefix before buffer_full")
	func overflow() throws {
		var interface = StackInterface(configuration: .init())
		try interface.setAddresses([.v4([100, 64, 0, 99])])
		let ips: [IPAddress] = [.v4([100, 64, 0, 1]), .v4([100, 64, 0, 2]), .v4([100, 64, 0, 3])]
		#expect(throws: NetstackError.bufferFull) { try interface.setAddresses(ips) }
		#expect(interface.addresses == Array(ips.prefix(2)))
		try interface.setAddresses([])
		#expect(interface.addresses.isEmpty)
	}

	@Test("A non-unicast address is rejected without changing the addresses")
	func nonUnicast() throws {
		var stack = StackInterface(configuration: .nodeRuntime)
		try stack.setAddresses([.v4([100, 64, 0, 1])])
		#expect(throws: NetstackError.unaddressable) { try stack.setAddresses([.v4([224, 0, 0, 1])]) }
		#expect(throws: NetstackError.unaddressable) { try stack.setAddresses([.v4([255, 255, 255, 255])]) }
		let addresses = stack.addresses
		#expect(addresses == [.v4([100, 64, 0, 1])])
	}

	@Test("Loopback addresses append in IPv4/IPv6 order, including partial overflow")
	func loopback() throws {
		var config = NetstackConfiguration()
		config.loopback = true
		var interface = StackInterface(configuration: config)
		#expect(
			interface.addresses == [
				.v4([127, 0, 0, 1]), .v6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
			]
		)
		#expect(throws: NetstackError.bufferFull) {
			try interface.setAddresses([.v4([100, 64, 0, 1])])
		}
		#expect(interface.addresses == [.v4([100, 64, 0, 1]), .v4([127, 0, 0, 1])])
	}
}

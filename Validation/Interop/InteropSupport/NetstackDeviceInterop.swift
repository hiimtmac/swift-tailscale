// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Development-only raw-IP test-device bridge. The Python harness owns an isolated
// TUN descriptor; Swift uses the existing safe NIO adapter and never configures a host route.
import BART
import Compatibility
import Netstack
import NIOCore
import Tunnel
import TunnelIO

enum DeviceInteropError: Error {
	case failure(String)
	case timeout
}

enum NetstackDeviceInterop {
	static func run<C: Clock<Duration>>(
		clock: C,
		tcp: Bool,
		applications: Bool
	) async throws(DeviceInteropError) {
		do {
			let socket = try await UDPDriver.bind(host: "127.0.0.1", port: 42614)
			let bridge = try SocketAddress(ipAddress: "127.0.0.1", port: 42615)
			let readiness = TCPInteropReadiness()
			var configuration = NetstackConfiguration()
			if tcp { configuration.tcpBufferSize = 256 }
			let stack = UserspaceStack(configuration: configuration)
			try await socket.executeThenClose { inbound, outbound in
				try await withThrowingTaskGroup(of: Void.self) { group in
					group.addTask {
						do { try await stack.run(clock: clock) } catch NetstackError.cancelled {
						} catch NetstackError.closed {}
					}
					try await stack.setAddresses([
						.v4([192, 168, 32, 33]),
						.v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x33]),
					])
					if applications {
						for address: IPAddress in [
							.v4([192, 168, 32, 33]),
							.v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x33]),
						] {
							for port: UInt16 in [8080, 5201] {
								group.addTask {
									try await TCPApplicationForwarder.listen(
										stack: stack,
										address: address,
										port: port,
										readiness: readiness
									)
								}
							}
						}
						group.addTask {
							while await readiness.count < 4 { try await clock.sleep(for: .milliseconds(1)) }
							try await outbound.write(
								.init(remoteAddress: bridge, data: ByteBuffer(string: "ready"))
							)
							// Readiness is a signal, not completion of the test runner.
							try await clock.sleep(for: .seconds(120))
						}
					}
					if tcp {
						for address: IPAddress in [
							.v4([192, 168, 32, 33]),
							.v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x33]),
						] {
							group.addTask {
								try await stack.withTCPListener(at: .init(address: address, port: 1000)) {
									listener throws(NetstackError) in
									while !Task.isCancelled {
										try await listener.withConnection { stream throws(NetstackError) in
											_ = try await stream.send(Packet(Array("ready\n".utf8).span))
											while var packet = try await stream.receive() {
												while packet.count > 0 {
													let sent = try await stream.send(packet)
													packet.removeFirst(sent)
												}
											}
											_ = try await stream.send(Packet(Array("done\n".utf8).span))
										}
									}
								}
							}
						}
					}
					group.addTask {
						for try await batch in inbound {
							for datagram in batch {
								if datagram.data.readableBytes == 0 { return }
								var packets = UniqueArray<Packet>()
								packets.append(Packet(datagram.data.readableBytesUInt8Span))
								try await stack.send(packets)
							}
						}
					}
					group.addTask {
						while let packets = try await stack.receive() {
							for index in 0..<packets.count {
								let bytes = buffer(packets[index])
								try await outbound.write(UDPDriver.Datagram(remoteAddress: bridge, data: bytes))
							}
						}
					}
					group.addTask {
						try await clock.sleep(for: .seconds(applications ? 120 : 30))
						throw DeviceInteropError.timeout
					}
					defer { group.cancelAll() }
					_ = try await group.next()
					await stack.close()
				}
			}
		} catch let error as DeviceInteropError {
			throw error
		} catch {
			throw .failure(String(describing: error))
		}
	}

	static func buffer(_ packet: borrowing Packet) -> ByteBuffer {
		var result = ByteBuffer()
		result.writeBytes(packet.bytes.bytes)
		return result
	}
}

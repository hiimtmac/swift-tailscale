// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART
package import Compatibility
package import Tunnel

extension StackInterface {
	package mutating func bindUDP(_ endpoint: UDPEndpoint) throws(NetstackError) -> UDPSocketHandle {
		guard endpoint.port != 0 else { throw .unaddressable }
		let generation = nextUDPGeneration
		nextUDPGeneration += 1
		for index in 0..<udpSockets.count where udpSockets[index].closed {
			udpSockets[index] = UDPSocketState(
				local: endpoint,
				generation: generation,
				configuration: configuration
			)
			return UDPSocketHandle(index: index, generation: generation)
		}
		let index = udpSockets.count
		udpSockets.append(
			UDPSocketState(local: endpoint, generation: generation, configuration: configuration)
		)
		return UDPSocketHandle(index: index, generation: generation)
	}

	/// A dynamic port (49152...65535) that no open UDP socket uses on `address`,
	/// chosen at random like ``ephemeralTCPPort(on:)``.
	package func ephemeralUDPPort(on address: IPAddress) throws(NetstackError) -> UInt16 {
		var used = Set<UInt16>()
		for index in 0..<udpSockets.count where !udpSockets[index].closed && udpSockets[index].local.address == address
		{
			used.insert(udpSockets[index].local.port)
		}
		for _ in 0..<16 {
			let port = UInt16.random(in: 49152...UInt16.max)
			if !used.contains(port) { return port }
		}
		guard let port = (49152...UInt16.max).first(where: { !used.contains($0) }) else { throw .unaddressable }
		return port
	}

	package func localUDP(_ handle: UDPSocketHandle) throws(NetstackError) -> UDPEndpoint {
		try validateUDP(handle)
		return udpSockets[handle.index].local
	}

	/// False means temporary capacity exhaustion. Async callers suspend and retry
	/// after the runner drains output; oversized messages fail immediately.
	package mutating func sendUDP(
		_ handle: UDPSocketHandle,
		to destination: UDPEndpoint,
		payload: Span<UInt8>
	) throws(NetstackError) -> Bool {
		let local = try localUDP(handle)
		guard local.address.isIPv4 == destination.address.isIPv4 else { throw .wrongIPVersion }
		guard payload.count <= configuration.udpBufferSize else { throw .packetTooLarge }
		guard destination.port != 0, !destination.address.stackUnspecified else { throw .unaddressable }
		return udpSockets[handle.index].transmitted.append(payload, endpoint: destination)
	}

	// Keep concrete package entry points: an opaque generic UDP boundary slowed
	// the unchanged packet echo by 15–16%.
	package mutating func receiveUDP(
		_ handle: UDPSocketHandle,
		maximumLength: Int? = nil
	) throws(NetstackError) -> UDPDatagram<Packet>? {
		try readUDP(handle, maximumLength: maximumLength, as: Packet.self)
	}

	package mutating func receiveUDPBytes(
		_ handle: UDPSocketHandle,
		maximumLength: Int? = nil
	) throws(NetstackError) -> UDPDatagram<[UInt8]>? {
		try readUDP(handle, maximumLength: maximumLength, as: [UInt8].self)
	}

	mutating func readUDP<Buffer: SocketReceiveBuffer & ~Copyable>(
		_ handle: UDPSocketHandle,
		maximumLength: Int?,
		as bufferType: Buffer.Type
	) throws(NetstackError) -> UDPDatagram<Buffer>? {
		try validateUDP(handle)
		if let maximumLength, maximumLength <= 0 { throw .zeroBuffer }
		return udpSockets[handle.index].received.take(maximumLength: maximumLength, as: bufferType)
	}

	package mutating func closeUDP(_ handle: UDPSocketHandle) throws(NetstackError) {
		try validateUDP(handle)
		udpSockets[handle.index].close()
	}

	mutating func closeAllUDP() {
		for index in 0..<udpSockets.count { udpSockets[index].close() }
		udpFlowAcceptors.removeAll()
	}

	private func validateUDP(_ handle: UDPSocketHandle) throws(NetstackError) {
		guard handle.index >= 0, handle.index < udpSockets.count,
			!udpSockets[handle.index].closed, udpSockets[handle.index].generation == handle.generation
		else { throw .invalidSocket }
	}

	mutating func deliverUDP(
		_ header: StackIPHeader,
		sourcePort: UInt16,
		destinationPort: UInt16,
		payload: Span<UInt8>
	) -> Bool {
		let destination = UDPEndpoint(address: header.destination, port: destinationPort)
		let source = UDPEndpoint(address: header.source, port: sourcePort)
		for index in 0..<udpSockets.count
		where !udpSockets[index].closed && udpSockets[index].accepts(destination, from: source) {
			_ = udpSockets[index].received.append(payload, endpoint: source)
			// A full first match still consumes the packet; do not try another socket
			// or generate a port-unreachable response.
			return true
		}
		return false
	}

	/// A forwarded datagram goes to its flow; the first datagram of a new
	/// (source, destination) pair opens a flow socket bound to the destination
	/// and connected to the source, queued for the first open flow acceptor, as
	/// gVisor opens a flow per pair for Go Tailcat's OnUDPForward. Without an
	/// acceptor, or with a full backlog, the datagram is dropped.
	mutating func deliverForwardedUDP(
		_ header: StackIPHeader,
		sourcePort: UInt16,
		destinationPort: UInt16,
		payload: Span<UInt8>
	) {
		if deliverUDP(header, sourcePort: sourcePort, destinationPort: destinationPort, payload: payload) { return }
		guard let acceptor = udpFlowAcceptors.firstIndex(where: { !$0.closed }),
			udpFlowAcceptors[acceptor].pending.count < configuration.tcpListenBacklog ?? .max,
			// Before a socket and its buffers are made for a flow it cannot open.
			payload.count <= configuration.udpBufferSize
		else { return }
		let destination = UDPEndpoint(address: header.destination, port: destinationPort)
		let source = UDPEndpoint(address: header.source, port: sourcePort)
		guard let handle = try? bindUDP(destination) else { return }
		udpSockets[handle.index].remote = source
		// Whoever accepts the flow waits for its first datagram, so one that does
		// not fit the receive buffer opens none.
		guard udpSockets[handle.index].received.append(payload, endpoint: source) else {
			udpSockets[handle.index].close()
			return
		}
		udpFlowAcceptors[acceptor].pending.append(handle)
	}

	package mutating func openUDPFlowAcceptor() throws(NetstackError) -> UDPFlowAcceptorHandle {
		guard configuration.forwarding else { throw .unaddressable }
		let state = UDPFlowAcceptorState(generation: nextUDPGeneration)
		nextUDPGeneration += 1
		if let index = udpFlowAcceptors.firstIndex(where: \.closed) {
			udpFlowAcceptors[index] = state
			return UDPFlowAcceptorHandle(index: index, generation: state.generation)
		}
		udpFlowAcceptors.append(state)
		return UDPFlowAcceptorHandle(index: udpFlowAcceptors.count - 1, generation: state.generation)
	}

	/// The oldest flow not yet handed out, with its destination and client; its
	/// first datagram is already queued on it.
	package mutating func acceptUDPFlow(
		_ acceptor: UDPFlowAcceptorHandle
	) throws(NetstackError) -> (handle: UDPSocketHandle, local: UDPEndpoint, remote: UDPEndpoint)? {
		try validateUDPFlowAcceptor(acceptor)
		guard !udpFlowAcceptors[acceptor.index].pending.isEmpty else { return nil }
		let handle = udpFlowAcceptors[acceptor.index].pending.removeFirst()
		return (handle, udpSockets[handle.index].local, udpSockets[handle.index].remote!)
	}

	/// Closes the acceptor and every flow it has not handed out.
	package mutating func closeUDPFlowAcceptor(_ acceptor: UDPFlowAcceptorHandle) throws(NetstackError) {
		try validateUDPFlowAcceptor(acceptor)
		for handle in udpFlowAcceptors[acceptor.index].pending { udpSockets[handle.index].close() }
		udpFlowAcceptors[acceptor.index].pending.removeAll()
		udpFlowAcceptors[acceptor.index].closed = true
	}

	private func validateUDPFlowAcceptor(_ acceptor: UDPFlowAcceptorHandle) throws(NetstackError) {
		guard udpFlowAcceptors.indices.contains(acceptor.index), !udpFlowAcceptors[acceptor.index].closed,
			udpFlowAcceptors[acceptor.index].generation == acceptor.generation
		else { throw .invalidSocket }
	}

	/// Drain the ready device's socket buffers in socket order. This stack's
	/// unbounded packet endpoint cannot report a transient device-send failure.
	package mutating func pollUDP() -> UniqueArray<Packet> {
		var result = UniqueArray<Packet>()
		for index in 0..<udpSockets.count where !udpSockets[index].closed {
			let local = udpSockets[index].local
			while let datagram = udpSockets[index].transmitted.take() {
				let header = StackIPHeader(
					source: local.address,
					destination: datagram.remote.address,
					protocolNumber: 17
				)
				let destinationPort = datagram.remote.port
				let payload = datagram.payload
				let bytes = payload.bytes
				// An unfragmented datagram is written once into its final packet; the
				// body -> IP bytes -> Packet chain allocated three buffers. The wire
				// bytes are identical (same header fields and UDP checksum folding).
				if header.headerLength + 8 + bytes.count <= min(configuration.mtu, 65535) {
					nextFragmentID &+= 1
					result.append(
						header.udpPacket(sourcePort: local.port, destinationPort: destinationPort, payload: bytes)
					)
					continue
				}
				let length = UInt16(truncatingIfNeeded: bytes.count + 8)
				var body = UniqueArray<UInt8>(capacity: bytes.count + 8)
				body.edit { output in
					for value in [local.port, destinationPort, length, 0] {
						output.append(UInt8(value >> 8))
						output.append(UInt8(truncatingIfNeeded: value))
					}
				}
				body.append(copying: bytes)
				let checksum = header.transportChecksum(body.span, protocolNumber: 17)
				let encoded = checksum == 0 ? UInt16.max : checksum
				body[6] = UInt8(encoded >> 8)
				body[7] = UInt8(truncatingIfNeeded: encoded)
				var packets = dispatch(header, payload: body.span)
				packets.edit { result.append(moving: &$0) }
			}
		}
		return result
	}
}

// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import Testing
import Tunnel

@testable import Netstack

@Suite("TCP operation readiness and selective wakeups")
struct SocketWaitConditionTests {
	@Test func drainDeadlineAndCancellation() async throws {
		let stack = UserspaceStack()
		let sender = try await stack.drainTestSender()
		await #expect(throws: NetstackError.timedOut) {
			try await sender.finishSendingAndDrain(timeout: .milliseconds(10))
		}
		let draining = Task { try await sender.finishSendingAndDrain(timeout: .seconds(5)) }
		draining.cancel()
		await #expect(throws: NetstackError.cancelled) { try await draining.value }
	}

	@Test func resetWakesDrainAsFailure() throws {
		var stack = StackInterface(configuration: .init())
		let handle = try stack.makeDrainTestConnection()
		try stack.closeTCP(handle)
		let pending = stack.socketWaitIsReady(.sendDrained(handle))
		#expect(!pending)
		stack.tcpSockets[handle.index].connection.state = .closed
		let failed = stack.socketWaitIsReady(.sendDrained(handle))
		#expect(failed)
		#expect(throws: NetstackError.connectionReset) { try stack.tcpSendIsDrained(handle) }
	}

	@Test func independentListenersAndPendingHandshake() throws {
		var stack = StackInterface(configuration: .init())
		let listener = try stack.listenTCP(at: tcpLocal)
		let other = try stack.listenTCP(at: tcpRemote)
		let ready1 = !stack.socketWaitIsReady(.accept(listener))
		#expect(ready1)
		let ready2 = !stack.socketWaitIsReady(.accept(other))
		#expect(ready2)
		let socket = stack.tcpListeners[listener.index].current
		stack.tcpListeners[listener.index].pending.append(socket)
		stack.tcpSockets[socket.index].connection.state = .synReceived
		let ready3 = !stack.socketWaitIsReady(.accept(listener))
		#expect(ready3)
		stack.tcpSockets[socket.index].connection.state = .established
		let ready4 = stack.socketWaitIsReady(.accept(listener))
		#expect(ready4)
		let ready5 = !stack.socketWaitIsReady(.accept(other))
		#expect(ready5)
		// Pre-accept EOF must wake accept so it can return the half-closed stream.
		stack.tcpSockets[socket.index].connection.state = .closeWait
		let ready6 = stack.socketWaitIsReady(.accept(listener))
		#expect(ready6)
		try stack.closeTCPListener(other)
		let ready7 = stack.socketWaitIsReady(.accept(other))
		#expect(ready7)
	}

	@Test func dataSpaceEOFAndStaleHandles() throws {
		var config = NetstackConfiguration()
		config.tcpBufferSize = 8
		var stack = StackInterface(configuration: config)
		let socket = try stack.connectTCP(from: tcpLocal, to: tcpRemote)
		let ready8 = !stack.socketWaitIsReady(.connect(socket))
		#expect(ready8)
		stack.tcpSockets[socket.index].connection.state = .established
		let ready9 = stack.socketWaitIsReady(.connect(socket))
		#expect(ready9)
		let ready10 = stack.socketWaitIsReady(.send(socket))
		#expect(ready10)
		let ready11 = !stack.socketWaitIsReady(.receive(socket, maximumLength: nil))
		#expect(ready11)
		let bytes: [UInt8] = [1, 2, 3, 4, 5, 6, 7, 8]
		let ready12 = try stack.sendTCP(socket, bytes: bytes.span) == 8
		#expect(ready12)
		let ready13 = !stack.socketWaitIsReady(.send(socket))
		#expect(ready13)
		stack.tcpSockets[socket.index].connection.transmitted.removeFirst(1)
		let ready14 = stack.socketWaitIsReady(.send(socket))
		#expect(ready14)
		let inserted = stack.tcpSockets[socket.index].connection.received.insert(bytes.span, at: 0)
		#expect(inserted)
		let ready15 = stack.socketWaitIsReady(.receive(socket, maximumLength: nil))
		#expect(ready15)
		let ready16 = !stack.socketWaitIsReady(.receive(socket, maximumLength: 0))
		#expect(ready16)
		stack.tcpSockets[socket.index].connection.receivedFIN = true
		// Buffered data still precedes EOF, including the zero-length-read case.
		let ready17 = !stack.socketWaitIsReady(.receive(socket, maximumLength: 0))
		#expect(ready17)
		stack.tcpSockets[socket.index].connection.received.buffer.removeFirst(8)
		let ready18 = stack.socketWaitIsReady(.receive(socket, maximumLength: 0))
		#expect(ready18)
		stack.releaseTCP(socket)
		for condition: SocketWaitCondition in [
			.connect(socket), .send(socket), .receive(socket, maximumLength: nil),
			.send(TCPHandle(index: socket.index, generation: socket.generation + 1)),
			.accept(TCPHandle(index: -1, generation: 0)),
		] {
			let ready19 = stack.socketWaitIsReady(condition)
			#expect(ready19)
		}
	}

	@Test(arguments: [
		TCPState.closed, .listen, .synSent, .synReceived, .established,
		.finWait1, .finWait2, .closing, .timeWait, .closeWait, .lastAck,
	])
	func stateErrorsWake(state: TCPState) throws {
		var stack = StackInterface(configuration: .init())
		let socket = try stack.connectTCP(from: tcpLocal, to: tcpRemote)
		stack.tcpSockets[socket.index].connection.state = state
		let ready20 = stack.socketWaitIsReady(.connect(socket)) == !state.sendsSYN
		#expect(ready20)
		let ready21 = stack.socketWaitIsReady(.send(socket))
		#expect(ready21)
		let ready22 = stack.socketWaitIsReady(.receive(socket, maximumLength: nil)) == !state.mayReceive
		#expect(ready22)
	}
}

extension UserspaceStack {
	fileprivate func drainTestSender() throws -> TCPStreamSender {
		let handle = try interface.makeDrainTestConnection()
		return TCPStreamSender(stack: self, handle: handle)
	}
}

extension StackInterface {
	fileprivate mutating func makeDrainTestConnection() throws -> TCPHandle {
		let handle = try connectTCP(from: tcpLocal, to: tcpRemote)
		tcpSockets[handle.index].connection.state = .established
		return handle
	}
}

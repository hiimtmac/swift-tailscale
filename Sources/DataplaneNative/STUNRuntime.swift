// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
package import Control
package import ControlNative
package import Dataplane
package import NIOCore
package import Transport
package import TransportNative
import Tunnel

/// One structured runner owns probing. Packet delivery and control replacement
/// can enter the actor while its child tasks wait for I/O or the injected clock.
/// See <doc:STUNProbing>.
package actor STUNRuntime<C: Clock<Duration>> {
	/// Sends one request. The server is a NIO `SocketAddress` rather than the
	/// decoder's numeric address, which crashes Swift 6.4.1 across this async
	/// boundary; see <doc:STUNProbing#Toolchain-constraints>.
	package typealias Send =
		@Sendable (SocketAddress, InlineArray<40, UInt8>) async throws(STUNError) -> Void
	let clock: C
	let control: ControlLifecycle
	let transport: UnderlayTransportID
	let resolve: STUNServers.Resolve?
	private var map = DerpMap()
	private(set) var revision: UInt64 = 0
	private var endpointsRevision: UInt64 = 0
	private var localEndpoints: [Control::Endpoint] = []
	/// The external address of a port mapping on the home gateway.
	private var portMapping: SocketAddressText?
	/// The gateway route `portMapping` belongs to, as the port mapper counts them.
	private var gatewayRevision: UInt64 = 0
	/// This node's public UDP address as the last STUN reply reported it.
	package private(set) var mappedAddress: SocketAddress?
	private var wake: AsyncStream<Void>.Continuation?
	private var pending: Pending?
	private var started = false
	private var probeAfterResolution = true
	/// Set when local endpoints change; probes once servers are known. While it is
	/// set, a round in progress measures the previous network and is obsolete.
	private var probeAfterEndpointChange = false

	private struct Pending {
		let transaction: STUNTransactionID
		let deadline: C.Instant
		let revision: UInt64
		let reply: AsyncStream<SocketAddress>.Continuation
	}

	private enum ProbeEvent: Sendable {
		case sent
		case response(SocketAddress?)
		case failure(STUNError)
	}

	package init(
		clock: C,
		control: ControlLifecycle,
		transport: UnderlayTransportID,
		resolve: STUNServers.Resolve? = nil
	) {
		self.clock = clock
		self.control = control
		self.transport = transport
		self.resolve = resolve
	}

	package var pendingCount: Int { pending == nil ? 0 : 1 }

	package func apply(_ update: ControlLifecycleUpdate) {
		if update.replacesPrevious || update.response.derpMap != nil {
			self.update(map: update.snapshot.derpMap ?? DerpMap())
		}
	}

	package func update(map: DerpMap) {
		// An identical map neither re-resolves nor re-probes, as in Go (NC3).
		guard self.map != map else { return }
		self.map = map
		// Preserve the empty-to-populated trigger even when two replacement
		// snapshots arrive before the runner resumes from its obsolete probe.
		if map.regions.isEmpty { probeAfterResolution = true }
		revision += 1
		pending?.reply.finish()
		pending = nil
		wake?.finish()
	}

	/// A `gatewayRevision` newer than the port mapping's also drops that mapping,
	/// in the same step: withdrawing it otherwise waits for the mapper's runner,
	/// and the old gateway's address would be published beside the new endpoints.
	package func updateLocalEndpoints(
		_ endpoints: [Control::Endpoint],
		gatewayRevision: UInt64? = nil
	) {
		if let gatewayRevision, gatewayRevision > self.gatewayRevision {
			updatePortMapping(nil, gatewayRevision: gatewayRevision)
		}
		guard localEndpoints != endpoints else { return }
		localEndpoints = endpoints
		endpointsRevision += 1
		// New local addresses mean a new network: the old public mapping is
		// likely gone, so never publish it beside them, and measure again now
		// rather than at the next 20 s tick.
		mappedAddress = nil
		probeAfterEndpointChange = true
		// A reply already on its way reports the previous network's mapping.
		pending?.reply.finish()
		pending = nil
		wake?.finish()
	}

	/// Whether a round begun at `generation` still measures the current servers
	/// from the current network.
	private func isCurrent(_ generation: UInt64) -> Bool {
		generation == revision && !probeAfterEndpointChange
	}

	/// Advertises or withdraws a gateway port mapping. It changes neither this
	/// node's addresses nor its STUN mapping, so it triggers no probe. A report
	/// about an earlier gateway than the current one is ignored.
	package func updatePortMapping(
		_ external: SocketAddressText?,
		gatewayRevision: UInt64
	) {
		guard gatewayRevision >= self.gatewayRevision else { return }
		self.gatewayRevision = gatewayRevision
		guard portMapping != external else { return }
		portMapping = external
		endpointsRevision += 1
		wake?.finish()
	}

	/// Called only for the classified STUN batch from the direct traffic socket.
	/// Source IP/port are not authentication: Rust correlates solely by its random
	/// transaction. The transport check prevents relay traffic entering this path.
	package func receive(
		_ bytes: ByteBuffer,
		transport: UnderlayTransportID
	) {
		receive(bytes.readableBytesUInt8Span, transport: transport)
	}

	private func receive(
		_ bytes: Span<UInt8>,
		transport: UnderlayTransportID
	) {
		let result: STUNResponse
		do {
			result = try STUN.decode(bytes)
		} catch {
			// Invalid or unrelated datagrams cannot complete a STUN transaction.
			return
		}
		receive(result, transport: transport)
	}

	private func receive(
		_ result: STUNResponse,
		transport: UnderlayTransportID
	) {
		guard transport == self.transport, let pending,
			pending.revision == revision, clock.now < pending.deadline,
			result.transaction == pending.transaction
		else { return }
		let address: SocketAddress
		do {
			address = try result.address.ip.socketAddress(port: Int(result.address.port))
		} catch {
			// An unrepresentable mapped address leaves the transaction pending.
			return
		}
		self.pending = nil
		pending.reply.yield(address)
		pending.reply.finish()
	}

	package func receive(_ batch: consuming ProtocolBatch<DiscoAddress>) {
		guard case .udp = batch.source.endpoint else { return }
		for i in batch.packets.indices {
			if let result = STUN.decodeResponse(batch.packets[i].packet) {
				receive(result, transport: batch.source.transport)
			}
		}
	}

	package func run(
		send: @escaping Send,
		onMeasurement: @Sendable (SocketAddress) async -> Void = { _ in },
		onEndpoints: @Sendable ([Control::Endpoint]) async -> Void = { _ in },
		onControlError: @Sendable (MapPollingError) async -> Void = { _ in }
	) async throws(STUNError) {
		guard !started else { throw .alreadyStarted }
		started = true
		defer {
			pending?.reply.finish()
			pending = nil
			wake?.finish()
			wake = nil
		}
		// Rust stunner's 20 s probe interval.
		var nextTick = clock.now.advanced(by: .seconds(20))
		var resolvedRevision: UInt64?
		var servers: [SocketAddress] = []
		var publishRevision: UInt64?
		while !Task.isCancelled {
			let generation = revision
			var probeNow = clock.now >= nextTick
			if resolvedRevision != generation {
				let (updates, signal) = AsyncStream<Void>.makeStream()
				wake = signal
				let wasEmpty = servers.isEmpty
				let snapshot = map
				let resolver = resolve
				let result = await withTaskGroup(of: [SocketAddress]?.self) { group in
					group.addTask { await STUNServers.endpoints(in: snapshot, resolve: resolver) }
					group.addTask {
						var iterator = updates.makeAsyncIterator()
						_ = await iterator.next()
						return nil
					}
					defer { group.cancelAll() }
					return await group.next() ?? nil
				}
				guard !Task.isCancelled, generation == revision, let result else { continue }
				servers = result
				resolvedRevision = generation
				if servers.isEmpty { probeAfterResolution = true }
				probeNow = probeNow || ((wasEmpty || probeAfterResolution) && !servers.isEmpty)
			}
			if probeAfterEndpointChange, !servers.isEmpty {
				probeAfterEndpointChange = false
				probeNow = true
			}
			if probeNow {
				probeAfterResolution = servers.isEmpty
				// Skip missed ticks rather than replaying a backlog after a slow probe.
				if clock.now >= nextTick { nextTick = clock.now.advanced(by: .seconds(20)) }
				var answered = false
				for server in servers {
					guard !Task.isCancelled, isCurrent(generation) else { break }
					let reply = try await roundtrip(server, send: send)
					guard !Task.isCancelled, isCurrent(generation) else { break }
					if let address = reply {
						answered = true
						mappedAddress = address
						endpointsRevision += 1
						let version = endpointsRevision
						await publish(onEndpoints: onEndpoints, onError: onControlError)
						publishRevision = version
						if !Task.isCancelled { await onMeasurement(address) }
						break
					}
					// Silent servers take three seconds each; a gateway mapping found
					// meanwhile does not wait for the rest of them.
					if publishRevision != endpointsRevision {
						let version = endpointsRevision
						await publish(onEndpoints: onEndpoints, onError: onControlError)
						publishRevision = version
					}
				}
				// A complete round without an answer withdraws the old mapping, as
				// Go's endpoints follow the latest report; the next
				// publication below advertises local endpoints only.
				if !answered, !servers.isEmpty, isCurrent(generation), !Task.isCancelled, mappedAddress != nil {
					mappedAddress = nil
					endpointsRevision += 1
				}
			}
			guard !Task.isCancelled, generation == revision else { continue }
			if publishRevision != endpointsRevision {
				let version = endpointsRevision
				await publish(onEndpoints: onEndpoints, onError: onControlError)
				publishRevision = version
			}
			guard !Task.isCancelled, generation == revision,
				publishRevision == endpointsRevision, servers.isEmpty || !probeAfterEndpointChange
			else { continue }
			// Each race owns a fresh stream: cancelling an AsyncStream iterator also
			// terminates that stream. Install this waiter only after publication, and
			// recheck revisions first so actor reentrancy cannot lose a wakeup.
			let (updates, signal) = AsyncStream<Void>.makeStream()
			wake = signal
			let clock = self.clock
			let deadline = nextTick
			let failure = await withTaskGroup(of: STUNError?.self) { group in
				defer { group.cancelAll() }
				group.addTask {
					do {
						try await clock.sleep(until: deadline, tolerance: .zero)
						return nil
					} catch {
						return Task.isCancelled ? .cancelled : .clockFailed
					}
				}
				group.addTask {
					var iterator = updates.makeAsyncIterator()
					_ = await iterator.next()
					return nil
				}
				return await group.next() ?? nil
			}
			if let failure, !Task.isCancelled { throw failure }
		}
		throw .cancelled
	}

	private func publish(
		onEndpoints: @Sendable ([Control::Endpoint]) async -> Void,
		onError: @Sendable (MapPollingError) async -> Void
	) async {
		var endpoints = localEndpoints
		if let portMapping {
			endpoints.append(Control::Endpoint(address: portMapping, type: .portMapped))
		}
		if let mappedAddress, let text = mappedAddress.ipAddress, let port = mappedAddress.port {
			do {
				let ip = try IPAddressText(text)
				let address = SocketAddressText(ip: ip, port: UInt16(port))
				// Go lists an address once, as the port mapping.
				if address != portMapping { endpoints.append(Control::Endpoint(address: address, type: .stun)) }
			} catch {
				// A mapped address without numeric IP text cannot be advertised.
			}
		}
		await onEndpoints(endpoints)
		do { try await control.updateEndpoints(endpoints) } catch {
			await onError(error)
		}
	}

	private func roundtrip(
		_ server: SocketAddress,
		send: @escaping Send
	) async throws(STUNError) -> SocketAddress? {
		let transaction = STUNTransactionID()
		let request = STUN.request(transaction: transaction)
		let (replies, continuation) = AsyncStream<SocketAddress>.makeStream(
			bufferingPolicy: .bufferingOldest(1)
		)
		// Rust stunner's 3 s per-server timeout.
		let deadline = clock.now.advanced(by: .seconds(3))
		let generation = revision
		pending = Pending(
			transaction: transaction,
			deadline: deadline,
			revision: generation,
			reply: continuation
		)
		defer {
			if pending?.transaction == transaction { pending = nil }
			continuation.finish()
		}
		let clock = self.clock
		let result = await withTaskGroup(of: ProbeEvent.self) {
			group in
			group.addTask {
				do {
					try await send(server, request)
					return .sent
				} catch {
					return .response(nil)
				}
			}
			group.addTask {
				var iterator = replies.makeAsyncIterator()
				return await .response(iterator.next())
			}
			group.addTask {
				do {
					try await clock.sleep(until: deadline, tolerance: .zero)
					return .response(nil)
				} catch {
					return .failure(Task.isCancelled ? .cancelled : .clockFailed)
				}
			}
			defer { group.cancelAll() }
			while let event = await group.next() {
				if case .sent = event { continue }
				return event
			}
			return ProbeEvent.response(nil)
		}
		guard !Task.isCancelled, revision == generation else { return nil }
		switch result {
		case .response(let address): return address
		case .failure(let error): throw error
		case .sent: return nil
		}
	}
}

extension STUN {
	// Scope the borrow to one packet. Passing a span projected through a consumed
	// batch directly to an actor method is rejected by Swift 6.4.1's lifetime checker.
	fileprivate static func decodeResponse(_ packet: borrowing Packet) -> STUNResponse? {
		do {
			return try STUN.decode(packet.bytes)
		} catch {
			// Invalid or unrelated datagrams cannot complete a STUN transaction.
			return nil
		}
	}
}

// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import ControlNative
import Dataplane
package import DataplaneNative
package import Netstack
import Transport
import TransportNative
package import TunnelIO

/// Typed failures of the public node and its socket operations. Diagnostic
/// strings retain dependency details. New cases may be added; keep a
/// `default` branch when switching.
public enum NodeError: Error, Sendable, Equatable {
	case invalidConfiguration
	case identityRead
	/// The key file is not a regular file owned by this user with owner-only
	/// permissions (mode `0600`). It is left untouched.
	case identityInsecure
	case identityWrite
	/// The stored Tailnet Lock, `<key file>.tailnet-lock`, is damaged, cannot be
	/// read, or is not a regular file owned by this user with owner-only
	/// permissions (mode `0600`). The node stops, because running without the lock
	/// would accept unsigned peers. The key file is not affected: keep it. Fix the
	/// lock file's owner or mode, or delete only that file to accept the lock that
	/// control sends next.
	case tailnetLockUnreadable
	/// A change to the Tailnet Lock could not be saved beside the key file. The
	/// node keeps running, enforces the current lock and saves again at the next
	/// network map; ``NodeState/lastNetworkIssue`` reports this. A restart before
	/// then uses the last saved lock, or accepts the one control sends if none was
	/// saved.
	case tailnetLockNotSaved
	case authKeyRejected
	/// The control server reported a freshly regenerated node key as expired
	/// before it ever registered. The node replaces an expired key automatically,
	/// each time it expires; this terminal failure means the replacement was
	/// rejected immediately.
	case nodeKeyExpired
	case alreadyStarted
	case stopped
	/// A socket's node restarted its network services (a node-key regeneration
	/// or ``TailscaleNode/logout()``) while the node kept running. Open the
	/// socket again; ``NodeState/restartCount`` counts these restarts.
	case restarted
	case cancelled
	case timedOut
	case controlUnavailable
	case invalidControlResponse
	/// Control refused the request and gave this reason, meant to be shown to
	/// the user as is (Go's user-visible error). ``TailscaleNode/logout()``
	/// throws it.
	case controlRejected(String)
	case internalFailure
	case invalidAddress
	case nameNotFound
	/// A resolver failed, refused or returned a malformed reply while an exit
	/// node was selected. A name that does not exist is ``nameNotFound``.
	case nameResolutionFailed
	/// The selected exit node cannot carry this internet connection or public
	/// name lookup; ``TailscaleNode/exitNodeStatus`` reports the same reason.
	/// Nothing is sent over the local network instead.
	case exitNodeUnavailable(ExitNodeUnavailableReason)
	/// A Tailscale Service name is `svc:` followed by a DNS label, such as
	/// `svc:web`.
	case invalidServiceName
	/// Only a node with an ACL tag can host a Tailscale Service.
	case untaggedServiceHost
	/// This node already has a listener for the Service at that port.
	case servicePortInUse
	case invalidSocket
	case invalidSocketState
	case packetTooLarge
	case zeroBuffer
	case wrongIPVersion
	case unaddressable
	case connectionReset
	case bufferFull
	case concurrentReceive
	case udpUnavailable
	case udpSystem(Int32)
	case udpIO(String)
	case relayUnavailable
	case relayConnection(String)
	case relayRetriesExhausted
	indirect case relayRegion(Int, failure: NodeError)
	case serviceEnded(NodeComponent)
	case serviceFailed(NodeComponent, String)
	indirect case cleanup(primary: NodeError?, failures: [NodeError])

	package static func udp(_ error: UDPRecoveryError) -> Self {
		switch error {
		case .system(let code): .udpSystem(code)
		case .unavailable: .udpUnavailable
		case .closed: .serviceEnded(.direct)
		case .cancelled: .cancelled
		case .alreadyStarted: .alreadyStarted
		case .io(let message): .udpIO(message)
		// The socket owner disables GSO and rebinds; packet forwarding must not
		// turn that recovery interval into a terminal node service failure.
		case .segmentationRejected: .udpUnavailable
		case .cleanup(let primary, let failure): .cleanup(primary: .udp(primary), failures: [.udp(failure)])
		}
	}

	package static func relay(_ error: MultiDERPError) -> Self {
		switch error {
		case .unknownTransport: .relayUnavailable
		case .connection(let message): .relayConnection(message)
		case .alreadyStarted: .alreadyStarted
		case .cancelled: .cancelled
		case .stopped: .serviceEnded(.relay)
		case .timedOut: .timedOut
		case .retriesExhausted: .relayRetriesExhausted
		case .clockFailed: .serviceFailed(.relay, String(describing: error))
		}
	}

	/// Recovery policy is applied by the node owner, never by a forwarding helper.
	var isRecoverablePacketFailure: Bool {
		switch self {
		case .udpUnavailable, .relayUnavailable, .relayConnection, .relayRetriesExhausted: true
		case .udpSystem(let code): UDPRecoveryError.system(code).rebinds
		default: false
		}
	}

	package static func service(
		_ error: any Error,
		in service: NodeComponent
	) -> Self {
		switch error {
		case let error as NodeError: error
		case is CancellationError: .cancelled
		case let error as NetstackError: .socket(error)
		case let error as UDPRecoveryError: .udp(error)
		case let error as MultiDERPError: .relay(error)
		case let error as NetworkCheckRuntimeError:
			switch error {
			case .cancelled: .cancelled
			case .alreadyStarted: .alreadyStarted
			}
		case let error as NetworkMonitorError:
			error == .cancelled ? .cancelled : .serviceFailed(service, String(describing: error))
		case let error as STUNError:
			error == .cancelled ? .cancelled : .serviceFailed(service, String(describing: error))
		case let error as PortMapperError:
			switch error {
			case .cancelled: .cancelled
			case .alreadyStarted: .alreadyStarted
			case .clockFailed: .serviceFailed(service, String(describing: error))
			}
		case let error as PeerRuntimeError:
			switch error {
			case .cancelled: .cancelled
			case .stopped: .serviceEnded(service)
			case .alreadyStarted: .alreadyStarted
			case .clock: .serviceFailed(service, String(describing: error))
			}
		default: .serviceFailed(service, String(describing: error))
		}
	}

	static func control(_ error: ControlLifecycleError) -> Self {
		switch error {
		case .alreadyStarted: .alreadyStarted
		case .cancelled: .cancelled
		case .registration(let error): registration(error)
		}
	}

	private static func registration(_ error: RegistrationError) -> Self {
		switch error {
		case .invalidURL: .invalidConfiguration
		case .transport, .httpStatus, .rateLimited: .controlUnavailable
		case .invalidResponse, .responseTooLarge, .invalidChallenge, .noise: .invalidControlResponse
		case .machineNotAuthorized(authURL: nil): .authKeyRejected
		case .nodeKeyExpired: .nodeKeyExpired
		case .machineNotAuthorized: .internalFailure
		case .authorizationAlreadyStarted: .alreadyStarted
		case .timedOut: .timedOut
		case .rejected(let reason): .controlRejected(reason)
		case .cancelled: .cancelled
		}
	}

	package static func socket(_ error: NetstackError) -> Self {
		switch error {
		case .bufferFull: .bufferFull
		case .cancelled: .cancelled
		case .closed: .stopped
		case .alreadyStarted: .alreadyStarted
		case .concurrentReceive: .concurrentReceive
		case .invalidSocket: .invalidSocket
		case .packetTooLarge: .packetTooLarge
		case .zeroBuffer: .zeroBuffer
		case .clockFailure: .internalFailure
		case .wrongIPVersion: .wrongIPVersion
		case .unaddressable: .unaddressable
		case .invalidSocketState: .invalidSocketState
		case .connectionReset: .connectionReset
		case .timedOut: .timedOut
		}
	}
}

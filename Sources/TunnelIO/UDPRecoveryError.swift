// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore

import PlatformLibc

package enum UDPRecoveryError: Error, Sendable, Equatable {
	case system(Int32)
	case unavailable
	case closed
	case cancelled
	case alreadyStarted
	case io(String)
	/// The kernel rejected a segmentation-offload send; GSO is now disabled and
	/// the socket rebinds, as wireguard-go falls back after a GSO failure.
	case segmentationRejected
	indirect case cleanup(primary: UDPRecoveryError, failure: UDPRecoveryError)

	init(_ error: any Error) {
		if let error = error as? Self {
			self = error
		} else if let error = error as? IOError {
			self = .system(error.errnoCode)
		} else if error is CancellationError {
			self = .cancelled
		} else if let error = error as? ChannelError, error == .ioOnClosedChannel || error == .alreadyClosed {
			self = .closed
		} else {
			self = .io(String(describing: error))
		}
	}

	// ts_runtime::direct (crates/ts_runtime/src/direct.rs) at v0.7.1: recv_from retains the first
	// four errors. Go magicsock (tailscale.com v1.104.6, 56199fe8f) also retries a read failing
	// with EADDRNOTAVAIL while an interface briefly has no address during a link change (U3).
	package var isTransient: Bool {
		switch self {
		case .system(ENETDOWN), .system(ENETUNREACH), .system(EHOSTUNREACH), .system(ETIMEDOUT),
			.system(EADDRNOTAVAIL), .segmentationRejected:
			true
		default: false
		}
	}

	/// Whether the socket owner rebinds after this failure: the transient errors,
	/// and EPERM (U4). NIO closes a datagram channel whose write fails with EPERM,
	/// which firewalls and EDR software return; Go magicsock (shouldRebind,
	/// magicsock_notplan9.go) rebinds on it. Kept apart from `isTransient`: adding
	/// the case to that switch slowed the recovering-socket guard 8% (layout only).
	package var rebinds: Bool {
		isTransient || self == .system(EPERM)
	}

	/// Whether a failure of the inbound stream rebinds (U5). Go v1.106.0
	/// magicsock retries every UDP read error except a closed socket
	/// (`254cb9a42`) and rebinds on `EBADF`/`ENOTSOCK` (`54c415360`). NIO ends
	/// the stream on any read error, so here every one rebinds the same address
	/// with the shared backoff; cancellation and closure stay terminal.
	var rebindsAfterReceiveFailure: Bool {
		switch self {
		case .closed, .cancelled: false
		default: true
		}
	}

	var canRetryBind: Bool {
		// A specifically bound local address can disappear during a network change.
		rebinds
	}

	/// These errors can reject a GSO send; ordinary writes with the same errno
	/// remain terminal. The observer also requires an outstanding segmented write.
	var rejectsSegmentationOffload: Bool {
		self == .system(EINVAL) || self == .system(EIO)
	}
}

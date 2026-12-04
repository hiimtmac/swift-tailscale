// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Noise

// Keep each directional cipher and counter under one owner across suspension.
struct BrowserControlCodecs: ~Copyable {
	var transmit: ControlRecordCodec<ControlTx>
	var receive: ControlRecordCodec<ControlRx>

	init(session: consuming Session) {
		self = session.withDirectionalKeys { transmit, receive, _ in
			Self(transmit: .init(cipher: transmit), receive: .init(cipher: receive))
		}
	}

	private init(
		transmit: consuming ControlRecordCodec<ControlTx>,
		receive: consuming ControlRecordCodec<ControlRx>
	) {
		self.transmit = transmit
		self.receive = receive
	}
}

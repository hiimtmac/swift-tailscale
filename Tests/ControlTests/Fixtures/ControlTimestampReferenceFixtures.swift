// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Source: Go v1.104.1 and tailscale-rs 0d41a6ff725c actual Node model decoding.
// Frozen probe outputs.
enum ControlTimestampReferenceFixtures {
	static let records = #"""
		true|true|{"Created":"2026-10-19T00:00:00Z"}
		false|false|{"Created":"2026-10-19T00:00:00Zx"}
		false|true|{"Created":"2026-10-19T00:00:00Z "}
		false|false|{"Created":"2026-10-19T00:00:00Z\u0000"}
		false|true|{"Created":"2026-10-19T00:00:00z"}
		true|true|{"Created":"2026-10-19T00:00:00.1Z"}
		true|true|{"Created":"2026-10-19T00:00:00.123456789Z"}
		false|false|{"Created":"2026-10-19T00:00:00.Z"}
		false|false|{"Created":"2026-10-19T00:00:00.xZ"}
		false|false|{"Created":"2026-10-19T00:00:00.1Zx"}
		true|true|{"Created":"2026-10-19T00:00:00+05:30"}
		false|false|{"Created":"2026-10-19T00:00:00+05:30x"}
		true|true|{"Created":"2026-10-19T00:00:00-05:30"}
		false|false|{"Created":"2026-10-19T00:00:00-05:30x"}
		false|true|{"Created":"2026-10-19T00:00:00+05:30 "}
		true|true|{"Created":"2026-10-19T00:00:00.123456789+05:30"}
		false|false|{"Created":"2026-10-19T00:00:00.123456789+05:30x"}
		"""#
}

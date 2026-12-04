// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART

// Compiled inside the validation-only PacketFilter module. Requiring concrete
// field types catches a fallback selected for ordinary Wasm as well as native.
private enum RuleTableSelectionProbe {
	static func check(_ filter: borrowing BartFilter) {
		requireStorage(filter.srcs)
		requireStorage(filter.dsts.dsts)
	}

	#if hasFeature(Embedded)
		private static func requireStorage(_ table: borrowing IndexedRuleTable) {}
	#else
		private static func requireStorage(_ table: borrowing Table<RuleBitset>) {}
	#endif
}

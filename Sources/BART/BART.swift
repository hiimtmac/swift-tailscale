// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Bits

/// Payload bytes for the three BART tables plus Bits' shared rank-mask table.
/// This excludes runtime initialization guards and is not a heap/RSS measure.
package let bartLookupTableBytes =
	lpmLookupTableBytes + allotLookupTableBytes
	+ MemoryLayout<InlineArray<256, Bitset256>>.size

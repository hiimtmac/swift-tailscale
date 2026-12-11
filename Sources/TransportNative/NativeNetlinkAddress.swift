// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

#if os(Linux) || os(Android)
	/// Linux UAPI sockaddr_nl: u16 family, u16 padding, u32 pid, u32 groups.
	/// Glibc/Musl do not import linux/netlink.h. Encode its fixed layout in
	/// contiguous native-endian words; never rely on a Swift struct's layout.
	struct NativeNetlinkAddress {
		// The fourth word provides the full 16-byte sockaddr extent for scoped
		// rebinding at libc calls. Only the first 12 bytes are sent to the kernel.
		let words: InlineArray<4, UInt32>

		init(groups: UInt32) {
			#if _endian(little)
				words = [16, 0, groups, 0]  // AF_NETLINK = 16; pid zero selects kernel/auto-bind.
			#else
				words = [16 << 16, 0, groups, 0]
			#endif
		}
	}
#endif

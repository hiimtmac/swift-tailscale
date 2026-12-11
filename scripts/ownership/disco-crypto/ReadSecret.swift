// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: is inaccessible due to 'internal' protection level
import Disco
import Keys

func read(_ key: borrowing SharedKey) -> Int {
	key.secret.withBytes { $0.count }
}

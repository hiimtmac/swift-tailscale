// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control

/// A tailnet user, as control describes them. Devices owned by tags report
/// control's shared tagged-devices profile instead of a person.
public struct UserInfo: Sendable, Equatable {
	public let id: Int64
	/// The login name, usually an email address such as `alice@example.com`.
	public let loginName: String
	public let displayName: String
	public let profilePictureURL: String?

	init(_ profile: UserProfile) {
		id = profile.id
		loginName = profile.loginName
		displayName = profile.displayName
		profilePictureURL = profile.profilePicUrl.isEmpty ? nil : profile.profilePicUrl
	}
}

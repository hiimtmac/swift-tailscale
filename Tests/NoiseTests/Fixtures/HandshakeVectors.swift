// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Exact inputs/outputs from tailscale-rs v0.6.1 ts_noise/src/{ik,ikpsk2}.rs.
// Commit d34658bbb2eb4593ae6df959aa93e9ee1e0457c6.
enum HandshakeVectors {
	static let ikInit =
		"358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254ad5b8febedeb97415be53612205e6bfab385e34cb127dd8854c4f9afb10f9b0e49075a6f14f9d5bc61412f096ae4950589aef8286944be93ca02ab76a5483b51"
	static let ikResp =
		"675dd574ed7789310b3d2e7681f3790b466c773b1521fecf36577958371ea52f5ef5508032efff8066fc858410f411e8"
	static let ikpsk2Init =
		"358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd1662544df99f4e2d9c658302e247ec71c206e70c31df074049bd3d8ab636b27d8a20c512e4beeec758c4b2bee13e5d6c4a6abfe18cb917c010702e44515036af229780d44f50cf68cf7cdaabd81372"
	static let ikpsk2Resp =
		"675dd574ed7789310b3d2e7681f3790b466c773b1521fecf36577958371ea52f1d31e903c203fe7ca9187d9ef4059b09"
}

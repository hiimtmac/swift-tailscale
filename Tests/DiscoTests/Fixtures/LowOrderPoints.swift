// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Source: golang.org/x/crypto v0.38.0, curve25519/vectors_test.go.
// Original points: libsodium (ISC), commit 65621a1059a37d,
// src/libsodium/crypto_scalarmult/curve25519/ref10/x25519_ref10.c.
// Same corpus as Tests/KeysTests/Fixtures/GoLowOrderPoints.swift.
let discoLowOrderPoints = """
	0000000000000000000000000000000000000000000000000000000000000000
	0100000000000000000000000000000000000000000000000000000000000000
	e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800
	5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157
	ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f
	edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f
	eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f
	"""

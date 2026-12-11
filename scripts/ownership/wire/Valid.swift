// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Wire

@_lifetime(copy input)
func view(_ input: Span<UInt8>) throws(IPv4HeaderError) -> IPv4HeaderView {
	try IPv4HeaderView(input)
}

@_lifetime(copy input)
func options(_ input: Span<UInt8>) throws(IPv4HeaderError) -> Span<UInt8> {
	try view(input).options
}

func ownedAddress(_ input: Span<UInt8>) throws(IPv4HeaderError) -> InlineArray<4, UInt8> {
	try view(input).source
}

@_lifetime(copy input)
func ipv6View(_ input: Span<UInt8>) throws(IPv6HeaderError) -> IPv6HeaderView {
	try IPv6HeaderView(input)
}

@_lifetime(copy input)
func ipv6Bytes(_ input: Span<UInt8>) throws(IPv6HeaderError) -> Span<UInt8> {
	try ipv6View(input).bytes
}

func ipv6OwnedAddress(_ input: Span<UInt8>) throws(IPv6HeaderError) -> InlineArray<16, UInt8> {
	try ipv6View(input).source
}

@_lifetime(copy input)
func udpView(_ input: Span<UInt8>) throws(UDPHeaderError) -> UDPHeaderView {
	try UDPHeaderView(input)
}

@_lifetime(copy input)
func udpBytes(_ input: Span<UInt8>) throws(UDPHeaderError) -> Span<UInt8> {
	try udpView(input).bytes
}

@_lifetime(copy input)
func tcpView(_ input: Span<UInt8>) throws(TCPHeaderError) -> TCPHeaderView {
	try TCPHeaderView(input)
}

@_lifetime(copy input)
func tcpOptions(_ input: Span<UInt8>) throws(TCPHeaderError) -> Span<UInt8> {
	try tcpView(input).options
}

@_lifetime(copy input)
func tcpIterator(_ input: Span<UInt8>) throws(TCPHeaderError) -> TCPOptionsIterator {
	try tcpView(input).optionsIterator()
}

func ownedTCPOption() throws(TCPOptionReadError) -> TCPOption? {
	let bytes: InlineArray<10, UInt8> = [5, 10, 0, 0, 0, 1, 0, 0, 0, 2]
	var iterator = TCPOptionsIterator(bytes.span)
	return try iterator.next()
}

@_lifetime(copy input)
func icmpv4View(_ input: Span<UInt8>) throws(ICMPv4Error) -> ICMPv4View {
	try ICMPv4View(input)
}

@_lifetime(copy input)
func icmpv4Payload(_ input: Span<UInt8>) throws(ICMPv4Error) -> Span<UInt8> {
	try icmpv4View(input).payload
}

func icmpv4Owned(_ input: Span<UInt8>) throws(ICMPv4Error) -> ICMPv4Type {
	try icmpv4View(input).icmpType
}

@_lifetime(copy input)
func icmpv6View(_ input: Span<UInt8>) throws(ICMPv6Error) -> ICMPv6View {
	try ICMPv6View(input)
}

@_lifetime(copy input)
func icmpv6Payload(_ input: Span<UInt8>) throws(ICMPv6Error) -> Span<UInt8> {
	try icmpv6View(input).payload
}

func icmpv6Owned(_ input: Span<UInt8>) throws(ICMPv6Error) -> ICMPv6Type {
	try icmpv6View(input).icmpType
}

// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Published Cacophony vectors distributed by snow.
// Source: https://raw.githubusercontent.com/mcginty/snow/8ac60f51cfe3e010c84f0a454cc575ad9204fa12/tests/vectors/cacophony.txt
// Exact published inputs and outputs; deterministic test secrets only.
struct CacophonyVector: Sendable {
	let psk: String?
	let prologue: String
	let initiator: String
	let initiatorEphemeral: String
	let responder: String
	let responderEphemeral: String
	let hash: String
	let payloads: [String]
	let ciphertexts: [String]
}
enum CacophonyVectors {
	static let cases: [CacophonyVector] = [
		CacophonyVector(
			psk: nil,
			prologue: "4a6f686e2047616c74",
			initiator: "e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1",
			initiatorEphemeral: "893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a",
			responder: "4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893",
			responderEphemeral: "bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b",
			hash: "48f3cb8bc9319da4ba1e9933991b1c4ed4034f1f126a76d3a1fbcfd7f94248d4",
			payloads: [
				"4c756477696720766f6e204d69736573", "4d757272617920526f746862617264",
				"462e20412e20486179656b", "4361726c204d656e676572", "4a65616e2d426170746973746520536179",
				"457567656e2042f6686d20766f6e2042617765726b",
			],
			ciphertexts: [
				"ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c79440b03ddc7aac5123d06a1b23b71670e32e76c28239a7ca4ac8f784de7e44c1adbfc6e83fef7352a58d9d56157400c0a737b1d171ce368229c7b752ac25b8faf4eca690f6d896f543be02c996ab2b86b76",
				"95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843d9b5a8927f0ac9655ef76833bc7e5561f42e691ac8404efd6fbd6308b6a27c",
				"2c256ed08fcd08c2980f954ee4beaccb61c9581340f5dd2fd1cf3b",
				"d6033f70eee20945c7c9dba304e397ee3b284ff5e00fd9efb095d3",
				"a9c068ca5d8babf72560652d8e851adbfac35c8a66e810d560863173e96adf4cfe",
				"2a09d8f459e5927e40fdd2eddc99bdafb04e13a26f145cb5cfe9e6ba34c94331ebc17d5156",
			]
		),
		CacophonyVector(
			psk: "54686973206973206d7920417573747269616e20706572737065637469766521",
			prologue: "4a6f686e2047616c74",
			initiator: "e61ef9919cde45dd5f82166404bd08e38bceb5dfdfded0a34c8df7ed542214d1",
			initiatorEphemeral: "893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a",
			responder: "4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893",
			responderEphemeral: "bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b",
			hash: "f5191b875290abcd41347ac3622d9679688a7e980229cb937ef748336cfde0e5",
			payloads: [
				"4c756477696720766f6e204d69736573", "4d757272617920526f746862617264",
				"462e20412e20486179656b", "4361726c204d656e676572", "4a65616e2d426170746973746520536179",
				"457567656e2042f6686d20766f6e2042617765726b",
			],
			ciphertexts: [
				"ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c7944001e21de9f98ddd8e2ad57527207feb56253c9c94a9e496782ecfcb2a75fbcaf1b52948cc48daefe660c62119ab5000980c84831215f2441eba616548e832985464cf17e51ee93109008399a21f7e13f",
				"95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843cb765f2caef0751b8f007572dab0322217755c0632f365717edbf34d33e87a",
				"8153ca9833bc3c1b91a7e66e5f4d4f5b59bf9e64c2f20d15f0bba7",
				"07af0c9c86e1b4e80f36b04ff7688d51141af3debd0332f0a705ef",
				"6ab1467c0448cc78394494abaaf23afce0e234315d6e2624dcbfa8a21c1c4d073d",
				"dfc346c0d2296ae6cf1acf6f12b8456a1dba228cf8d8b774aacf1c47fc53aa80ebc7a4c292",
			]
		),
	]
}

// MIT License
//
// Copyright (c) 2021 Jake McGinty
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

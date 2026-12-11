// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Generated from tailscale-rs v0.6.1 (d34658bbb2eb4593ae6df959aa93e9ee1e0457c6),
// ts_hexdump::AsHexExt::hexdump_string with Case::{Lower,Upper}.
// Input for each case: (0..<byteCount).map(UInt8.init).

struct HexdumpCase: Sendable {
	let byteCount: Int
	let lower: String
	let upper: String
}

let hexdumpCases: [HexdumpCase] = [
	HexdumpCase(
		byteCount: 0,
		lower: "",
		upper: ""
	),
	HexdumpCase(
		byteCount: 1,
		lower: "00                                                  .\n",
		upper: "00                                                  .\n"
	),
	HexdumpCase(
		byteCount: 7,
		lower: "00 01 02 03 04 05 06                                .......\n",
		upper: "00 01 02 03 04 05 06                                .......\n"
	),
	HexdumpCase(
		byteCount: 8,
		lower: "00 01 02 03 04 05 06 07                             ........\n",
		upper: "00 01 02 03 04 05 06 07                             ........\n"
	),
	HexdumpCase(
		byteCount: 9,
		lower: "00 01 02 03 04 05 06 07   08                        .........\n",
		upper: "00 01 02 03 04 05 06 07   08                        .........\n"
	),
	HexdumpCase(
		byteCount: 15,
		lower: "00 01 02 03 04 05 06 07   08 09 0a 0b 0c 0d 0e      ...............\n",
		upper: "00 01 02 03 04 05 06 07   08 09 0A 0B 0C 0D 0E      ...............\n"
	),
	HexdumpCase(
		byteCount: 16,
		lower: "00 01 02 03 04 05 06 07   08 09 0a 0b 0c 0d 0e 0f   ................\n",
		upper: "00 01 02 03 04 05 06 07   08 09 0A 0B 0C 0D 0E 0F   ................\n"
	),
	HexdumpCase(
		byteCount: 17,
		lower:
			"00 01 02 03 04 05 06 07   08 09 0a 0b 0c 0d 0e 0f   ................\n10                                                  .\n",
		upper:
			"00 01 02 03 04 05 06 07   08 09 0A 0B 0C 0D 0E 0F   ................\n10                                                  .\n"
	),
	HexdumpCase(
		byteCount: 31,
		lower:
			"00 01 02 03 04 05 06 07   08 09 0a 0b 0c 0d 0e 0f   ................\n10 11 12 13 14 15 16 17   18 19 1a 1b 1c 1d 1e      ...............\n",
		upper:
			"00 01 02 03 04 05 06 07   08 09 0A 0B 0C 0D 0E 0F   ................\n10 11 12 13 14 15 16 17   18 19 1A 1B 1C 1D 1E      ...............\n"
	),
	HexdumpCase(
		byteCount: 32,
		lower:
			"00 01 02 03 04 05 06 07   08 09 0a 0b 0c 0d 0e 0f   ................\n10 11 12 13 14 15 16 17   18 19 1a 1b 1c 1d 1e 1f   ................\n",
		upper:
			"00 01 02 03 04 05 06 07   08 09 0A 0B 0C 0D 0E 0F   ................\n10 11 12 13 14 15 16 17   18 19 1A 1B 1C 1D 1E 1F   ................\n"
	),
	HexdumpCase(
		byteCount: 33,
		lower:
			"00 01 02 03 04 05 06 07   08 09 0a 0b 0c 0d 0e 0f   ................\n10 11 12 13 14 15 16 17   18 19 1a 1b 1c 1d 1e 1f   ................\n20                                                  .\n",
		upper:
			"00 01 02 03 04 05 06 07   08 09 0A 0B 0C 0D 0E 0F   ................\n10 11 12 13 14 15 16 17   18 19 1A 1B 1C 1D 1E 1F   ................\n20                                                  .\n"
	),
	HexdumpCase(
		byteCount: 256,
		lower:
			"00 01 02 03 04 05 06 07   08 09 0a 0b 0c 0d 0e 0f   ................\n10 11 12 13 14 15 16 17   18 19 1a 1b 1c 1d 1e 1f   ................\n20 21 22 23 24 25 26 27   28 29 2a 2b 2c 2d 2e 2f   .!\"#$%&'()*+,-./\n30 31 32 33 34 35 36 37   38 39 3a 3b 3c 3d 3e 3f   0123456789:;<=>?\n40 41 42 43 44 45 46 47   48 49 4a 4b 4c 4d 4e 4f   @ABCDEFGHIJKLMNO\n50 51 52 53 54 55 56 57   58 59 5a 5b 5c 5d 5e 5f   PQRSTUVWXYZ[\\]^_\n60 61 62 63 64 65 66 67   68 69 6a 6b 6c 6d 6e 6f   `abcdefghijklmno\n70 71 72 73 74 75 76 77   78 79 7a 7b 7c 7d 7e 7f   pqrstuvwxyz{|}~.\n80 81 82 83 84 85 86 87   88 89 8a 8b 8c 8d 8e 8f   ................\n90 91 92 93 94 95 96 97   98 99 9a 9b 9c 9d 9e 9f   ................\na0 a1 a2 a3 a4 a5 a6 a7   a8 a9 aa ab ac ad ae af   ................\nb0 b1 b2 b3 b4 b5 b6 b7   b8 b9 ba bb bc bd be bf   ................\nc0 c1 c2 c3 c4 c5 c6 c7   c8 c9 ca cb cc cd ce cf   ................\nd0 d1 d2 d3 d4 d5 d6 d7   d8 d9 da db dc dd de df   ................\ne0 e1 e2 e3 e4 e5 e6 e7   e8 e9 ea eb ec ed ee ef   ................\nf0 f1 f2 f3 f4 f5 f6 f7   f8 f9 fa fb fc fd fe ff   ................\n",
		upper:
			"00 01 02 03 04 05 06 07   08 09 0A 0B 0C 0D 0E 0F   ................\n10 11 12 13 14 15 16 17   18 19 1A 1B 1C 1D 1E 1F   ................\n20 21 22 23 24 25 26 27   28 29 2A 2B 2C 2D 2E 2F   .!\"#$%&'()*+,-./\n30 31 32 33 34 35 36 37   38 39 3A 3B 3C 3D 3E 3F   0123456789:;<=>?\n40 41 42 43 44 45 46 47   48 49 4A 4B 4C 4D 4E 4F   @ABCDEFGHIJKLMNO\n50 51 52 53 54 55 56 57   58 59 5A 5B 5C 5D 5E 5F   PQRSTUVWXYZ[\\]^_\n60 61 62 63 64 65 66 67   68 69 6A 6B 6C 6D 6E 6F   `abcdefghijklmno\n70 71 72 73 74 75 76 77   78 79 7A 7B 7C 7D 7E 7F   pqrstuvwxyz{|}~.\n80 81 82 83 84 85 86 87   88 89 8A 8B 8C 8D 8E 8F   ................\n90 91 92 93 94 95 96 97   98 99 9A 9B 9C 9D 9E 9F   ................\nA0 A1 A2 A3 A4 A5 A6 A7   A8 A9 AA AB AC AD AE AF   ................\nB0 B1 B2 B3 B4 B5 B6 B7   B8 B9 BA BB BC BD BE BF   ................\nC0 C1 C2 C3 C4 C5 C6 C7   C8 C9 CA CB CC CD CE CF   ................\nD0 D1 D2 D3 D4 D5 D6 D7   D8 D9 DA DB DC DD DE DF   ................\nE0 E1 E2 E3 E4 E5 E6 E7   E8 E9 EA EB EC ED EE EF   ................\nF0 F1 F2 F3 F4 F5 F6 F7   F8 F9 FA FB FC FD FE FF   ................\n"
	),
]

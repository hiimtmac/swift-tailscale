# Considered alternatives

This page lists ideas that have already been tried or carefully evaluated, and why the current design stayed. Read it before proposing a dependency, a data-structure swap or a performance change. If your idea is here, a pull request is welcome only with new evidence that addresses the stated reason, on the workload named in the entry. [Performance](PERFORMANCE.md) explains how to measure a change.

Unless an entry says otherwise, the measurements come from one Linux arm64 development VM with Swift 6.4.1, release builds, and the component benchmarks' 5% timing and zero-extra-allocation guards. Throughput figures come from the four-way transfer fixture. Each number describes that fixture, not a general ranking. Where a target's own article already records a decision, the entry links to it.

## Dependencies

**[swift-binary-parsing](https://github.com/apple/swift-binary-parsing) for wire parsing.** Evaluated twice and not adopted.

- **0.0.3 on fixed headers:** the DERP frame header and the UDP header matched the current parsers, and the control map-length prefix was 3.4% slower.
- **0.0.4 on Swift 6.4.3:** five rewrites were checked against the current parsers on hundreds of thousands of mutated inputs, with no mismatches.
  - Slower: STUN responses (1.4–2.3×), TCP options (5–50%), WireGuard handshake initiations (1.4×).
  - Faster, but only on cold paths: DNS responses and netlink dumps, each by 7%.
- **Why the per-field cost:** every field read repeats a bounds check and an error path. The current code checks a length once and then reads fixed offsets from a `Span`.
- **Other costs:**
  - The product always builds a swift-syntax macro target. Without a matching prebuilt, that added 55 s to a clean debug build and 294 s to a release build.
  - `ParsingError` has no public status-only initializer, so the project's typed errors need wrapping and casting.
  - `seek(toAbsoluteOffset:)` also resets the span's end to the whole buffer, which caused a bug in one rewrite.
  - A consuming cursor doesn't fit the random-access header views in `Wire`, or the incremental `ByteBuffer` decoders.
- **Revisit when:** per-field overhead, the swift-syntax requirement and the error model have all changed.

**FoundationXML, [XMLCoder](https://github.com/CoreOffice/XMLCoder), [AEXML](https://github.com/tadija/AEXML) or [SWXMLHash](https://github.com/drmohundro/SWXMLHash) for UPnP.** Not adopted. All three packages wrap Foundation's `XMLParser`, which on Linux is FoundationXML: full Foundation with its ICU data (about 54 MB) and libxml2, a C parser, for the few small documents a router sends. swift-binary-parsing is for fixed binary layouts, not text. A bounded reader of a few hundred lines covers what UPnP needs and rejects document types and entities outright; see [port mapping](../Sources/TransportNative/TransportNative.docc/PortMapping.md#reading-gateway-xml). **Revisit when:** another feature needs general XML.

**A Swift CBOR library for Tailcat.** No available library reproduces the defaults of Go's `fxamacker/cbor` that Tailcat interoperates with: first duplicate key wins, case-insensitive keys, tag handling, and simple values as integers. That rules layer and its Go-generated fixtures would remain either way, so a library would replace only about 250 lines of parser and encoder for one small fixed map.

**Swift-Sodium, HACL, TweetNaCl or Monocypher for NaCl boxes, or keeping libsodium.** See [NaCl boxes](../Sources/CryptoPrimitives/CryptoPrimitives.docc/NaClBoxes.md). The Swift backend is slower than libsodium but allocates far less and removes a C dependency.

**Foundation's `JSONDecoder` for control JSON.** See [swift-serialization dependency](../Sources/JSONSupport/JSONSupport.docc/SerializationDependency.md).

**swift-nio-transport-services (Network.framework) for DERP connections on Apple platforms.** Measured on a macOS VM over five alternating rounds of 256 MiB, compared with NIOPosix:

- relay throughput fell from 143.3 to 125.9 MiB/s;
- CPU per GiB rose from 6.6 to 13.0 s;
- system calls per MiB rose from 1,097 to 2,831.

Network.framework TLS with the project's custom trust anchors would need a verify-block callback, which the [coding policy](CODING.md) doesn't allow. **Revisit when:** device measurements show a connection-recovery or energy benefit.

**swift-certificates' IP-address helper instead of NIOSSL's identity check.** It re-serializes and re-parses an already parsed certificate: about 19 µs against 1.4 µs, with 31 allocations against 12.

**[swift-platform-executors](https://github.com/swiftlang/swift-platform-executors).** Not a dependency. It doesn't integrate with NIO event loops, and replacing the process's default executor is the application's decision, not a library's.

## Concurrency

**`Synchronization.Mutex` instead of actors on packet paths.** Prototyped for the packet queue, socket recovery and DERP activity.

- **Packet queue:** a 64-packet queue went from 9.943 to 11.119 µs, and the TSan findings it affected remained. Batched producers became 6.45–9.71× slower, because the mutex version lost batching.
- **Socket recovery:** no gain.
- **DERP activity:** a large microbenchmark win (12.673 to 0.670 ms) didn't carry into relay send throughput.
- **Revisit when:** you have a specific contended section and a design that keeps generation, cancellation and shutdown semantics.

**A custom executor or a dedicated NIO event loop for the userspace TCP/IP stack.** Three executor designs were measured and all lost. Running the stack on its own NIO loop cut send from 370 to 325 MiB/s (−12%) and receive from 343 to 291 MiB/s (−15%), and used more CPU. Preferring one NIO loop for node services cost 5–12%.

**Fewer NIO event loops.** One or two loops instead of NIO's default changed throughput by at most 3.5% and memory by at most 0.53 MiB. The library uses the host application's NIO configuration and doesn't override it.

**`UnsafeContinuation` or a mutex handoff in the channel bridge.** See [Channel bridge](../Sources/TailscaleNIO/TailscaleNIO.docc/ChannelBridge.md): one needs `unsafe` code and the other hides races from TSan.

**An atomic cancellation marker per scheduled event.** See [Clocks and scheduling](../Sources/RuntimeSupport/RuntimeSupport.docc/ClocksAndScheduling.md).

## Packet path

**Cross-module optimization flags in the library.** Plain cross-module optimization gained 1–3% and needs `unsafeFlags`, which a library package can't ship to consumers. `-enable-cmo-everything` across all modules crashed the compiler or failed to link.

**Broad `@inlinable` or specialization annotations.** Repeated trials showed that successful specialization isn't enough on its own, for example:

- a broad BART annotation slowed empty traversal from 442 to 2,263 ns;
- inlining the public-key constructor made Disco Ping reads 49% slower;
- a generic bridge actor specialized but slowed native direct HTTP by 19.66%.

Annotations shared between Apple and Linux need Linux consumer guards. Propose one only for a measured bottleneck, with consumer benchmarks.

**64 segments per GSO write.** In 4 of 40 eight-stream sends, one dropped buffer removed a whole window, which then stalled for a retransmission timeout. At 16 segments, 0 of 20 stalled, with equal throughput.

**Encoding DERP frames when they're queued.** `sync.derpSend1x1024` took 55% longer, allocations rose from 1,650 to 3,775, and relay send didn't improve. It also leaks wire framing into the multi-relay interface.

**Smaller micro-optimizations that didn't move a profile:**

- sealing and opening WireGuard data in place;
- memoized socket-address conversions;
- a faster checksum (133 to 115 ns, but under 0.5% of send CPU);
- fused checksum-and-copy loops (the copy loops are already vectorized).

## TCP

**Receive and transmit buffer sizes.**

- **Current design:** a 512 KiB receive window toward peers on a direct path, 64 KiB toward relayed peers, and a transmit ring that grows on demand to 1 MiB.
- **A single static larger receive ring:** rejected. A static 256 KiB ring cut single-stream relay receive from 47 to 25 MiB/s, because the sender's larger bursts overflow the DERP server's 32-packet client queue. With a fixed Go sender, eight-stream relay receive still fell 24%.
- **A 1 MiB direct receive window:** rejected. It was faster on lossless links (403 against 343 MiB/s), but under 0.5% loss it lowered the median and stalled stock Go senders more often.

**A full RFC 6675 SACK scoreboard.** It retransmits every SACK-proven hole once per round trip. Under 0.5% loss, single-stream send fell from 108 to 46 MiB/s; lossless eight-stream send fell from 215 to 188 MiB/s. Tail-loss probes and lost-retransmission resends address the remaining slow samples instead.

**A 10 ms tail-loss-probe floor.** It fired spuriously under eight-stream queueing (lossless send −6%), so the 25 ms floor stays.

**Disabling Nagle's algorithm by default, as Go's tsnet does.** See [TCP streams](../Sources/Netstack/Netstack.docc/TCPStreams.md): relay send fell 8.7% and used 9.1% more CPU. Applications can opt in with `setNoDelay(_:)`.

**4 KiB initial TCP rings.** Connection churn and peak memory were unchanged: 118.9 against 116.1 connections/s, 28.2 against 28.1 MiB RSS. **Revisit when:** there is a many-connection memory workload.

**Eight-slot vectored UDP receive through NIO.** Batch time rose from 5.202 to 6.963 ms and requested bytes tripled, despite fewer system calls. Eight-stream receive fell 5.5%. This rejects that NIO configuration, not every receive-batching design.

**TCP timestamps.** Not rejected, but not a configuration switch either: they need wire policy, echo state, clock and wraparound rules, and Go and Rust fixtures, and the benefit is unproven on this fixture.

## Control and HTTP

**NIO's default 64 KiB HTTP/2 windows for the control connection.** The current 4 MiB stream and 16 MiB connection windows cut a 700 KB transfer over a 50 ms round trip from 1.05 to 0.10 s.

**Reusing the browser client's TLS context across requests.** Building a context takes about 40 µs, which is not measurable against a TCP and TLS handshake through a relay.

## Data structures

**Storing an IPv6 zone `String` inline in `IPAddress`.** See [Control addresses](../Sources/Control/Control.docc/ControlAddresses.md).

**Collections' `BitSet` alone for packet-filter rule sets.** The hybrid inline word in `RuleBitset` takes 13.615 µs with no allocation, against 27.439 µs with one allocation for `BitSet` alone. See [Packet filter evaluation](../Sources/PacketFilter/PacketFilter.docc/PacketFilterEvaluation.md).

**An inline eight-slot IPv4 reassembly table.** About 1.3 KiB of inline state slowed TCP echo by 5.2% and reassembly by 13.5%. Swift 6.4.1 copies the whole stack-interface value into a temporary before some calls made from mutating code, so its size is paid on every TCP segment. Moving every slot out of line added an allocation per interface instead, so only the first slot is inline.

## Platforms

**Embedded Swift.** Not supported. NIOCore doesn't compile under the Embedded SDK (28 structural errors with Swift 6.4.3), and Embedded concurrency has no clocks or sleeps. **Revisit when:** NIO or a supported replacement compiles under Embedded and a concrete consumer needs it.

**Separate binaries per Apple OS version.** See [Apple 26 compatibility](APPLE-26-COMPATIBILITY.md).

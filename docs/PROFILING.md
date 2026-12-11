# Profiling

This guide shows how to find out where a Swift program spends its time, with the tools that the repository's own scripts build on: `perf`, [swift-profile-recorder](https://github.com/apple/swift-profile-recorder), `objdump` and a uprobe for allocation counts. It works through a small made-up program, so that every step and its real output fits on the page, then applies the same commands to a swift-tailscale process. For a process that is stuck rather than slow, see [diagnosing a hung test](HANG-DIAGNOSIS.md).

Profile to find a hotspot; measure to establish a change. A profile says where time went in one run. Whether a change helps is decided by timing ordinary release builds of the old and new source on the same machine, alternating them so that drift affects both, with a workload that resembles real use.

The outputs were recorded on Linux arm64 with Swift 6.4 and perf 7.0. Numbers differ on other machines; the shape does not. [macOS](#macos) has its own section.

## The example program

`PacketToy` counts packets per flow and checksums each packet. 10,000 packets of about 1.2 KB are processed for a requested number of rounds. Its flow key is deliberately expensive: a hex `String` per packet.

```swift
// Package.swift (swift-tools-version: 6.2)
//   dependencies: .package(url: "https://github.com/apple/swift-profile-recorder.git", exact: "0.3.20"),
//                 .package(url: "https://github.com/apple/swift-log.git", from: "1.6.0")
//   target dependencies: ProfileRecorderServer, Logging
import Logging
import ProfileRecorderServer

struct FlowTable {
	var counts: [String: Int] = [:]

	mutating func record(_ packet: [UInt8]) {
		let header = packet.prefix(6)
		let key = header.map { String($0, radix: 16) }.joined(separator: ":")
		counts[key, default: 0] += 1
	}
}

func makePackets(_ count: Int) -> [[UInt8]] {
	(0..<count).map { i in
		[10, 0, 0, UInt8(i % 7), UInt8(i % 3), 80] + [UInt8](repeating: UInt8(i & 0xff), count: 1200)
	}
}

func checksum(_ packet: [UInt8]) -> UInt32 {
	var sum: UInt32 = 0
	for byte in packet { sum &+= UInt32(byte) }
	return sum
}

@main
struct PacketToy {
	static func main() async {
		// Inert unless PROFILE_RECORDER_SERVER_URL_PATTERN is set; cancelled when main returns.
		async let _ = profileRecorder()
		let packets = makePackets(10_000)
		var table = FlowTable()
		var total: UInt32 = 0
		let rounds = Int(CommandLine.arguments.dropFirst().first ?? "300") ?? 300
		let elapsed = ContinuousClock().measure {
			for _ in 0..<rounds {
				for packet in packets {
					table.record(packet)
					total &+= checksum(packet)
				}
			}
		}
		print("flows: \(table.counts.count), checksum: \(total), elapsed: \(elapsed)")
	}

	static func profileRecorder() async {
		let logger = Logger(label: "profile-recorder")
		do {
			let configuration = try await ProfileRecorderServerConfiguration.parseFromEnvironment()
			await ProfileRecorderServer(configuration: configuration).runIgnoringFailures(logger: logger)
		} catch {
			logger.warning("profile recorder disabled: \(error)")
		}
	}
}
```

Always profile a release build: `swift build -c release`. Debug builds spend their time in code that release builds remove. Release builds keep symbols and frame pointers on Linux, so stacks are readable.

## Step 1: measure before guessing

`perf stat` runs a program and counts what happened. `-r 5` repeats it and reports the spread, which tells you how large a difference must be to mean anything.

```console
$ sudo perf stat -r 5 -e task-clock .build/release/PacketToy 300
            209.19 msec task-clock      ( +-  0.37% )
       0.209467217 +- 0.000697069 seconds time elapsed  ( +-  0.33% )
```

That ±0.4% is the noise floor for this program. Later, a change that moves the result by less than about 1% is not established. Where `kernel.perf_event_paranoid` is above 1 (Ubuntu defaults to 4), perf needs `sudo` to sample. `task-clock` is CPU time. Compare it with elapsed time: equal values mean one busy thread. Lower CPU than elapsed means the program waits. Higher means several threads are busy.

## Step 2: where does the CPU go? (`perf record`)

`perf record` interrupts the program about 999 times per second (`-F 999`) and records the current call stack (`-g`). Each interruption is a _sample_.

```console
$ sudo perf record -F 999 -g -o perf.data .build/release/PacketToy 600
flows: 21, checksum: 2353561752, elapsed: 2.969643622 seconds
[ perf record: Captured and wrote 0.496 MB perf.data (3054 samples) ]
$ sudo chown $USER perf.data
$ perf report -i perf.data --stdio --no-children --sort symbol --percent-limit 2 | swift demangle --simplified
    21.45%  [.] BinaryInteger._description(radix:uppercase:)
             --21.18%--String.init<A>(_:radix:uppercase:)
    12.37%  [.] specialized BidirectionalCollection<>.joined(separator:)
    12.21%  [.] swift_release
             --7.67%--specialized BidirectionalCollection<>.joined(separator:)
     9.82%  [.] partial apply for closure #1 in static PacketToy.main()
            |--6.15%--specialized Array._getElement(...) (inlined)
             --2.79%--checksum(_:) (inlined)
     5.55%  [.] specialized _BinaryIntegerToASCII<A>(...)
     2.93%  [.] swift_checkMetadataState
     2.62%  [.] swift_getAssociatedTypeWitness
     2.45%  [.] specialized __RawDictionaryStorage.find<A>(_:hashValue:)
     2.42%  [.] FlowTable.record(_:)
```

How to read it:

- `--no-children` gives **self** time: the function that was actually executing. Drop it to see **inclusive** time, which counts a function whenever it is anywhere on the stack. Inclusive time answers "how expensive is everything under `FlowTable.record`?".
- The indented lines are callers. `String.init(_:radix:)` called `_description`; that is the `String($0, radix: 16)` in `record`.
- `swift demangle` turns symbols like `$s9PacketToy8checksumys6UInt32V...` into readable names. `perf report` without `--stdio` opens an interactive browser.
- `(inlined)` frames come from debug information. They name the source that was inlined into the sampled function.
- Runtime frames are clues:
  - `swift_retain` and `swift_release` are reference counting.
  - `swift_checkMetadataState`, `swift_getAssociatedTypeWitness` and `getCache` are generic metadata work, which usually means unspecialized generic code.
  - `malloc` and `free` are allocation.

Here about 60% of the time builds and frees strings for a dictionary key. The checksum, the work we actually want, is under 10%.

## Step 3: confirm with an allocation count

String building allocates. A uprobe on `malloc` counts calls without any library support. The libc path is architecture-specific (`/lib/x86_64-linux-gnu/libc.so.6` on x86_64):

```console
$ sudo perf probe -x /lib/aarch64-linux-gnu/libc.so.6 malloc
$ sudo perf stat -e probe_libc:malloc .build/release/PacketToy 100
           1030502      probe_libc:malloc
$ sudo perf probe -d probe_libc:malloc
```

100 rounds × 10,000 packets is one million packets, so this is one allocation per packet plus about 30,000 for setup. A uprobe slows the program, so do not use timings from this run.

## Step 4: fix one thing and measure again

Pack the six header bytes into an integer key:

```swift
struct FlowTable {
	var counts: [UInt64: Int] = [:]

	mutating func record(_ packet: [UInt8]) {
		var key: UInt64 = 0
		for index in 0..<6 { key = key << 8 | UInt64(packet[index]) }
		counts[key, default: 0] += 1
	}
}
```

```console
$ .build/release/PacketToy 600
flows: 21, checksum: 2353561752, elapsed: 0.392875788 seconds
$ sudo perf stat -e probe_libc:malloc .build/release/PacketToy 100
             30491      probe_libc:malloc
```

The run takes 0.39 s instead of 2.97 s, and the per-packet allocation is gone. The flow count and checksum match the slow version. That check matters: a faster program that computes something else is not an optimization.

## Step 5: profile again, and know when to stop

```console
$ sudo perf record -F 999 -g -o perf2.data .build/release/PacketToy 3000
$ perf report -i perf2.data --stdio --no-children --sort symbol --percent-limit 3 | swift demangle --simplified
    65.89%  [.] partial apply for closure #1 in static PacketToy.main()
            |--46.73%--specialized Array._getElement(...) (inlined)
             --15.85%--checksum(_:) (inlined)
    10.28%  [.] Int._rawHashValue(seed:)
     9.90%  [.] FlowTable.record(_:)
     8.26%  [.] specialized __RawDictionaryStorage.find<A>(_:hashValue:)
```

The checksum loop now dominates. Before rewriting it, look at the machine code. A symbol named `_getElement` sounds like slow per-element access:

```console
$ objdump -d --no-show-raw-insn .build/release/PacketToy \
    --disassemble='$s9PacketToyAAV4mainyyYaFZyyXEfU_TA' | grep -E 'ldp\s+q|uaddw'
   bf26c:	ldp	q16, q17, [x10, #-16]
   bf288:	uaddw2	v3.4s, v3.4s, v18.8h
   bf28c:	uaddw	v1.4s, v1.4s, v18.4h
```

`ldp q16, q17` loads 32 bytes at once, and `uaddw` adds eight lanes at a time. The compiler already vectorized the loop. `_getElement` is only the source-line label attached to those instructions. Rewriting the loop over `packet.span` measured the same 0.40 s. The remaining time is reading 12 MB of packet data from memory 600 times. That is real work, so stop here.

`perf annotate -i perf2.data --stdio SYMBOL` shows the same disassembly with the share of samples on each instruction.

## The same profile from inside the process (swift-profile-recorder)

swift-profile-recorder runs in the process itself. It needs no root and no `perf`, so it also works in containers, on macOS and in deployed services. The `profileRecorder()` function above starts its server only when `PROFILE_RECORDER_SERVER_URL_PATTERN` is set. Linking it has a cost even when it never starts: in the four-way Swift driver it added about 9 MiB of idle resident memory. Keep it out of binaries whose memory you compare. The four-way driver gates it behind the `ProfileRecorder` package trait, and `scripts/benchmarks/profile-four-way.py --mode recorder` builds that variant separately.

```console
$ PROFILE_RECORDER_SERVER_URL_PATTERN='unix:///tmp/packettoy-{PID}.sock' \
    .build/release/PacketToy 1500 &
$ curl -s --unix-socket /tmp/packettoy-$!.sock \
    -d '{"numberOfSamples":200,"timeInterval":"10ms","mode":"cpu","demangle":true}' \
    http://localhost/sample -o samples.perf
```

The request takes 200 snapshots 10 ms apart, about 2 s, while the program keeps running. `{PID}` keeps the socket names of different processes apart. The response is in the same text format as `perf script`. Each sample is a header line followed by one tab-indented frame per line, leaf first:

```text
PacketToy-T642659     642659/642659     1793611640.225377000:    swipr
	    bde64 generic specialization <Swift.String> of Swift.__RawDictionaryStorage.find<A ...>(...)
	    bf4fc partial apply forwarder for closure #1 () -> () in static PacketToy.PacketToy.main() async -> ()+0xe8 (...)
	    6a768 (extension in Swift):Swift.Clock.measure(() throws -> ()) throws -> A.Duration+0x9c (...)
```

Open `samples.perf` on [speedscope.app](https://www.speedscope.app) or [profiler.firefox.com](https://profiler.firefox.com). Both show a flame graph (width is time; children stack on top of their callers) and a sortable function list. For a quick terminal answer, count the leaf frames:

```console
$ awk '/^[^\t]/ {getline; $1=""; sub(/^ /,""); sub(/\+0x[0-9a-f]+ \(.*/,""); print}' samples.perf \
    | cut -c1-90 | sort | uniq -c | sort -rn | head -4
     47 (extension in Swift):Swift.BinaryInteger._description(radix: Swift.Int, uppercase: Swift.B
     30 swift_release
     29 generic specialization <Swift.Array<Swift.String>> of (extension in Swift):Swift.Bidirecti
     13 generic specialization <Swift.UInt64> of Swift._BinaryIntegerToASCII<A where A: Swift.Bina
```

This is the same answer as perf. Request options:

- `mode: "cpu"` records only running threads.
- `mode: "wall"` records every thread, including ones blocked in locks, `futex`, `epoll_wait` or `recvmsg`. Use wall mode when CPU time is well below elapsed time and you need to know what the program is waiting for.
- `/debug/pprof/profile?seconds=5` returns Go's pprof format. That works with `go tool pprof` and Grafana Pyroscope.

The recorder stops threads to unwind their stacks. That overhead roughly doubled this program's run time during sampling. Use it to find where time goes, and use `perf stat` or the program's own timing to measure.

The response arrives only after symbolication, which can take several seconds (several seconds for 100 samples of the four-way driver). The process must outlive the whole request: a profiled four-way transfer that finishes first stops the driver and cancels the request, and curl reports an empty reply. With `profile-four-way.py --mode recorder`, a 4 GiB payload (`--bytes 4294967296`) leaves enough time at about 350 MiB/s.

## Syscalls and thread hand-offs

When a program is not CPU-bound, ask what it waits for.

- `strace -c -f ./program` prints a table of system calls by count and time.
- `sudo perf trace -s -p PID` gives the same summary for a running process.
- `sudo perf record -e 'syscalls:sys_enter_futex,syscalls:sys_enter_sendmsg,syscalls:sys_enter_recvmsg' -p PID -- sleep 5` records timestamps, and `perf script -F comm,tid,time,event` prints them with thread IDs.

`futex` calls are threads parking and waking: with Swift Concurrency they are often the global executor handing a task to another thread. A `write` on an event descriptor followed by the event loop's `read` is a SwiftNIO loop being woken. In the timestamped trace you can follow a single packet: `recvmsg` on the NIO thread, a `futex` wake, a worker thread's work, then `sendmsg`. The gap between them is latency your profile's CPU percentages will not show.

## Applying it to swift-tailscale

Attach to a running node or benchmark process instead of launching it:

```console
$ pgrep -f FourWaySwift
$ sudo perf record -F 999 -g -p PID -- sleep 5
$ sudo perf report --stdio --no-children --sort symbol --percent-limit 1 | swift demangle --simplified
```

Start the profile only during the interesting part, such as a bulk transfer, not startup. The four-way Swift driver (`Benchmarks/FourWay/Swift`) contains the `profileRecorder()` function shown above when built with its `ProfileRecorder` trait, so this works:

```console
$ PROFILE_RECORDER_SERVER_URL_PATTERN='unix:///tmp/swift-tailscale-{PID}.sock' FourWaySwift ...
$ curl -s --unix-socket /tmp/swift-tailscale-PID.sock -d '{"numberOfSamples":300,"timeInterval":"10ms","mode":"cpu","demangle":true}' \
    http://localhost/sample -o samples.perf
```

### Repository scripts

The [four-way runner](../Benchmarks/FourWay/README.md) runs swift-tailscale and the reference implementations as separate processes over a disposable network. Two scripts automate the steps above for it:

- `scripts/benchmarks/profile-four-way.py --output DIR` profiles the candidate processes only during the payload interval. `--mode cpu` and `--mode syscalls` use `perf` and need `sudo`; `--mode recorder` uses swift-profile-recorder and profiles only the swift-tailscale driver (`--recorder-sampling wall` selects wall-clock samples). `--bytes`, `--scenario`, `--role` and `--connections` select the workload as in the runner. Make the payload large enough that the transfer outlasts the sampling window.
- `scripts/benchmarks/summarize-profile.py FILE...` reads `perf script` text or recorder `samples.perf` and prints the thread mix, the hottest functions by self and inclusive samples and the split by binary. `--thread`, `--focus` and `--callers` narrow it; `--collapsed PATH` writes folded stacks for a flame graph.

### Questions to ask

1. **Is it CPU-bound?** Compare `task-clock` with elapsed time and the number of busy threads. A sender at about one busy CPU out of two available is limited by something other than computation.
2. **What is the bound?** Work out the limit the design imposes. TCP can have at most one send buffer in flight per round trip, so a 64 KiB buffer at a 0.4 ms round trip caps a stream near 160 MiB/s, whatever the CPU does.
3. **Is it coordination?** Frames such as `Task._sleep`, task-group creation or `_dispatch_timer_*` in a data path mean tasks or timers are being created and cancelled per wait; reusing one is usually the fix.

Pitfalls:

- On arm64, small leaf functions often skip saving a frame pointer. perf can then skip or misname the immediate caller. The linker can also merge identical functions under one name: vectorized copy loops have shown up as `protocol witness for Strideable.advanced(by:)`. Check with `objdump` before trusting an odd symbol.
- One profile is one run. Measure the change, and compare against a build of the previous version on the same machine, alternating them so that drift affects both.
- Microbenchmarks can be compiled differently from the shipped library: the [benchmark package](../Benchmarks/README.md) enables extra cross-module optimization. Confirm with the real program.
- Builds are memory-hungry. On a small machine, `swift build --jobs N` with a small N limits peak memory.

## macOS

`perf` is Linux-only. On macOS:

- swift-profile-recorder works as shown above, without extra privileges, and its output opens in the same viewers.
- Instruments' Time Profiler samples a running process from the command line: `xctrace record --template 'Time Profiler' --attach PID --time-limit 10s`, then open the `.trace` in Instruments. Keep the time limit shorter than the process's remaining life; a recording whose target exits first may not finish saving.
- `sample PID 5` prints a quick text call tree of every thread, which is often enough to see what a process waits for.

Profiled throughput under Instruments is lower than unprofiled; as on Linux, use the profile to locate time and ordinary runs to measure it.

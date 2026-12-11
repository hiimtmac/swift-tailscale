# Diagnosing a hung test

A test run that stops making progress is a finding, like a failure. This guide shows how to see where a hung Swift test runner is stuck on Linux, without changing the test or the run that hung. [macOS](#macos) differs in a few places.

- Diagnosis never disables, skips or narrows the hung test, raises its `.timeLimit`, or reruns the suite until it passes. Report the hang with its stacks (in an issue or the pull request that touches the code), even if a later run is clean.
- Debuggers show where threads are _now_. They are not profilers: for CPU time, use `perf` as described in [PROFILING.md](PROFILING.md).

The outputs below were recorded on Linux arm64 with Swift 6.4.3, LLDB 21 from that toolchain and GDB 15.1. A small throwaway package with two hanging tests produced them:

```swift
// Waits for a reply that a bug means nobody ever sends.
public actor Relay {
	private var waiter: CheckedContinuation<Int, Never>?
	public func nextReply() async -> Int { await withCheckedContinuation { waiter = $0 } }
}

// Blocks an OS thread forever.
public func waitForSignal() { DispatchSemaphore(value: 0).wait() }

@Test func replyArrives() async { #expect(await Relay().nextReply() == 7) }
@Test func blocksAThread() { waitForSignal() }
```

## Find the runner

`swift test` starts the test bundle as a child process. With the native build system that `scripts/validation-swift.py` uses, the child is `<package>PackageTests.xctest`; the default Swift Build system names it `<target>-test-runner`.

```console
$ pgrep -af 'PackageTests[.]xctest'
1641236 /tmp/hangtoy/.build/aarch64-unknown-linux-gnu/debug/HangToyPackageTests.xctest --build-system native ... --testing-library swift-testing
```

The `[.]` keeps the pattern from matching the shell that runs `pgrep`. Attach to this process, not to `swift-test`, which only waits for it.

## Choose a route

| Goal                                                     | Route                                                         | Keeps the process     |
| -------------------------------------------------------- | ------------------------------------------------------------- | --------------------- |
| Name the hung test and get every thread's stack, quickly | [SIGQUIT](#sigquit-the-runtime-backtrace)                     | No                    |
| Inspect variables or save a core first                   | [LLDB](#attach-lldb), then SIGQUIT if the log is still needed | Yes, until you end it |
| LLDB fails to attach or cannot read a frame              | [GDB](#gdb-fallback)                                          | Yes                   |

Save a core before sending SIGQUIT if you might want to look again later: SIGQUIT ends the run.

## SIGQUIT: the runtime backtrace

The Swift runtime's backtracer is enabled on Linux. On SIGQUIT it prints every thread's symbolicated stack to the runner's standard error, which `swift test` forwards to its own output and therefore to the log:

```console
$ kill -QUIT 1641236
```

```text
◇ Test blocksAThread() started.

*** Signal 3: Backtracing from 0xf5ef967cce4c... done ***
...
 4 [ra]   0x0000af34cbe7a510 waitForSignal() + 51 in HangToyPackageTests.xctest at /tmp/hangtoy/Sources/HangToy/Relay.swift:22:30
 5 [ra]   0x0000af34cbea6ab0 HangToyTests.blocksAThread() + 11 in HangToyPackageTests.xctest at /tmp/hangtoy/Tests/HangToyTests/HangToyTests.swift:12:3
```

Two details from the recorded runs:

- Swift Testing's progress lines (`◇ Test … started.`) did not reach a redirected log while the runner hung. They appeared once the backtracer ran.
- In both runs, the first SIGQUIT printed the backtrace but left the runner alive in `sigsuspend`. A second SIGQUIT ended it, and `swift test` then reported `exited with unexpected signal code 3`.

The runner's stack names the blocked test when a thread is stuck in it. When the hang is a suspended `async` function, no thread is in the test (see [reading the stacks](#reading-the-stacks)), so name it from the log instead. This lists tests that started without a pass, failure or skip line:

```sh
LC_ALL=C awk '
/^◇ Test .* started\.$/ && !/^◇ Test (run|case passing .*) started\.$/ {
	name = substr($0, length("◇ Test ") + 1); sub(/ started\.$/, "", name); open[name] = 1; next }
/ (passed|failed) after [0-9.]+ seconds/ || / skipped/ {
	for (name in open) if (index($0, "Test " name " ")) delete open[name] }
END { for (name in open) print name }' test.log
```

It printed `replyArrives()` and `blocksAThread()` for the two hung runs and nothing for a complete core suite log. With `--no-parallel`, exactly one test should remain; `make test` runs tests in parallel, so rerun the hung target with `--no-parallel` first.

## Attach LLDB

Use the LLDB from the selected toolchain, which understands Swift types, async frames and macro-generated test code. Ubuntu sets Yama `kernel.yama.ptrace_scope` to 1, so attaching to a process that is not your debugger's child is refused:

```text
error: attach failed: The current value of ptrace_scope is 1, which can cause ptrace to fail to attach to a running process.
```

Do not lower the sysctl, which is a system-wide setting. Run the toolchain's LLDB under `sudo`, which does not inherit swiftly's `PATH`. Run this from the package directory so [swiftly](https://www.swift.org/swiftly/documentation/swiftly/) selects that package's `.swift-version`:

```sh
lldb="$(swiftly use --print-location)/usr/bin/lldb"
sudo "$lldb" -p "$(pgrep -f 'PackageTests[.]xctest')"
```

Attaching stops every thread. Useful commands:

| Command                                               | Shows                                               |
| ----------------------------------------------------- | --------------------------------------------------- |
| `thread backtrace all` (`bt all`)                     | Every thread's stack                                |
| `thread backtrace 2 -c 12`                            | The first 12 frames of thread 2                     |
| `thread select 2`, `frame select 7`, `frame variable` | Locals in one frame                                 |
| `process save-core /tmp/hang.core`                    | A core for later inspection (below)                 |
| `detach`                                              | Resumes the process unchanged; `quit` also detaches |

For a one-shot capture that leaves the runner running:

```sh
sudo "$lldb" -p "$pid" --batch -o 'thread backtrace all' -o 'process save-core /tmp/hang.core' -o detach
```

The blocked thread in the recorded run:

```text
  thread #2, name = 'DispatchWorker', stop reason = signal SIGSTOP
       frame #4: libdispatch.so`_dispatch_sema4_wait + 24
       frame #5: libdispatch.so`_dispatch_semaphore_wait_slow + 112
       frame #6: HangToyPackageTests.xctest`waitForSignal() at Relay.swift:22:30
       frame #7: HangToyPackageTests.xctest`HangToyTests.blocksAThread() at HangToyTests.swift:12:3
```

### Cores

`process save-core` writes stack and modified memory only, which is enough for stacks and locals on the same machine with the same build. It was 39 MB for the small example; a full suite runner is much larger. The file is owned by root. Write it outside the repository (it is diagnostic output, not something to commit) and delete it when done:

```sh
sudo chown "$USER" /tmp/hang.core
"$lldb" -c /tmp/hang.core .build/…/debug/<package>PackageTests.xctest -o 'thread backtrace all'
```

The binary must be the one that hung: a rebuild invalidates the core's addresses. On a default Ubuntu install, `core_pattern` hands crashes to apport and the shell's core limit is 0, so do not rely on the kernel writing a core for a crashed runner; the runtime backtrace in the log covers crashes.

## Reading the stacks

On an idle runner, the main thread waits in `sigsuspend` under `_dispatch_sig_thread` and one Dispatch thread waits in `epoll_pwait`. Neither explains a hang. Look for the other threads:

- **A thread blocked in project code** (a semaphore, lock, `read`, a synchronous wait) shows the test and the blocking call, as above.
- **A suspended `async` test** shows no project frames anywhere. In the `replyArrives()` run, the two threads above were the only ones. An awaiting task has no thread until something resumes it. LLDB's `language swift task list` documents that it only finds tasks reachable from a running thread; on 6.4.3 it printed nothing for either recorded hang.

For a suspended test, the stack does not say which `await` is waiting. Use the log to name the test, then read what it awaits: a continuation that nobody resumes, a stream that nobody finishes, a child task waiting for a peer that exited, or cancellation that is never delivered. Run that one test with `--filter` and `--verbose`. Where the code logs (`Tailscale`, `ControlNative`, `DataplaneNative`, `TailscaleProxy` and `TailscaleHTTPS` use swift-log), a lower log level shows the last step that completed.

A checked continuation that is released without being resumed prints `SWIFT TASK CONTINUATION MISUSE … leaked its continuation`. A continuation stored and never resumed, as in `Relay`, prints nothing.

## GDB fallback

GDB 15.1 attaches the same way and also needs `sudo`. It prints mangled Swift names; pipe them through `swift demangle`:

```sh
sudo gdb -p "$pid" -batch -ex 'set pagination off' -ex 'thread apply all bt' -ex detach 2>&1 | swift demangle
```

```text
#7  0x0000af34cbe7a510 in $s7HangToy13waitForSignalyyF () at /tmp/hangtoy/Sources/HangToy/Relay.swift:22
#8  0x0000af34cbea6ab0 in $s12HangToyTestsAAV13blocksAThreadyyF (self=...) at /tmp/hangtoy/Tests/HangToyTests/HangToyTests.swift:12
```

`swift demangle` turns these into `HangToy.waitForSignal() -> ()` and `HangToyTests.HangToyTests.blocksAThread() -> ()`. GDB does not understand Swift types or async frames; prefer LLDB when it works. Inside GDB, `gcore /tmp/hang.core` writes a full core.

## macOS

The bundle is loaded by a host process rather than run directly, but its path still contains `PackageTests.xctest`, so `pgrep -af 'PackageTests[.]xctest'` finds it. Attach with Xcode's LLDB, `xcrun lldb -p PID`, without `sudo`. macOS has no Yama setting; the first attach may ask for administrator authorization (`DevToolsSecurity -enable` removes the prompt). The LLDB commands above apply unchanged, and `sample PID 5` prints every thread's stack without stopping the process. The SIGQUIT route and its outputs were recorded on Linux only; on macOS, take stacks with LLDB or `sample` first.

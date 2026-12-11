# Identity files and configuration

Load or create the node's persistent keys, and combine them with control URL, hostname and registration options.

## Overview

A node's identity is three long-lived private keys: the *machine key* that authenticates the device to control, the *node key* that peers know it by, and the *network-lock key* used by Tailnet Lock. They must survive restarts, or the node would appear as a new device every time. `KeyFile` stores them in a small JSON file; `NodeConfiguration` pairs that identity with the options a registration needs. Both are package-scoped; the public product exposes its own configuration.

## The key file

```json
{"key_state":{"machine_key":"privkey:…","network_lock_key":"nlpriv:…","node_key":"privkey:…"}}
```

`try await KeyFile.load(at: path, badFormat: .error)` behaves as follows:

| Situation | Result |
| --- | --- |
| Parent directories missing | Created (mode `0777` before the umask) |
| File missing | A new random identity is written and returned |
| Valid file | Returned unchanged, without rewriting, even with `.overwrite` |
| Malformed contents | `KeyFileError.read`; the file is left alone. Only `badFormat: .overwrite` replaces it with a new identity |
| Other read failure | `.read`; never replaced |
| Directory or write failure | `.write` |
| Task cancelled | `.cancelled`, checked before any filesystem work and before generating a new identity |

All three keys are required. Unknown fields are ignored but must be valid JSON. A repeated known field, a missing, `null` or wrongly typed value, a malformed key, trailing data and trailing commas are all rejected. Key values may not contain JSON escape sequences. No discovery key or auth key is ever stored: restoring a `NodeState` keeps the three persistent keys and creates a fresh discovery key each time.

Network-lock private keys use Go's format, `nlpriv:` followed by a 64-byte Ed25519 seed and public half; see <doc:/documentation/Keys/NetworkLockKeys>. Rust's network-lock key is a 32-byte X25519 alias, so the two key files are **not interchangeable**.

## Writing

Keys are written to a sibling `<path>.tmp` with mode `0600`, synced, renamed over the key file, and the directory is synced, as Go's `atomicfile` writes state. A crash therefore leaves either the previous file or the complete new one, never an empty file after the new keys were used for registration, and a replaced file is owner-only even if the old one was not. A symbolic link at the path is followed and its final target is replaced, so the link keeps pointing at it; the temporary file sits beside that target. A missing parent directory is created with mode `0700`; an existing one keeps its permissions. There is no file locking: callers must serialize access to one path.

File access uses swift-nio's `_NIOFileSystem` product from the existing swift-nio pin. Each load runs inside NIO's `withFileSystem(numberOfThreads: 1)` scope, so its worker thread and file descriptors are shut down before `load` returns, including on failure and cancellation. NIO's process-wide file-system pool would instead rely on process-exit cleanup: the first ASan run reported 552 leaked bytes in that singleton pool. The owned scope removed the leak without a sanitizer suppression or dependency patch. Startup loads are rare, so one short-lived thread per load is simpler than sharing a long-lived file system.

## Configuration

`NodeConfiguration()` owns a fresh `PersistState` and these `RegistrationConfiguration` defaults:

| Option | Default |
| --- | --- |
| Control URL | `https://controlplane.tailscale.com/` |
| Requested hostname | `nil`, sent as empty |
| Client name | `nil` |
| Requested tags | Empty, and never sent (<doc:ConnectingAndRegistering#Reference-behavior>) |
| Ephemeral | `false` |

- `NodeConfiguration(keyFile:)` loads the identity with the default error policy and otherwise keeps the defaults; it does not read the environment.
- `NodeConfiguration(environment:)` takes a captured dictionary, so tests never touch process state; `fromEnvironment()` passes the real environment. Only `TS_CONTROL_URL` and `TS_HOSTNAME` are read. An empty control URL keeps the default; any other value that does not parse is kept as given, so registration fails instead of silently using the public control plane with the caller's auth key. An empty hostname stays empty.
- `authKey(environment:)` reads `TS_AUTH_KEY` separately and keeps absent, empty and non-empty distinct. Configuration never stores the credential.
- Control URLs are normalized like Rust's `url` crate for web schemes: the scheme and host are lowercased, surrounding whitespace is trimmed, the default port and dot segments are removed, and an empty path becomes `/`. Relative input, and a web URL without a host, is rejected.

## Ownership

`NodeConfiguration` is `~Copyable` because `PersistState` owns three noncopyable exported key pairs; a copy would duplicate secrets. Pass it with `consuming` to transfer the identity and `borrowing` to serialize it. The registration options are an ordinary copyable struct because they hold no private keys.

NIO's scoped file-system helper requires a copyable result, so `load` fills a local `PersistState?` inside the closure, waits for the scope to close, then consumes the optional to return the identity, without copying a key or adding a reference box.

Standard `Codable` requires copyable types, so neither the keys nor `PersistState` conform to it; `scripts/checks/check-key-erasure.sh` keeps a compiler probes that reject encoding a private key or the persisted state directly. A private, short-lived text adapter does the JSON conversion. Errors carry no paths, contents or decoder diagnostics, the configuration's debug description is redacted, and nothing is logged. The intermediate `String` and JSON buffers are outside the key types' secure-erasure guarantee (<doc:/documentation/Keys/KeyOwnership>).

## Reference behavior

Behavior comes from tailscale-rs v0.7.1: `src/config.rs`, `src/error.rs`, `crates/utils/ts_keys/src/keystate.rs` and `crates/control_plane/ts_control/src/config.rs`. They contain no unit tests, so the Swift suites name themselves as behavioral coverage of those files. v0.7.1's `load_or_init` refactor and `From<PersistState>` conversion do not change key-file behavior.

- The key-file layout, required fields, duplicate rejection and the rejection of escaped key strings are Rust's, whose borrowed serde strings cannot hold escapes. This is a local file format, not a Go wire message.
- The root Rust `Config::default()` sets the hostname to `None` and copies it into the control configuration; it does not call the standalone control configuration's OS-hostname default, whatever the root field's documentation says. Swift keeps the actual behavior and performs no hostname lookup.
- **CT2.** Rust creates key files with `tokio::fs::write`, so they are `0666` before the umask. Go writes its state files owner-only. Swift writes them `0600`, following Go's owner-only rule because the file contains private keys. Since CT4 the mode also applies when an existing, more permissive file is replaced.
- **CT4.** Rust's `tokio::fs::write` truncates the existing file and rewrites it in place, so a crash or full disk can leave an empty or partial key file after the keys were already registered. Go writes state through `atomicfile` (tailscale.com v1.104.5): a temporary sibling, sync, rename and directory sync. Swift follows Go: `<path>.tmp` at `0600`, sync, one `rename(2)` over the resolved target, directory sync, with symbolic links resolved and new parent directories created `0700`. The file format is unchanged. NIO's `replaceItem` unlinks the target before moving the temporary file in, so a crash between the two would leave only `<path>.tmp`; the rename is the one `unsafe` call in `AtomicRename`. `KeyFileTests` checks that a failed replacement keeps the existing file and that NIO's `replaceItem` still loses it.

## Validation

`Tests/ControlTests/KeyFileTests.swift` and `ConfigurationTests.swift` cover creation, reuse, the malformed-file policies, cancellation, field and escape rules, new-file permissions, owner-only replacement of a permissive file, symbolic-link targets, environment overrides and URL normalization for hosted and custom URLs, IPv4 and IPv6 hosts, malformed ports and hosts, scheme case, whitespace, relative input and opaque absolute URLs.

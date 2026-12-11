# Contributing to swift-tailscale

Thank you for helping. This package implements Tailscale networking in Swift, following reviewed [tailscale-rs](https://github.com/tailscale/tailscale-rs) revisions, with Go Tailscale as the authority on wire behavior. Changes are reviewed against those references, so a contribution needs to say which reference behavior it matches and how it was checked.

## Before you start

- **Scope.** The library embeds a userspace Tailscale node in applications. Full tsnet parity, replacing the official client backend, Linux overlay TUN and system VPN integration are out of scope. Open an issue before starting a feature or adding a dependency.
- **Already tried.** [Considered alternatives](docs/CONSIDERED-ALTERNATIVES.md) lists dependencies, data structures and performance changes that were measured and not adopted, with the evidence that would change each decision.
- **One concept per pull request.** Keep refactors, behavior changes and reference updates in separate PRs.
- **Reference behavior.** Match the pinned reference unless a documented difference exists. Every deliberate difference has an ID in the [reference difference registry](docs/REFERENCE-DIFFERENCES.md). A new difference must fix a real, demonstrated problem and needs maintainer agreement before you implement it.
- **Port tests first.** When a change follows a reference change, port the matching reference tests before the implementation.

## Set up a checkout

You need Swift 6.4 or newer (the version in `.swift-version` is what CI uses). Without a local toolchain, `make docker TARGET=…` runs the Linux targets in the official Swift image ([CI guide](docs/CI.md)).

```sh
make help         # the long-lived commands
make build test   # debug build and the full test suite
make reference    # optional: the development-only tailscale-rs checkout at its pin
```

Live interoperability scenarios need Docker and the pinned Go compiler (`make go-toolchain`); `make interop-list` lists them with their prerequisites. Production targets never build or link Rust or Go; references run as separate processes.

## Required checks

Every code change must pass:

```sh
make build
make test
make lint          # swift format lint --strict over every tracked Swift tree
```

Then add the checks that cover what you changed, including the tests of code that consumes it:

- release tests (`make test-release`) for code changes;
- AddressSanitizer (`make test-asan`) for memory, buffer, parser and hostile-input code, plus `make fuzz-replay` for parsers;
- ThreadSanitizer (`make test-tsan`) for actors, tasks, locks and shared state;
- ownership and lifetime probes (`make checks`), dependency pins (`make dependencies`), reference fixtures (`make reference-check`) or live interop scenarios (`make interop SCENARIO=…`) when the change can affect them.

Use the full set (`make ci`) when the effect is package-wide, such as a compiler, language-setting or broadly used dependency change. Say in the PR what you ran. A filter that selects no tests is not a pass.

Documentation-only changes need `make doc-links`. Documentation describes the current design and why it was chosen; it does not record task history.

## Language and safety rules

The [coding policy](docs/CODING.md) is binding. In short:

- Swift 6 language mode with complete concurrency checking, strict memory safety and `Lifetimes`.
- No `@unchecked Sendable`, `nonisolated(unsafe)`, `@preconcurrency`, unsafe lifetime overrides or diagnostic-silencing flags. Fix the design instead.
- New `unsafe` code, new dependencies and public API changes need maintainer agreement first.
- Performance changes need before/after measurements on a representative workload ([measuring a change](docs/PERFORMANCE.md#measuring-a-change)). Do not change benchmark guards or baselines to make a change pass.

## Licensing

Contributions are accepted under the package's [BSD-3-Clause license](LICENSE). Swift sources carry the SPDX header used throughout the tree. Code or tests ported from another project keep their original notices, and the upstream license texts are in [third-party notices](THIRD-PARTY-NOTICES.md).

## Reporting security problems

Do not open a public issue, pull request or discussion for a vulnerability. Report it privately through the repository's **Security** tab (**Report a vulnerability**). Include the affected package and revision, the platform, what an attacker controls (a tailnet peer, the control server, a relay, the local network or a local process), and a reproduction if you have one.

The [security limitations](README.md#security-limitations) in the README are known and not vulnerabilities in themselves. A problem in Tailscale's own services, the official clients or another upstream project belongs to that project; Tailscale's reporting process is at <https://tailscale.com/security>.

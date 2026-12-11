# Continuous integration

Every `swift-*` repository has `.github/workflows/ci.yml`, `.github/dependabot.yml` and a `Makefile`. A CI job is always the same three steps: check out the package, run this repository's [setup action](../.github/actions/setup/action.yml), then run one `make` target. Every job therefore reproduces locally with the same `make` command; nothing CI runs is defined only in YAML.

## Make targets

Each package's `Makefile` includes [`scripts/package.mk`](../scripts/package.mk) from a `swift-tailscale` checkout beside it (`../swift-tailscale`, the monorepo layout, which the setup action recreates in CI):

| Target                                                  | Runs                                                                                                                                               |
| ------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| `make build test`                                       | Debug build and tests (the core with its reviewed `Package.resolved`; an adapter resolves from its manifest)                                     |
| `make lint`                                             | Strict swift-format over every tracked Swift tree                                                                                                  |
| `make test-asan`, `make test-tsan`, `make test-release` | Sanitizers (TSan through `scripts/test-tsan.py` and its reviewed exceptions) and release tests                                                     |
| `make build-android`, `make test-android`               | Android cross-build, then the tests on the attached adb device or emulator ([`android.py`](../scripts/android.py); `ANDROID_ARCH=aarch64\|x86_64`) |

The core adds `make dependencies doc-links tooling-test`, `make checks fuzz-replay`, `make test-wasm-filter`, `make reference-check` and `make interop SCENARIO=…`; the browser package has `make build browsers test`; the examples have `make build-wasm`, `make build-ios` and `make build-android-app`.

## Without installing toolchains: `make docker`

`make docker TARGET='…'` runs any of these targets inside the official `swift:<.swift-version>-noble` image ([`container.py`](../scripts/container.py)), so a Mac or Linux machine needs only Docker for the Linux tests, sanitizers, Android cross-builds and the browser suite:

```sh
make docker TARGET='test FILTER=SomeTests'
make docker TARGET=test-tsan
make docker TARGET=build-android
make -C ../swift-tailscale-browser docker TARGET='build browsers test'
```

There are no custom images. Each run apt-installs `make`, `python3`, `curl` and `adb` (plus Node for the browser and example packages); the Android SDK and NDK, Wasm SDK, Playwright browsers and SwiftPM checkouts download once into the `swift-tailscale-cache` volume through the same pinned scripts the host uses. The package's and the core's `.build` are container-only volumes, so container and host builds never mix, and on Linux hosts files written into the checkout are handed back to your user. `CONTAINER_MEMORY` (default `8g`) bounds the container's memory; `CONTAINER_ARGS` adds `docker run` arguments; `DOCKER` selects the command (for example `sudo -n docker`).

`make docker TARGET=test-android` builds in the container and runs on the host's adb device or emulator: start the host adb server listening beyond localhost first (`adb kill-server && adb -a start-server`). macOS/iOS targets, privileged interop (network namespaces, nft, TUN, kernel WireGuard) and benchmarks stay on the host. CI keeps installing the toolchain on its throwaway runners; both paths run the same make targets on Ubuntu 24.04 with the pinned Swift.

## Suites

Each workflow takes a `suite` input when run by hand:

| Suite                                          | Jobs                                                                                                               | Runners                                                                    |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------- |
| `checks`                                       | Build and test, lint (core: also pins, links and tooling tests)                                                    | `ubuntu-24.04`, `ubuntu-24.04-arm`, `xcode-27` (Xcode 27, macOS 27, arm64) |
| `sanitizers`                                   | `test-asan` (x86_64), `test-tsan` (arm64, where its exceptions are reviewed)                                       | Linux                                                                      |
| `release`                                      | Release-mode tests                                                                                                 | Linux arm64                                                                |
| core `android`                                 | Cross-build; emulator tests (x86_64 emulator with KVM, `reactivecircus/android-emulator-runner`)                   | Linux x86_64                                                               |
| core `probes`, `wasm`, `references`, `interop` | Compiler probes and fuzz replay; ordinary Wasm; reference pin checks; one live interop scenario (`scenario` input) | Linux                                                                      |
| `all`                                          | Everything                                                                                                         |                                                                            |

The browser package runs only `checks` (its browser suite and lint) and `all`. The other adapters have no Android jobs: Android applications reach the tailnet through the core's `TailscaleProxy` with their own HTTP client, which the core's Android suite covers. Add an adapter's Android jobs with its first Android build.

The adapters' `test` and `release` jobs cache the package's `.build` through the setup action's `cache` input. The key names the exact compiler, the operating system and architecture, the package manifest, the core's `Package.resolved` and the commit. GitHub caches are immutable, so the commit lets each successful run save a fresh build rather than reusing the first match forever; GitHub evicts the oldest entries past its per-repository limit. A partial match restores the job's most recent build, preferring one with the same manifest and pins, and SwiftPM re-resolves and rebuilds whatever changed, so an older cache costs compilation, never correctness. To rule out a corrupted cache, re-run the job with debug logging enabled: the setup action then skips the cache and builds from scratch. Lint and sanitizer jobs run uncached: lint builds nothing, and sanitizer builds are large and run least often.

Benchmarks never run in CI: shared runners are too noisy for the 5% guards, and the saved baselines are local to the machine that recorded them.

## Dependabot

Monthly pull requests for SwiftPM (each package's root manifest) and for GitHub Actions, with a seven-day cooldown: a release is proposed only once it is a week old, so a broken or withdrawn release is usually caught first. The cooldown does not delay security updates. Adapters track no lockfile, so their updates change only manifest requirements; the core also receives lockfile updates. The examples repository has no Dependabot configuration. `Benchmarks/` and `Validation/` manifests are excluded: they are checked copies of the root manifest or exact measurement pins, updated only by an explicit review.

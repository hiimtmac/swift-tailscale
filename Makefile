# Long-lived development entry points; `make help` lists them. Recipes call the
# tracked runners in scripts/ (see scripts/README.md for options). Gate probes,
# reproducers and investigation tools are run directly, not through make.

# Untracked personal targets (for example, workstation sync) may live here.
-include local.mk

# Build parallelism: unset uses each tool's default; JOBS=N (or SWIFT_TAILSCALE_JOBS)
# limits swift, cargo and go builds, including those the scripts run.
JOBS ?= $(SWIFT_TAILSCALE_JOBS)
ifneq ($(JOBS),)
export SWIFT_TAILSCALE_JOBS := $(JOBS)
endif
JOBS_FLAG := $(if $(JOBS),--jobs $(JOBS))
# Swift Testing filter for the test targets: make test FILTER=DataplaneTests
FILTER ?=
# Extra arguments for the selected runner: make test ARGS='--skip Slow'
ARGS ?=
# Component benchmarks: make bench SUITE=derp CANDIDATE=new-name (make bench-list)
SUITE ?=
CANDIDATE ?=
BASELINE ?=
# Live interop: make interop SCENARIO=stun ARGS='--profile asan' (make interop-list)
SCENARIO ?=

SWIFT_TEST := $(JOBS_FLAG) $(if $(FILTER),--filter '$(FILTER)') $(ARGS)
# Tests run in parallel in two passes: the CPU-bound fuzz replays (core suite
# types named *Fuzz*) run after the rest, because alongside them they starve
# timer-driven tests of executor threads. FILTER runs one pass; add
# ARGS=--no-parallel for a serial run.
PARALLEL_TEST = $(if $(FILTER),scripts/validation-swift.py test $(1) $(SWIFT_TEST),\
	scripts/validation-swift.py test $(1) $(SWIFT_TEST) --skip Fuzz && \
	scripts/validation-swift.py test --package-path . $(1) $(SWIFT_TEST) --filter Fuzz)
# Android cross-builds/tests and the Wasm SDK, shared with the other packages.
CORE := .
PYTHON ?= python3
SWIFT_FILTER := $(if $(FILTER),--filter '$(FILTER)')
include scripts/android.mk scripts/wasm.mk scripts/container.mk
LINT_TREES := Sources Tests Validation Benchmarks/Benchmarks \
	scripts/embedded scripts/keys scripts/ownership
TOOLING_TESTS := $(sort $(wildcard scripts/tests/test-*.py scripts/four_way/test_*.py))
# Permanent erasure and code-generation (IR/assembly) probes; the ownership and
# lifetime compile probes are scripts/ownership/AREA, run by check-ownership.py.
IR_CHECKS := key-erasure nacl-codegen noise-state

.DEFAULT_GOAL := help
MAKEFLAGS += --no-print-directory
.NOTPARALLEL:
.PHONY: help build test test-release test-asan test-tsan test-ios-simulator test-simulator-unit build-watchos lint format docs \
	docs-contributor doc-links tooling-test checks dependencies tooling-packages \
	fuzz-replay test-wasm-filter reference reference-check fixtures go-toolchain bench bench-list bench-guard interop interop-list ci

help: ## List targets
	@awk -F':.*## ' '/^[a-z][a-z-]*( [a-z-]+)*:.*## / { printf "make %-18s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)
	@printf '\nVariables: JOBS=%s (empty: tool default) FILTER=<swift test filter> ARGS=<extra runner arguments>\n' '$(JOBS)'
	@printf '           SUITE=<benchmark suite> CANDIDATE=<new capture> BASELINE=<saved capture>\n'
	@printf '           SCENARIO=<live interop scenario>\n'

build: ## Debug build of the core
	scripts/validation-swift.py build $(JOBS_FLAG) $(ARGS)

test: ## Full debug test suite, parallel apart from the fuzz replays (narrow with FILTER=...)
	$(call PARALLEL_TEST,)

test-release: ## Release-mode tests
	$(call PARALLEL_TEST,-c release)

# Swift Testing only: the empty XCTest runner leaks in the Linux Swift 6.4 runtime.
test-asan: ## AddressSanitizer tests
	scripts/validation-swift.py test --disable-xctest --sanitize address --no-parallel $(SWIFT_TEST)

test-tsan: ## ThreadSanitizer tests with the approved instrumentation checks
	python3 scripts/test-tsan.py $(if $(FILTER),--filter '$(FILTER)') $(ARGS)

# macOS with Xcode only: needs the pinned Go toolchain (make go-toolchain) and a
# Headscale fixture (a container runtime, or SWIFT_TAILSCALE_HEADSCALE_BINARY).
test-ios-simulator: ## iOS Simulator URLSession/managed-proxy probe app against local control, relay and Go peer
	python3 scripts/platform/apple-simulator-validation.py $(ARGS)

# macOS with Xcode only. FILTER is a comma-separated list of test targets, suites or
# tests as xcodebuild names them (NetstackTests or NetstackTests/SuiteType); empty runs
# them all. The flags resolve only the reviewed pins, trust the package macros and
# plugins without Xcode's prompt, and skip signing, which rejects the WireTests bundle.
SIMULATOR ?= platform=iOS Simulator,name=iPhone 18 Pro
comma := ,
test-simulator-unit: ## Core unit tests on an Apple Simulator: FILTER=NetstackTests,WireTests SIMULATOR='<xcodebuild destination>'
	xcodebuild test -scheme swift-tailscale-Package -destination '$(SIMULATOR)' \
	  -derivedDataPath .build/validation/simulator $(if $(JOBS),-jobs $(JOBS)) \
	  -onlyUsePackageVersionsFromResolvedFile -skipMacroValidation -skipPackagePluginValidation \
	  $(foreach test,$(subst $(comma), ,$(FILTER)),'-only-testing:$(test)') CODE_SIGNING_ALLOWED=NO $(ARGS)

# macOS with Xcode only. A device build includes 32-bit arm64_32, which no Simulator
# builds; it has no String.utf8Span and no 128-bit atomics.
build-watchos: ## Core build for watchOS devices, arm64 and 32-bit arm64_32
	xcodebuild build -scheme swift-tailscale-Package -destination generic/platform=watchOS \
	  -derivedDataPath .build/validation/watchos $(if $(JOBS),-jobs $(JOBS)) \
	  -onlyUsePackageVersionsFromResolvedFile -skipMacroValidation -skipPackagePluginValidation \
	  CODE_SIGNING_ALLOWED=NO $(ARGS)

lint: ## Strict swift-format lint of every tracked core Swift tree
	swift format lint --strict --recursive $(LINT_TREES)
	swift format lint --strict Package.swift

format: ## Format every tracked core Swift tree in place
	swift format format --in-place --recursive $(LINT_TREES)
	swift format format --in-place Package.swift

docs: ## Individual consumer DocC archives in .build/docs/consumer
	python3 scripts/docs.py consumer $(ARGS)

docs-contributor: ## Individual contributor DocC archives in .build/docs/contributor
	python3 scripts/docs.py contributor $(ARGS)

doc-links: ## Check relative Markdown links and anchors
	python3 scripts/checks/check-doc-links.py

tooling-test: ## Offline regressions for the repository tooling (no Swift build)
	@set -e; for test in $(TOOLING_TESTS); do echo "== $$test"; python3 "$$test"; done

checks: ## Ownership/lifetime compiler probes, IR checks and reference coverage maps
	python3 scripts/checks/check-ownership.py --all
	@set -e; for check in $(IR_CHECKS); do echo "== $$check"; scripts/checks/check-$$check.sh; done
	python3 scripts/checks/check-store-coverage.py
	python3 scripts/references/map-upstream-tests.py --check

dependencies: ## Verify manifest ranges, package copies and Foundation imports
	python3 scripts/checks/check-dependency-ranges.py
	python3 scripts/checks/check-package-copies.py
	python3 scripts/checks/check-foundation-imports.py

tooling-packages: ## Build the separate interop package and check its boundaries
	scripts/interop/build-interop.sh ControlMapInterop
	python3 scripts/checks/check-tooling-packages.py

fuzz-replay: ## Replay saved fuzz inputs under ASan
	scripts/fuzz-wire.sh --replay

reference: ## Fetch the development-only tailscale-rs checkout at its reviewed pin
	python3 scripts/references/fetch-tailscale-rs.py

reference-check: ## After a reference pin review: inventory, Rust harness, fixtures and evidence probes
	scripts/references/reference-check.sh

fixtures: ## Check every committed reference fixture reproduces (ARGS='write FAMILY' regenerates)
	python3 scripts/references/fixtures.py $(or $(ARGS),check)

go-toolchain: ## Install the pinned Go validation compiler into .build/tailscale-go
	python3 scripts/go_toolchain.py --install

test-wasm-filter: wasm-sdk ## Ordinary-Wasm packet filter compile and run with the reviewed Wasm SDK
	SWIFT_WASM_SDK="$(WASM_SDKS)/$(WASM_BUNDLE)/swift-$(WASM_SDK_VERSION)-RELEASE_wasm/wasm32-unknown-wasip1" \
	  scripts/checks/check-wasm-filter.sh

bench-list: ## List the matched Swift/Rust component benchmark suites
	python3 scripts/benchmarks/bench.py list

bench: ## Run a component suite: SUITE=... CANDIDATE=... [ARGS='--guard B --all']
	python3 scripts/benchmarks/bench.py run '$(SUITE)' '$(CANDIDATE)' $(ARGS)

bench-guard: ## Compare a capture with a saved baseline: BASELINE=... CANDIDATE=...
	python3 scripts/benchmarks/bench.py guard '$(BASELINE)' '$(CANDIDATE)' $(ARGS)

interop-list: ## List the live interoperability scenarios and their prerequisites
	python3 scripts/interop/live.py list

interop: ## Run one live interop scenario: SCENARIO=... [ARGS='--profile asan --dry-run']
	python3 scripts/interop/live.py run '$(SCENARIO)' $(ARGS)

# The full local correctness gate. It stops at the first failure; each step is
# also its own target. Benchmarks, Wasm and live interop run separately.
ci: ## Full local correctness gate (debug/release/ASan/TSan, lint, checks, fuzz replay)
	swift --version
	$(MAKE) dependencies tooling-test doc-links build tooling-packages test
	$(MAKE) lint checks test-release
	$(MAKE) test-asan test-tsan fuzz-replay

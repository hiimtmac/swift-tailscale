# Shared make targets for every swift-* package. A package's Makefile sets
# CORE (the swift-tailscale checkout; the sibling directory in the monorepo and
# in CI) and includes this file, then adds its own targets:
#
#   CORE ?= ../swift-tailscale
#   include $(CORE)/scripts/package.mk
#
# CI runs exactly these targets after installing the toolchain ("setup, then
# make TARGET"), so every CI job can be reproduced locally with the same
# command.
#
# A package tracks no lockfile (a library's never reaches its consumers), so
# SwiftPM resolves from the manifest: sibling swift-tailscale packages from
# GitHub, or their working copies when TAILSCALE_LOCAL_DEPS is set.

CORE ?= ../swift-tailscale
PYTHON ?= python3
# Build parallelism: unset uses each tool's default; JOBS=N (or SWIFT_TAILSCALE_JOBS)
# limits swift, cargo and go builds, including those the scripts run.
JOBS ?= $(SWIFT_TAILSCALE_JOBS)
ifneq ($(JOBS),)
export SWIFT_TAILSCALE_JOBS := $(JOBS)
endif
JOBS_FLAG := $(if $(JOBS),--jobs $(JOBS))
# Swift Testing filter: make test FILTER=SomeTests
FILTER ?=
# Extra arguments for the selected runner: make test ARGS='--skip Slow'
ARGS ?=

SWIFT_FILTER := $(if $(FILTER),--filter '$(FILTER)')
# Every Swift tree this package tracks, plus its manifest.
PACKAGE_LINT_TREES ?= $(wildcard Sources Tests Validation Benchmarks Examples)

.DEFAULT_GOAL := help
.NOTPARALLEL:
.PHONY: help build test test-release test-asan test-tsan lint format tooling-test interop interop-list

help: ## List targets
	@awk -F':.*## ' '/^[a-z][a-z-]*:.*## / { printf "make %-16s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)
	@printf '\nVariables: JOBS=%s (empty: tool default) FILTER=<swift test filter> ARGS=<extra arguments> ANDROID_ARCH=%s\n' '$(JOBS)' '$(ANDROID_ARCH)'

build: ## Debug build
	swift build $(JOBS_FLAG) $(ARGS)

# Parallel: adapters have no CPU-bound fuzz replays (see the core Makefile).
test: ## Debug test suite (narrow with FILTER=...)
	swift test $(JOBS_FLAG) $(SWIFT_FILTER) $(ARGS)

test-release: ## Release-mode test suite
	swift test -c release $(JOBS_FLAG) $(SWIFT_FILTER) $(ARGS)

# Swift Testing only: the empty XCTest runner leaks in the Linux Swift 6.4 runtime.
# A package sets ASAN_ENVIRONMENT before including this file to configure its own
# run, for example to apply its reviewed LeakSanitizer suppressions.
ASAN_ENVIRONMENT ?=
test-asan: ## AddressSanitizer test suite
	$(ASAN_ENVIRONMENT) swift test --sanitize address --disable-xctest $(JOBS_FLAG) --no-parallel $(SWIFT_FILTER) $(ARGS)

test-tsan: ## ThreadSanitizer suite with the reviewed narrow exceptions and instrumentation checks
	$(PYTHON) $(CORE)/scripts/test-tsan.py --package-path "$(CURDIR)" $(SWIFT_FILTER) $(ARGS)

lint: ## Strict swift-format lint of every tracked Swift tree
	swift format lint --strict --recursive $(PACKAGE_LINT_TREES)
	swift format lint --strict Package.swift

# A package's offline tooling regressions, scripts/tests/test-*.py, run with the
# core's checkout in SWIFT_TAILSCALE_CORE.
PACKAGE_TOOLING_TESTS ?= $(sort $(wildcard scripts/tests/test-*.py))
tooling-test: ## Offline regressions for this package's scripts
	@set -e; for test in $(PACKAGE_TOOLING_TESTS); do echo "== $$test"; \
		SWIFT_TAILSCALE_CORE="$(abspath $(CORE))" $(PYTHON) "$$test"; done

# Live interop scenarios this package owns, scripts/interop_*.py, run by the
# core's harness, which registers the modules SWIFT_TAILSCALE_INTEROP_SCENARIOS lists.
INTEROP_SCENARIOS ?= $(sort $(wildcard $(CURDIR)/scripts/interop_*.py))
INTEROP = SWIFT_TAILSCALE_INTEROP_SCENARIOS="$(subst $(eval) ,:,$(strip $(INTEROP_SCENARIOS)))" \
	$(PYTHON) $(CORE)/scripts/interop/live.py
interop-list: ## List the live interop scenarios, the core's and this package's
	$(INTEROP) list

interop: ## Run one live interop scenario: SCENARIO=... [ARGS='--output ...']
	$(INTEROP) run '$(SCENARIO)' $(ARGS)

format: ## Format every tracked Swift tree in place
	swift format format --in-place --recursive $(PACKAGE_LINT_TREES)
	swift format format --in-place Package.swift

include $(CORE)/scripts/android.mk $(CORE)/scripts/container.mk

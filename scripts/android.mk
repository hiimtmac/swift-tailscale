# Android targets shared by the core Makefile and scripts/package.mk.
# Expects CORE (the swift-tailscale checkout), PYTHON, FILTER-derived
# SWIFT_FILTER and ARGS from the including Makefile.

# Android cross-compilation target: aarch64 (devices, Apple-silicon emulators) or x86_64 (emulators on x86_64 hosts)
ANDROID_ARCH ?= aarch64

.PHONY: build-android test-android

build-android: ## Cross-compile the package and its tests for Android (pinned Swift SDK and NDK)
	$(PYTHON) $(CORE)/scripts/android.py build --package-path "$(CURDIR)" --arch $(ANDROID_ARCH) $(ARGS)

test-android: ## Cross-compile, then run the tests on the attached adb device or emulator
	$(PYTHON) $(CORE)/scripts/android.py test --package-path "$(CURDIR)" --arch $(ANDROID_ARCH) $(SWIFT_FILTER) $(ARGS)

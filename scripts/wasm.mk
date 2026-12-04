# The reviewed Swift Wasm SDK, shared by the core and the browser and example packages.
# Expects CORE (the swift-tailscale checkout) from the including Makefile.

WASM_SDK_VERSION ?= 6.4.3
WASM_SDK_SHA256 ?= 5f24408dc9737ce4cb23b7e3ed4306cabfa02cc02f22ab260b14579b955d4b12
WASM_SDKS ?= $(abspath $(CORE))/.build/embedded-sdk
WASM_BUNDLE := swift-$(WASM_SDK_VERSION)-RELEASE_wasm.artifactbundle

.PHONY: wasm-sdk
wasm-sdk: ## Install the reviewed Swift Wasm SDK into the core's .build/embedded-sdk (once)
	@if [ ! -d "$(WASM_SDKS)/$(WASM_BUNDLE)" ]; then \
	  mkdir -p "$(WASM_SDKS)" && \
	  curl -fL https://download.swift.org/swift-$(WASM_SDK_VERSION)-release/wasm-sdk/swift-$(WASM_SDK_VERSION)-RELEASE/$(WASM_BUNDLE).tar.gz \
	    -o "$(WASM_SDKS)/$(WASM_BUNDLE).tar.gz" && \
	  echo '$(WASM_SDK_SHA256)  $(WASM_SDKS)/$(WASM_BUNDLE).tar.gz' | shasum -a 256 -c - && \
	  tar -xzf "$(WASM_SDKS)/$(WASM_BUNDLE).tar.gz" -C "$(WASM_SDKS)"; \
	fi
	@echo "Wasm SDK: $(WASM_SDKS)/$(WASM_BUNDLE)"

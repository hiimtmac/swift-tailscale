#!/usr/bin/env bash
# Build a local interop executable; stdout is only its path.
# Run in the repository's bounded scope. Keep every runtime module instrumented.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
product="${1:?Usage: scripts/interop/build-interop.sh PRODUCT}"
case "$product" in
  TunnelInterop|DERPInterop|ControlNoiseInterop|ControlRegistrationInterop|ControlMapInterop|DiscoCryptoInterop|NetstackDeviceInterop|TailcatInterop) ;;
  *) echo 'Unsupported interop product' >&2; exit 64 ;;
esac
configuration="${SWIFT_TAILSCALE_INTEROP_CONFIGURATION:-debug}"
case "$configuration" in
  debug|release) ;;
  *) echo 'Unsupported configuration' >&2; exit 64 ;;
esac
case "${SWIFT_TAILSCALE_INTEROP_SANITIZER:-}" in
  thread)
    exec python3 scripts/test-tsan.py --interop-product "$product" --configuration "$configuration"
    ;;
  address) profile=asan; options=(--sanitize address) ;;
  '') profile=build; options=() ;;
  *) echo 'Unsupported sanitizer' >&2; exit 64 ;;
esac
build="$(python3 scripts/validation_cache.py interop "$profile" --configuration "$configuration")"
options+=(--package-path Validation/Interop --scratch-path "$build" ${SWIFT_TAILSCALE_JOBS:+--jobs "$SWIFT_TAILSCALE_JOBS"} --configuration "$configuration")
# Build all eight small entry points against the shared support module. The
# package copies the core manifest; build the entry points explicitly so
# unrelated development targets are not selected.
for entry in TunnelInterop DERPInterop ControlNoiseInterop ControlRegistrationInterop \
  ControlMapInterop DiscoCryptoInterop NetstackDeviceInterop TailcatInterop; do
  swift build "${options[@]}" --product "$entry" >&2
done
python3 scripts/checks/check-new-codable-dependency.py --checkout-root "$build/checkouts" >&2
bin="$(swift build "${options[@]}" --show-bin-path)"
printf '%s/%s\n' "$bin" "$product"

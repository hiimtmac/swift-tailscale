#!/usr/bin/env bash
# Run in the normal bounded scope with no concurrent builds.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
mode="${1:-debug}"
regressions_only=false
if [[ "${2:-}" == --regressions-only && $# -eq 2 ]]; then
  regressions_only=true
elif [[ $# -gt 1 ]]; then
  echo 'Usage: scripts/checks/check-new-codable.sh [debug|release|asan|tsan] [--regressions-only]' >&2
  exit 64
fi
flags=()
case "$mode" in
  debug) ;;
  release) flags=(-c release) ;;
  asan) flags=(--sanitize address) ;;
  tsan) ;;
  *) echo 'Usage: scripts/checks/check-new-codable.sh [debug|release|asan|tsan] [--regressions-only]' >&2; exit 64 ;;
esac
# Project regressions retained from JSONComparison use the external product.
# Dependency-owned suites are not part of project validation (2026-10-16 policy).
swift package resolve
python3 scripts/checks/check-new-codable-dependency.py
python3 scripts/prepare-new-codable-validation.py
swift format lint --strict --recursive scripts/new-codable
label=runtime
package="$PWD/.build/new-codable-validation/Runtime"
profile=test
if [[ "$mode" == asan ]]; then profile=asan; fi
scratch="$(python3 scripts/validation_cache.py "$label" "$profile")"
if [[ "$mode" == tsan ]]; then
  python3 scripts/test-tsan.py --package-path "$package" --upstream-suite "${label}"
else
  swift package --package-path "$package" --scratch-path "$scratch" resolve
  python3 scripts/checks/check-new-codable-dependency.py --checkout-root "$scratch/checkouts"
  swift test --package-path "$package" --scratch-path "$scratch" \
    --build-system native ${SWIFT_TAILSCALE_JOBS:+--jobs "$SWIFT_TAILSCALE_JOBS"} --no-parallel --disable-xctest \
    --force-resolved-versions "${flags[@]}"
fi
if [[ "$mode" != tsan ]]; then
  python3 scripts/checks/check-new-codable-dependency.py --checkout-root "$scratch/checkouts"
fi
python3 scripts/checks/check-new-codable-dependency.py
if [[ "$regressions_only" == false ]]; then
  if [[ "$mode" == tsan ]]; then
    python3 scripts/test-tsan.py
  else
    scripts/validation-swift.py test ${SWIFT_TAILSCALE_JOBS:+--jobs "$SWIFT_TAILSCALE_JOBS"} --no-parallel --disable-xctest "${flags[@]}"
  fi
fi

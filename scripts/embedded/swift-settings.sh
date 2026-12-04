# Shared project settings for the ordinary Wasm filter check.
# Keep aligned with Package.swift.
settings=(
  -swift-version 6
  -strict-concurrency=complete
  -strict-memory-safety
  -enable-experimental-feature Lifetimes
  -enable-upcoming-feature ExistentialAny
  -enable-upcoming-feature InternalImportsByDefault
  -enable-upcoming-feature MemberImportVisibility
  -enable-upcoming-feature ImmutableWeakCaptures
  -enable-upcoming-feature NonisolatedNonsendingByDefault
  -enable-upcoming-feature InferIsolatedConformances
  -wmo -O -parse-as-library
  -package-name swift_tailscale
)

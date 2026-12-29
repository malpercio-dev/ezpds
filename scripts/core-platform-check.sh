#!/usr/bin/env bash
# Fail if crates/obsign-core names a platform: an Apple crate, tauri, or the console's
# ios-device-key in its manifest, or a target_os / target_vendor condition in its manifest or
# source (ADR-0039: platform code belongs to the shell or a platform crate).
#
# `just wasm-check` proves the same rule by compiling, but a dependency or item gated to iOS is
# compiled out on wasm and passes it. This reads the text instead, so the gate is no obstacle.
# Whole-line comments are skipped; they may name what is forbidden.
set -euo pipefail

cd "$(dirname "$0")/.."

core=crates/obsign-core
crates='(objc2[a-z0-9_-]*|block2|security-framework(-sys)?|system-configuration(-sys)?|tauri[a-z0-9_-]*|ios-device-key)'
condition='target_(os|vendor)'

# Print `file:line:text` for non-comment lines of the given files matching an ERE.
find_code() {
  local pattern="$1"
  shift
  grep -nHE "$pattern" "$@" | grep -vE '^[^:]+:[0-9]+:[[:space:]]*(//|#([^![]|$))' || true
}

mapfile -t sources < <(find "$core/src" -name '*.rs' | sort)
if [ ! -f "$core/Cargo.toml" ] || [ "${#sources[@]}" -eq 0 ]; then
  echo "✗ core-platform-check: $core has no manifest or source; did the crate move?" >&2
  exit 1
fi

hits="$(
  find_code "(^|[^a-z0-9_-])$crates([^a-z0-9_-]|\$)" "$core/Cargo.toml"
  find_code "$condition" "$core/Cargo.toml" "${sources[@]}"
)"

if [ -n "$hits" ]; then
  echo "✗ obsign-core must stay platform-free (ADR-0039); move this behind a platform trait:" >&2
  printf '%s\n' "$hits" >&2
  exit 1
fi

echo "✓ obsign-core names no Apple crate, tauri, or target_os condition"

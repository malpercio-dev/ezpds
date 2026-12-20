#!/usr/bin/env bash
# Print the workspace packages a change touches, plus every member that depends on one of them,
# one name per line. `just check-changed` lints and tests exactly these instead of the workspace.
#
# The change is everything since BASE (default origin/main): committed, staged, unstaged, and
# untracked files. A file inside a member's directory touches that member; a file that can change
# how every crate builds (the root manifests, the lockfile, the toolchain pin, cargo/clippy/nextest
# config, a vendored patch) touches all of them. Anything else (docs, apps' frontends, tools/)
# touches none — `just checks` still covers those.
#
# Off macOS the two iOS apps are left out, as `just ci-pds` leaves them out: they need the Apple
# toolchain.
#
# Usage: scripts/changed-packages.sh [BASE]
set -euo pipefail
cd "$(dirname "$0")/.."

base="${1:-origin/main}"
merge_base="$(git merge-base "$base" HEAD)"

changed="$(
  {
    git diff --name-only "$merge_base"
    git ls-files --others --exclude-standard
  } | sort -u
)"
[ -n "$changed" ] || exit 0

# name<TAB>dir<TAB>comma-separated workspace path dependencies
members="$(
  cargo metadata --no-deps --format-version 1 --locked |
    jq -r --arg root "$PWD/" '.packages[] |
      [.name,
       (.manifest_path | ltrimstr($root) | rtrimstr("/Cargo.toml")),
       ([.dependencies[] | select(.path) | .name] | unique | join(","))] | @tsv'
)"

skip_apple() {
  [ "$(uname -s)" != Darwin ] && { [ "$1" = identity-wallet ] || [ "$1" = admin-companion ]; }
}

emit() {
  local name
  while IFS=$'\t' read -r name _ _; do
    skip_apple "$name" || echo "$name"
  done <<<"$members" | sort -u
}

declare -A touched=()
while IFS= read -r file; do
  case "$file" in
    Cargo.toml | Cargo.lock | rust-toolchain.toml | clippy.toml | .cargo/* | .config/nextest.toml | vendor/*)
      emit
      exit 0
      ;;
  esac
  best="" best_len=0
  while IFS=$'\t' read -r name dir _; do
    case "$file" in
      "$dir"/*)
        if [ "${#dir}" -gt "$best_len" ]; then best="$name" best_len="${#dir}"; fi
        ;;
    esac
  done <<<"$members"
  [ -z "$best" ] || touched["$best"]=1
done <<<"$changed"

# Close over reverse dependencies: a member whose path deps include a touched one is touched too.
grew=1
while [ "$grew" -eq 1 ]; do
  grew=0
  while IFS=$'\t' read -r name _ deps; do
    [ -z "${touched[$name]:-}" ] || continue
    for dep in ${deps//,/ }; do
      if [ -n "${touched[$dep]:-}" ]; then
        touched["$name"]=1
        grew=1
        break
      fi
    done
  done <<<"$members"
done

for name in "${!touched[@]}"; do
  skip_apple "$name" || echo "$name"
done | sort

#!/usr/bin/env bash
# SessionStart hook for Claude Code cloud sessions (.claude/settings.json). A no-op anywhere
# else: a workstation or CI runner gets its tools from the Nix dev shell or the workflow.
#
# A fresh cloud container has neither the dev shell nor `just`, and its first `cargo` call makes
# rustup install every target rust-toolchain.toml lists (iOS, macOS, aarch64 Linux) though only
# the Linux PDS lane can build here. This installs the pinned just and cargo-nextest, installs the
# pinned toolchain with just the targets `just ci-pds` needs, and pins RUSTUP_TOOLCHAIN for the
# session so rustup stops reading the file's target list.
set -euo pipefail

[ "${CLAUDE_CODE_REMOTE:-}" = "true" ] || exit 0

root="${CLAUDE_PROJECT_DIR:-$(git -C "$(dirname "$0")" rev-parse --show-toplevel)}"
bin="$HOME/.local/bin"

log() { echo "cloud-session-setup: $*" >&2; }

for tool in just nextest; do
  "$root/scripts/install-tool.sh" "$tool" "$bin" >/dev/null || log "could not install $tool"
done

channel="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$root/rust-toolchain.toml")"
if command -v rustup >/dev/null 2>&1 && [ -n "$channel" ]; then
  # wasm32 backs `just wasm-check`, part of `just ci-pds`.
  rustup toolchain install "$channel" --profile minimal \
    --component rustfmt,clippy \
    --target x86_64-unknown-linux-gnu,wasm32-unknown-unknown >/dev/null 2>&1 ||
    log "could not install Rust $channel"
fi

if [ -n "${CLAUDE_ENV_FILE:-}" ]; then
  {
    echo "export PATH=\"$bin:\$PATH\""
    [ -n "$channel" ] && echo "export RUSTUP_TOOLCHAIN=$channel"
  } >> "$CLAUDE_ENV_FILE"
fi

#!/usr/bin/env bash
# Install the pinned just release into DIR, verified against its published checksum.
#
# The one place the just version lives: CI's .github/actions/setup-just and the cloud-session
# hook (scripts/cloud-session-setup.sh) both call this. Keep it in lockstep with the dev shell's
# just (`just --version` in `nix develop`); on a bump, copy both lines from the release's
# SHA256SUMS. A direct download rather than extractions/setup-just, which lists every release
# through the GitHub API on each run and fails whenever that call comes back empty.
#
# Usage: scripts/install-just.sh DIR   (a no-op when DIR/just is already the pinned version)
set -euo pipefail

JUST_VERSION=1.46.0
SHA256_LINUX_X64=79966e6e353f535ee7d1c6221641bcc8e3381c55b0d0a6dc6e54b34f9db36eaa
SHA256_MACOS_ARM64=438eaf6468a115aa7db93e501cc7e3272f453f6b7083be3863adfab546b23358

dest="${1:?usage: install-just.sh DIR}"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) target=x86_64-unknown-linux-musl; sha="$SHA256_LINUX_X64" ;;
  Darwin-arm64) target=aarch64-apple-darwin; sha="$SHA256_MACOS_ARM64" ;;
  *) echo "install-just: no pinned just build for $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac

if [ -x "$dest/just" ] && [ "$("$dest/just" --version)" = "just $JUST_VERSION" ]; then
  exit 0
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
archive="just-${JUST_VERSION}-${target}.tar.gz"
curl -fsSL --retry 3 -o "$tmp/$archive" \
  "https://github.com/casey/just/releases/download/${JUST_VERSION}/${archive}"
if command -v sha256sum >/dev/null 2>&1; then
  echo "${sha}  $tmp/$archive" | sha256sum -c - >/dev/null
else
  echo "${sha}  $tmp/$archive" | shasum -a 256 -c - >/dev/null
fi
mkdir -p "$dest"
tar -xzf "$tmp/$archive" -C "$tmp" just
mv "$tmp/just" "$dest/just"
"$dest/just" --version

#!/usr/bin/env bash
# Install a pinned prebuilt dev tool into DIR, verified against its published checksum.
#
# The one place these pins live: CI (.github/actions/setup-just, ci.yml's nextest step) and the
# cloud-session hook (scripts/cloud-session-setup.sh) all call this. Keep each in lockstep with
# the dev shell's copy (`<tool> --version` in `nix develop`); on a bump, take the checksums from
# the release's assets. A direct download rather than a setup action that lists every release
# through the GitHub API on each run and fails whenever that call comes back empty.
#
# Usage: scripts/install-tool.sh just|nextest DIR   (a no-op when DIR already has that version)
set -euo pipefail

tool="${1:?usage: install-tool.sh just|nextest DIR}"
dest="${2:?usage: install-tool.sh just|nextest DIR}"
platform="$(uname -s)-$(uname -m)"

case "$tool" in
  just)
    version=1.46.0
    bin=just
    base="https://github.com/casey/just/releases/download/${version}"
    case "$platform" in
      Linux-x86_64)
        archive="just-${version}-x86_64-unknown-linux-musl.tar.gz"
        sha=79966e6e353f535ee7d1c6221641bcc8e3381c55b0d0a6dc6e54b34f9db36eaa ;;
      Darwin-arm64)
        archive="just-${version}-aarch64-apple-darwin.tar.gz"
        sha=438eaf6468a115aa7db93e501cc7e3272f453f6b7083be3863adfab546b23358 ;;
    esac
    version_line="just ${version}"
    ;;
  nextest)
    version=0.9.154
    bin=cargo-nextest
    base="https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-${version}"
    case "$platform" in
      Linux-x86_64)
        archive="cargo-nextest-${version}-x86_64-unknown-linux-gnu.tar.gz"
        sha=4168dffaa1d41dd9490c7027e4f59fe654d0a139cebcc96bf418d42c7c4b0e31 ;;
      Darwin-arm64)
        archive="cargo-nextest-${version}-universal-apple-darwin.tar.gz"
        sha=0418664e66de28e13d9e2cf8c3e0db947b2f59c6d5133c593538aef4e23f4ca8 ;;
    esac
    version_line="cargo-nextest ${version}"
    ;;
  *) echo "install-tool: unknown tool '$tool' (expected just or nextest)" >&2; exit 1 ;;
esac

if [ -z "${archive:-}" ]; then
  echo "install-tool: no pinned $tool build for $platform" >&2
  exit 1
fi

current() {
  if [ "$bin" = cargo-nextest ]; then "$dest/$bin" nextest --version; else "$dest/$bin" --version; fi
}
if [ -x "$dest/$bin" ] && [ "$(current | head -1 | cut -d' ' -f1-2)" = "$version_line" ]; then
  exit 0
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 3 -o "$tmp/$archive" "$base/$archive"
if command -v sha256sum >/dev/null 2>&1; then
  echo "${sha}  $tmp/$archive" | sha256sum -c - >/dev/null
else
  echo "${sha}  $tmp/$archive" | shasum -a 256 -c - >/dev/null
fi
mkdir -p "$dest"
tar -xzf "$tmp/$archive" -C "$tmp" "$bin"
mv "$tmp/$bin" "$dest/$bin"
current | head -1

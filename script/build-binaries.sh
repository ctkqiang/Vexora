#!/usr/bin/env bash
# Build single-file, cross-platform Vexora executables with OCRAN + CosmoRuby.
#
# The resulting .com files are Cosmopolitan APE binaries: the same file runs on
# Linux, macOS and Windows (x86-64 and ARM). Requires Ruby >= 3.3 on the build
# host, OCRAN (`gem install ocran`), curl and a POSIX shell.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

OUT_DIR=${1:-dist}
COSMO_RUBY=${COSMO_RUBY:-"$ROOT/.cache/ruby.com"}
COSMO_RUBY_URL=${COSMO_RUBY_URL:-"https://github.com/Largo/cosmoruby/releases/latest/download/ruby.com"}

if ! command -v ocran >/dev/null 2>&1; then
  echo "ocran is required: gem install ocran --no-document" >&2
  exit 1
fi

if [ ! -x "$COSMO_RUBY" ]; then
  echo "Downloading CosmoRuby from $COSMO_RUBY_URL"
  mkdir -p "$(dirname "$COSMO_RUBY")"
  curl -fsSL -o "$COSMO_RUBY" "$COSMO_RUBY_URL"
  chmod +x "$COSMO_RUBY"
fi

"$COSMO_RUBY" --version

VERSION=$(ruby -Ilib -e 'require "Vexora/version"; print Vexora::VERSION')
CLI_OUT="$OUT_DIR/vexora-${VERSION}-universal.com"
MCP_OUT="$OUT_DIR/vexora-mcp-${VERSION}-universal.com"
mkdir -p "$OUT_DIR"

echo "Building $CLI_OUT"
ocran --cosmo-ruby "$COSMO_RUBY" --output "$CLI_OUT" exe/vexora < /dev/null

echo "Building $MCP_OUT"
ocran --cosmo-ruby "$COSMO_RUBY" --output "$MCP_OUT" exe/vexora-mcp < /dev/null

if command -v sha256sum >/dev/null 2>&1; then
  SHA256=(sha256sum)
else
  SHA256=(shasum -a 256)
fi

(
  cd "$OUT_DIR"
  "${SHA256[@]}" "$(basename "$CLI_OUT")" "$(basename "$MCP_OUT")" > SHA256SUMS
)

echo "Release binaries written to $OUT_DIR:"
ls -lh "$OUT_DIR"

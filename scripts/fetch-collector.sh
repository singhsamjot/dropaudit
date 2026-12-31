#!/usr/bin/env bash
# Download the pinned OpenTelemetry Collector Contrib release used by dropaudit.
set -euo pipefail

version="0.167.0"
root="$(cd "$(dirname "$0")/.." && pwd)"
dest="${1:-$root/.cache/otelcol-contrib}"

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) arch="amd64" ;;
  aarch64|arm64) arch="arm64" ;;
  *) echo "unsupported architecture: $arch" >&2; exit 1 ;;
esac
case "$os" in
  linux|darwin) ;;
  *) echo "unsupported OS: $os" >&2; exit 1 ;;
esac

asset="otelcol-contrib_${version}_${os}_${arch}.tar.gz"
base="https://github.com/open-telemetry/opentelemetry-collector-releases/releases/download/v${version}"
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

curl -fsSL -o "$tmpdir/$asset" "$base/$asset"
curl -fsSL -o "$tmpdir/$asset.sha256" "$base/$asset.sha256"
(
  cd "$tmpdir"
  if command -v sha256sum >/dev/null 2>&1; then
    echo "$(cat "$asset.sha256")  $asset" | sha256sum -c -
  else
    echo "$(cat "$asset.sha256")  $asset" | shasum -a 256 -c -
  fi
  tar -xzf "$asset"
)
mkdir -p "$(dirname "$dest")"
mv "$tmpdir/otelcol-contrib" "$dest"
chmod +x "$dest"
"$dest" --version
echo "installed $dest"

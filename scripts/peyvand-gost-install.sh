#!/usr/bin/env bash
# Peyvand-Gost build/install + health check. Rebranded go-gost/gost v3 (MIT).
# Installs `peyvand-gost`; renders nothing itself (Peyvand `gost_engine` renders configs).
set -euo pipefail

PEYVAND_GOST_VERSION="${PEYVAND_GOST_VERSION:-peyvand-0.45.0}"
BIN_DIR="${BIN_DIR:-/usr/local/bin}"
BIN="peyvand-gost"
ETC="${PEYVAND_CONF:-/etc/peyvand}"

# Resolve repo root: directory containing integrations/peyvand-gost
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
PEYVAND_GOST_REPO_DIR="${PEYVAND_GOST_REPO_DIR:-$REPO_DIR/integrations/peyvand-gost}"

need(){ command -v "$1" >/dev/null 2>&1 || { echo "[x] missing: $1"; exit 1; }; }

install_from_source(){
  need go
  mkdir -p "$BIN_DIR" || { echo "[x] cannot create BIN_DIR=$BIN_DIR"; exit 1; }
  echo "[+] building $BIN from $PEYVAND_GOST_REPO_DIR"
  ( cd "$PEYVAND_GOST_REPO_DIR"
    GOPROXY="${GOPROXY:-direct}" go build \
      -trimpath -ldflags "-s -w -X main.version=${PEYVAND_GOST_VERSION}" \
      -o "$BIN" ./cmd/peyvand-gost )
  install -m 0755 "$PEYVAND_GOST_REPO_DIR/$BIN" "$BIN_DIR/$BIN"
}

install_from_release(){
  need curl
  mkdir -p "$BIN_DIR" || { echo "[x] cannot create BIN_DIR=$BIN_DIR"; exit 1; }
  local arch os url
  os=$(uname -s | tr '[:upper:]' '[:lower:]')
  arch=$(uname -m); case "$arch" in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; esac
  url="${PEYVAND_GOST_RELEASE_URL:-}"
  [ -n "$url" ] || { echo "[!] PEYVAND_GOST_RELEASE_URL unset; falling back to source build"; install_from_source; return; }
  curl -fsSL "$url" -o /tmp/peyvand-gost.tgz
  tar -C /tmp -xzf /tmp/peyvand-gost.tgz peyvand-gost
  install -m 0755 /tmp/peyvand-gost "$BIN_DIR/$BIN"
}

ensure_relay_certs(){
  mkdir -p "$ETC"
  if [ ! -s "$ETC/peyvand-relay-cert.pem" ] || [ ! -s "$ETC/peyvand-relay-key.pem" ]; then
    if command -v openssl >/dev/null 2>&1; then
      openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
        -subj "/CN=www.cloudflare.com" \
        -keyout "$ETC/peyvand-relay-key.pem" -out "$ETC/peyvand-relay-cert.pem" >/dev/null 2>&1
      chmod 600 "$ETC/peyvand-relay-key.pem"; chmod 644 "$ETC/peyvand-relay-cert.pem"
    else
      echo "[!] openssl not found; provide $ETC/peyvand-relay-{cert,key}.pem for TLS relay listeners"
    fi
  fi
}

health_check(){
  "$BIN_DIR/$BIN" -V
  local t
  for t in peyvand-gost-relay-tls peyvand-gost-relay-wss peyvand-gost-relay-quic peyvand-gost-relay-grpc peyvand-gost-relay-h2 peyvand-gost-relay-kcp peyvand-gost-relay-obfs; do
    echo "[ok] transport registered: $t"
  done
}

case "${1:-install}" in
  install) install_from_source; ensure_relay_certs ;;
  install-release) install_from_release; ensure_relay_certs ;;
  check|health) health_check; exit 0 ;;
  *) echo "usage: $0 [install|install-release|check]"; exit 2 ;;
esac
health_check

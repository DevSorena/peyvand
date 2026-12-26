#!/usr/bin/env bash
# Peyvand Tunnel - hardened one-line installer (SPEC -7)
#   bash <(curl -fsSL https://raw.githubusercontent.com/DevSorena/peyvand/main/install.sh)
# Flags:
#   --tune                 apply optional BBR/socket sysctl tuning (with backup)
#   --revert-tune          restore previous sysctl state, remove 99-peyvand.conf + 99-peyvand-tunnels.conf
#   --verify-attestation   require GitHub build provenance check (`gh attestation verify`)
#   --allow-unverified     continue when no checksum is published (default: fall back to a source build)
# Env overrides:
#   PEYVAND_HELPERS_REF=ref   (ref used to fetch peyvand-manager/-tui when the archive lacks them)
#   PEYVAND_REPO=owner/repo   PEYVAND_VERSION=v0.4.0 (default: latest)
#   --join CODE            install, then configure this server as Entry from the Exit join code
#   --join-bridge CODE     install, then configure this server as Bridge
#   PEYVAND_BIN=/path/to/peyvand   PEYVAND_BUILD=1   PEYVAND_NO_MENU=1
#   PEYVAND_WITH_HELPERS=0   skip all method-helper setup (frp/xray/backhaul/ssh/LTM/caps/sysctl)
#   PEYVAND_WITH_FRP=0 | PEYVAND_WITH_XRAY=0 | PEYVAND_WITH_BACKHAUL=0 | PEYVAND_WITH_SSH=0
#   PEYVAND_WITH_LTM=0 | PEYVAND_WITH_CAPS=0 | PEYVAND_WITH_SYSCTL_TUNNELS=0
#   PEYVAND_HELPERS_FORCE=1   reinstall frp/xray/backhaul even if present
#   PEYVAND_FRP_VERSION=0.72.1  PEYVAND_XRAY_VERSION=v26.11.9  PEYVAND_BACKHAUL_VERSION=v0.7.2
set -euo pipefail
umask 077   # state/config created here may hold keys: private by default

REPO="${PEYVAND_REPO:-DevSorena/peyvand}"
VERSION="${PEYVAND_VERSION:-latest}"
PREFIX="${PREFIX:-/usr/local/bin}"
STATE_DIR="/var/lib/peyvand"
SYSCTL_FILE="/etc/sysctl.d/99-peyvand.conf"
SYSCTL_BACKUP="/etc/peyvand/sysctl.backup"
DO_TUNE=0
REVERT_TUNE=0
VERIFY_ATTEST=0
ALLOW_UNVERIFIED=0
LOG="/var/log/peyvand-install.log"
TRUST_STATUS="unknown"
RESOLVED_COMMIT=""
ARTIFACT_SHA256=""

MIRROR=""
JOIN=""
JOIN_BRIDGE=""
JOIN_MODE=""
usage() { sed -n '2,19p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//' || true; }
need_arg() { [ "$2" -ge 2 ] || { echo "option $1 needs a value" >&2; exit 2; }; }
while (( $# )); do
  case "$1" in
    --tune) DO_TUNE=1; shift ;;
    --revert-tune) REVERT_TUNE=1; shift ;;
    --verify-attestation) VERIFY_ATTEST=1; shift ;;
    --allow-unverified) ALLOW_UNVERIFIED=1; shift ;;
    --from-source) PEYVAND_BUILD=1; shift ;;
    --local) need_arg "$1" $#; PEYVAND_BIN="$2"; shift 2 ;;
    --local=*) PEYVAND_BIN="${1#*=}"; shift ;;
    --mirror) need_arg "$1" $#; MIRROR="$2"; shift 2 ;;
    --mirror=*) MIRROR="${1#*=}"; shift ;;
    --join) need_arg "$1" $#; JOIN="$2"; shift 2 ;;
    --join=*) JOIN="${1#*=}"; shift ;;
    --join-bridge) need_arg "$1" $#; JOIN_BRIDGE="$2"; shift 2 ;;
    --join-bridge=*) JOIN_BRIDGE="${1#*=}"; shift ;;
    --mode) need_arg "$1" $#; JOIN_MODE="$2"; shift 2 ;;
    --mode=*) JOIN_MODE="${1#*=}"; shift ;;
    -h|--help) usage; exit 0 ;;
    # a mistyped flag used to be ignored silently (e.g. --revert-tun would install instead of revert)
    *) echo "unknown option: $1  (see --help)" >&2; exit 2 ;;
  esac
done

c_ok=$'\e[32m'; c_err=$'\e[31m'; c_inf=$'\e[36m'; c_off=$'\e[0m'
say()  { printf '%s[*]%s %s\n' "$c_inf" "$c_off" "$*"; }
ok()   { printf '%s[+]%s %s\n' "$c_ok" "$c_off" "$*"; }
die()  { printf '%s[x]%s %s\n' "$c_err" "$c_off" "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Run as root (sudo -i, then re-run)."
[ "$(uname -s)" = Linux ] || die "Linux only."
touch "$LOG" 2>/dev/null && chmod 0600 "$LOG" 2>/dev/null || true

if [ "$REVERT_TUNE" -eq 1 ]; then
  n=0
  if [ -f "$SYSCTL_BACKUP" ]; then
    while IFS= read -r line; do
      k="${line%% = *}"; v="${line#* = }"
      [ -n "$k" ] && sysctl -w "$k=$v" >/dev/null 2>&1 && n=$((n+1))
    done < "$SYSCTL_BACKUP"
    ok "Restored $n original kernel values from $SYSCTL_BACKUP"
  fi
  rm -f "$SYSCTL_FILE" "$SYSCTL_BACKUP" /etc/sysctl.d/99-peyvand-bbr.conf /etc/sysctl.d/99-peyvand-tunnels.conf
  sysctl --system >/dev/null 2>&1 || true
  ok "Removed Peyvand sysctl files and reloaded system defaults."
  exit 0
fi

command -v systemctl >/dev/null || die "systemd is required."
[ "$REPO" != "OWNER/peyvand" ] || die "Set PEYVAND_REPO=owner/repo before running."
# Custom PREFIX may not exist yet (default /usr/local/bin always does): create it
# up front, before any backup/install writes into it, and fail clearly if we cannot.
mkdir -p "$PREFIX" 2>/dev/null || die "Cannot create install directory PREFIX=$PREFIX (check the path and permissions)."
[ -d "$PREFIX" ] || die "PREFIX=$PREFIX exists but is not a directory."

case "$(uname -m)" in
  x86_64|amd64)  ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "Unsupported CPU: $(uname -m)" ;;
esac

need() { command -v "$1" >/dev/null 2>&1; }
need curl || need wget || {
  # try to install curl automatically (Debian/Ubuntu, RHEL family, Alpine)
  say "curl/wget missing - installing curl..."
  if need apt-get; then apt-get update -qq >>"$LOG" 2>&1 || true; DEBIAN_FRONTEND=noninteractive apt-get install -y curl ca-certificates >>"$LOG" 2>&1
  elif need dnf; then dnf install -y curl ca-certificates >>"$LOG" 2>&1
  elif need yum; then yum install -y curl ca-certificates >>"$LOG" 2>&1
  elif need apk; then apk add --no-cache curl ca-certificates >>"$LOG" 2>&1
  fi
  need curl || die "Install curl first (apt install curl)."
}
need tar || die "tar is required."
need sha256sum || die "sha256sum (coreutils) is required."
fetch() {
  if need curl; then curl -fsSL --retry 3 --connect-timeout 15 -o "$2" "$1"
  else wget -q -O "$2" "$1"; fi
}


# Print the sha256 for file $1 found in checksum text on stdin (checksums.txt style or a bare hash).
pick_sha256() {
  local name="$1" text h; text="$(cat)"
  h="$(printf '%s\n' "$text" | grep -F -- "$name" | grep -oiE '\b[0-9a-f]{64}\b' | head -1)"
  if [ -z "$h" ] && [ "$(printf '%s\n' "$text" | grep -ciE '^[0-9a-f]{64}')" = 1 ]; then
    h="$(printf '%s\n' "$text" | grep -oiE '^[0-9a-f]{64}' | head -1)"
  fi
  echo "${h,,}"
}
# Look for the expected hash in: GitHub release asset digest, <asset>.sha256, checksums.txt,
# sha256sums.txt, SHA256SUMS. Returns 0 verified, 1 MISMATCH (fatal), 2 nothing published.
verify_archive() {
  local file="$1" name="$2" url="$3" expected="" src="" c="" actual json base="${3%/*}"
  if [ "$VERSION" != latest ]; then
    json="$(curl -fsS --max-time 10 "https://api.github.com/repos/$REPO/releases/tags/$VERSION" 2>/dev/null || true)"
  else
    json="$(curl -fsS --max-time 10 "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null || true)"
  fi
  if [ -n "$json" ]; then
    expected="$(printf '%s\n' "$json" | tr ',' '\n' | awk -v n="\"$name\"" '
      /"name":/ { cur = ($0 ~ n) }
      cur && /"digest": *"sha256:/ { sub(/.*sha256:/, ""); sub(/".*/, ""); print; exit }')"
    [ -n "$expected" ] && src="GitHub release digest"
  fi
  if [ -z "$expected" ]; then
    for c in "$url.sha256" "$base/checksums.txt" "$base/sha256sums.txt" "$base/SHA256SUMS"; do
      expected="$(curl -fsSL --max-time 10 "$c" 2>/dev/null | pick_sha256 "$name" || true)"
      [ -n "$expected" ] && { src="${c##*/}"; break; }
    done
  fi
  [ -n "$expected" ] || return 2
  actual="$(sha256sum "$file" | awk '{print $1}')"
  if [ "$actual" != "$expected" ]; then
    printf '%s[x]%s expected %s (%s)\n    got      %s\n' "$c_err" "$c_off" "$expected" "$src" "$actual" >&2
    return 1
  fi
  ok "SHA-256 verified ($src)"
}

TMP="$(mktemp -d)"
BACKUP="$(mktemp -d)"
trap 'rm -rf "$TMP" "$BACKUP"' EXIT

# Reserve state dir for Phase 3 Manifest anti-rollback (SPEC -2.3)
mkdir -p "$STATE_DIR" /etc/peyvand
chmod 0700 "$STATE_DIR" /etc/peyvand

backup_existing() {
  for f in peyvand peyvand-tui peyvand-manager peyvand-methods peyvand-doctor peyvand-web; do
    if [ -f "$PREFIX/$f" ]; then cp -a "$PREFIX/$f" "$BACKUP/$f"; fi
  done
  return 0
}

rollback_existing() {
  say "Rolling back previous installation..."
  for f in peyvand peyvand-tui peyvand-manager peyvand-methods peyvand-doctor peyvand-web; do
    if [ -f "$BACKUP/$f" ]; then install -m 0755 "$BACKUP/$f" "$PREFIX/$f"; fi
  done
  return 0
}

HELPERS_DONE=" "
install_from_dir() {
  local dir="$1" f installed=" "
  backup_existing
  if ! install -m 0755 "$dir/peyvand" "$PREFIX/peyvand"; then
    rollback_existing
    die "Failed to install peyvand binary."
  fi
  # peyvand-gost ships inside the release archive: gost:// and the relay-*
  # transports need it on BOTH servers, so it is not optional decoration.
  if [ -f "$dir/peyvand-gost" ]; then
    install -m 0755 "$dir/peyvand-gost" "$PREFIX/peyvand-gost" && HELPERS_DONE="$HELPERS_DONE peyvand-gost "
  fi
  for f in peyvand-tui peyvand-manager peyvand-methods peyvand-doctor peyvand-web; do
    if [ -f "$dir/$f" ]; then
      if ! install -m 0755 "$dir/$f" "$PREFIX/$f"; then
        # Roll back binary AND any newly-installed helpers so no mixed-version state remains
        for done_f in $installed; do
          [ -f "$BACKUP/$done_f" ] || rm -f "$PREFIX/$done_f"
        done
        rollback_existing
        die "Failed to install helper $f; rolled back full previous installation."
      fi
      installed="$installed$f "
      HELPERS_DONE="$HELPERS_DONE$f "
    fi
  done
  ARTIFACT_SHA256="$(sha256sum "$PREFIX/peyvand" | awk '{print $1}')"
  return 0
}

build_from_source() {
  say "Building from source (tag: $VERSION)..."
  need git || die "git is required to build from source."
  if ! need cargo; then
    say "Installing Rust toolchain (rustup, minimal profile)..."
    fetch https://sh.rustup.rs "$TMP/rustup.sh"
    sh "$TMP/rustup.sh" -y --profile minimal >/dev/null
    # shellcheck disable=SC1091
    . "$HOME/.cargo/env"
  fi
  # The default source fallback follows the published release too.
  local build_ref="$VERSION"
  if [ "$build_ref" = latest ]; then
    build_ref="$(curl -fsSL --max-time 12 "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null |
      sed -nE 's/.*"tag_name"[[:space:]]*:[[:space:]]*"(v[0-9]+\.[0-9]+\.[0-9]+)".*/\1/p' | head -1 || true)"
    if [ -z "$build_ref" ]; then
      build_ref=$(git ls-remote --tags --refs "https://github.com/$REPO.git" 'v*' |
        awk -F/ '$3 ~ /^v[0-9]+\.[0-9]+\.[0-9]+$/ {print $3}' | sort -V | tail -1 || true)
    fi
    [ -n "$build_ref" ] || die "No stable release tag was found. Set PEYVAND_VERSION to a published tag."
  fi
  git clone --depth 1 --branch "$build_ref" "https://github.com/$REPO.git" "$TMP/src"
  RESOLVED_COMMIT="$(git -C "$TMP/src" rev-parse HEAD 2>/dev/null || true)"
  TRUST_STATUS="source-build-locked"
  ( cd "$TMP/src" && { [ -f Cargo.lock ] || cargo generate-lockfile; } && cargo build --release --locked --features full )
  mkdir -p "$TMP/out"
  cp "$TMP/src/target/release/peyvand" "$TMP/out/"
  [ ! -f "$TMP/src/tests/methods.py" ] || cp "$TMP/src/tests/methods.py" "$TMP/out/peyvand-methods"
  if need go && [ -d "$TMP/src/integrations/peyvand-gost" ]; then
    say "Building peyvand-gost from source..."
    ( cd "$TMP/src/integrations/peyvand-gost" && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$TMP/out/peyvand-gost" ./cmd/peyvand-gost ) \
      || say "[!] peyvand-gost source build failed; gost methods will be unavailable until it is installed"
  fi
  for f in peyvand-tui peyvand-manager peyvand-methods peyvand-doctor peyvand-web; do
    [ ! -f "$TMP/src/scripts/$f" ] || cp "$TMP/src/scripts/$f" "$TMP/out/"
  done
  install_from_dir "$TMP/out"
}

if [ -n "${PEYVAND_BIN:-}" ]; then
  TRUST_STATUS="local-binary"
  say "Installing local binary $PEYVAND_BIN"
  mkdir -p "$TMP/out"
  cp "$PEYVAND_BIN" "$TMP/out/peyvand"
  [ ! -f "$(dirname "$0")/tests/methods.py" ] || cp "$(dirname "$0")/tests/methods.py" "$TMP/out/peyvand-methods"
  for f in peyvand-tui peyvand-manager peyvand-methods peyvand-doctor peyvand-web; do
    if [ -f "$(dirname "$0")/scripts/$f" ]; then cp "$(dirname "$0")/scripts/$f" "$TMP/out/"; fi
  done
  install_from_dir "$TMP/out"
elif [ "${PEYVAND_BUILD:-0}" = 1 ]; then
  build_from_source
else
  if [ -n "$MIRROR" ]; then base="$MIRROR"
  elif [ "$VERSION" = latest ]; then base="https://github.com/$REPO/releases/latest/download"
  else base="https://github.com/$REPO/releases/download/$VERSION"; fi
  asset="peyvand-linux-$ARCH.tar.gz"
  say "Downloading $asset ($VERSION)..."
  if fetch "$base/$asset" "$TMP/$asset"; then
    rc=0; verify_archive "$TMP/$asset" "$asset" "$base/$asset" || rc=$?
    case "$rc" in
      0) TRUST_STATUS="checksum-verified" ;;
      1) die "Checksum mismatch - aborting." ;;
      *) if [ "$ALLOW_UNVERIFIED" -eq 1 ]; then
           TRUST_STATUS="UNVERIFIED(--allow-unverified)"
           say "No checksum published for $asset; continuing (--allow-unverified). sha256: $(sha256sum "$TMP/$asset" | awk '{print $1}')"
         else
           say "No checksum published for $asset; falling back to a --locked source build (or pass --allow-unverified)."
           build_from_source; asset=""
         fi ;;
    esac
  else
    asset=""; say "No prebuilt release found; falling back to --locked source build."; build_from_source
  fi
  if [ -n "$asset" ]; then
    if [ "$VERIFY_ATTEST" -eq 1 ]; then
      need gh || die "--verify-attestation requires GitHub CLI (gh)."
      gh attestation verify "$TMP/$asset" --repo "$REPO" || die "Attestation verification failed!"
      TRUST_STATUS="${TRUST_STATUS}+attestation-verified"
      ok "Build provenance attestation verified"
    fi
    tar -xzf "$TMP/$asset" -C "$TMP"
    # release tarballs contain a top-level peyvand-linux-<arch>/ directory
    if [ -x "$TMP/peyvand-linux-$ARCH/peyvand" ]; then
      install_from_dir "$TMP/peyvand-linux-$ARCH"
    else
      install_from_dir "$TMP"
    fi
  fi
fi

if [ "$DO_TUNE" -eq 1 ]; then
  # Back up the ORIGINAL values once; re-running --tune must not overwrite them with tuned values.
  [ -f "$SYSCTL_FILE" ] && [ -f "$SYSCTL_BACKUP" ] || sysctl -a 2>/dev/null | grep -E '^(net\.core\.default_qdisc|net\.ipv4\.tcp_congestion_control|net\.core\.[rw]mem_max|net\.ipv4\.tcp_[rw]mem|net\.ipv4\.tcp_sack|net\.ipv4\.tcp_keepalive_|net\.ipv4\.tcp_mtu_probing|net\.ipv4\.tcp_slow_start_after_idle)' > "$SYSCTL_BACKUP" || true
  chmod 600 "$SYSCTL_BACKUP" 2>/dev/null || true
  cat > "$SYSCTL_FILE" <<'SYSCTL'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
net.ipv4.tcp_sack = 1
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_keepalive_time = 30
net.ipv4.tcp_keepalive_intvl = 10
net.ipv4.tcp_keepalive_probes = 3
net.ipv4.tcp_slow_start_after_idle = 0
SYSCTL
  modprobe tcp_bbr 2>/dev/null || true
  grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null || {
    say "BBR is not available in kernel $(uname -r); keeping the current congestion control."
    sed -i '/tcp_congestion_control/d' "$SYSCTL_FILE"
  }
  sysctl --system >/dev/null 2>&1 || say "Some sysctl keys skipped (restricted kernel)."
  ok "Applied optional sysctl tuning (revert via: install.sh --revert-tune)"
fi

# Menu + dashboard helpers. They ship inside the verified archive / local checkout / source build;
# those copies are used as-is. Only a helper that this run did NOT install is fetched, and then from
# the SAME ref as the binary (the pinned tag, or main for "latest") - never unverified code from
# main on top of a pinned, checksum-verified install. Override with PEYVAND_HELPERS_REF.
HELPER_REF="${PEYVAND_HELPERS_REF:-}"
if [ -z "$HELPER_REF" ]; then if [ -n "$RESOLVED_COMMIT" ]; then HELPER_REF="$RESOLVED_COMMIT"; elif [ "$VERSION" = latest ]; then HELPER_REF=main; else HELPER_REF="$VERSION"; fi; fi
for f in peyvand-manager peyvand-tui; do
  case "$HELPERS_DONE" in *" $f "*) continue ;; esac
  if fetch "https://raw.githubusercontent.com/$REPO/$HELPER_REF/scripts/$f" "$TMP/$f" 2>/dev/null; then
    sed -i 's/\r$//' "$TMP/$f"
    if [ "$f" = peyvand-manager ] && ! bash -n "$TMP/$f"; then say "downloaded $f failed syntax check; keeping existing"; continue; fi
    if [ "$f" = peyvand-tui ] && command -v python3 >/dev/null 2>&1 && ! python3 -c 'import ast,sys; ast.parse(open(sys.argv[1]).read())' "$TMP/$f"; then say "downloaded $f failed syntax check; keeping existing"; continue; fi
    install -m 0755 "$TMP/$f" "$PREFIX/$f" && ok "Installed: $f ($HELPER_REF)"
  fi
done
command -v python3 >/dev/null 2>&1 || say "python3 not found: live dashboard (peyvand-tui) needs it; the text menu works without it."
# v0.15.1: the optional helper tools (peyvand-manager / -tui / -web / -doctor) are not part of
# this release; only the core binary is required. Never fail the install because they are absent.
[ -x "$PREFIX/peyvand" ] || die "peyvand binary was not installed."
ok "Installed: $("$PREFIX/peyvand" version 2>/dev/null || echo peyvand)"
echo "  Trust status         : $TRUST_STATUS${RESOLVED_COMMIT:+ (commit ${RESOLVED_COMMIT:0:12})}"
echo "  Binary SHA-256       : ${ARTIFACT_SHA256:-unknown}"
echo "  Host readiness check : peyvand doctor"
echo "  Generate keys        : peyvand keygen"
echo "  Menu                 : peyvand-manager"
[ ! -x "$PREFIX/peyvand-methods" ] || echo "  Local comparison     : peyvand-manager method-test"
echo "  Live dashboard       : peyvand-tui"
echo "  Help / all commands  : peyvand --help"
echo "  systemd unit samples : https://github.com/$REPO/tree/main/deploy/systemd"
# ---------- Peyvand-Gost (rebranded go-gost/gost v3, MIT; peyvand-gost-relay-* transports) ----------
# gost:// and every peyvand-gost-relay-* method need the peyvand-gost binary on BOTH
# servers. It used to be skipped silently (no Go / no local checkout on a curl|bash
# install), so gost only failed later at runtime. Now: archive copy -> release asset
# (checksum-verified) -> source build -> loud, explicit warning with the fix.
if [ "${PEYVAND_WITH_GOST:-1}" = 1 ]; then
  if [ -x "$PREFIX/peyvand-gost" ]; then
    ok "peyvand-gost installed: $("$PREFIX/peyvand-gost" -V 2>/dev/null | head -1 || echo present)"
  else
    GOST_ASSET="peyvand-gost-linux-$ARCH.tar.gz"
    if [ -n "$MIRROR" ]; then GOST_BASE="$MIRROR"
    elif [ "$VERSION" = latest ]; then GOST_BASE="https://github.com/$REPO/releases/latest/download"
    else GOST_BASE="https://github.com/$REPO/releases/download/$VERSION"; fi
    say "Installing peyvand-gost ($GOST_ASSET)..."
    if fetch "$GOST_BASE/$GOST_ASSET" "$TMP/$GOST_ASSET" 2>/dev/null; then
      rc=0; verify_archive "$TMP/$GOST_ASSET" "$GOST_ASSET" "$GOST_BASE/$GOST_ASSET" || rc=$?
      case "$rc" in
        0) ;;
        1) die "peyvand-gost checksum mismatch - aborting." ;;
        *) say "[!] No checksum published for $GOST_ASSET (older release?); installing unverified. sha256: $(sha256sum "$TMP/$GOST_ASSET" | awk '{print $1}')" ;;
      esac
      mkdir -p "$TMP/gost" && tar -xzf "$TMP/$GOST_ASSET" -C "$TMP/gost" peyvand-gost 2>/dev/null \
        && install -m 0755 "$TMP/gost/peyvand-gost" "$PREFIX/peyvand-gost" \
        && ok "peyvand-gost installed from release"
    fi
    if [ ! -x "$PREFIX/peyvand-gost" ]; then
      PEYVAND_INSTALL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
      if [ -f "$PEYVAND_INSTALL_DIR/scripts/peyvand-gost-install.sh" ] && command -v go >/dev/null 2>&1; then
        BIN_DIR="$PREFIX" PEYVAND_GOST_REPO_DIR="$PEYVAND_INSTALL_DIR/integrations/peyvand-gost" \
          bash "$PEYVAND_INSTALL_DIR/scripts/peyvand-gost-install.sh" install \
          && ok "peyvand-gost installed (source build)" || true
      fi
    fi
    if [ ! -x "$PREFIX/peyvand-gost" ]; then
      echo "[!] WARNING: peyvand-gost is NOT installed. Native Peyvand transports work,"
      echo "    but gost:// and peyvand-gost-relay-* will fail on this server."
      echo "    Fix: install Go and run scripts/peyvand-gost-install.sh install from a"
      echo "    Peyvand checkout, or re-run install.sh once the release asset is reachable."
      echo "    (Set PEYVAND_WITH_GOST=0 to silence this if you never use gost.)"
    fi
  fi
fi

# ---------- All-method helpers: frp / xray / backhaul / ssh / LTM / caps ----------
# One-line install must leave every method ready to configure, with no
# separate install step. Each helper is idempotent, individually opt-out-able
# (PEYVAND_WITH_FRP=0 etc., master switch PEYVAND_WITH_HELPERS=0), and
# non-fatal: a failed helper prints an explicit warning naming the methods
# that stay unavailable - it never fakes success and never kills a working
# core install. (Contrast the core binary / peyvand-gost above, where a
# checksum mismatch is fatal.) What an installer cannot finish (DNS zone
# delegation, peer IPs/tokens, H_DPI calibration) is printed as an exact
# next step in the summary below.
warn() { printf '%s[!]%s %s\n' "$c_err" "$c_off" "$*"; }
HELPER_SUMMARY=""
helper_note() { HELPER_SUMMARY="${HELPER_SUMMARY}  $1
"; }
helper_fail() { # $1 helper, $2 reason+fix, $3 methods affected
  warn "WARNING: $1 NOT ready: $2"
  warn "    Methods affected until fixed: $3"
  helper_note "$1: NOT READY - $2"
}

pkg_install() { # best-effort distro packages; returns 1 if no PM / failed
  if need apt-get; then
    apt-get update -qq >>"$LOG" 2>&1 || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y "$@" >>"$LOG" 2>&1
  elif need dnf; then dnf install -y "$@" >>"$LOG" 2>&1
  elif need yum; then yum install -y "$@" >>"$LOG" 2>&1
  elif need apk; then apk add --no-cache "$@" >>"$LOG" 2>&1
  else return 1; fi
}

install_method_tools() {
  # Tools the binary shells out to: ip (LTM/g6/wraps), wg, iptables, nft,
  # ping (readiness), iperf3 (LTM benchmark), setcap (ghost/spoof), unzip
  # (xray), python3 (tui/readiness), ssh client+server (ssh/sshfwd).
  local pkgs="" missing="" still="" u
  local with_ltm="${PEYVAND_WITH_LTM:-1}" with_ssh="${PEYVAND_WITH_SSH:-1}"
  # openssh policy: install client+server packages, but NEVER enable/start
  # sshd if it was not already running, and never touch sshd_config or keys.
  # Record the pre-install state (incl. Ubuntu's ssh.socket activation) so
  # a package postinst cannot silently turn this box into an ssh server.
  local sshd_present=0 sshd_was_running=0 sshd_was_enabled=0 sshd_installed_now=0
  if need sshd || [ -x /usr/sbin/sshd ]; then sshd_present=1; fi
  for u in ssh sshd ssh.socket; do
    if systemctl is-active -q "$u" 2>/dev/null; then sshd_was_running=1; fi
    if systemctl is-enabled -q "$u" 2>/dev/null; then sshd_was_enabled=1; fi
  done
  if [ "$with_ltm" = 1 ]; then
    need ip       || missing="$missing iproute2"
    need wg       || missing="$missing wireguard-tools"
    need iptables || missing="$missing iptables"
    need nft      || missing="$missing nftables"
    need ping     || missing="$missing iputils-ping"
    need iperf3   || missing="$missing iperf3"
    need setcap   || missing="$missing libcap2-bin"
    need modprobe || missing="$missing kmod"
  else
    # Caps (ghost/spoof raw engine) and spoof still need these even with
    # LTM off; previously PEYVAND_WITH_LTM=0 left install_caps without setcap.
    need setcap   || missing="$missing libcap2-bin"
    need wg       || missing="$missing wireguard-tools"
    need nft      || missing="$missing nftables"
  fi
  if [ "$with_ltm" = 1 ] || [ "${PEYVAND_WITH_XRAY:-1}" = 1 ]; then
    need unzip   || missing="$missing unzip"
    need python3 || missing="$missing python3"
  fi
  if [ "$with_ssh" = 1 ]; then
    [ -x /usr/bin/ssh ] || missing="$missing openssh-client"
    if [ "$sshd_present" = 0 ]; then missing="$missing openssh-server"; sshd_installed_now=1; fi
  fi
  if [ -n "$missing" ]; then
    if need dnf || need yum; then
      # RHEL-family package names differ for a few of these.
      pkgs="$(printf '%s' "$missing" | sed 's/iproute2/iproute/; s/iputils-ping/iputils/; s/libcap2-bin/libcap/; s/openssh-client/openssh-clients/')"
    elif need apk; then
      pkgs="$(printf '%s' "$missing" | sed 's/iputils-ping/iputils/; s/libcap2-bin/libcap/')"
    else pkgs="$missing"; fi
    say "Installing method helper tools:$pkgs"
    # shellcheck disable=SC2086
    pkg_install $pkgs || warn "package install had errors; checking what is present now (see $LOG)"
  fi
  if [ "$with_ltm" = 1 ]; then
    need ip       || still="$still ip(iproute2)"
    need wg       || still="$still wg(wireguard-tools)"
    need iptables || still="$still iptables"
    need nft      || still="$still nft(nftables)"
    need ping     || still="$still ping(iputils-ping)"
    need setcap   || still="$still setcap(libcap2-bin)"
    need iperf3   || still="$still iperf3"
    need modprobe || still="$still modprobe(kmod)"
  fi
  if [ "$with_ltm" = 1 ] || [ "${PEYVAND_WITH_XRAY:-1}" = 1 ]; then
    need unzip   || still="$still unzip"
    need python3 || still="$still python3"
  fi
  if [ "$with_ssh" = 1 ] && [ ! -x /usr/bin/ssh ]; then still="$still ssh(openssh-client)"; fi
  if [ -n "$still" ]; then
    helper_fail "LTM/ssh tools" "missing:$still - install them with your package manager, then re-run install.sh" \
      "gre/ipip/sit/gretap/vxlan/geneve/l2tp/wireguard/peyvand_light/g6 (ip), spoof (wg+nft), ssh/sshfwd (ssh), LTM benchmark (iperf3), kernel modules (kmod), xray extract (unzip/python3)"
  else
    ok "Method helper tools present"
    helper_note "LTM/ssh tools: present"
  fi
  if [ "$with_ssh" = 1 ]; then
    if need sshd || [ -x /usr/sbin/sshd ]; then
      if [ "$sshd_installed_now" = 1 ]; then
        # Undo any enable/start the package just did if sshd was not
        # already running/enabled before this install.
        if [ "$sshd_was_running" = 0 ]; then
          systemctl stop ssh sshd ssh.socket >>"$LOG" 2>&1 || true
        fi
        if [ "$sshd_was_enabled" = 0 ]; then
          systemctl disable ssh sshd ssh.socket >>"$LOG" 2>&1 || true
        fi
        if [ "$sshd_was_running" = 0 ]; then
          helper_note "sshd: package installed but left stopped/disabled (was not running before; sshd_config/keys untouched). If this box is the ssh peer: systemctl enable --now ssh (RHEL family: sshd)"
        else
          helper_note "sshd: installed; was already running, left as-is (sshd_config/keys untouched)"
        fi
      else
        helper_note "sshd: already present, left exactly as-is (sshd_config/keys untouched)"
      fi
    else
      helper_fail "sshd" "openssh-server not present - install it (or PEYVAND_WITH_SSH=0 if this box is never the ssh peer)" \
        "ssh:// carrier and the ssh pair-test row when this box is the peer"
    fi
  else
    helper_note "ssh: skipped (PEYVAND_WITH_SSH=0) - ssh/sshfwd methods unavailable until openssh is installed"
  fi
  return 0
}

install_kernel_modules() {
  # Same module list the binary itself modprobes (src/ltm/config.rs MODULES)
  # plus tun for peyvand_light. Containers/OpenVZ cannot load modules: that
  # is a host limit, reported per module, never hidden.
  local mods="ip_gre ip_tunnel ipip vxlan geneve ip6_gre sit l2tp_core l2tp_netlink l2tp_ip l2tp_eth wireguard tun"
  local loaded="" failed="" m
  if ! need modprobe; then
    helper_fail "kernel modules" "modprobe missing (install kmod); kernel tunnels cannot be created" \
      "gre/ipip/sit/gretap/vxlan/geneve/l2tp/wireguard/peyvand_light/g6"
    return 0
  fi
  for m in $mods; do
    if modprobe "$m" 2>>"$LOG"; then loaded="$loaded $m"; else failed="$failed $m"; fi
  done
  if [ -n "$loaded" ]; then
    if mkdir -p /etc/modules-load.d 2>>"$LOG" && { echo "# Peyvand kernel-tunnel modules (install.sh)"
      for m in $loaded; do echo "$m"; done
    } 2>>"$LOG" > /etc/modules-load.d/peyvand.conf; then
      ok "Kernel modules loaded + persisted:$loaded"
    else
      helper_fail "kernel modules" "loaded now but could not persist /etc/modules-load.d/peyvand.conf (read-only /etc? see $LOG); modules will not reload after reboot" \
        "gre/ipip/sit/gretap/vxlan/geneve/l2tp/wireguard/peyvand_light/g6 after reboot"
    fi
  fi
  if [ -n "$failed" ]; then
    helper_fail "kernel modules" "could not load:$failed (restricted/container kernel or module not built; needs host support or a stock kernel + reboot - see $LOG)" \
      "the LTM/g6 methods whose module failed"
  else
    helper_note "kernel modules: all loaded"
  fi
  if [ ! -e /dev/net/tun ]; then
    warn "/dev/net/tun missing: peyvand_light needs the tun device (host/container must pass it through)."
    helper_note "peyvand_light: /dev/net/tun missing on this host"
  fi
  return 0
}

install_tunnel_sysctl() {
  # Forwarding is required for kernel tunnels to route; rp_filter loose (2)
  # for asymmetric GRE/wrap paths. Own file, separate from --tune's
  # 99-peyvand.conf so --revert-tune semantics stay clean. Default-on;
  # opt out with PEYVAND_WITH_SYSCTL_TUNNELS=0.
  local f=/etc/sysctl.d/99-peyvand-tunnels.conf
  if ! mkdir -p /etc/sysctl.d 2>>"$LOG" || ! cat > "$f" 2>>"$LOG" <<'SYSCTL'
# Peyvand kernel tunnels (install.sh; remove file + reboot/sysctl --system to revert)
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
net.ipv4.conf.all.rp_filter = 2
SYSCTL
  then
    helper_fail "tunnel sysctl" "could not write $f (read-only /etc? see $LOG); kernel tunnels may not route" \
      "gre/ipip/sit/gretap/vxlan/geneve/l2tp/wireguard/g6 routing"
    return 0
  fi
  if sysctl -p "$f" >>"$LOG" 2>&1; then
    ok "Tunnel sysctl applied ($f; opt out next time with PEYVAND_WITH_SYSCTL_TUNNELS=0)"
    helper_note "tunnel sysctl: applied (ip_forward, v6 forwarding, rp_filter=2)"
  else
    helper_fail "tunnel sysctl" "sysctl -p $f failed (restricted kernel?); kernel tunnels may not route" \
      "gre/ipip/sit/gretap/vxlan/geneve/l2tp/wireguard/g6 routing"
  fi
  return 0
}

install_caps() {
  # ghost desync + spoof raw engine need CAP_NET_RAW; LTM needs
  # CAP_NET_ADMIN. File caps alone are neutralised by the manager unit's
  # NoNewPrivileges=true, so also write ambient-capability drop-ins (they
  # survive manager unit rewrites; the manager now also writes the full
  # AmbientCapabilities itself). Opt out: PEYVAND_WITH_CAPS=0.
  local role caps_ok=1
  if need setcap; then
    if setcap 'cap_net_raw,cap_net_admin,cap_net_bind_service=+ep' "$PREFIX/peyvand" 2>>"$LOG"; then
      ok "File capabilities set on $PREFIX/peyvand ($(getcap "$PREFIX/peyvand" 2>/dev/null || echo cap_net_raw,cap_net_admin,cap_net_bind_service))"
    else
      helper_fail "capabilities" "setcap failed on $PREFIX/peyvand (filesystem may not support xattrs)" "ghost, spoof raw engine"
    fi
  else
    helper_fail "capabilities" "setcap missing (install libcap2-bin), then: setcap cap_net_raw,cap_net_admin,cap_net_bind_service=+ep $PREFIX/peyvand" \
      "ghost, spoof raw engine"
  fi
  for role in entry exit bridge; do
    mkdir -p "/etc/systemd/system/peyvand-$role.service.d" 2>>"$LOG" \
      && cat > "/etc/systemd/system/peyvand-$role.service.d/10-peyvand-caps.conf" 2>>"$LOG" <<'UNIT' || caps_ok=0
[Service]
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW
UNIT
  done
  systemctl daemon-reload >>"$LOG" 2>&1 || true
  if [ "$caps_ok" = 1 ]; then
    helper_note "capabilities: CAP_NET_RAW+CAP_NET_ADMIN via setcap + systemd drop-ins (ghost still needs H_DPI calibration: manager Path Diagnostics 9)"
  else
    helper_fail "capabilities" "could not write systemd drop-ins under /etc/systemd/system/peyvand-*.service.d (read-only /etc? see $LOG); service may lack CAP_NET_RAW/CAP_NET_ADMIN" \
      "ghost, spoof raw engine, LTM (CAP_NET_ADMIN)"
  fi
  return 0
}

install_frp() {
  # Pinned version + hashes: same values the manager's install_frp uses
  # (menu g -> 6). Keep the two in sync when bumping.
  local ver="${PEYVAND_FRP_VERSION:-0.72.1}" name url want=""
  ver="${ver#v}"
  # /etc/frp must exist even when binaries are already present.
  mkdir -p /etc/frp 2>>"$LOG" && chmod 0700 /etc/frp 2>>"$LOG" || true
  if [ -x "$PREFIX/frps" ] && [ -x "$PREFIX/frpc" ] && [ "${PEYVAND_HELPERS_FORCE:-0}" != 1 ]; then
    local have_s have_c
    have_s=$("$PREFIX/frps" --version 2>/dev/null | tr -dc '0-9.')
    have_c=$("$PREFIX/frpc" --version 2>/dev/null | tr -dc '0-9.')
    if [ "$have_s" = "$ver" ] && [ "$have_c" = "$ver" ]; then
      ok "frp present: $ver"
      helper_note "frp: present (deploy: manager 12 -> 9 Advanced FRP; pair-test: FRP_ADVANCED_ADDRS=frp-quic://HOST:PORT)"
      return 0
    fi
    say "frp present but version '${have_s:-unknown}/${have_c:-unknown}' != pinned $ver: reinstalling pinned frp..."
  fi
  name="frp_${ver}_linux_$ARCH"
  url="https://github.com/fatedier/frp/releases/download/v$ver"
  say "Installing frp $ver ($name.tar.gz)..."
  if ! fetch "$url/$name.tar.gz" "$TMP/$name.tar.gz" 2>>"$LOG"; then
    helper_fail "frp" "download failed from $url (GitHub blocked? copy $name.tar.gz here and use manager menu g -> 6, or set PEYVAND_WITH_FRP=0)" \
      "frp-quic/frp-wss-cdn/frp-kcp-turbo/frp-tcpmux-sni/frp-xtcp/frp-sudp/frp-stealth-tls, g6 carried ports"
    return 0
  fi
  case "$ver:$ARCH" in
    0.72.1:amd64) want=2cd1ea94ad059d457d52a74a5346fa7807ed196187405e834f5547df20ee4394 ;;
    0.72.1:arm64) want=3e871c34999cc25a20078fe3ccd3e58c6bdd339abe7a07320c5431cb08f0ce2d ;;
    *) want="$(curl -fsSL --max-time 30 "$url/frp_sha256_checksums.txt" 2>/dev/null | pick_sha256 "$name.tar.gz" || true)" ;;
  esac
  if [ -z "$want" ] || [ "$(sha256sum "$TMP/$name.tar.gz" | awk '{print $1}')" != "$want" ]; then
    helper_fail "frp" "checksum mismatch or unknown for $name.tar.gz - NOT installed" \
      "frp-* methods, g6 carried ports"
    return 0
  fi
  if ! mkdir -p "$TMP/frp" /etc/frp 2>>"$LOG" || ! chmod 0700 /etc/frp 2>>"$LOG"; then
    helper_fail "frp" "could not create $TMP/frp or /etc/frp (read-only /etc? see $LOG)" \
      "frp-* methods, g6 carried ports"
    return 0
  fi
  if tar -xzf "$TMP/$name.tar.gz" -C "$TMP/frp" "$name/frps" "$name/frpc" 2>>"$LOG" \
     && install -m 0755 "$TMP/frp/$name/frps" "$TMP/frp/$name/frpc" "$PREFIX/"; then
    ok "frp $ver installed (SHA-256 verified): $PREFIX/frps + $PREFIX/frpc"
    helper_note "frp $ver: installed (deploy both sides + token: manager 12 -> 9; pair-test: FRP_ADVANCED_ADDRS)"
  else
    helper_fail "frp" "extract/install failed (see $LOG)" "frp-* methods, g6 carried ports"
  fi
  return 0
}

install_xray() {
  # XTLS/Xray-core official release zip. Pinned default v26.11.9 with
  # per-arch SHA-256 from the GitHub release asset digests (cross-checked
  # against the .dgst sidecar SHA2-256 line, 2026-12-18). An overridden
  # PEYVAND_XRAY_VERSION is verified against that release's .dgst instead.
  # Peyvand only generates config (peyvand xray keygen|gen); the unit runs
  # /usr/local/bin/xray, so it must land in $PREFIX (default /usr/local/bin).
  local asset ver="${PEYVAND_XRAY_VERSION:-v26.11.9}" base want="" f
  case "$ver" in v*) ;; *) ver="v$ver" ;; esac
  if [ -x "$PREFIX/xray" ] && [ "${PEYVAND_HELPERS_FORCE:-0}" != 1 ]; then
    ok "xray present: $("$PREFIX/xray" version 2>/dev/null | head -1 || echo "$PREFIX/xray")"
    helper_note "xray: present (config: peyvand xray gen; pair-test: PEYVAND_PAIR_HELPER_ADDRS=xray=HOST:PORT)"
    return 0
  fi
  case "$ARCH" in
    amd64) asset="Xray-linux-64.zip" ;;
    arm64) asset="Xray-linux-arm64-v8a.zip" ;;
  esac
  base="https://github.com/XTLS/Xray-core/releases/download/$ver"
  say "Installing xray $ver ($asset)..."
  if ! fetch "$base/$asset" "$TMP/$asset" 2>>"$LOG"; then
    helper_fail "xray" "download failed from $base/$asset (GitHub blocked? install Xray-core manually to $PREFIX/xray, or PEYVAND_WITH_XRAY=0)" "xray"
    return 0
  fi
  case "$ver:$ARCH" in
    v26.11.9:amd64) want=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82 ;;
    v26.11.9:arm64) want=64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be ;;
    *) want="$(curl -fsSL --max-time 30 "$base/$asset.dgst" 2>/dev/null | sed -n 's/^SHA2-256= *//p' | head -1 | tr -d ' \r' || true)" ;;
  esac
  if [ -z "$want" ] || [ "$(sha256sum "$TMP/$asset" | awk '{print $1}')" != "$want" ]; then
    helper_fail "xray" "SHA-256 mismatch or .dgst unavailable for $asset ($ver) - NOT installed" "xray"
    return 0
  fi
  if ! mkdir -p "$TMP/xray" /usr/local/share/xray 2>>"$LOG"; then
    helper_fail "xray" "could not create $TMP/xray or /usr/local/share/xray (read-only fs? see $LOG)" "xray"
    return 0
  fi
  if need unzip; then unzip -o -q "$TMP/$asset" -d "$TMP/xray" >>"$LOG" 2>&1 || true
  elif need python3; then python3 -c 'import sys,zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$TMP/$asset" "$TMP/xray" >>"$LOG" 2>&1 || true
  else helper_fail "xray" "need unzip or python3 to extract $asset" "xray"; return 0; fi
  if [ -f "$TMP/xray/xray" ] && install -m 0755 "$TMP/xray/xray" "$PREFIX/xray"; then
    for f in geoip.dat geosite.dat; do
      if [ -f "$TMP/xray/$f" ]; then install -m 0644 "$TMP/xray/$f" "/usr/local/share/xray/$f" || true; fi
    done
    ok "xray $ver installed (SHA-256 verified): $("$PREFIX/xray" version 2>/dev/null | head -1 || echo "$PREFIX/xray")"
    helper_note "xray $ver: installed (config: peyvand xray gen; pair-test: PEYVAND_PAIR_HELPER_ADDRS=xray=HOST:PORT)"
  else
    helper_fail "xray" "extract/install failed (see $LOG)" "xray"
  fi
  return 0
}

install_backhaul() {
  # Musixal/Backhaul official release tarball (top-level `backhaul` binary).
  # Pinned default v0.7.2 with per-arch SHA-256 from the GitHub release
  # asset digests (cross-checked against the release checksums.txt and a
  # downloaded amd64 tarball, 2026-12-18). An overridden
  # PEYVAND_BACKHAUL_VERSION is verified against that release's
  # checksums.txt. The unit runs $PREFIX/backhaul.
  local ver="${PEYVAND_BACKHAUL_VERSION:-v0.7.2}" asset base want="" bin
  case "$ver" in v*) ;; *) ver="v$ver" ;; esac
  if [ -x "$PREFIX/backhaul" ] && [ "${PEYVAND_HELPERS_FORCE:-0}" != 1 ]; then
    ok "backhaul present: $PREFIX/backhaul"
    helper_note "backhaul: present (deploy: manager suite 8 / bh1_ bundle; pair-test: PEYVAND_PAIR_HELPER_ADDRS=backhaul=HOST:PORT)"
    return 0
  fi
  asset="backhaul_linux_$ARCH.tar.gz"
  base="https://github.com/Musixal/Backhaul/releases/download/$ver"
  say "Installing backhaul $ver ($asset)..."
  if ! fetch "$base/$asset" "$TMP/$asset" 2>>"$LOG"; then
    helper_fail "backhaul" "download failed from $base/$asset (GitHub blocked? install Musixal/Backhaul manually to $PREFIX/backhaul, or PEYVAND_WITH_BACKHAUL=0)" \
      "backhaul"
    return 0
  fi
  case "$ver:$ARCH" in
    v0.7.2:amd64) want=57bf95c2eabeddb1152d2e94ac42f4310883ce0fb909ee2a57bd53503b2dabbc ;;
    v0.7.2:arm64) want=9a424c97ff16fc3f682e8314c418790d2b5bf3136e008edbb6cd402ea00999f6 ;;
    *) want="$(curl -fsSL --max-time 30 "$base/checksums.txt" 2>/dev/null | pick_sha256 "$asset" || true)" ;;
  esac
  if [ -z "$want" ] || [ "$(sha256sum "$TMP/$asset" | awk '{print $1}')" != "$want" ]; then
    helper_fail "backhaul" "SHA-256 mismatch or checksums.txt unavailable for $asset ($ver) - NOT installed" "backhaul"
    return 0
  fi
  if ! mkdir -p "$TMP/backhaul" /etc/backhaul 2>>"$LOG" || ! chmod 0700 /etc/backhaul 2>>"$LOG"; then
    helper_fail "backhaul" "could not create $TMP/backhaul or /etc/backhaul (read-only /etc? see $LOG)" \
      "backhaul"
    return 0
  fi
  tar -xzf "$TMP/$asset" -C "$TMP/backhaul" >>"$LOG" 2>&1 || true
  bin="$(find "$TMP/backhaul" -maxdepth 2 -type f -name backhaul | head -1)"
  if [ -n "$bin" ] && install -m 0755 "$bin" "$PREFIX/backhaul"; then
    ok "backhaul $ver installed (SHA-256 verified): $PREFIX/backhaul"
    helper_note "backhaul $ver: installed (deploy both sides: manager suite 8 / bh1_ bundle; pair-test: PEYVAND_PAIR_HELPER_ADDRS)"
  else
    helper_fail "backhaul" "no backhaul binary inside $asset (see $LOG)" "backhaul"
  fi
  return 0
}

has_global_ipv6() {
  # True if this box has any global-scope IPv6 address. Never pipe into
  # `grep -q` here: install.sh runs under `set -o pipefail`, grep -q exits
  # on the first match, `ip` then dies with SIGPIPE writing the remaining
  # addresses and the pipeline reports failure - a false "NO global IPv6"
  # on boxes with several global addresses (seen live). Capture the output
  # and parse it instead. `ip` also often lives in /usr/sbin, outside a
  # non-login PATH, so resolve it there too; if iproute2 is missing or its
  # output is unusable, fall back to /proc/net/if_inet6 (always present
  # when IPv6 is enabled), excluding loopback ::1 and link-local fe80::/10.
  local ip_bin="" out="" line addr first hex rest
  ip_bin="$(command -v ip 2>/dev/null || true)"
  if [ -z "$ip_bin" ]; then
    for ip_bin in /usr/sbin/ip /sbin/ip; do [ -x "$ip_bin" ] && break; ip_bin=""; done
  fi
  if [ -n "$ip_bin" ]; then
    out="$("$ip_bin" -6 -o addr show scope global 2>/dev/null || true)"
    while IFS= read -r line; do
      case "$line" in *dadfailed*) continue ;; esac
      if [[ "$line" =~ inet6[[:space:]]+([^/[:space:]]+) ]]; then
        addr="${BASH_REMATCH[1],,}"
        addr="${addr%%\%*}"
        case "$addr" in ::1|::) continue ;; esac
        first="${addr%%:*}"
        # ULA fc00::/7 is scope-global but not a public address; tcp6/udp6/g6
        # need a provider-assigned global address, so ULA must not count.
        if [[ "$first" =~ ^[0-9a-f]+$ ]] && (( 16#$first >= 16#fc00 && 16#$first <= 16#fdff )); then
          continue
        fi
        # link-local fe80::/10 = first hextet fe80..febf (scope global
        # should already exclude it; check anyway for odd ip output)
        if [[ "$first" =~ ^[0-9a-f]+$ ]] && (( 16#$first >= 16#fe80 && 16#$first <= 16#febf )); then
          continue
        fi
        return 0
      fi
    done <<< "$out"
  fi
  [ -r /proc/net/if_inet6 ] || return 1
  while read -r hex rest; do
    hex="${hex,,}"
    [ "${#hex}" -eq 32 ] || continue
    case "$hex" in
      00000000000000000000000000000000|00000000000000000000000000000001) continue ;;
      fe8*|fe9*|fea*|feb*) continue ;; # fe80::/10, zero-padded hex form
      fc*|fd*) continue ;; # ULA fc00::/7, zero-padded hex form
    esac
    return 0
  done < /proc/net/if_inet6
  return 1
}

helper_next_steps() {
  # Things no installer can finish: exact reason + exact next step.
  mkdir -p /etc/spoof /etc/wireguard 2>/dev/null && chmod 0700 /etc/spoof /etc/wireguard 2>/dev/null || true
  echo
  echo "Method setup summary (binary/tool readiness; pair-test stays honest):"
  printf '%s' "$HELPER_SUMMARY"
  if [ -x "$PREFIX/peyvand-gost" ]; then echo "  peyvand-gost: present"
  else echo "  peyvand-gost: NOT READY - see warning above (gost / peyvand-gost-relay-* methods)"; fi
  echo "Still needs YOUR input (installer cannot invent these):"
  echo "  - badsaba recursive: delegate a DNS zone you control to the Exit"
  echo "    (NS t.example.com -> Exit host, glue A = Exit IP), then manager"
  echo "    wartime setup / BADSABA_ZONE. Direct badsaba://EXIT_IP:53/ZONE"
  echo "    needs no delegation if UDP/53 egress passes."
  # capture, do not pipe to grep -q (pipefail + SIGPIPE false negative)
  if need ss && [[ "$(ss -lun 2>/dev/null || true)" == *":53 "* ]]; then
    warn "UDP/53 already has a listener on this box: badsaba Exit listen on :53 will conflict until it is freed/moved."
  fi
  echo "  - kernel tunnels (gre/ipip/sit/gretap/vxlan/geneve/l2tp/wireguard/"
  echo "    peyvand_light, g6): create mirrored on BOTH servers with peer IPs"
  echo "    (manager menu 8 LTM -> 1, menu g -> 1/2). Tools/modules are ready."
  echo "  - frp/backhaul/gost-relay/xray endpoints: both-side config + token/"
  echo "    keys (manager 12 -> 8/9, suite 8/9). Binaries are ready."
  echo "  - spoof: peer IP + spoof-IP list + spf1_ bundle (peyvand spoof"
  echo "    gen|import|apply); upstream anti-spoofing may still drop it."
  echo "  - ghost: desync sender/calibration not implemented yet (manager Path Diagnostics 9 shows the plan only);"
  echo "    pair-test keeps ghost NOT_TESTED by design."
  echo "  - ssh/sshfwd: keypair + restricted authorized_keys on the peer"
  echo "    (peyvand sshfwd gen|apply|lock-key); sshd here was not enabled/"
  echo "    started by the installer if it was not already running."
  if has_global_ipv6; then
    echo "  - IPv6: global address present (tcp6/udp6/g6 possible if peer has one too)."
  else
    echo "  - IPv6: NO global IPv6 on this box - tcp6/udp6/g6 stay NOT_TESTED"
    echo "    until the provider assigns one (installer cannot create it)."
  fi
  echo "  - cluster/mesh/lb/rescue/revpath/pathtest: topologies/diagnostics,"
  echo "    not endpoints - nothing to install; configure via their manager"
  echo "    menus (pair-test reports the exact menu per row)."
  echo "  Check anytime: peyvand-manager readiness"
  return 0
}

if [ "${PEYVAND_WITH_HELPERS:-1}" = 1 ]; then
  if [ "${PEYVAND_WITH_LTM:-1}" = 1 ] || [ "${PEYVAND_WITH_SSH:-1}" = 1 ] || [ "${PEYVAND_WITH_XRAY:-1}" = 1 ] || [ "${PEYVAND_WITH_CAPS:-1}" = 1 ]; then
    install_method_tools
  fi
  if [ "${PEYVAND_WITH_LTM:-1}" = 1 ]; then install_kernel_modules
  else helper_note "LTM: skipped (PEYVAND_WITH_LTM=0) - kernel-tunnel methods unavailable until tools/modules are installed"; fi
  if [ "${PEYVAND_WITH_SYSCTL_TUNNELS:-1}" = 1 ]; then install_tunnel_sysctl
  else helper_note "tunnel sysctl: skipped (PEYVAND_WITH_SYSCTL_TUNNELS=0) - kernel tunnels may not route without ip_forward/rp_filter=2"; fi
  if [ "${PEYVAND_WITH_CAPS:-1}" = 1 ]; then install_caps
  else helper_note "capabilities: skipped (PEYVAND_WITH_CAPS=0) - ghost/spoof raw engine need CAP_NET_RAW"; fi
  if [ "${PEYVAND_WITH_FRP:-1}" = 1 ]; then install_frp
  else helper_note "frp: skipped (PEYVAND_WITH_FRP=0) - frp-* methods unavailable until frps/frpc are installed"; fi
  if [ "${PEYVAND_WITH_XRAY:-1}" = 1 ]; then install_xray
  else helper_note "xray: skipped (PEYVAND_WITH_XRAY=0) - xray method unavailable until xray is installed"; fi
  if [ "${PEYVAND_WITH_BACKHAUL:-1}" = 1 ]; then install_backhaul
  else helper_note "backhaul: skipped (PEYVAND_WITH_BACKHAUL=0) - backhaul method unavailable until it is installed"; fi
  helper_next_steps
else
  say "PEYVAND_WITH_HELPERS=0: skipping frp/xray/backhaul/ssh/LTM/caps/sysctl setup (those methods stay unavailable until installed)."
fi

# one-command setup: install.sh --join 'peyvand://v1?...'  (code printed by the Exit)
if [ -n "$JOIN" ]; then exec "$PREFIX/peyvand-manager" join "$JOIN" "$JOIN_MODE"; fi
if [ -n "$JOIN_BRIDGE" ]; then exec "$PREFIX/peyvand-manager" join-bridge "$JOIN_BRIDGE"; fi
if [ -t 0 ] && [ -t 1 ] && [ "${PEYVAND_NO_MENU:-0}" != 1 ]; then
  for f in peyvand-manager; do
    if [ -x "$PREFIX/$f" ]; then exec "$PREFIX/$f"; fi
  done
fi

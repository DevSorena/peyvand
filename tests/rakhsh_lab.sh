#!/usr/bin/env bash
# Optional Linux lab. Run from the repo root after building both executables.
# Only ip/tc and namespace setup need privileges. The test runs as the caller.
set -euo pipefail
if [ "$EUID" != 0 ] || [ -z "${SUDO_UID:-}" ] || [ "$SUDO_UID" = 0 ]; then
  echo "Run with sudo from an unprivileged account" >&2
  exit 1
fi
bin="$PWD/target/release-nolto"
ref="$bin/examples/rakhsh_quic_reference"
app="$bin/peyvand"
lab="$PWD/tests/rakhsh_lab.py"
test -x "$ref" && test -x "$app" && test -f "$lab"
left="rkL$$"
right="rkR$$"
made=()
pids=()
drop=(setpriv --reuid "$SUDO_UID" --regid "$SUDO_GID" --init-groups --no-new-privs)
work=$("${drop[@]}" mktemp -d)
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  for ns in "${made[@]}"; do ip netns del "$ns" || true; done
  "${drop[@]}" rm -rf -- "$work"
}
trap cleanup EXIT
for ns in "$left" "$right"; do
  ip netns add "$ns"
  made+=("$ns")
  ip -n "$ns" link set lo up
  "${drop[@]}" mkdir "$work/$ns"
  (cd "$work/$ns"; "${drop[@]}" "$ref" keygen >/dev/null)
done
ip link add rk0 netns "$left" type veth peer name rk0 netns "$right"
for i in 1 2; do
  peer=$((3-i))
  if [ "$i" = 1 ]; then ns=$left; other=$right; else ns=$right; other=$left; fi
  "${drop[@]}" cp "$work/$other/identity/cert.der" "$work/$ns/peer.der"
  ip -n "$ns" address add "10.77.0.$i/30" dev rk0
  ip -n "$ns" link set rk0 up
  ip -n "$ns" link add gret type gre local "10.77.0.$i" remote "10.77.0.$peer"
  ip -n "$ns" address add "10.77.1.$i/30" dev gret
  ip -n "$ns" link set gret up
done

spawn() {
  local ns=$1; shift
  (cd "$work/$ns"; exec ip netns exec "$ns" "${drop[@]}" env TOKIO_WORKER_THREADS=2 "$@") &
  pids+=("$!")
}
spawn "$right" python3 -I "$lab" echo
spawn "$right" "$ref" exit
opts=(--identity identity --peer-cert peer.der --profile gaming --fec auto --report)
spawn "$right" "$app" rakhsh exit "${opts[@]}" --listen 10.77.0.2:29120 --target 127.0.0.1:29100 --allow-private
sleep .4
spawn "$left" "$ref" entry
spawn "$left" "$app" rakhsh entry "${opts[@]}" --connect 10.77.0.2:29120 --bind 127.0.0.1:29121
sleep .8
for loss in 0 2; do
  for ns in "$left" "$right"; do
    ip netns exec "$ns" tc qdisc replace dev rk0 root netem delay 10ms loss "$loss%"
  done
  ip netns exec "$left" "${drop[@]}" python3 -I "$lab" "10ms loss $loss%"
done

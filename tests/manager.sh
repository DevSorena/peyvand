#!/usr/bin/env bash
# Offline unit tests for peyvand-manager helpers (no root, no systemd needed).
set -uo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
export PEYVAND_MANAGER_SOURCED=1 PEYVAND_CONF="$T/etc" PEYVAND_UNITDIR="$T/units" PEYVAND_LOG="$T/log" \
       PEYVAND_BACKUP_DIR="$T/bk" PEYVAND_BINPATH=/bin/true
mkdir -p "$T/etc" "$T/units"
# shellcheck disable=SC1091
. "$HERE/scripts/peyvand-manager"
systemctl() { return 0; }   # stub: no systemd in CI

PASS=0; FAILN=0
ok()   { PASS=$((PASS+1)); }
bad()  { FAILN=$((FAILN+1)); echo "  FAIL: $1"; }
t()    { local name="$1"; shift; if "$@" >/dev/null 2>&1; then ok; else bad "$name"; fi; }
tn()   { local name="$1"; shift; if "$@" >/dev/null 2>&1; then bad "$name"; else ok; fi; }

t  "valid ipv4"            valid_ipv4 203.0.113.7
tn "ipv4 octet > 255"      valid_ipv4 300.1.1.1
tn "ipv4 garbage"          valid_ipv4 abc
t  "private 10/8"          is_private_ip 10.1.2.3
t  "private 172.16/12"     is_private_ip 172.20.0.1
tn "public not private"    is_private_ip 8.8.8.8

# forwards
SOCKS="127.0.0.1:1080"; BRIDGE_LISTEN="0.0.0.0:4444"; METRICS="127.0.0.1:9090"; EXITS="198.51.100.9:443"
t  "fwd simple"            validate_forward "8443@name=A,target=127.0.0.1:8080"
t  "fwd remap"             validate_forward "8080=80@target=127.0.0.1:80"
t  "fwd udp"               validate_forward "2053/udp@target=127.0.0.1:2053"
tn "fwd collides socks"    validate_forward "1080@target=127.0.0.1:80"
tn "fwd collides bridge"   validate_forward "4444@target=127.0.0.1:80"
tn "fwd loop to exit port" validate_forward "9000@target=198.51.100.9:443"
tn "fwd loop loopback"     validate_forward "9000@target=127.0.0.1:443"
tn "fwd bad spec"          validate_forward "abc"
tn "fwd spaces"            validate_forward "80 @x"
t  "dedicated TCP lane"    validate_forward "8443=443@bind=127.0.0.1,lane=bulk"
tn "unknown lane"          validate_forward "8443@lane=game"
tn "no dedicated UDP"      validate_forward "8443/udp@lane=bulk"
tn "no dedicated kernel"   validate_forward "8443@mode=kernel,lane=bulk"
tn "no transparent bulk"   validate_forward "8443@lane=bulk,transparent=on"
[ "$(fwd_local_ports 2000-2003@target=1.1.1.1 | wc -l)" = 4 ] && ok || bad "fwd range expand"

# config validation (the file is sourced by root => strict format only)
printf 'LISTEN="0.0.0.0:443"\nALLOW="a b"\n# c\n\n' > "$T/c1"; t  "conf valid"  conf_valid "$T/c1"
printf 'LISTEN="x"\n$(rm -rf /)\n' > "$T/c2";            tn "conf injection" conf_valid "$T/c2"
printf 'LISTEN="x"; id\n' > "$T/c3";                      tn "conf chained cmd" conf_valid "$T/c3"
printf 'LISTEN="unterminated\n' > "$T/c4";                tn "conf syntax" conf_valid "$T/c4"

# timers
[ "$(interval_spec 1hour)" = hourly ] && ok || bad "interval 1hour"
tn "interval bogus" interval_spec 5years

# unit generation
save_kv "$(conf entry)" EXIT_PUB "$(printf 'a%.0s' {1..64})" EXITS "198.51.100.9:443" SOCKS "127.0.0.1:1080" POOL 8 METRICS "127.0.0.1:9090" SELF_PUB x
write_env entry "$(printf 'b%.0s' {1..64})" ""
write_unit entry >/dev/null 2>&1
U="$T/units/peyvand-entry.service"
t "unit written"          test -s "$U"
t "unit StartLimit off"   grep -q '^StartLimitIntervalSec=0' "$U"
t "unit hardening"        grep -q '^CapabilityBoundingSet=CAP_NET_BIND_SERVICE' "$U"
t "unit state dir"        grep -q '^StateDirectory=peyvand-entry' "$U"
t "unit adapt-state arg"  grep -q -- '--adapt-state /var/lib/peyvand-entry/adapt.state' "$U"
t "unit runtime preserve" grep -q '^RuntimeDirectoryPreserve=yes' "$U"
[ "$(stat -c %a "$U")" = 644 ] && ok || bad "unit mode 644"
[ "$(stat -c %a "$(envf entry)")" = 600 ] && ok || bad "env mode 600"

# Optional scheduling modes must not change existing units.
tn "classic emits no method flag" grep -q -- '--method' "$U"
conf_set entry TUNNEL_METHOD tizpar
t "tizpar unit" write_unit entry
t "tizpar argument" grep -q -- '--method tizpar' "$U"
conf_set entry MUX off
tn "tizpar requires mux" write_unit entry
conf_unset entry MUX
conf_set entry TUNNEL_METHOD yooz
tn "yooz requires reverse listener" write_unit entry
conf_set entry LISTEN_EXIT 127.0.0.1:7451
t "yooz unit" write_unit entry
t "yooz argument" grep -q -- '--method yooz' "$U"
tn "yooz one peer" validate_method yooz on a:3 "a:1,b:2" direct
tn "yooz space-separated peers" validate_method yooz on a:3 "a:1 b:2" direct
tn "yooz blank listener" validate_method yooz on " " a:1 direct
tn "yooz no bridge" validate_method yooz on a:3 a:1 bridge
conf_set entry TUNNEL_METHOD "bad --extra"
tn "reject invalid method" write_unit entry
conf_unset entry TUNNEL_METHOD
conf_unset entry LISTEN_EXIT
t "restore classic" write_unit entry
tn "classic rollback removes method" grep -q -- '--method' "$U"

# Exercise the menu with a temporary configuration and no live service actions.
check_method_menu(){ (
  ETC="$T/method-menu"; UNIT="$T/method-units"
  apply_role(){ echo "$1" >>"$T/applied"; write_unit "$1" || return 1; return "$outcome"; }
  method_binary(){ echo '--method classic|tizpar|yooz'; }
  outcome=0
  local saved="198.51.100.1:7443,ws://198.51.100.1:7445" unit="$UNIT/peyvand-entry.service"
  conf_set entry EXIT "$saved" || return 1
  conf_set entry EXIT_PUB "$(printf 'a%.0s' {1..64})" || return 1
  write_env entry "$(printf 'b%.0s' {1..64})" ""
  conf_set entry LISTEN_EXIT "127.0.0.1:7444" || return 1
  if method_entry yooz <<< $'1\n\ny'; then return 1; fi  # /bin/true has no method support
  if forwards <<< '8443=443@lane=bulk'; then return 1; fi
  [ -z "$(conf_get entry FORWARDS)" ] || return 1
  BIN=method_binary
  if method_entry yooz <<< $'3\n\ny'; then return 1; fi
  if method_entry yooz <<< $'1\n127.0.0.1:1080\ny'; then return 1; fi
  conf_set entry FORWARDS '8000-8004;8443=443@lane=bulk'
  if method_entry yooz <<< $'1\n127.0.0.1:8001\ny'; then return 1; fi
  method_entry yooz <<< $'1\n\nn' || return 1
  [ ! -f "$T/applied" ] && [ -z "$(conf_get entry TUNNEL_METHOD)" ] || return 1
  method_entry yooz <<< $'2\n127.0.0.1:7555\ny' || return 1
  [ "$(cat "$T/applied")" = entry ] && [ "$(conf_get entry TUNNEL_METHOD)" = yooz ] || return 1
  [ "$(conf_get entry EXIT)" = "$saved" ] || return 1
  grep -q -- '--exit ws://198.51.100.1:7445' "$unit" || return 1
  grep -q -- '--exit 198.51.100.1:7443' "$unit" && return 1
  grep -q -- '--listen-exit 127.0.0.1:7555' "$unit" || return 1
  grep -q -- 'PEYVAND_METHOD_SWITCH=off' "$unit" || return 1
  cp "$ETC/entry.conf" "$T/before"
  outcome=1
  if method_entry tizpar <<< y; then return 1; fi
  cmp "$T/before" "$ETC/entry.conf" || return 1
  outcome=0
  method_entry tizpar <<< y || return 1
  grep -q -- '--method tizpar' "$unit" || return 1
  grep -q -- '--exit 198.51.100.1:7443 --exit ws://198.51.100.1:7445' "$unit" || return 1
  grep -q -- '--listen-exit 127.0.0.1:7444' "$unit" || return 1
  method_entry classic <<< y || return 1
  [ "$(conf_get entry TUNNEL_METHOD)" = classic ] || return 1
  conf_set exit ALLOW "aa"
  conf_set exit LISTEN "0.0.0.0:7443"
  conf_set exit REVERSE_ENTRY "old.example:9090"
  conf_set exit CAMO "bb"
  write_env exit "$(printf 'a%.0s' {1..64})" ""
  if method_exit <<< $'entry.example:7444\n33\ny'; then return 1; fi
  method_exit <<< $'entry.example:7444\n4\ny' || return 1
  grep -q -- '--reverse-entry noise://entry.example:7444 --reverse-pool 4' "$UNIT/peyvand-exit.service" || return 1
  method_apply exit YOOZ_ENTRY "" YOOZ_POOL "" <<< y || return 1
  grep -q -- '--reverse-entry old.example:9090' "$UNIT/peyvand-exit.service"
); }
t "method menu version check, cancellation, apply and rollback" check_method_menu
t "IPv6 bind" method_endpoint entry '[2001:db8::1]:7444'
t "IPv4 bind" method_endpoint entry '0.0.0.0:7444'
tn "wildcard destination" method_endpoint exit '0.0.0.0:7444'
tn "port overflow" method_endpoint entry '127.0.0.1:65536'
tn "endpoint cannot contain flags" method_endpoint exit 'host:1 --foo:2'
tn "bind must be numeric" method_endpoint entry 'host:7444'

# backup / restore safety
backup_conf quiet; B="$(ls "$T"/bk/peyvand-conf-*.tar.gz | head -1)"
t  "backup created"       test -f "$B"
[ "$(stat -c %a "$B")" = 600 ] && ok || bad "backup mode 600"
mkdir -p "$T/evil/etc/x"; echo hi > "$T/evil/etc/x/y"; tar -czf "$T/evil.tgz" -C "$T/evil" etc/x
EL=$(tar -tzf "$T/evil.tgz"); grep -qvE "^${CONF#/}(/|$)" <<<"$EL" && ok || bad "foreign archive detected"
# restore() must really refuse it (this used to depend on a SIGPIPE race)
mkdir -p "$T/evil2/other/x"; echo hi > "$T/evil2/other/x/y"; tar -czf "$T/evil2.tgz" -C "$T/evil2" other
restore "$T/evil2.tgz" >/dev/null 2>&1 && bad "restore refuses foreign archive" || ok
[ -e "$T/other/x/y" ] && bad "foreign archive was NOT extracted" || ok
mkdir -p "$T/trav/$(basename "$CONF")"; echo x > "$T/trav/f"
tar -czf "$T/trav.tgz" --transform "s,^f,$(basename "$CONF")/../../escape," -C "$T/trav" f 2>/dev/null
restore "$T/trav.tgz" >/dev/null 2>&1 && bad "restore refuses .. paths" || ok

# tuning list only contains key=value pairs
tune_pairs | grep -qvE '^[a-z0-9_.-]+=.+$' && bad "tune_pairs format" || ok

# v0.16.0
[ "$(list_dedup "k1 k2 k1  k2")" = "k1 k2" ] && ok || bad "dedup keys"
[ "$(list_add "k1" "k1")" = "k1" ] && ok || bad "no duplicate add"
J='peyvand://v1?ep=1.2.3.4:443&pk=aa&sni=s&sec=bb&ek=cc&epk=dd'
[ "$(qparam "$J" ep)" = "1.2.3.4:443" ] && [ "$(qparam "$J" epk)" = dd ] && ok || bad "join params"
tn "join bad scheme" join_check "http://x"
[ "$(lc Bridge)" = bridge ] && ok || bad "case-insensitive mode"
LC_ALL=C grep -q '[^ -~[:space:]]' "$HERE/scripts/peyvand-manager" && bad "manager not ASCII" || ok
# v0.25 SBS-X manager helpers & unit generation
[ "$(strip_uri_host "sbsx://1.2.3.4:4443+5.6.7.8:4443")" = "1.2.3.4" ] && ok || bad "strip_uri_host sbsx dual"
[ "$(strip_uri_port "sbsx://1.2.3.4:4443+5.6.7.8:4443")" = "4443" ] && ok || bad "strip_uri_port sbsx dual"
[ "$(strip_uri_host "auto://9.8.7.6:443")" = "9.8.7.6" ] && ok || bad "strip_uri_host auto"
save_kv "$(conf exit)" LISTEN "0.0.0.0:443" SBSX_LISTEN "0.0.0.0:4443" SBSX_PROFILE "stealth" SBSX_POLICY "parity" ALLOW "aa" CAMO "bb" FALLBACK "example.com:443"
write_env exit "$(printf 'c%.0s' {1..64})" ""
write_unit exit >/dev/null 2>&1
t "exit unit sbsx-listen" grep -q -- '--sbsx-listen 0.0.0.0:4443' "$T/units/peyvand-exit.service"
t "exit unit sbsx profile" grep -q '^Environment=PEYVAND_SBSX_PROFILE=stealth' "$T/units/peyvand-exit.service"
t "exit unit sbsx policy"  grep -q '^Environment=PEYVAND_SBSX_POLICY=parity' "$T/units/peyvand-exit.service"


# v0.29 Pro UI unit generation & catalog
save_kv "$(conf entry)" AUTOPILOT "on" PADDING "heavy" STEALTH_IDLE "on" PREDICT "on" ALERT_TELEGRAM "123:ABC:999" ALERT_PROXY "socks5h://127.0.0.1:1080"
write_unit entry >/dev/null 2>&1
t "entry unit autopilot"    grep -q -- '--autopilot' "$U"
# v0.50: alert token/proxy live in the 0600 env file, never in the unit.
tn "entry unit no tg token" grep -q '123:ABC:999' "$U"
t "entry env tg alert"      grep -q '^PEYVAND_ALERT_TELEGRAM="123:ABC:999"' "$(envf entry)"
t "entry env alert proxy"   grep -q '^PEYVAND_ALERT_PROXY="socks5h://127.0.0.1:1080"' "$(envf entry)"
t "entry unit padding"      grep -q '^Environment=PEYVAND_PADDING=heavy' "$U"
t "entry unit stealth"      grep -q '^Environment=PEYVAND_STEALTH_IDLE=on' "$U"
t "entry unit predict"      grep -q '^Environment=PEYVAND_PREDICTIVE_RECONNECT=on' "$U"
mock_transports(){
  [ "$*" = "transports --catalog" ] || return 1
  printf '%s\n' 'tcp dialable' 'test-carrier dialable' 'test-reg registry' 'test-off disabled'
}
CAT_OUT="$(COLUMNS=124 BIN=mock_transports show_catalog)"
t "registry direct" grep -q "test-carrier" <<<"$CAT_OUT"
t "registry only" grep -q "test-reg" <<<"$CAT_OUT"
t "registry disabled" grep -q "test-off" <<<"$CAT_OUT"
t "catalog gaming" grep -q "TIZPAR   YOOZ" <<<"$CAT_OUT"
t "compact registry" grep -q test-carrier <<<"$(COLUMNS=46 BIN=mock_transports show_catalog)"
grep -q "sbsx://stealth" <<<"$CAT_OUT" && ok || bad "catalog renders wide"
grep -q "sbsx://P1+P2" <<<"$CAT_OUT" && ok || bad "catalog wide not truncated"
MAIN_W="$(COLUMNS=124 render_main_menu)"
grep -q "LIVE FORENSICS & SBS-X RADAR" <<<"$MAIN_W" && ok || bad "dual-panel main menu wide"
MAIN_N="$(COLUMNS=80 render_main_menu)"
grep -q "QUICK START & LIVE VIEW" <<<"$MAIN_N" && ok || bad "single-panel main menu narrow"
MAIN_SMALL="$(COLUMNS=42 render_main_menu)"
t "gaming wide" grep -q 'TIZPAR + YOOZ' <<<"$MAIN_W"
t "gaming narrow" grep -q 'TIZPAR + YOOZ' <<<"$MAIN_N"
t "gaming mobile" grep -q 'TIZPAR + YOOZ' <<<"$MAIN_SMALL"
t "RAKHSH wide" grep -q "RAKHSH" <<<"$MAIN_W"
t "RAKHSH mobile" grep -q "RAKHSH" <<<"$MAIN_SMALL"
t "RAKHSH catalog" grep -q "RAKHSH" <<<"$CAT_OUT"
RU="$(rakhsh_unit entry 127.0.0.1:9000 0.0.0.0:9001 192.0.2.2:3000 gaming auto y n)"
t "RAKHSH hybrid" grep -q -- '--listen 0.0.0.0:9001 --connect 192.0.2.2:3000 --tcp' <<<"$RU"
tn "RAKHSH no raw capability" grep -q 'NET_RAW' <<<"$RU"
tn "RAKHSH entry rejects private flag" rakhsh_unit entry 127.0.0.1:2000 "" 192.0.2.2:3000 gaming auto y y
tn "RAKHSH rejects injected profile" rakhsh_unit entry 127.0.0.1:2000 "" 192.0.2.2:3000 "gaming --report" auto y n
tn "RAKHSH rejects injected address" rakhsh_unit exit 127.0.0.1:2000 "" "127.0.0.1:3000 --tcp" gaming auto n y
tn "RAKHSH requires a path" rakhsh_unit exit 127.0.0.1:2000 "" "" gaming auto n y
t "RAKHSH listen-only IPv6" rakhsh_unit exit '[::1]:2000' '[::]:9000' "" adaptive on n y
t "mobile width" awk 'length>42 {exit 1}' <<<"$MAIN_SMALL"
t "mobile visibility" awk 'END {exit NR>20}' <<<"$MAIN_SMALL"
check_method_dashboard(){
  python3 -I - "$HERE/scripts/peyvand-tui" <<'PYTEST'
import runpy, sys
from unittest.mock import patch
m = runpy.run_path(sys.argv[1])
with patch("subprocess.run") as cmd:
    cmd.return_value.stdout = "tcp dialable\nnew-method dialable\nlong-carrier-name registry\ndev disabled\n"
    groups = m["catalog_groups"]()
    items = [item for _, names in groups for item in names]
    assert all(k in items for k in ("Classic", "TIZPAR", "YOOZ", "RAKHSH", "new-method", "long-carrier-name", "dev"))
    lines = m["catalog_lines"](groups, 32)
    assert all(len(line) <= 32 for heading, line in lines if not heading)
    assert any("long-carrier-name" in line for _, line in lines)
    cmd.assert_called_once()
    m["catalog_groups"](demo=True)
    cmd.assert_called_once()
PYTEST
}
t "dashboard catalog uses the registry at small widths" check_method_dashboard
grep -q "t.me/nullroutedev" <<<"$MAIN_W" && ok || bad "telegram channel in main menu"
grep -q "Linux Tunnel Mgr (LTM)" <<<"$MAIN_W" && ok || bad "LTM in main menu"
grep -q "l2tpv3:5000" <<<"$CAT_OUT" && grep -q "gretap" <<<"$CAT_OUT" && grep -q "peyvand_light:2096" <<<"$CAT_OUT" && ok || bad "LTM protocols in catalog"


# v0.32 native Pro LTM tests (tunnels.json + peyvand-light config.json)
export PEYVAND_LTM_DIR="$T/ltm" PEYVAND_LIGHT_DIR="$T/light"
printf "gre\n198.51.100.5\n203.0.113.1\n10.99.1.1\n10.99.1.2\n1400\n" | ltm_create_tunnel >/dev/null 2>&1
t "ltm saves tunnels.json"   grep -q '"proto": "gre"' "$T/ltm/tunnels.json"
t "ltm saves peer_ip"        grep -q '"peer_ip": "10.99.1.2"' "$T/ltm/tunnels.json"
printf "server\nmysecretkey123\npeyvand_light0\n10.200.0.1\n10.200.0.2\n1400\n2096\n0.0.0.0\n" | ltm_light_setup >/dev/null 2>&1
t "peyvand_light saves config.json" grep -q '"secret": "mysecretkey123"' "$T/light/config.json"
t "peyvand_light installs unit"     grep -q 'light --config' "$T/units/peyvand-light.service"

# v0.51: off toggles must emit explicit =off (binary defaults ON when unset)
save_kv "$(conf entry)" SINGLE_EXIT_MODE off METHOD_SWITCH off CANDIDATE_METHODS off ADAPTIVE_IDLE off WEAK_LINK off
write_unit entry >/dev/null 2>&1
t "unit single-exit expand off" grep -q '^Environment=PEYVAND_SINGLE_EXIT_EXPAND=off' "$U"
t "unit method-switch off"      grep -q '^Environment=PEYVAND_METHOD_SWITCH=off' "$U"
t "unit candidate-methods off"  grep -q '^Environment=PEYVAND_CANDIDATE_METHODS=off' "$U"
t "unit adaptive-idle off"      grep -q '^Environment=PEYVAND_ADAPTIVE_IDLE=off' "$U"
t "unit weak-link off"          grep -q '^Environment=PEYVAND_WEAK_LINK=off' "$U"
tn "unit no unread SINGLE_EXIT" grep -q '^Environment=PEYVAND_SINGLE_EXIT=' "$U"
# explicit per-feature on wins over SINGLE_EXIT_MODE=off; expansion stays off
save_kv "$(conf entry)" METHOD_SWITCH on
write_unit entry >/dev/null 2>&1
t "unit method-switch re-on"    grep -q '^Environment=PEYVAND_METHOD_SWITCH=on' "$U"
t "unit expand still off"       grep -q '^Environment=PEYVAND_SINGLE_EXIT_EXPAND=off' "$U"
# defaults on a single-Exit pool: everything on, weak-link auto
for k in SINGLE_EXIT_MODE METHOD_SWITCH CANDIDATE_METHODS ADAPTIVE_IDLE WEAK_LINK; do conf_unset entry "$k"; done
write_unit entry >/dev/null 2>&1
t "unit single-exit expand on"  grep -q '^Environment=PEYVAND_SINGLE_EXIT_EXPAND=on' "$U"
t "unit method-switch on"       grep -q '^Environment=PEYVAND_METHOD_SWITCH=on' "$U"
t "unit candidate-methods on"   grep -q '^Environment=PEYVAND_CANDIDATE_METHODS=on' "$U"
t "unit adaptive-idle on"       grep -q '^Environment=PEYVAND_ADAPTIVE_IDLE=on' "$U"
t "unit weak-link auto"         grep -q '^Environment=PEYVAND_WEAK_LINK=auto' "$U"

echo "manager tests: $PASS passed, $FAILN failed"
[ "$FAILN" = 0 ]

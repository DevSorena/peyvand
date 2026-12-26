## Unreleased

- **SARAB-ASYM separate mode (implemented, live test pending):** asymmetric
  spoofed-downlink carrier `sarab-asym://EXIT:PORT?spoof=IRAN_IP[&down=IP:PORT]`
  — requests/ACK/control via the Iran Entry, bulk download Exit -> receiver
  directly with the Iran source forged (raw socket, CAP_NET_RAW on the Exit).
  Exit listener `--sarab-asym-listen` with recommended `--sarab-asym-spoof-src`
  pin; spoof-capability probe (`peyvand sarab-asym-probe`) distinguishes
  capable/partial/filtered (BCP38 egress at the Exit DC and/or strict uRPF at
  the receiver ISP)/source-rewritten/raw-unavailable/inconclusive, with
  automatic fallback of bulk download to the control path when the spoofed
  path is unusable or dies mid-session. Opt-in only, never auto-generated.
  Unit + in-process/loopback data-plane tests pass; NOT live-verified yet —
  a real Exit probe and Iran <-> Exit test are still pending.

## v0.54.0 (2026-12-26) — TIZPAR and YOOZ

- **TIZPAR** adds opt-in per-stream FIFO scheduling, bounded write coalescing
  and multiplexed userspace TCP forwards with the existing accounting path.
- **YOOZ** adds hybrid UDP setup for a single authenticated direct/reverse pair.
  Existing UDP sessions stay on one link. A second setup attempt carries no game data.
- The UDP relay now looks up validated addresses by their wire prefix. The reverse
  link gauge follows the reader lifetime. Existing configurations default to classic.
- [Manager, CLI, metrics, loopback A/B and rollback](docs/TIZPAR-YOOZ.md).
- Menu 14 sets up both sides of YOOZ, keeps original routes for rollback
  and reports live counters. The dashboard and text menu list transports
  from the installed registry. Small terminals have a compact view.
- The release includes the local comparison tool and setup guide. The
  installer also follows stable tags when falling back to a source build.
- The optional `lane=bulk` isolates large TCP transfers. The native reverse
  Noise connection now also works with a wrapped direct Exit listener.

## v0.53.0 (2026-12-24) — quality/CI hardening + carrier fail-loud

A hardening release: no new tunnel methods, but the safety nets that were
supposed to catch regressions now actually run, and a silent carrier
downgrade is fixed.

- **Carrier scheme fail-loud (bug fix):** an unknown or non-dialable carrier
  scheme (`baran://`, `kavir://`, a typo like `zalzla://`, ...) used to fall
  through to a plain TCP dial of the literal `scheme://host` string — a
  confusing DNS error at best, a silent covert-to-bare-TCP downgrade at
  worst. It now errors explicitly and points at `peyvand transports`.
  `CarrierKind::is_dialable()` (34 of 46 registered kinds) is locked to
  `transport::needs_multi_transport()` by tests, so a carrier the registry
  recommends can never route as bare TCP.
- **CI actually checks what ships:** CI now runs `cargo fmt --check`,
  `cargo clippy --features full --all-targets -- -D clippy::correctness`,
  full-feature unit tests and a full-feature release build (previously CI
  tested/built without `--features full` and installed clippy/rustfmt
  without running them; only the release workflow built full). The whole
  tree was rustfmt-formatted (one mechanical commit's worth of diff) and
  machine-applicable clippy fixes applied.
- **Weekly stress gate fixed + alarmed:** the scheduled stress workflow had
  failed every run since 2026-11-28 (5/5) unnoticed. Root cause: any single
  repetition of 90 cells/side dipping below its threshold failed the whole
  side, which the completeness check then reported as INCOMPLETE, masking
  the A/B verdict. Now each cell is judged by the median of its repetitions
  (tunnel-up and post-storm recovery stay hard failures), completeness is
  the exact expected cell count, FAIL vs INCOMPLETE are distinguished, the
  gate emits a `::error::` annotation with the verdict, run logs are
  uploaded with the artifact, and a scheduled failure opens/comments a
  single deduped GitHub issue. `ab_compare.py` refuses to pass without a
  common `clean` profile (exit 2) and a goodput-only move no longer fails
  the gate unless ok% also drops (loopback goodput is runner-load noise).
- **Identical branches fixed:** `deadman_mesh` blackout conditions merged;
  `nafas` FEC repairs `loss<1%`/`loss<5%` both-1 merged with the rule
  documented; `sadaf` session-id XOR/shift parenthesized.
- **Hot-path panic audit:** production `unwrap`/`expect`/`panic` sites
  audited (the ~852 raw count is almost all tests; 102 production sites,
  mostly provably-safe HMAC-any-key and length-guarded fixed slices). The
  riskiest were converted to graceful errors (join-code fields, pool/health/
  cluster-lb selection, zalzal full-rank solve, ktunnel/tufan session
  removal, ws length marker, recovery/intelligence empties): 102 -> 91
  sites, and CI now ratchets the count (`audit_hot_paths.py
  --max-panic-sites 91`) so it can only shrink. Release keeps
  `panic = "abort"`.
- **Rust 1.85 -> 1.88** (toolchain pin, `rust-version`, CI/release/stress
  workflows) and **17 dependency updates** (tokio 1.55, rustls 0.23.49,
  libc, mio, socket2, time 0.3.55 which required 1.88, ...). Full test
  suite re-run on 1.88 with identical results.
- **Helpers exercised locally (loopback):** `pathtest serve`+`run` end to
  end (tcp/camo/ws/wss/ktunnel ok; udp rows fail only where the sandbox
  blocks UDP), `ghost-plan`, `rescue check`, `revpath check`. Live
  Iran<->Exit pair-test, ghost/mesh/lb/rescue/revpath on real servers and a
  real Telegram event-bot send still need owner-supplied servers for this
  release and are reported as pending, not passed.

Tests: `cargo test --features full` 733 passed, 6 failed (pre-existing
sandbox UDP-loopback block: nafas/sbsx/udp_transport/pair-test matrix),
1 ignored. `tests/scripts_selftest.sh` 13/13. Clippy correctness clean.

## v0.52.0 (2026-12-18) — advanced FRP variants fixed and really deployable

Live audit (Iran <-> foreign Exit, frp 0.72.1) found none of the 7 advanced
FRP variants could be deployed end-to-end from the manager, and most rendered
configs were broken. This release fixes the render, the deploy flow, and the
pair-test scoring that let a broken variant "win" on a bare TCP accept.

- **Manager Advanced FRP is a real two-side deploy** (was print-only):
  installs pinned frp if missing/wrong version, Iran side runs
  `peyvand setup iran --engine frp --transport <t>` and prints the foreign
  bundle, foreign side pastes the bundle (`setup from-bundle`); render-only
  remains an explicit choice. `frp-render` takes separate `--port` (control,
  default 7000) and `--forward-port` (default 443), refuses equal ports, and
  prints frps + frpc provider + visitor (xtcp/sudp) sections with usage notes.
- **TLS control with pinned cert**: `frp-stealth-tls`, `frp-wss-cdn`,
  `frp-tcpmux-sni`, `frp-xtcp`, `frp-sudp` render frps
  `transport.tls.force=true` with `/etc/frp/peyvand-frp.crt|.key` and frpc
  `tls.enable + disableCustomTLSFirstByte + serverName + trustedCaFile`.
  Iran setup generates the self-signed cert (SAN = server name, reused if
  present, key 0600); the cert PEM travels in the foreign bundle as a new
  `_ca-<base64url>` part (old bundles still parse) and foreign setup writes
  `/etc/frp/peyvand-frp-ca.crt` before starting frpc. Plain-TCP frp control
  from Iran is DPI-hung, so TLS control is the default, not an option.
  `PEYVAND_FRP_TRUSTED_CA_FILE` overrides the pin path.
- **`frp-wss-cdn` is websocket + inner TLS**: frps does not terminate outer
  TLS, so direct `wss` to frps never worked. The variant now renders
  `transport.protocol="websocket"` with inner TLS/SNI camouflage; true wss
  needs a TLS-terminating CDN/reverse-proxy front (documented in render
  output and manager). Name/registry unchanged.
- **`frp-tcpmux-sni`**: `tcpmuxHTTPConnectPort = control+1` (was = bindPort,
  bind conflict), per-port `customDomains=["p<port>.peyvand.invalid"]`, dead
  https proxy (no vhostHTTPSPort) removed. Dial via HTTP CONNECT to
  control+1 naming `p<port>.peyvand.invalid`.
- **`frp-xtcp` / `frp-sudp`**: invalid `remotePort` removed, STUN moved to
  top-level `natHoleStunServer`, and Iran setup now also writes and starts
  the visitor (`frpc-visitor` unit, `[[visitors]]`, binds 127.0.0.1:<port>
  for Entry). The sudp visitor binds **UDP** — it forwards a UDP service and
  cannot carry the TCP Peyvand carrier; labelled as such in the manager.
- **PROXY-protocol v2 OFF by default everywhere** (was forced for stealth and
  in frp-render): it prepended a header the Exit camo listener cannot parse,
  killing the data plane while TCP accept still succeeded. Explicit opt-in
  only (`PEYVAND_FRP_PROXY_PROTOCOL_V2=1`, PP-aware backend).
- **Validation + preflight**: advanced variants require forwarded ports,
  forwarded != control (and != tcpmux port), token charset checked for TOML
  safety; setup runs `frps/frpc verify -c` on rendered configs before
  starting units and rolls back on failure. Health-check script rewritten
  honest (unit active + verify + TCP connect; no false TLS-1.2 assertion,
  no always-pass UDP check).
- **Pair-test honesty**: FRP relay rows now require the authenticated echo —
  TCP-accept-only is BLOCKED/`[tcp-accept-only]`, not dialable, never a
  winner (regression-tested with an accept-only listener).
- **install.sh**: existing frp binaries are version-checked against the
  pinned 0.72.1 and reinstalled if different; `/etc/frp` is always created.
- **`frp-quic` honesty**: config is valid, but QUIC was BLOCKED by
  QUIC-specific DPI on the tested Iran path (KCP/plain UDP passed on the
  same path). Do not assume quic works on filtered paths; `frp-kcp-turbo`
  passed as rendered.

Also included (remaining-method completion fixes from the unreleased queue):

- Kernel LTM: wireguard now really configures keys/peer/endpoint/allowed-ips (private key generated once beside tunnels.json, 0600; manager asks for remote + peer public key and prints this side's key) instead of a keyless, peerless interface. gretap gets its inner address/route (previously skipped, peer unaddressable). sit inner addressing is IPv6 (SIT encapsulates IPv6; IPv4 inner never forwarded). Per-protocol inner-subnet defaults so several tunnels can be up at once. Module list: dropped bogus `gretap`/`tunnel4`, added `ip6_gre` (install.sh + LTM config).
- Manager: GRE wrap menu now asks and passes `--apply` (previously dry-run only, so gre-4in6/gre-6to4 were never created from the menu). Pair-test responder binds `::` whenever public IPv6 exists, so tcp6/udp6 can reach it with an IPv4 pair link. Peyvand Light labelled obfuscated, not encrypted.
- install.sh: `has_global_ipv6` no longer counts ULA fc00::/7 as public IPv6; setcap/wireguard-tools/nftables are installed even with `PEYVAND_WITH_LTM=0` (caps/spoof need them); ghost next-step text no longer claims a calibration flow that does not exist.
- cluster/mesh/lb: mesh join-code persists state even when `--secret` is supplied; LB serve fails over to the next backend on connect failure and updates member health (failover/latency previously never reacted).

## v0.51.0 (2026-12-18) — single-Exit method switching, adaptive idle, flap dampening, deeper honest pair-test

### Single Iran + single foreign: switch the METHOD, not the host
- With one Exit host, monitoring (fast severe-drop lane + 15-minute intelligence cycle) now switches the tunnel method to the SAME Exit automatically. Quarantine/steering can never strand the only host (all-quarantined is ignored; single-host HostDegrade/steering return nothing — now unit-tested), and a same-host switch keeps the healthy quality baseline (`reset_keeping_baseline`) so a still-bad new method re-detects instead of teaching the baseline degraded numbers; the old method is recorded failed and quarantined 180 s.
- Even with a single configured method, alternative methods to the same Exit are generated on degradation/failure (tcp/auto/sbsx at the learned main port; ws 2052, wss 2053, ktunnel 2083, udp 4447, zalzal 4444, shabnam 4445, sarab 4446, sangar 8443, sadaf 2084, nafas 2085, tufan 2086, peygham 2087, fnt 2088 — the manager `setup_exit` canonical layout), probe-verified in parallel before any switch, and answered methods join the pool. Methods needing extra material (gost relay token/binary, badsaba DNS zone, spoof relay, ssh) are never generated; a generated address that does not answer fails its probe and is never forced. Multi-Exit pools never expand. Opt out: `PEYVAND_SINGLE_EXIT_EXPAND=0` or manager toggles `PEYVAND_CANDIDATE_METHODS=off` / `PEYVAND_METHOD_SWITCH=off`. Single-host all-down failover wait is capped at 1 minute.
- Manager: Smart Auto-Setup / entry setup / conntest-apply / auto-optimize with one Exit now build a diverse multi-method pool to that same host by default (winners first, one per other family), with Autopilot on, spare probing on and the 15-minute intel cycle; status line + main-menu badge show single-Exit mode; Intelligence menu 17 enables method switching on an existing one-Exit install in one click. Unit env: `PEYVAND_SINGLE_EXIT_EXPAND/METHOD_SWITCH/CANDIDATE_METHODS=on` (explicit `=off` when a toggle is off; the binary defaults on when unset).

### Pair-test: 47 NOT_TESTED shrinks honestly (never a fake pass)
- 9 helper profiles (kcp-fec, quic-stream, masque, media, siphon, chrono, ark, wave, phantom) are now profile-probed on the real path: an authenticated nonce wrapped in the profile's own codec, unwrapped/verified/echoed by the responder in the same framing (e.g. kcp-fec parity-shard recovery of a shard that never crossed the wire). Labelled `[profile-probe: <carrier>; never a winner]`, excluded from winner/failover/harsh/wartime and intelligence seeding, with per-row limits stated (quic-stream is not a QUIC handshake, masque has no HTTP/3 session, chrono's hopped port is not listened on, ...). `ghost` stays NOT_TESTED (needs CAP_NET_RAW + calibrated H_DPI; reason points to Path Diagnostics item 9).
- Generic `peyvand-gost-relay` / `frp` rows probe whichever variant is configured (`PEYVAND_GOST_RELAY_ADDRS` / `FRP_ADVANCED_ADDRS`), labelled with the variant used. Gost relay variants (wss/quic/grpc/h2/obfs) can be ephemeral-tested: with opt-in on both sides (`PEYVAND_PAIR_EPHEMERAL_RELAY=1` + responder `PEYVAND_PAIR_ALLOW_EPHEMERAL_RELAY=1`) the responder spawns a short-lived `peyvand-gost` relay (password derived from the pair token, never sent; auto-killed within 120 s) so the framing really crosses the path; default off keeps the exact-prerequisite NOT_TESTED reason. FRP rows get 3 connects + authenticated echo attempt; TCP-accept-only is labelled as such (no ephemeral FRP: needs frps+frpc+token on both sides).
- `tcp6`/`udp6` probe for real on an IPv6 link, or with `PEYVAND_PAIR_PEER_V6=<responder v6>` on an IPv4 link, or via AAAA. `g6` and kernel LTM rows (gre/ipip/sit/gretap/vxlan/geneve/l2tp/wireguard/peyvand_light, gre-4in6/gre-6to4) probe the inner peer for real when the interface is up (`PEYVAND_PAIR_KERNEL_PEERS=name=<inner IP>` or a saved tunnel/link); pair-test never creates interfaces, and saved-but-down reports that exact state + menu path. `backhaul`/`xray`/`sshfwd` endpoint-probe via `PEYVAND_PAIR_HELPER_ADDRS`; `cluster`/`mesh`/`lb`/`rescue`/`revpath`/`pathtest` stay honest NOT_TESTED with exact menu paths.
- Coverage output splits real-pass (incl. profile/kernel/generic count), loopback and blocked, with a grouped `[NOT TESTED BY REASON]` line and per-category `PAIR_NOT_TESTED_*_COUNT` env keys. NOT_TESTED/BLOCKED/loopback/profile rows never win and never seed intelligence. Manager gains Pair-test readiness (main key `r`, ConnTest 10, Diagnostics 21, Advanced 16, LTM 8, g6 9): per group READY / NOT-CONFIGURED / CONFIGURED-DOWN with the exact fix menu; readiness is never faked (no-ping mode reports "not probed", never READY).

- Final pair-test (both Exits, under real Iran-network traffic degradation): Exit1 53 real pass / 4 loopback / 3 BLOCKED / 18 NOT_TESTED of 78, TUNNEL 32/38, wartime 7/8, winner `frp-stealth-tls` 91.7; Exit2 50 real pass / 4 loopback / 4 BLOCKED / 20 NOT_TESTED, TUNNEL 30/36, wartime 7/8, winner `sbsx+morph` 91.6. BLOCKED honestly: `frp-quic` (QUIC filtered on the Iran path; config verified on loopback), `frp-sudp` (TCP-only probe vs UDP visitor — probe limit), the generic `frp` row (first configured variant is frp-quic), `g6` on Exit2 (saved link points at Exit1). NOT_TESTED with exact reasons: kernel-tunnel-not-created 11, helper-not-carrier 6, ghost 1, tcp6/udp6 on Exit2 2.
- Gost relay client config bug found by the pair-test: `handler.chain` in the rendered client broke every wss dial ("websocket: bad handshake") and grpc (authority mismatch), while tls/h2/kcp/obfs worked. The chain now renders at service level (`chains:`) in `gost_engine.rs`, with a regression test.
- Ephemeral pair-test relays could orphan after the responder exited (the kill task died with the process) and keep holding ports base+10..16; they are now wrapped in `timeout 120`, with a regression test.

### Flap dampening (udp member churn)
- Live root cause: intermittent udp handshake timeouts + 1-16 s circuit cooldown + instant re-preference on one lucky success caused dial stampedes and `Too many open files` storms that then failed healthy members. Now per-member transition tracking (10 min window): >=4 transitions = flapping (rank penalty, recovery needs 2 consecutive successes); >=6 = dampened (skipped for new dials while a calm member exists, 30 s doubling to 480 s per episode, circuit cooldown grows with dampening). Others keep serving; automatic recovery. `pool.status` gains per-member `flapping`/`dampened`. A lone member is never dampened (cooldown capped 30 s). EMFILE/ENFILE is a local error, not an Exit failure: it no longer trips circuits and dialers back off 5 s.

### Adaptive idle probing (weak-link friendly, quality-first)
- Idle cost was dominated by ~179 links rotating every 120 s plus keepalive/mux/spare probes (~758 KB/min measured live). Now `Active / Idle / WeakIdle` modes: only when healthy AND no demand for >=120 s AND no suspicion for >=300 s does the Entry shrink to one warm link per member (clamped), one mux carrier, jittered 30-45 s sweeps (60-90 s weak), 30/45 s mux ping and 5x/10x link age; excess links/carriers are drained. Any user demand (SOCKS/forwards/mux open/live streams) or quality suspicion snaps back to Active instantly (dialers refill within 500 ms); the fast quality lane and 15-minute intel cycle are untouched, spare probing pauses while idle unless latched. WeakIdle engages on measured loss >=5% or RTT >=400 ms. Manager Intelligence 15/16 toggles (`PEYVAND_ADAPTIVE_IDLE`, `PEYVAND_WEAK_LINK=auto|on|off`); `pool.status` gains `idle_mode`.

### UDP carrier + FD exhaustion (live collapse root-caused and fixed)
- Live root cause of the udp member flapping and a full pool collapse: Exit units ran with soft `RLIMIT_NOFILE=1024` (manager units already wrote 1048576, hand-written units did not), so under pool growth the Exits hit EMFILE, every member failed, and 128 concurrent Entry dialers turned it into a self-sustaining dial storm (`no selectable exits` churn, SOCKS dead). The plain UDP carrier was also the weakest carrier: per-IP session cap 32 with silent SYN drop + 60 s orphan sessions, no keepalive, 60 s idle death (mux idle ping was 60/90 s, so idle UDP links died by construction), default 208 KB socket buffers, and an 8x400 ms identical-SYN handshake ceiling (~3.2 s) regardless of connect timeout. SBS-X on the same UDP path stayed up; now UDP is at/above SBS-X parity.
- Binary raises soft `RLIMIT_NOFILE` toward `min(hard, 1048576)` at startup (entry/exit/bridge, loud log if still < 8192); Exit `max_conns` and pre-auth semaphore follow the real FD limit. Entry dial concurrency capped (24 global, 4 per datagram member / 8 otherwise, burst 256 -> 24), hedged-loser pending-pick leak fixed (RAII guard), all-circuits-open dialers back off quietly instead of storming. Health circuit breaker: timeout failures trip only when spread over >= 3 s or in a >= 8 burst (3 concurrent dialers no longer trip instantly); RST rule unchanged.
- UDP: per-IP session cap 32 -> 256 (total 4096, SBS-X likewise), cap evicts oldest half-open / longest data-idle session instead of silent drop, half-open expiry 5 s, authenticated jittered keepalive 10-15 s both ends, idle death 60 -> 180 s, mux carrier ping Idle 60 -> 30 s / WeakIdle 90 -> 45 s, handshake uses the full connect budget with 200 ms -> 2 s jittered backoff, fresh source port every 3 attempts, non-matching packets no longer consume attempts, 8 MiB socket buffers both ends, session channels 128 -> 1024 with drop counters, ACK on FEC recovery, counters in control status (`udp_sessions_evicted/dropped_cap`, `udp_half_open_expired`, `udp_channel_drops`, `udp_keepalives_sent`, `fd_soft_limit`). Multi-port UDP fallback documented as future work (needs Exit multi-port listen config first; client-side guessing would dial dead ports).

- Follow-up FD leaks found live after the first fix (Entry FDs still grew 458 -> 512 with 160 idle ktunnel sockets per Exit): each ktunnel subflow writer held the `Arc<FlowTx>` that owned its own mpsc sender, so the channel never closed and every ktunnel session leaked its 8 subflow sockets on both ends; the writer now holds only the stop flag. A ktunnel member is capped at 16 pool links even when Autopilot forces it (each link is 8 FDs per end; forcing filled all 128 dialers, pushed FDs past 1100 and starved udp to 0 links; a lone member is never capped out). Entry dialers now take a reservation first (`ready + dialing < target`) and park socketless when the target is met, instead of every dialer holding a live link while waiting (was ~220 live links for a 128-link pool); Active mode also keeps a floor of 4 warm links per member so no member is starved to 0, while idle still shrinks to 1 per member. Regression tests for all three. Live after the fix: pool 15/15 up initially, udp serving on both Exits, Entry FDs 101-166 (was 458-512, peak 1215), Exit FDs 100/64 (was 356/747), health PASS throughout a later severe Iran<->Exit network degradation.

### One-line install sets up all method helpers (no separate install)
- `install.sh` now also installs, idempotently and checksum-verified: frp 0.72.1 (frps+frpc, same pins as the manager), Xray-core v26.11.9 and Backhaul v0.7.2 (per-arch SHA-256 pinned from the GitHub release digests), LTM tools (iproute2, wireguard-tools, iptables, nftables, iputils-ping, iperf3, kmod, libcap2-bin, unzip, python3; apt primary, dnf/yum/apk best-effort) plus kernel modules persisted in `/etc/modules-load.d/peyvand.conf`, OpenSSH client+server packages (sshd is never enabled/started if it was not already running, and `sshd_config`/keys are never touched), CAP_NET_RAW+CAP_NET_ADMIN via setcap + systemd ambient-capability drop-ins, and tunnel sysctl (`ip_forward`, IPv6 forwarding, `rp_filter=2`) in its own `/etc/sysctl.d/99-peyvand-tunnels.conf`. Helper download/checksum failure warns explicitly, names the affected methods, skips that helper and repeats it in a final summary table — never a fake pass, and the core install still succeeds (core/gost checksum mismatch stays fatal). Opt-outs: `PEYVAND_WITH_HELPERS=0` master, per-helper `PEYVAND_WITH_FRP/XRAY/BACKHAUL/SSH/LTM/CAPS/SYSCTL_TUNNELS=0`, `PEYVAND_HELPERS_FORCE=1` to reinstall, version overrides `PEYVAND_FRP_VERSION` / `PEYVAND_XRAY_VERSION` / `PEYVAND_BACKHAUL_VERSION` (verified against the release checksum files). What no installer can finish is printed with the exact next step: badsaba DNS delegation, spoof peer/upstream, mirrored kernel/g6 interfaces, both-side frp/backhaul/gost-relay/xray config+tokens, ghost H_DPI calibration, ssh keys, provider IPv6, cluster/mesh/lb/rescue/revpath/pathtest topologies.
- Manager unit generation now writes `AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW` (was BIND only, so the service never actually got RAW/ADMIN despite the bounding set). Pair-test readiness gains xray, backhaul, ssh/sshfwd, caps (ghost/spoof) and badsaba groups with the same honest READY / NOT-CONFIGURED / CONFIGURED-DOWN rules.

### Manager bug fixes
- `GOST_TOKEN` was written then wiped by entry.conf/entry.env truncation during setup; preserved in both now.
- Gost/FRP transport pick `0` silently selected the last transport (bash negative index); range-validated.
- Non-numeric `INTEL_CYCLE_MIN`/`ALERT_SUMMARY_HOURS` could break unit arithmetic; guarded. Intel-cycle menu validates 0..1440. Readiness peer-ping distinguishes ping errors from "not probed".
- Off toggles were no-ops: `METHOD_SWITCH`/`CANDIDATE_METHODS`/`ADAPTIVE_IDLE`/`WEAK_LINK`/`SINGLE_EXIT_MODE=off` omitted the env var from the unit, and the binary defaults on (weak-link: auto) when unset. The manager now emits explicit `PEYVAND_METHOD_SWITCH=off` / `PEYVAND_CANDIDATE_METHODS=off` / `PEYVAND_ADAPTIVE_IDLE=off` / `PEYVAND_WEAK_LINK=off`, and single-Exit mode writes the variable the binary actually reads, `PEYVAND_SINGLE_EXIT_EXPAND=on|off` (was the unread `PEYVAND_SINGLE_EXIT=on`). Covered by new manager tests.
- `install.sh` IPv6 summary no longer false-negatives: it piped `ip -6 addr show scope global` into `grep -q` under `set -o pipefail`, so grep exiting on the first match killed `ip` with SIGPIPE while writing the remaining addresses and the installer printed "NO global IPv6" on a box with three global addresses (live). Detection now captures `ip -6 -o addr show scope global` (resolving `ip` in `/usr/sbin`/`/sbin` too, for non-login PATHs) and falls back to parsing `/proc/net/if_inet6` excluding `::1` and link-local `fe80::/10`; the UDP/53 listener check got the same capture-instead-of-`grep -q` fix.
- `install.sh` helper setup can no longer abort a working core install: failures writing the modules-load file, tunnel sysctl, capability drop-ins or frp/backhaul config dirs warn via the helper summary instead of dying under `set -e`; `--revert-tune` also removes `/etc/sysctl.d/99-peyvand-tunnels.conf`; the post-install tool check now also verifies iperf3/kmod/unzip/python3.
- `install.sh` creates a custom `PREFIX` that does not exist yet (`mkdir -p "$PREFIX"` before any backup/install, with a clear error if it cannot be created or is not a directory); previously `PREFIX=/some/new/dir` failed at `install ... $PREFIX/peyvand: No such file or directory` and rolled back. `scripts/peyvand-gost-install.sh` likewise creates `BIN_DIR`.

## v0.50.0 (2026-12-18) — smarter Autopilot, cross-family failover, full diagnostics menu

### Live-test bug fixes (round 3, real Iran Entry + two foreign Exits)
- Multi-Exit pool with different keypairs works: repeat `--exit-pub` once per `--exit` (same order) or pin a key per exit with `--exit HOST:PORT;pk=<hex>`. One shared `--exit-pub` still covers every exit (legacy setups unchanged); a mismatched count is a hard error instead of silently handshaking with the wrong key. Manager `EXIT_PUB` accepts several space/comma-separated keys.
- Gost TLS relays connect: the client config rendered `secure: true` + `insecure: true`, but gost v3 derives `InsecureSkipVerify` from `secure` alone, so the relay's generated self-signed cert was verified and rejected ("bad certificate"). Now renders `secure: false` (Noise authenticates the inner session); `gost://` and TLS relay transports work.
- `peyvand brief` works: the CLI sent RPC method `brief` while the control plane only knew `intel.brief` (`unknown_method`). CLI now sends `intel.brief` and prints the brief text; the server also aliases `brief`/`live`.
- `--help`/`-h` on freeze-probe, freeze-serve, ech-check, frag-test, hop-plan, g6, alert-test and brief prints usage and exits 0 (was parsed as a host, or for alert-test would have sent a real test message).
- `auto://` comes up in the pool: each cascade stage got `connect_timeout/4` (5 s) and tcp ran last, so four dead carriers burned the whole budget before the working tcp stage. Stages now share the budget (non-tcp capped at 3 s, hard per-stage deadline, tcp keeps a reserved slice), and the Entry dial timeout for `auto://` is floored at 25 s (Autopilot probe too).
- Pool fairness: minimum-share picking (a member under half its fair share of live+pending links gets the next dial; explicit failover priorities and standby exempt), pending-dial accounting so dialer bursts spread out, `serving` in pool.status now reflects live links / last pick (was always false on the legacy path), and the default pool cap rises 128 -> 256.
- Exit listens dual-stack by default: wildcard `0.0.0.0:PORT` listens (main + carriers) upgrade to `[::]:PORT` when IPv6 is bindable, with IPv4 fallback; `--listen6 ADDR` adds an explicit second listener (manager records it when a global IPv6 is detected). IPv4 Entries keep working via v4-mapped peers.
- Pair-test/auto-probe loopback rows can no longer win: sadaf/nafas/tufan/peygham local-echo rows are labelled `LOOPBACK`, sorted below real-path passes, excluded from winner/failover/harsh/wartime, pass counts and intelligence seeding (peygham previously won at 1.7 ms). Loopback candidate URIs are likewise excluded from auto-probe winners and the ranked Exit pool.
- `peyvand-gost` is actually installed: it ships inside the release archive and as a standalone checksum-verified release asset; install.sh installs it (archive -> release asset -> source build -> loud warning with the fix, `PEYVAND_WITH_GOST=0` to opt out), and the manager auto-installs it when a gost method is enabled on either side, with a clear error if it cannot.

### Autopilot / intelligence
- Transport ranking now penalises connect jitter (EWMA of RTT deviation), consecutive-failure streaks (each extra failure in a row sinks a carrier further, same decay clock), and post-handshake freezes (`transport_rank::record_freeze`: connected-then-strangled costs more than a plain connect failure, 10 min half-life, strikes stack to 3).
- Failover order is family-diverse: after the best carrier, the next tried usually comes from a different transport family (same-family carriers tend to share the filter rule that just blocked the first). First pick is unchanged; nothing is ever excluded.
- Bandit memory ages: learned rewards and greyhole penalties decay toward neutral with a 6 h half-life since the last observation (`score_arm_at`/`select_at`/`bonus_for_at`; wired into `brain::carrier_bonus`), so a stale winner stops winning after the regime changes and a once-punished carrier gets a fair retest.
- Quality-drop detection is faster on catastrophic samples (loss >= 50% or goodput collapse below 15% of baseline counts as two confirmations; a single spike still cannot switch) and a confirmed drop now stays latched until recovery, instead of being a one-tick event a closed dwell/emission gate could swallow. A quality-drop switch now also records the old carrier as failed (like brownout) and relearns the quality baseline on the new carrier.
- Fast switch on a collapsing Exit (live netem finding: one Exit at 30% loss + 300 ms took ~214 s to switch while traffic kept egressing it). Severe now means loss >= 25%, loss >= 15% combined with an RTT regression, RTT >= 3x baseline + 100 ms, goodput collapse or freeze, so the netem shape confirms on the second consecutive sample (~20 s at the 10 s tick; a single spike still cannot switch). Marginal samples between the recovery and drop lines hold the confirmation streak (decaying after ~40 s) instead of resetting it while teaching the baseline the degraded numbers. A confirmed severe drop bypasses the 10-minute voluntary dwell and 15-minute retry, gated only by a 60 s fast cooldown and the Thrash-Guard hourly switch budget; mild drops, brownout and burn-clock rotation keep the classic anti-flap gates, and recovery hysteresis is unchanged. From the first severe suspect sample, new dials steer off the degraded Exit: its pool members are quarantined (45 s suspect / 180 s confirmed, `degraded` in pool.status), a forced choice pointing at it is released, and the healthiest other-Exit member becomes preferred; quarantine is ignored when no healthy member is selectable, so it can never strand the tunnel. Voluntary switches now prefer a carrier on a different Exit host (another carrier on the same collapsed Exit is only a fallback) and treat quarantined members as last resort. 6 new unit tests (netem-shape two-tick confirmation, spike rejection, marginal-streak hold/decay + escalation, fast-lane gate, host/steering selection, quarantine pick/pick-other). Live re-test then showed the aggregated global quality sample is diluted by the healthy Exit (one Exit at 30% loss + 300 ms never confirmed severe, and steering could quarantine the healthy host because `current_addr` had already moved there), and pooled links/mux carriers kept handing new streams to the degraded Exit. Fixed with a per-Exit degradation detector (each host's median-member EWMA vs its learned baseline: +200 ms and 1.7x while another Exit is 150 ms better, with probation after quarantine expiry so a frozen EWMA cannot re-quarantine forever, 2 ticks or 1 catastrophic tick, baselines adapt only while healthy, both-Exits-down never quarantines), a wrong-host guard on global steering, and quarantine-aware stream assignment: links/carriers carry their Exit address, the link pool and mux pool skip quarantined-Exit links/carriers for new streams while a healthy one exists (existing streams finish in place), and a healthy carrier is warmed when all carriers sit on the quarantined Exit.
- Path-test scoring never rewards missing data: non-finite loss/RTT/jitter score as failed instead of sailing through NaN comparisons, and combined loss+jitter (greyhole shape) costs more than the sum of the parts.

### Manager (all ASCII, `bash -n` clean)
- New Path Diagnostics & Tools menu (main menu 13 / key `d`, Setup Wizard 8, Feature Console 15, `peyvand-manager diag`): freeze-probe, freeze-serve, ech-check, frag-test, hop-plan, brief, flight-report, chrono-slot, ghost-plan, pulse-test, spectral, playbook, entropy-check, check-code, parse-join, bootstrap-fetch, node probe/fleet, intelligence-lab, verify-config, calibrate-risk/promote-nlp-candidate. Every binary subcommand is now reachable from a menu, not only the CLI runner.
- Smart Auto-Setup (Setup Wizard 7, `peyvand-manager smart-setup`): one question — paste a join code (Entry) or press Enter (Exit) — with automatic global-IPv6 detection (link-local/ULA excluded) and a pointer to the IPv6 GRE route when present. Existing setup paths unchanged.

### Connection test (pair-test / auto-probe)
- Honest verdicts: a method that was probed and failed is now `BLOCKED`; `NOT_TESTED` is reserved for methods that never ran, always with the specific reason and how to test them (missing relay + env var to set, IPv4-only link, kernel LTM setup, local listener failure). Previously every failure was labelled NOT_TESTED.
- Relay coverage fixed: Peyvand-Gost-relay (7) and FRP-advanced (7) rows were a plain TCP echo to the responder relabelled as the relay method, so all 14 "passed" whenever TCP passed. Now each is probed at its configured relay endpoint (`PEYVAND_GOST_RELAY_ADDRS` / `FRP_ADVANCED_ADDRS`), or reported NOT_TESTED with the reason. The manager fills the gost relay URI + token from the Entry pool so gost is really tested.
- IPv6 methods listed and tested: `tcp6`/`udp6` are probed for real when the pair link is IPv6 (manager responder auto-detects public IPv6 and can advertise/bind it); on an IPv4 link they are NOT_TESTED with instructions. `g6` is always listed with how to create/verify the GRE link.
- Clearer output: coverage line (listed/tested/passed/blocked/not-tested), winner/failover/harsh/wartime lines carry score/RTT/loss/family, and grouped `[BLOCKED]` / `[NOT TESTED]` sections give the reason for every rejected method. Auto-probe gets a `[REJECTED]` section and longer failure reasons (140 chars). Env output adds `PAIR_*_COUNT` coverage keys (additive).
- Untested methods no longer poison learning or assessment: NOT_TESTED rows are excluded from intelligence seeding/persistence (they used to be recorded as carrier failures) and from the blocked count behind the network assessment.

### Deep monitoring & learning (round 2)
- Intelligence cycle every 15 minutes by default (`--ap-cycle-min N`, `PEYVAND_INTEL_CYCLE_SECS`, manager Intelligence menu 14; 0 = off, first cycle ~60 s after start): probes all exit paths in parallel, updates bandit/intelligence/transport-rank learning, re-ranks carriers and decides stay / prepare failover / switch recommended. Preparing failover only sets the preferred exit; it never cuts a healthy tunnel.
- Quality-drop detector: recovery hysteresis (stricter recovery thresholds than drop thresholds, marginal samples neither recover nor teach the baseline), unreachable samples no longer strand a latched drop, the goodput baseline is only learned under real demand (idle keepalive trickle used to drag it to ~0 and hide real collapses), and post-handshake freeze is a first-class severe sample that is recorded into the ranker (previously `record_freeze` had no caller).
- Hourly carrier profile: wins **and** fails per local hour with decay and neighbour-hour smoothing (was wins-only, never decayed, no smoothing); down-hour memory decays too. Pre-warming now also triggers before a historically dangerous next hour, not only after trouble starts.
- Regime-aware carrier priority: the confirmed censor regime (UDP wall, RST storm, SNI wall, blackout/freeze, throttle, flap) shifts carrier-family scores in both Autopilot candidate ranking and the transport ranker, so e.g. datagram carriers are demoted during a UDP wall instead of being ranked first by stale stats.
- Wiring fixes: the Vanguard regime FSM now actually observes live telemetry every tick (it previously never ran in production), CUSUM state persists across restarts and no longer treats an idle tunnel (0 streams, 0 goodput) as a permanent goodput collapse or a dead link's rtt=0 as a baseline; bandit outcomes are NaN-proof and context-weighted (current regime/hour) with local-hour blocks instead of UTC; censor classification is NaN-safe with severity-first tie-breaking and countermeasures apply on transition / at most every 10 min instead of fabricating carrier wins every 30 s; intelligence path scores decay when stale and idle zero-goodput samples no longer drag path EWMA to zero; CarrierBandit learned an hourly profile; path-test scoring now includes measured throughput (clean ping + strangled data path no longer scores healthy) and reports the exact freeze byte; freeze-probe connects with the probe timeout instead of the OS timeout.

### Telegram tunnel-event bot
- Structured Persian events: carrier/path switch (time, reason, from -> to, before/after RTT/loss/jitter/goodput), tunnel down and recovery with outage duration, connection-test result (winner/failover, also sent after pair-test/auto-probe), filtering-regime change with confidence, warnings, and intelligence-cycle summaries (important decisions immediately, otherwise at most hourly).
- Anti-spam shared by every alert sender in the process: per-event-type cooldown with aggregation counting (`+N similar events aggregated`), hourly cap (default 20/h, `PEYVAND_ALERT_MAX_PER_HOUR`, 0 = no cap; down/recovered/regime are exempt), and a periodic summary (default daily, `PEYVAND_ALERT_SUMMARY_SECS`, 0 = off) with per-kind and suppressed counts instead of a flood.
- Activation from the manager: Forensics & Telegram menu -> 3 Configure Event Bot (hidden token input, numeric chat id, test send), 5 Test Event Message, 6 on/off toggle (token kept), 7 anti-spam limits. CLI: `PEYVAND_ALERT_TELEGRAM=BOT_TOKEN:CHAT_ID peyvand alert-test`.
- Secret hygiene: alert token/webhook/proxy moved out of the systemd unit ExecStart (world-readable, visible in `ps`) into the 0600 env file; manager test/note sends pass the token via curl config on stdin; the existing token is never echoed back in menus; `AlertCfg` Debug redacts secrets; telegram spec parsing validates bot id/secret/chat id.

### Performance
- `transport_rank::order*` no longer allocates a `(String, Kind)` lookup key per carrier per dial (single table pass).
- `brain::carrier_bonus` takes the brain lock and reads the clock once instead of twice (called per candidate per ranking).
- Bandit bonus lookup and autopilot diversity scan are allocation-free / single-pass.

### Tests
- 46 new unit tests in total (13 round 1 + 22 round 2 + 11 round 3: exit-pub mapping/pk= override/min-share fairness, gost secure:false render, legacy-pick minimum share + serving flag, auto cascade budgets, dual-stack addr + IPv4-on-dual-stack accept, loopback rows never win pair-test/auto-probe, diagnostic subcommand help). Round 2: quality hysteresis/freeze/idle-baseline, hourly profile rate/neighbours/decay/persistence, regime family priority, pre-warm, intelligence-cycle interval/decision, Persian event formatting, anti-spam cooldown aggregation/hourly cap/daily summary, telegram spec validation + secret redaction, bandit NaN/context, CUSUM idle/persistence, censor NaN, rank penalty ageing/freeze-strike clearing, intelligence stale decay/hourly profile, throughput scoring, freeze zero-total, regime freeze classification, predict survivor decay). Round 1: fail-streak escalation + reset, freeze penalty + decay, jitter ranking, cross-family failover (and unseen-carrier order), bandit stale-winner decay, greyhole-penalty fade, severe quality-drop confirmation + latch, path-test non-finite and loss+jitter interaction scoring, NOT_TESTED reason specificity, relay URI parsing, blocked-vs-not-tested report separation. (Written for CI; no local cargo on the authoring machine.)

## v0.49.0 (2026-12-18) — g6 in-binary, freeze probe, ECH/frag diagnostics, port hopping

### New
- `peyvand g6` implemented in the main source tree (iran/join/show/apply/status/doctor/remove): IPv6 GRE link with inner 10.66.<id>.1/.2 addressing, `g62_...` join string compatible with the manager (id = field 5, ports = field 9), FRP render with shared token, TLS and tcpMux off, systemd unit for FRP, MTU/port options, plan/render modes.
- `peyvand freeze-probe HOST:PORT [--bytes N]` + `peyvand freeze-serve`: moves a real 64 KiB payload each way and reports the exact byte where data froze (healthy/frozen/throttled/unreachable), JSON output, exit code 3 when not healthy.
- `peyvand ech-check DOMAIN`: queries the HTTPS DNS record (RFC 9460) and reports whether an ECH SvcParam is published.
- `peyvand frag-test HOST:PORT --sni NAME`: compares a plain TLS ClientHello with one fragmented inside the SNI to detect SNI-filter bypass on the path.
- `peyvand hop-plan --secret HEX`: deterministic UDP port-hopping schedule from a shared secret.

### Fixes
- Unknown CLI commands now exit non-zero instead of silently succeeding; `--help`/`-h`/`help` are real commands. This also makes manager `g6 apply` failures visible.
- Version alignment: Cargo.toml/Cargo.lock/manager/README all 0.49.0 (binary previously self-reported 0.45.0 under a 0.48.0 manager).
- Source installs now build with `--features full`, matching release binaries.

### Verified live (Iran Entry <-> foreign Exit, 2026-12-18)
- Tunnel up with Autopilot + SOCKS5; egress IP confirmed as the Exit; Google 200 via SOCKS.
- Full pair-test matrix: 35/36 dialable tunnels passed, 6/6 wartime/DNS checks passed.

## v0.45.0 (2026-12-12) — Complete Menu, Gost Tunnel & Core Resilience

### Menu completeness
- Fixed numbered key lists with no numeric handlers in role config and allowed-keys menus: typing a listed number now edits/removes that item.
- Made `write_unit` safe under `set -u`: sourced variables default correctly and required keys are validated before restart; config unset can no longer crash the service restart.
- Added real runtime-environment unset action (the advertised `u` option now exists) and a loop instead of a one-shot setter.
- Fixed built-in Control Center Connection Test options 3/4 running `full` instead of `wartime`/`quick`.
- Fixed TUI `f` key and Uninstall action that opened the general menu: both now dispatch real manager CLI actions (`forwards`, `uninstall`).
- Exposed GRE wrap (`direct|wss|6to4|4in6`) and path-MTU keeper (`show|set|step-down`) from Tunneling Suite option 6.
- Added manager CLI `uninstall`, `forwards`, `clock`; added menu Clock Status; corrected stale option descriptions and per-exit pool defaults.

### First-class `gost` tunnel
- Added `gost://RELAY?target=HOST:PORT` as a first-class `CarrierKind::Gost` mapped to Peyvand-Gost `relay+tls`, with full registry, scoring, family, Vanguard priority, Connection Test, Auto-Setup, Auto-Optimize and Autopilot wiring.
- Auto-Setup Exit renders/installs a Gost relay with generated self-signed certs and shared token; Entry receives the token into `PEYVAND_GOST_TOKEN` and tests the `gost://` candidate.
- Added repeating `hop=` query for multi-hop chains, target requirement to avoid relay self-loops, TLS `insecure: true` for generated relay certs, and relay apply that checks binary health, enable, restart and active state.
- Hardened Gost transport with RAII child/temp cleanup across cancellation and errors, child stderr capture, early exit detection and scratch-port retry.

### Core / Autopilot resilience
- `select_best` now filters non-dialable carriers; hysteresis compares candidate and incumbent with the same scoring path.
- Benchmark samples expire (TTL) and learned bias decays with a half-life.
- Fresh-link verification requires a real success after a forced switch; global traffic no longer masks a dead active carrier.
- Quality-drop detector resets on hard outage; self-healing clears failure streak and stale spares and forces reselection.
- Autopilot failover has a bounded total-run deadline and faster readiness polling.
- Added `gost` rank metrics and coverage aliases.

### Release
- Version `0.44.0` -> `0.45.0`; release tag `v0.45.0`; GitHub Release notes.


- **Autopilot quality sentinel:** added confirmed latency / jitter / packet-loss / goodput regression detection with recovery hysteresis; sustained quality drops feed safe `voluntary_switch`, still bounded by existing dwell, retry, thrash, emission, anti-flapping, failover and self-healing checks.
- **Connection Test output:** added explicit `AVAIL` column alongside packet loss, RTT, jitter, stability, speed, score and verdict; per-tunnel availability is `received / sent`, and stability uses measured availability + jitter + loss.
- **Auto-setup ranking:** order reachable candidates by score, then real handshake/data stability, jitter, loss and latency; all tested + currently blocked candidates remain in the Autopilot pool; no legacy old-name references remain.

## v0.44.0 (2026-12-11) — Complete Rebranding + Full Connection Test + Autopilot

### Complete rebranding to `peyvand`
- **Zero old-name references:** full case-insensitive repo audit; renamed package, binaries, CLI commands, library, env vars (old `*` → `PEYVAND_*`), config/state paths (`/etc`, `/var/lib`, `/run`, light tunnel, ...) to `peyvand*`, systemd units (`*-` → `peyvand-*`), service names, install/uninstall/update scripts, release/workflow assets, docs, tests, identifiers, log output, protocol labels, repo URLs (`DevSorena/peyvand`), and GitHub repo description.
- Renamed all related identifiers, abbreviations, headers, schemes, paths, services, modules, CLI commands, release assets, and Persian project name; no legacy aliases remain.
- Rebranding preserves all tunnels, carriers, engines, protocols, configuration keys, release workflows, tests, scripts, and documentation; test vectors were recomputed where KDF labels changed; flaky `peygham` malformed-padding test made deterministic; accidental 32-byte default secrets re-padded for `peyvand` (same byte length); `peyvand-light` unit, config, service naming aligned.

### Complete Connection Test
- Full matrix **no longer silently omits any registered carrier**: `ensure_full_carrier_coverage` adds honest `NOT_TESTED` rows for registered profile-only / helper / external-relay methods while real tested methods carry measured results; every `CarrierKind`, Peyvand-Gost relay transport, advanced FRP method, extra diagnostic, LTM/kernel/Light helper, Mirage/Siphon/Chrono/Phantom/Ghost carrier name is reported.
- Added real tested transports: **sadaf, nafas, tufan, peygham, spoof**, plus **all 7 `peyvand-gost-relay-*`**, **all 7 advanced `frp-*`**, and novel **sadaf/nafas/tufan/peygham** remote+loopback checks; `probe_boxrw_echo`, `probe_sadaf`, `probe_nafas`, `probe_tufan`, `probe_peygham`, `probe_spoof`, `probe_tcp_variant`.
- Per-tunnel **reachability, latency (RTT), jitter, packet loss, stability, throughput, score, verdict, family, tier, note**; `stability_pct`; `STAB` column; `NOT_TESTED` honesty; clear winners (`best_primary`, `best_failover`, `best_harsh`, `best_wartime`, rankings); scoring retained.
- `sadaf`, `nafas`, `tufan`, `peygham`, `fnt`, `spoof` candidates included in Auto-Setup / Auto-Optimize; external `peyvand-gost` + FRP relay addresses merged when deployed; connection test `pair_uri_for` maps every tested winner back to a concrete Entry URI.
- Menu labels updated from hardcoded "23" to all registered tunnels/methods.

### Menu overhaul & complete feature coverage
- **Complete Feature Console** top-level menu (`menu_advanced`, item 12) with organized sections for **Carriers & Current Selection**, **Autopilot & Self-Healing**, **Relay Engines**, **Complete Configuration**:
  - Full transport catalog; choose currently selected tunnel from every scheme; URI builders for TCP, TCP+Camo, UDP, Ktunnel, WS/WSS, SSH, Spoof, ZALZAL, SHABNAM, SARAB, BADSABA, SANGAR, SADAF, NAFAS, TUFAN, PEYGHAM, SBS-X, MORPH, FNT, Auto, Peyvand-Gost, FRP, Mirage, Siphon, Chrono; add/replace currently selected tunnel.
  - Candidate pool add/remove/replace/clear/show; per-exit `w`/`weight`, `p`/`priority`, `max`/`max-conn`, `standby`, `drain`; `pool-mode` failover|balance|sticky|latency|least; `failback` auto|manual.
  - Camouflage/SNI/pad; SBS-X profile/policy; entropy cloak; MORPH; PADDING chaff; Stealth Idle + timeout; Auto-Vanguard; NLP/PATH_INTEL; Predict; Brownout; Rotate; Mirage; Siphon; Flight; Bootstrap.
  - Autopilot on/off; down/cooldown/per-day; quiet; allowed carriers; timezone; path test; monitor-only; spare; `AUTOPILOT_STATE`; adaptive; hysteresis; self-healing.
  - Role configuration editor for **every key** in role conf + known keys; set/unset/apply; runtime `PEYVAND_*` environment editor (no manual editing); restart + verify; safe value validation; `conf_set` rewritten atomically-ish with correct escaping, `conf_unset`, `conf_value_ok`; external editor removed in favor of in-menu editing.
  - Peyvand-Gost relay render/apply; all 7 transports; listen; username; token; target; multi-hop + TCP+UDP reachability via CLI runner; `peyvand-gost-install`.
  - Advanced FRP render; all 7 `frp-*` + classic `tcp`,`kcp`,`quic`,`websocket`; Backhaul `tcp`,`tcpmux`,`ws`,`wss`,`wsmux`,`wssmux`,`udp`; FRP knobs (`PEYVAND_FRP_*`, `FRP_ADVANCED_ADDRS`, proxy protocol, bandwidth, health checks, CDN/SNI/Host, compression, encryption, NAT hole punching); setup bundles `hsh1_` / `bh1_` / `gh1_`; GRE wraps.
  - Xray REALITY / VLESS / SSHFwd; cluster hub mesh + LB + node/fleet; Carrier Swap; rescue; revpath; Pathtest; FEC bench; Tactical; Omega; Vanguard; Sentinel; Mirage; Spectral; Playbook; Siphon; Ghost; Pulse; Chrono; World; Fleet; Bootstrap; backup/restore; update; cleanup; uninstall; tunnels; kernel LTM + Light; QoS; Bench.
  - **CLI Command Runner**: any `peyvand` subcommand + flags, shell-free; confirmation for hard-to-undo operations; per-operation output + return code + `LAST_RESULT`.
- Fixed menu bugs/inconsistencies: `menu_intel` quoting; `menu_ltm` `peyvand_light`; broken `menu_choose_tunnel` scheme mapping; stale counts/labels; `menu` dispatch `[0-12]`; `render_main_menu`; `header`; active service badges; currently selected tunnel; result display; `menu_conntest` labels; `menu_optimize`; `menu_setup`; `menu_sbsx`; `menu_tunnel_suite`; `menu_forensics`; `menu_tgbot`; `menu_cli`; input trimming; case-insensitive choices; numeric validation; `conf_get`/`conf_set` safe keys/values; `conf_valid` semicolon-in-quoted per-exit policy; `conntest_apply_best` mapping for newly tested transports.
- `write_unit` expanded rendering for **Exit / Entry / Bridge**: all listeners; camo secret/sni/pad/fallback; allow-private; reverse; TUN; allowed; pool; max-age; mux; session-resume; adapt; forwards; autopilot limits + spare + brownout + rotate + morph + vanguard + NLP + path intel + alerts + webhook + proxy + bootstrap + dial + egress + pool-mode + failback + state + env knobs; fixed `--camo-fallback` empty-arg; bridge camo only when configured.
- `scripts/peyvand-manager` remains strictly ASCII.

### Autopilot core
- `apply_self_healing_reset`: clears sticky failed-carrier penalties, releases bad forced carrier, restores automatic best-candidate selection, resets cooldown block, emits `self_heal` + Telegram event.
- `Diagnosis::AllReachable` now triggers self-healing reconnection when all carriers answer but the encrypted session is stuck.
- Re-ranks candidates after reset; safe rollback retained; verify windows retained; probation/flapping retained; per-carrier circuit breakers retained; hysteresis retained; cooldown backoff retained; daily/dwell budgets retained; safe failover retained; rollback retained.
- Continuous health + quality monitoring retained/strengthened: active + candidates, spare checks, jitter, RTT, loss-aware intelligence, CUSUM, regime FSM, brownout, censor, bandit, Mirage, Vanguard; learned optimization retained (`auto_optimize_entry`, `MORPH`, `SBSX`, `VANGUARD`, `BADSABA`, learned waits, verify learning, time-of-day, hourly affinity, fleet oracle, shadow racing).
- Systemd rendered services retain `Restart=always`, `RestartSec=3`, `StartLimitIntervalSec=0`, no-new-privileges, runtime/state dirs; menu **Self-Healing Service** can check / restart / restart-if-down / recover + verify; `apply_role` keeps unit rollback; explicit `AUTOPILOT` + `PREDICT` + `AUTOPILOT_SPARE` + `AUTOPILOT_BROWNOUT=act` + `AUTOPILOT_ROTATE` + `AUTO_VANGUARD` enabled by Auto-Setup.
- **Auto-Setup** now requires Connection Test across *all available tunnels*: full candidate set built from Exit listeners + env relays + optional FNT/Spoof + Peyvand-Gost/FRP + every created listener; `auto-probe` measures reachability/latency/jitter/loss/stability/throughput; best stable primary + orthogonal failover + harsh + wartime + ranked pool are configured; scoring picks best; recommended MORPH/SBSX/VANGUARD applied; then `apply_role entry` starts `peyvand-entry --autopilot` (continuous monitor + failover + optimize + self-heal); immediate `status` + Telegram handoff.

### Release
- Bump `peyvand` `0.42.0` → `0.44.0`; `peyvand-manager` `0.44.0`; release tag `v0.44.0`; GitHub Release notes.


## v0.42.0 (2026-12-09) — Nova Carriers + Peyvand-Gost + Advanced FRP

### Phase 1 (carrier hardening)
- **SHABNAM RTP fingerprint:** per-session SSRC no longer rotates with key epoch (RFC 3550; test `rtp_voice_ssrc_is_stable_per_session_across_epochs`).
- **MUX write timeout:** `CMD_REKEY` send on the mux writer is now bounded by `CARRIER_WRITE_TIMEOUT` (no unbounded `.await` on a wedged leg).
- **Entropy guard:** `entropy_guard::protocol_of` recognizes HTTP/2 client preface (`PRI * HTTP/2.0...`) as a known protocol.
- Existing transports retain loopback + security tests; full `cargo test --locked --lib`, `neg_security`, scanner checks re-run green.

### Phase 2 (core engine)
- **Session resume latency:** `DEFAULT_SESSION_DETACH_TTL` 45s→30s; `LIVE_CARRIER_SEND_TIMEOUT` 5s→3s; abrupt carrier drop / carrier switch recovery window shortened; `neg_19` + session-resume suites still pass.

### Phase 3 (intelligence / autopilot)
- **Non-poisoning learning in blackout:** `regime_fsm::observe_outcome` freezes ordinary carriers during `NearBlackout`/blackout; DNS last-resort carriers (`badsaba`, `beacon`, `siphon`) still learn; `peygham` + other survival carriers remain strictly prioritized. `badsaba` retains strict `NearBlackout` + `InternationalBlackout` priority. Actionable Telegram formatter coverage for `peyvand-gost-relay-*` + `frp-*` switches/recoveries/errors. `peyvand-gost-relay-*` + `frp-*` registered in `carrier_of`, `transport_family`, `CarrierKind`, scoring profiles.

### Phase 4 (auto-setup / test matrix)
- **Real mini-goodput per method in `auto-probe`:** `measure_mini_goodput_via_mux` opens a real mux stream through each passing tunnel to a real HTTP target (default `speed.cloudflare.com`, `PEYVAND_AUTO_PROBE_GOODPUT_*` overrides), measures **throughput + jitter + loss + handshake stability**; results merged into `score`, `loss_pct`, `jitter_ms`, `throughput_mbps`, `handshake_stability_pct`, `mini_goodput_measured`; honest `handshake-only` fallback when no data path exists; `compute_proto_score` receives measured goodput so throttled carriers with fast pings can't rank #1. `AutoProbeReport::build` retains orthogonal failover + harsh/wartime + full pool enrollment + AI seeding; `peyvand-manager setup-entry` / `auto-optimize` include new methods; `pair-test` matrix retained. `peyvand-manager` + TUI list new transports. (Remaining repo-level aspirations from the task: full per-method audit narrative.)

### Phase 5 (4 novel next-gen tunneling methods; real, tested, wired)
- **`sadaf://`** `SadafCarrierListener` + `sadaf::connect`; WebRTC-style realistic SRTP (ChaCha20-Poly1305; RFC 7714-style; per-direction session keys + salts; SRTP-style packet nonce; 96-bit per-packet protection; ROC-ready 16-bit RTP seq; replay window `ReplayWindow`; replay rejection; per-packet AEAD; RTP V=2 PT=111 Opus; 16 kHz→8 kHz timestamp +160 per packet; per-session SSRC; marker; 20 ms pacing; randomised payloads; RFC 4571 length-prefixed frames; valid STUN Binding Request/Success (magic cookie, transaction id, `USERNAME`, `XOR-MAPPED-ADDRESS`, `FINGERPRINT` CRC32); CDN-style cover; malformed-safe; EOF + half-close; `SadafTransport`; `sadaf_listen`; CLI `--sadaf-listen`; auto-probe + autopilot `sadaf` + `srtp-media`; manager + TUI; full loopback tests.
- **`nafas://`** `NafasCarrierListener` + `nafas::connect`; real QUIC v1 (`quinn`; TLS1.3 AEAD; replay protection; packet spin bit; rotating Connection IDs; loss recovery; congestion control; MTU discovery) + HTTP/3 frames (`DATA`, `HEADERS`, `SETTINGS`, GREASE); web-like request `POST /` + `content-type` + CDN `serverName`; H3 `:status 200`; frame pacing; `polymorphic_target_len` web-like size distributions; randomised GREASE + padded frames; adaptive `FecShield` (loss/RTT-driven repair scheduling + XOR repair shard tests + `repairs_for`, `adaptive_rate`); authenticated encryption + replay via QUIC + inner Peyvand Noise; `NafasTransport`; `nafas_listen`; `--nafas-listen`; auto-probe + autopilot; manager + TUI; loopback 256 KiB full-duplex; varint + frame + FEC + malformed tests.
- **`tufan://`** `TufanCarrierListener` + `tufan::connect`; entangled multi-carrier active bonding; `tufan://A+B[+...]` up to `MAX_LEGS`; shards sent **concurrently on all live legs**; `SHARD_LEN` sharding; in-order reassembly `ShardReassembly`; out-of-order; duplicate suppression; replay rejection; per-shard ChaCha20-Poly1305 + `aad(session,dir,seq)`; strictly increasing per-direction seq; random session; malformed rejection; `GAP_TIMEOUT`; `BACKLOG_CAP`; leg failure tolerated; one-leg + two-leg loopback; `tufan://A+B` orthogonal legs; server session pairing; EOF + half-close + teardown; `TufanTransport`; `tufan_listen`; `--tufan-listen`; auto-probe + autopilot `multi-bond`; manager + TUI. (Note: current legs are reliable TCP-class legs; orthogonal UDP+SBS-X leg is a follow-up; sharding across 2+ independent legs + zero-downtime-on-one-leg tested.)
- **`peygham://`** `PeyghamCarrierListener` + `peygham::connect`; ultra-stealth CDN / DoH / fragmented-H2 fallback; valid HTTP/2 preface + SETTINGS + SETTINGS ACK + HEADERS + DATA + END_STREAM; realistic `POST /dns-query`, `content-type: application/dns-message`, `accept`, `authority`, CDN `serverName`, `x-peyvand-session`; `:status 200`; **fragmented** `MAX_DATA_FRAGMENT=512`; randomised H2 `PADDED` + polymorphic padding; random session tag; `mode=doh|h2|fragment`, `sni`/`host`/`authority`/`cdn`; per-frame ChaCha20-Poly1305 + `aad`; per-direction keys + nonces + strictly increasing `seq`; replay `ReplayWindow`; authenticated encryption; malformed safe; `PeyghamTransport`; `peygham_listen`; `--peygham-listen`; auto-probe + autopilot `h2-doh`; manager + TUI; `entropy_guard::protocol_of(H2_PREFACE)=http2`; loopback test.
- **morph + entropy_guard** hardening on new first flights; printable first-flight; randomised sizes; no static magic.

### Phase 6 (Peyvand-Gost: rebranded `go-gost/gost` v3.3.3, MIT; attribution `THIRD_PARTY_LICENSES` + `integrations/peyvand-gost/LICENSE` copyright 2016 ginuerzh)
- Vendored + rebranded `integrations/peyvand-gost`; binary `peyvand-gost`; `cmd/peyvand-gost`; module `peyvand-gost`; service `peyvand-gost.service`; no scattered third-party user-facing naming; original license + copyright preserved.
- `src/gost_engine.rs` + `src/engines.rs` + `src/gost_transport.rs`:
  - `peyvand-gost-relay-tls`, `peyvand-gost-relay-wss` (WebSocket/TLS + MWS), `peyvand-gost-relay-quic`, `peyvand-gost-relay-grpc`, `peyvand-gost-relay-h2`, `peyvand-gost-relay-kcp` (anti-loss + mux + keepalive), `peyvand-gost-relay-obfs` (`otls` TLS obfuscation; `ohttp`; obfs4 plugin path in deployments).
  - render `peyvand-relay-<name>.service`, `/etc/peyvand/peyvand-relay-<name>.yaml`, logs `peyvand-relay-<name>`, certs `peyvand-relay-{cert,key}.pem`.
  - `render_relay_service`, `render_relay_client`, `render_systemd_unit`, `apply_peyvand_gost_relay`, multi-hop chaining (Iran -> Bridge -> Kharej via `GostHop`, ordered hops test), high-speed TCP + UDP port forwarding (`GostProto::{Tcp,Udp,Both}`; `nodelay`; `keepalive`); Peyvand scheme transport `GostRelayTransport`; spawn `peyvand-gost` client; local forwarder; process + temp cleanup on drop.
- `scripts/peyvand-gost-install.sh` + `install.sh` + `engines::build_install_script`: automated build/install (source/release), `peyvand-gost -V`, relay certs, health checks; `PEYVAND_WITH_GOST`.
- `peyvand peyvand-gost-relay` + `peyvand-manager peyvand-gost-relay`; TUI catalog; auto-probe + autopilot + Telegram registration. `PEYVAND_GOST_BIN_PATH`, `PEYVAND_GOST_TOKEN`.
- **Multi-hop:** implemented `GostClientRender::extra_hops`; tested `multihop_chain_iran_bridge_kharej_renders_ordered_hops`; use `render_relay_client` with `extra_hops`.

### Phase 7 (advanced & next-gen FRP)
- **`frp-quic`** QUIC transport; `quicBindPort`.
- **`frp-wss-cdn`** WSS + CDN + customizable SNI (`PEYVAND_FRP_SERVER_NAME`) + WebSocket Host + CDN fronting (`PEYVAND_FRP_HOST_HEADER`, `PEYVAND_FRP_CDN`); TLS + compression + encryption.
- **`frp-kcp-turbo`** KCP + `kcpBindPort`; anti-loss + mux + adaptive keepalives + pool; KCP + FEC; rendered `transport.tcpMux`, `tcpMuxKeepaliveInterval`, `heartbeat*`, `poolCount`.
- **`frp-tcpmux-sni`** `tcpmux` + `multiplexer=httpconnect` + `tcpmuxHTTPConnectPort=443` + `tcpmuxPassthrough=false`; TLS SNI `https`; port 443; `tcpmuxHTTPConnectPort`.
- **`frp-xtcp`** P2P NAT traversal (`type=xtcp`, `secretKey`, `natHoleStunServer` rendered at setup where configured; `NatTraversal` hooks).
- **`frp-sudp`** encrypted UDP (`type=sudp`, `secretKey`).
- **`frp-stealth-tls`** enforced TLS 1.3 deployment requirement; `transport.tls.force=true`; **`transport.tls.disableCustomTLSFirstByte = true`** (critical: strips fingerprintable `0x17` first byte); proxy protocol v2 `transport.proxyProtocolVersion="v2"`; `transport.useCompression`, `transport.useEncryption`; TLS1.3 + TLS1.2 health check renderer. *(Upstream FRP v1 `transport` has no minVersion key; TLS1.3 enforcement requires server TLS policy at FRP build/deploy; renderer + health check provided.)*
- `FRP_PROTOCOLS`, `FRP_ADVANCED`, `CarrierChoice`, `CarrierKind`, `render_frp_advanced_frps`, `render_frp_advanced_frpc`, `render_frp_health_check`, `FrpStealthOpts::{default,from_env}`, `FrpConfig::render_*` branch, `apply_setup`, `setup_bundle`, `peyvand frp-render`, `peyvand-manager frp-advanced`, `peyvand-manager frp-render`, TUI, auto-probe, autopilot, Telegram.
- `src/engines.rs`, `src/setup_bundle.rs` reachability, `scripts/peyvand-manager`; automated health checks rendered; `systemctl is-active` + protocol-specific checks; health checks enroll into auto-setup/autopilot hooks.

### Dependencies
- `chacha20poly1305 0.10`, `quinn 0.11 (rustls-ring)`, `rcgen =0.14.7`; `Cargo.lock` synced; `cargo check --locked` verified.
- `peyvand` v0.42.0.

## v0.41.1 (2026-12-08) — Auto-Optimize, 23-Protocol Matrix & Wartime DNS AI

- **AI & Autopilot DNS Survival:** Prioritized `badsaba://` (DNS) in `NearBlackout` / `InternationalBlackout`, added persistent AI seeding (`bandit.state`, `autopilot.state`, Vanguard Brain), expanded Autopilot `MAX_TRIES_PER_RUN` to 8 and spare monitoring to 5 minutes across all methods, and added rich Persian+English Telegram alerts for switches, brownouts, flaps, and recoveries.
- **Full 23-Protocol Connection Test (`pair-test`):** Probes all Daily, Anti-DPI (`zalzal`, `shabnam`, `sarab`, `sangar`, `sbsx+morph`, `sbsx-pmtu`, `ktunnel`, `fnt`, `baran`, `kavir`, `simorgh`, `fhss`), and Wartime (`badsaba` real RFC 1035 DNS TXT, `beacon`, `chirp`, `pulse`, `ssh`) protocols with `--mode full|quick|wartime`.
- **Smart Auto-Setup & Auto-Optimize (`auto-probe`):** `setup-exit` enables all 11 listeners; `join` / `auto-optimize` live-tests all 13 dialable methods with Noise_IK, selects the best primary + orthogonal failover, enrolls every method into continuous Autopilot monitoring, applies BBR/FQ tuning, and reports to Telegram.
- **Clean Build:** Fixed remaining compiler warnings in `src/badsaba.rs` and `src/sarab.rs` (0 warnings across all targets; 601 lib + 22 security tests passed).

## [0.41.0] — Mirage Wave (2026-12-08)

**NOT COMPILED.** No Rust toolchain was available. Run `cargo test --locked --lib && cargo build --release --features full` before use.
What did run: `check_balance` (138 files), `check_xrefs`, `check_logic_ports{,_v39,_v40,_v41}.py`, `bash -n`, python parse of the TUI.

### Added
- **SARAB is now a real carrier** (`sarab://UP[+DOWN]`, `--sarab-listen`): per-packet PolyFrame rotation, direction-separated shared epoch keys, optional split uplink/downlink path via pilot frames, chaff. (It was only primitives before; `transport_engine`/`autopilot` advertised it but nothing could dial it.)
- **BADSABA** (`badsaba://TARGET:PORT/ZONE`, `--badsaba-listen/--badsaba-zone`, `PEYVAND_BADSABA_ZONE`): authenticated DNS-TXT last-resort carrier (direct or via a recursive resolver), NXDOMAIN for anything unauthenticated, case-insensitive base32, AIMD window, parked long-poll. Own family `dns-covert`; last in `NearBlackout`/`UdpThrottle` priority and in `auto://` (only when a zone is configured).
- `src/replay_guard.rs` (epoch-aware replay cache), `scripts/audit_hot_paths.py`, `scripts/check_logic_ports_v41.py`, `docs/SARAB_BADSABA_FA.md`, `docs/AUDIT_v0.41_FA.md`.
- Menus: `peyvand-manager` (exit listen prompts, entry URI examples/choice, BADSABA zone for auto://) and `peyvand-tui` catalog/family table.

### Fixed / Hardened
- SHABNAM/SARAB: DATA duplicates are now always ACKed (lost-ACK + full window used to kill the session).
- SHABNAM: replay cache no longer `clear()`s (replay window after 16k packets).
- SHABNAM/ZALZAL/SARAB: fixed retransmit timers replaced by the (previously unused) RFC 6298 `RttEstimator` with Karn's rule and exponential backoff; silence tolerance ≈4 s → ≈25–35 s.
- `transport_engine`: `CarrierKind::is_dialable()`; user-facing `top=` list no longer recommends carriers `dial()` cannot connect.
- `censor.rs`: `InternationalBlackout` now has a countermeasure prior (BADSABA).

---

## [0.40.0] — Vanguard Wave (2026-12-06)

### Added
- **ZALZAL (`zalzal://`, `src/zalzal.rs`, `--zalzal-listen`)**: Cross-family multi-lane GF(256) systematic+coded RLNC carrier with incremental Gaussian elimination, orthogonal lane scheduler, zero-magic framing, and default `entropy_guard` cover prefix (`PEYVAND_ZALZAL_CLOAK`).
- **SHABNAM (`shabnam://`, `src/shabnam.rs`, `--shabnam-listen`)**: Zero-handshake 0-RTT stateless carrier with 30s sliding epoch keys (`±1` skew), anti-replay cache, three native DPI cloaks (`quic`, `rtp`, `dns`), and encrypted Blind-Drop `ReturnTicket` for true asymmetric uplink/downlink separation.
- **SANGAR (`sangar://`, `src/sangar.rs`, `--sangar-listen`)**: Anti-guillotine TCP-443 carrier combining Camo TLS 1.3, 3-state Web-Browsing Markov record shaper (`HtmlBurst`/`AssetStream`/`UserThink`), Burn-Clock-aware `BatonRotationGuard`, and zero-magic 68-byte `BatonToken`.
- **Vanguard Intelligence Core (`src/regime_fsm.rs`)**: 6-state `VanguardRegime` hysteresis FSM, 6D discounted contextual bandit (`gamma=0.96`) with automatic `NearBlackout` learning freeze, and `MiniGoodputProbe` candidate scoring; persisted in `Brain` (`## vanguard`) and exposed via `peyvand vanguard` & `peyvand omega`.
- **Verification**: `scripts/check_logic_ports_v40.py` + `IDEAS_v0.40_FA.md`.

### Hardened & Improved
- `ws_transport.rs`: Replaced static `/ws/tunnel` and `X-Peyvand-Auth` with rotating stealth web paths, realistic browser headers, and `Sec-WebSocket-Protocol` HMAC subprotocol auth (keeping legacy server fallback) + `connect_race` for `ws://`.
- `camo.rs`: Upgraded JA4 ClientHello to Chrome 131+ (`X25519MLKEM768` PQ group `0x11ec` + `ALPS_NEW` `0x44cd`).
- `simorgh.rs`: Added zero-magic encrypted `TeleportSyncFrame::seal_v2`/`open_v2`.
- `sarab.rs`: Randomized `QuicShort` lower 6 flag bits, CID-masked `StunLike` length with RFC 5389 4-byte alignment, and added `Dtls13AppData`.
- `ktunnel.rs`: Parallel jittered subflow dialing with `connect_race` and dynamic random padding on small frames.
- `sbsx.rs`: Transparent optional `entropy_guard` printable cover prefix (`PEYVAND_SBSX_CLOAK=on`).
- `Cargo.toml`: Enabled `fountain-carrier` inside the `full` feature set.

---

## v0.39.0 (Sentinel Wave — Burn-Clock, Thrash-Guard, Brownout Sentinel, Entropy-Guard + a real learned ranking in the Autopilot)

Pure Rust, zero new Cargo dependencies. **Not compiled**: no Rust toolchain was available while this was written (same as v0.35-v0.38 before it). What was run: `scripts/check_balance.py` (all `src/` and `tests/`), `scripts/check_xrefs.py`, `scripts/check_logic_ports.py` and the new `scripts/check_logic_ports_v39.py` (Python replays of every new unit-test scenario, with the same PRNG seeds). They check algorithms and brace balance, **not Rust syntax or types**. First thing to do on a host: `cargo test --locked --lib`, then `cargo build --release --features full`.

### 4 new modules
1. **Burn-Clock (`src/burn_clock.rs`)**: per destination range, records how long each session lived and whether the network cut it (burned) or we left (censored); builds a Kaplan-Meier survival curve and answers *safe lifetime* (when 15 % were burned), *should rotate* (>= 80 % of it) and a ranking nudge in `[-1100, 0]`. No evidence (< 2 burns or < 4 sessions) means no opinion. 14-day expiry, all lists capped, damaged state lines ignored.
2. **Thrash-Guard (`src/thrash_guard.rs`)**: per-carrier circuit breaker (closed / open / half-open) with *decorrelated-jitter* hold times (120 s .. 6 h), plus a switch ledger (6 switches/hour budget, dwell time). It only ever lowers a carrier's rank; it never removes one, so the last resort stays available in a blackout.
3. **Brownout Sentinel (`src/brownout.rs`)**: detects an "up" tunnel that is being strangled (goodput collapse vs. a learned healthy baseline, hard stall, RTT inflation, loss, resets) with hysteresis; an idle tunnel can never look strangled, and the baselines are learned only while healthy.
4. **Entropy-Guard (`src/entropy_guard.rs`, CLI `peyvand entropy-check`)**: lints a first flight against the published "fully encrypted traffic" heuristic (popcount, printable prefix / majority / run, known protocol) and derives a printable `cover_prefix` from a secret. Analysis library + CLI only: it is not wired into any carrier (a prefix changes the wire format). Other censors use different rules; `exempt` is not a guarantee.

### Autopilot and Brain upgrades
- **Learned path-test ranking (bug-class fix)**: with the default `path_test = true` the autopilot ranked the carriers that answered by RTT only, so everything `candidate_quality` computed (win rates, time-of-day, bandit, spares, penalties, breakers) never influenced which carrier was chosen. New `rank_path_test_learned`: cost = RTT - credit(quality) (+2 s when the carrier failed recently), credit = quality/12 ms clamped to +-500 ms.
- `candidate_quality` now includes the Burn-Clock vote; `brain::carrier_bonus` includes the Thrash-Guard penalty.
- Path-test probes leave 0-250 ms apart instead of in one simultaneous burst toward every Exit.
- Burn bookkeeping in the run loop: a carrier that dies within the probation window after a switch, or whose address is blocked while others answer (selective block), is recorded as *burned*; a total blackout or a self-healed outage is only a censored end. During the blackout memory lock nothing is learned.
- Selective-block path tests feed the breakers; failed switch attempts open them.
- **Opt-in voluntary failover for a tunnel that is still up** (`voluntary_switch`: probe the others, learned ranking, verify window, rollback): `PEYVAND_AUTOPILOT_BROWNOUT=act` (tunnel strangled for >= 180 s) and `PEYVAND_AUTOPILOT_ROTATE=on` (session reached its learned burn age). Both off by default; 10 min dwell, 15 min retry pause, hourly budget, respects the emission budget. Brownout is *reported* (alerts + flight recorder) even when `act` is off.
- Brain persists three new sections (`burn`, `thrash`, `brownout`) and shows them in `peyvand omega`; flight recorder logs their transitions.
- CLI: `peyvand sentinel [status|reset-breakers]`, `peyvand entropy-check [--hex H | --file F]`. Control Center option 19 (Sentinel Panel).
- Version strings synced to 0.39.0 (`Cargo.toml`, `Cargo.lock`, `lib.rs`, menu, help, Brain header).

Known / not done: nothing here was run or benchmarked; the thresholds (10 s tick, 6 strangled ticks, 15 % burn level, 80 % rotation point) are reasoned defaults, not measured on a real filtered path. `fnt://` appears twice in `autopilot::carrier_of` (harmless, the second branch is unreachable).

## v0.38.0 (Adaptive Omega — Full Core Wiring, Built-in Control Center & 6 Harsh-Network Modules)

Pure-Rust, zero new Cargo dependencies (offline-build & Rust 1.85+ compatible). Static brace balance, cross-reference integrity, and Python algorithmic verification suites passed; compile and run `cargo test --lib` on your target Linux host.

### 6 New Harsh-Network & Blackout Modules
1. **Chrono-Hop (`src/chrono_hop.rs`)**: Zero-signaling synchronized port, SNI, and padding-profile rotation via `HMAC-SHA256(secret, floor(unix_time / epoch))` with `+-1 epoch` clock-skew tolerance.
2. **Spectral-Shape (`src/spectral_shape.rs`)**: Anti-ML traffic distribution shaper mimicking benign `WebH2`, `HlsVideo`, `WebRtcVoice`, and `ApiTelemetry` frame quantiles and IAT pacing under a strict configurable chaff overhead cap.
3. **Deadman-Mesh (`src/deadman_mesh.rs`)**: Autonomous blackout survival posture switch fusing `WorldOracle`, local probe streaks, and Byzantine-tolerant `Swarm-IQ` quorum — locking international learning during blackouts and ramping concurrency (`15% -> 35% -> 65% -> 100%`) during Sunrise reentry.
4. **Active-Probe Poison & Decoy Twin (`src/decoy_replay.rs`)**: Detects replayed ClientHello / malformed first-flight probes, mirrors decoy `FIN` or `SO_LINGER=0 RST`, quarantines probing `/16` prefixes, and triggers SNI/port taint rotation.
5. **Covert-Pulse (`src/covert_pulse.rs`)**: Ultra-compact (`<= 92 bytes`) HMAC-SHA256 authenticated control-plane framing with anti-replay sequencing for severely throttled links and side-channel signaling.
6. **Flight-Recorder & Zombie Watchdog (`src/blackbox_flight.rs`)**: Persistent 128-event explainable Autopilot/Brain blackbox log (`peyvand flight-report`) plus per-session zombie reaper for half-open stalled flows.

### Core, Intelligence, Autopilot & Menu Upgrades
- **Autopilot <-> Omega Brain Wiring (`src/autopilot.rs`, `src/brain.rs`)**: Connected `brain::omega_tick` (CUSUM structural-break detection, Deadman-Mesh, 8D Causality, Digital-Twin Playbook Arbitrator, Zombie Watchdog) directly into `autopilot::run` using live RTT, Goodput, RST, and Loss telemetry.
- **New Carrier Schemes**: `carrier_of()` and `parse-join` now recognize `phantom://`, `ghost://`, `masque://`, `media://`, `siphon://`, and `chrono://`.
- **Mirage-Edge Registry (`src/mirage_edge.rs`)**: Added persistent `MirageRegistry` integrated into `Brain`, `Arbitrator` (`pb_media_webrtc` + `pb_chrono_stealth` playbooks), CLI (`peyvand mirage`), and Control Center.
- **Closed Learning Loop & Stealth Emission Budget**: Autopilot spare/canary probes respect `brain::emission_allow()` during blackouts; switch wins, failures, and flaps feed `ContextualBandit` via `brain::record_switch_outcome()` (automatically skipped when international memory is locked).
- **Built-in v0.38 Control Center (`src/ltm/menu.rs`, `src/main.rs`)**: `peyvand menu` falls back cleanly to the built-in Rust Control Center when `peyvand-manager` is absent, adding interactive panels for Autopilot/Arbitrator, Blackout Survival, Anti-ML Stealth, and Flight-Recorder Blackbox.
- **New CLI Subcommands**: `omega`, `flight-report`, `chrono-slot`, `mirage`, `spectral`, `playbook`, `world`, `pulse-test`.

## v0.35.0 (adaptive core: Mayfly, Cartographer, Prism, Hydra, Caravan, Ladder, Mailbag, Chameleon, Brutal, Brain)

Unverified like the entries below: no Rust toolchain was available, nothing was compiled, run or benchmarked. Every new module is std-only (plus the existing `hmac`/`sha2`) with unit tests; brace balance of all sources was checked with a script, nothing more. Design notes, wiring status and risks: `docs/IDEAS_v0.35_FA.md`.

New modules (all pure logic with process-wide handles where needed)
1. **Mayfly** (`mayfly.rs`): learns carrier lifetime/byte limits from abrupt deaths while busy (AIMD recovery, +-12 % rotation jitter, lock-free reads). Wired into `mux.rs` in place of the fixed `REKEY_MAX_BYTES` / `REKEY_MAX_AGE`.
2. **Cartographer** (`cartographer.rs`): learns which (proto, port, SNI, range) tuples pass; SNI choice for camo is biased by it (15 % exploration); ranks destination ranges for placing Exits; probe budget planner; signed `kc1` sharing. Wired into `camo.rs` and the autopilot (path test, spare check, candidate score +-300 after 6 samples).
3. **Prism** (`fragpolicy.rs`): per-range choice between no / light / deep ClientHello fragmentation by measured handshake success. Wired into `camo::client`; `evasion.rs` gains `plan_deep` and `write_planned`.
4. **Chameleon** (`chameleon.rs`): flight transplant for camo, off by default (`PEYVAND_CAMO_TRANSPLANT=on`). Authenticated clients that announce support in `session_id[8..10]` get the real site's TLS flight relayed plus an HMAC marker record; any failure falls back to the old synthetic flight.
5. **Hydra** (`hydra.rs`): rateless multi-lane scheduler over `fountain` (weighted DRR, diversity cap, per-lane loss from receiver tallies, quarantine with backoff, desperation spray). Library + simulation test only; not wired to carriers.
6. **Caravan** (`caravan.rs`): gateway directory (uplink kinds, measured goodput, bans, signed `kg1`), start-time fair queueing 8:3:1, class-aware admission on a `brutal::Pacer`. Library only; the Gateway role is not wired into Bridge.
7. **Ladder** (`ladder.rs`) and **Mailbag** (`mailbag.rs`): service tiers full / slow / mailbag with hysteresis (Ladder is ticked by the autopilot and biases carrier scores below Full); sealed, optionally signed, fountain-chunked store-and-forward bundles with collector and spool (library only).
8. **Brutal** (`brutal.rs`): loss-compensated pacing (`target / (1 - loss)`, capped x4) and a token bucket.
9. **Brain** (`brain.rs`): persists all learners in `<state>.brain` (atomic, 0600), is ticked by the autopilot, feeds probe results to the Cartographer, reports status.

Behaviour changes in existing code
- `mux.rs`: rotation limits come from Mayfly (defaults identical to the old constants); `mark_dead` records deaths/graceful rotations.
- `camo.rs`: `build_client_hello_for` (SNI chosen by the caller); capability stamp in `make_auth` (no-op unless Chameleon is on); handshake outcomes feed Cartographer and Prism.
- `autopilot.rs`: `fnt://` is now carrier `fnt` (it was counted as `tcp`); with `--ap-allowed` set, add `fnt` if you use it. `status` appends the brain report.
- Correction to an earlier claim of mine: `REKEY` already replaces the carrier connection (drain + new Noise handshake); Mayfly only makes its thresholds learned.

Offline checks added under `scripts/` (balance, cross-references, Python ports of the pure algorithms replaying the unit-test scenarios; all pass). They do not type-check.

Known test risks: `hydra::tests::stream_survives_a_dying_lane_over_the_real_codec` depends on real `fountain::Sender` pacing; `mailbag::tests::bundle_survives_loss_and_reordering_across_media` has a very small chance of failing with its fixed seed.

## Unreleased (hostile-network hardening pass)

Unverified like the entries below: no Rust toolchain was available, nothing was compiled, run or benchmarked. New tests: `morph::tests` (salted grids, keepalive bounds), `autopilot::learning_tests` (probe jitter, window hours).

1. **Keepalive jitter** (SBS-X): with MORPH on, the 20 s keepalive becomes 0.5x..1.2x (10-24 s), so a ping at an exact 20 s is no longer a beacon. The upper bound stays below the ~30 s UDP NAT timeout. MORPH off keeps exactly 20 s.
2. **Probe timing jitter** (autopilot): canary and spare probes run at 75..125 % of their interval, scheduled once per probe, instead of on an exact metronome toward the exits.
3. **Window-hour learning**: each canary hit is counted per local hour (`K|hour|n` state lines); in an hour where the network opened at least twice before, the canary interval is at most 30 s.
4. **Per-instance MORPH grid and epoch phase**: a random per-process salt goes into the grid derivation and shifts the epoch boundary, so clients that share one PSK no longer share a grid or change it in the same second. The receiver needs neither, so nothing changes on the wire format.
5. **MORPH hot path takes a read lock** (write lock once per epoch) instead of a mutex per datagram.

## Unreleased (performance + safety pass)

Unverified like the entries below: no Rust toolchain was available, nothing was compiled, run or benchmarked (the savings below are by construction, not measured). New tests: `morph::tests` (self-check, status line), `sbsx::morph_wire_tests::open_wire_survives_alternating_plain_and_morphed_frames`, `autopilot::learning_tests` (spare, stable ordering).

Performance
1. **MORPH send path**: the per-datagram key fingerprint (one HMAC per frame) is gone; the cached profile is matched by comparing the key bytes.
2. **`open_wire` attempt order** follows what worked last, so a morphing peer costs one MAC check per datagram instead of a failed plain attempt plus the real one. Both forms are still always accepted.
3. **Candidate ranking** computes each candidate's score once (`sort_by_cached_key`, stable) instead of on every comparison of the sort.

Features
4. **MORPH self-check fail-safe**: every newly derived profile is round-tripped (smallest, mid and largest frame) before use. If that fails, MORPH switches itself off with a log line and the carrier keeps using plain frames.
5. **MORPH overhead accounting**: frames shaped and padding overhead in percent, shown in the live report (`--- MORPH ---`).
6. **Hot spares** (opt-in, `PEYVAND_AUTOPILOT_SPARE=1`): while the tunnel is up, every carrier is probed every 10 minutes; a carrier verified within the last 15 minutes gets +1500 in the failover ranking. Off by default because the extra probes are extra visible connections.

## Unreleased (learning-robustness + timing pass)

Unverified like the entries below: no Rust toolchain was available, nothing was compiled or run. New tests: `intelligence::bandit_learning_tests` (shared fate, flood), `autopilot::learning_tests` (learned wait, heals, canary interval), `morph::tests::timing_jitter_stays_in_bounds`, `sbsx::morph_wire_tests::chaff_scales_with_pressure`.

1. **Shared-fate discount** (bandit): a failure that follows another carrier's failure within 10 s counts half, since the network is the likely culprit. A failure while others still work keeps full weight. Stops a blackout from crashing every carrier's learned reward equally.
2. **Flood guard** (bandit): one arm accepts at most 5 observations per second. A burst of failed streams (or one provoked on purpose) can no longer swamp a reward or inflate pull counts.
3. **Learned wait** (autopilot): outages that healed on their own are remembered (`W|` state lines, 32 newest). With 8+ short ones the wait becomes 1.5x their 90th percentile (1 min minimum, never above `--ap-down`). `peyvand autopilot` shows them.
4. **Adaptive canary interval**: 60 s by default, 45 s after 1-2 canary hits in the last 24 h, 30 s after 3 or more.
5. **MORPH timing jitter**: with MORPH on, the pacing gap between bursts is multiplied by a random 0.6x..1.6x, so timing is no longer a fixed metronome (MORPH was size-only before).
6. **Pressure-adaptive chaff**: with each 20 s keepalive SBS-X sends 1 to 3 junk datagrams (grid-sized when MORPH is on) at censor pressure >= 0.5 / 0.7 / 0.85. They fail the MAC at the receiver and an authenticated client is trusted by the probe guard.

Checked and dropped: a fast/slow change-point detector for the bandit. A Python model of the existing EWMA (alpha floor 0.18) showed it already drops below 0.5 after 4 failures, so the detector added nothing.

## Unreleased (MORPH protocol layer + fast-resume pass)

Unverified like the entry below: no Rust toolchain was available, nothing was compiled or run. New tests: `morph::tests`, `sbsx::morph_wire_tests`, `autopilot::learning_tests::canary_flag_skips_only_the_cooldown`.

1. **MORPH (`morph.rs`, `PEYVAND_MORPH=off|quic|video|web|auto`, default off)**: unilateral size morphing for `sbsx://`. Every datagram is padded to a size from a per-epoch grid derived from the PSK (anchors typical for QUIC / video / TLS-like traffic plus secret jitter, drifting every `PEYVAND_MORPH_EPOCH_SECS`, default 600), with a 2-byte keyed-masked length trailer. The receiver needs no grid, family or clock, and accepts plain and morphed frames, so either side can be upgraded or switched on first. In `auto` the next epoch's family is picked by the carrier bandit (`morph-quic|video|web` arms), rewarded with the measured link quality while it was active. Preflight junk uses the same grid. Shapes sizes only (not timing); costs padding bandwidth; no guarantee against a censor. Related prior art: ScrambleSuit/obfs4 length distributions, Marionette.
2. **Autopilot canary**: while a cooldown/backoff (up to 6 h) is pending, every carrier is probed once a minute; the first that answers cancels the rest of the cooldown (daily limit, quiet hours and the down timer still apply). Short internet windows are no longer slept through.
3. **Profile hysteresis** (`sbsx::profile_hysteresis`): more hostile recommendations apply at once, relaxing needs 4 calmer updates in a row. The published SBS-X profile used to flap on every update.
4. **Learned state flushed on shutdown** (`intelligence::flush_learned_state`, called from the SIGTERM/SIGINT handler; a process that never observed a dial never overwrites the file).

Audit notes: SBS-X is the only carrier read line by line this pass. Findings: bimodal datagram sizes (bulk ~1150 B vs ~30-90 B control; pad only 0..64 B), plain random preflight junk sizes, and an unstable profile recommendation. The other carriers were not re-audited.

## Unreleased (learning core + autopilot brain pass)

Unverified: edited without a Rust toolchain or network (nothing compiled; brace balance and every new test's arithmetic were checked by hand). Run `cargo test --locked --lib` first; new tests are `intelligence::bandit_learning_tests` and `autopilot::learning_tests`.

1. **Learned carrier knowledge survives restarts** (`intelligence.rs`): the regime bandit used to live only in memory. It is now saved atomically (mode 0600) every 5 minutes when it changed and restored at start. `PEYVAND_LEARN_STATE=PATH|off` (default `/var/lib/peyvand/bandit.state`). A damaged file is skipped line by line; numbers are range-checked, arms stay capped at 128.
2. **Staleness decay**: evidence loses half its weight per day (`BANDIT_HALF_LIFE_SECS`). Reward drifts back to the 0.5 prior and the pull count shrinks, so a carrier nobody tried for days is re-explored instead of trusted forever (censorship changes).
3. **Time-of-day learning** (`autopilot.rs`): wins and failures are also counted per 6-hour local block (`BW|`/`BF|` state lines) and give a -400..+400 ranking nudge, so a carrier that is blocked at night but fine by day is ranked per time of day.
4. **Early switch in bad hours**: in one of the three worst outage hours (at least 3 recorded outages) the autopilot waits half of `--ap-down` (never below 1 minute). No history, no change.
5. **Learned verify window**: a carrier that usually needs longer than 45 s to show a link (FEC, SSH) is given 3x its own typical time-to-up, capped at 120 s, instead of being rolled back too early.
6. **One brain**: the autopilot ranking now also uses the tunnel bandit's reward per carrier (-600..+600, only after 3 samples), `auto://` dial order (`transport_rank::order`) gets a bounded -10..+10 nudge from the same reward, and every run writes a `ranking` history event that shows the score of each carrier. `peyvand autopilot` additionally prints the time-of-day table and the bandit's learned table.

Not done / known: nothing here was run. The bandit is also flushed on SIGTERM/SIGINT; a hard kill still loses up to 5 minutes of learning. On a total blackout the verify loop still counts a failure against each tried carrier.

## Unreleased (fountain carrier + packet-layer pass)

Verification: the full crate could NOT be built here (tokio/snow/hmac are not available offline). What was verified: the seven new std-only modules were compiled with rustc 1.97 and their tests run standalone (`fountain` 11, `interleave` 6, `ge_model` 7, `pmtu_probe` 7, `probe_guard` 6, `sack` 6, `rtt_est` 5, all passing); the new `ReplayWindow` was extracted and tested against the old test plus an exhaustive shift test; every edited file was syntax-checked with rustfmt. NOT compiled: the edits in `sbsx.rs` (listener guard), `transport.rs`, `exit.rs`, and `fountain_carrier.rs` (feature `fountain-carrier`, off by default). Run `cargo test --locked --lib` first, then `cargo build --features fountain-carrier`.

### New carrier: FNT, rateless fountain UDP (`fountain.rs`, `fountain_carrier.rs`)
- Systematic random-linear fountain code over GF(2), up to 64 symbols per generation, any K+~2 symbols decode. Simulated: 50 % loss both ways ~2.7x overhead (ideal 2x), 75 % loss + 90 % ack loss still delivers, deep fades ~1.7x, clean link ~1.1x.
- Loss-adaptive repair (loss measured from symbol-index spans, so stale acks do not bias it), slow start, ack repeated 4x per change, forged-shape rejection.
- `fnt://HOST:PORT` dial (AutoTransport), `PEYVAND_FNT_LISTEN=ADDR` on the Exit, tuning via `PEYVAND_FNT_PPS/RTO_MS/K/PAD`. Frames reuse the SBS-X zero-fingerprint container but with separate c2s/s2c keys.

### Packet layer (sbsx.rs)
- `ReplayWindow` 64 -> 256 bursts (the old window was only 16 above the in-flight cap of 48).
- Listener drops banned scanner/flooder prefixes before any HMAC (`probe_guard.rs`; trusted prefixes cannot be banned by spoofed junk; `PEYVAND_PROBE_GUARD=off` disables).
- Known, NOT changed (wire break): SBS-X seals both directions with one key, so a 4-byte salt collision on the same (session, burst, shard) would reuse a keystream (about 2^-32 per pair). FNT avoids it with directional keys; a v2 SBS-X frame should do the same.

### Building blocks (tested, not yet wired into the SBS-X session loop)
- `interleave.rs`: cross-burst shard interleaving; a fade of L packets costs each burst at most ceil(L/D) shards.
- `ge_model.rs`: Gilbert loss estimator plus an exact FEC planner `(K, M, depth)`; e.g. 1.5 % loss in 5-packet fades needs overhead 0.4 with interleaving where flat FEC cannot reach 1e-3 at all.
- `pmtu_probe.rs`: active PMTU search with retries and black-hole fallback.
- `sack.rs`: range SACK (opcode 0x06) for bursts beyond the 32-bit bitmap.
- `rtt_est.rs`: RFC 6298 RTO plus tail-loss-probe and hedge timers.

## Unreleased (autopilot + intelligence core pass)

Unverified: edited without a Rust toolchain or network (brackets checked, nothing compiled). Run `cargo test --locked --lib` and `cargo test --locked --test neg_security` first; new tests are in `autopilot::tests` and `intelligence::tests`.

### Autopilot (`autopilot.rs`)
1. **Failure-aware carrier learning**: ordering now uses a Laplace-smoothed win/fail rate per carrier instead of the raw win count (capped at 20), so a carrier that keeps failing no longer stays on top because of old wins. Counters halve when their sum passes 60 so history fades. State lines `X|carrier|n`.
2. **Exponential cooldown backoff**: the cooldown doubles after every failed run in a row (max 16x, never above 6 h; an operator base above 6 h is kept). Resets on a switch or when the tunnel recovers on its own. State line `C|n`.
3. **Path-test diagnosis** (`Diagnosis`): total blackout (switching cannot help) vs selective block vs all-reachable (suspect the Exit process). Written to the history as `diagnosis` events; a total blackout grows the backoff.
4. **Flap probation**: a carrier that connected after a switch but dropped again within 10 minutes is counted as a failure and penalised (`flapped` event). A successful switch clears that carrier's old penalty; expired penalties are pruned.
5. **Time-to-recover learning**: smoothed seconds each carrier needs to show a real link after being forced (`T|carrier|ms`); small ordering edge for faster carriers, shown in `peyvand autopilot`.
6. **Outage-hour histogram**: local hour of every outage (`H|hour|n`); `peyvand autopilot` prints the three busiest hours.
7. **Path-test ranking**: intelligence now gives up to 40 ms of credit in a single total-order sort key. The old tie-break only fired on exactly equal RTTs, which practically never happens.
State files stay compatible both ways (unknown lines are ignored; new lines are optional).

### Intelligence (`intelligence.rs`)
- `AdaptiveController`: asymmetric hysteresis. Escalation only needs the streak (the 20 s cooldown used to delay it while the link was dying); relaxing still waits out the cooldown.
- Blackout fast path: severity >= 95 in Normal goes to Critical after the usual 3 confirming samples (new `BLACKOUT_SEVERITY`, `NetworkMode::level()`).
- `CarrierBandit::record`: non-finite RTT/loss no longer produces a NaN reward (one NaN used to poison an arm's EWMA for good and the arm could never be selected again); pulls rejected by the arm cap are no longer counted in `total_pulls`; `select` ignores non-finite scores.

### Panic surface (release uses `panic = "abort"`)
Audit of every non-test `unwrap`/`expect`/`panic!`/`unreachable!` in `src/` (57): 53 are guarded (fixed-size slice conversions after length checks, HMAC keys of any length, non-empty collections). Changed the three that relied on a distant invariant: `carrier_swap.rs` (peer-triggered, now a 400 response), `mux.rs` (`matches!(authorized, Ok(true))`), and the `partial_cmp(..).unwrap_or(Equal)` score comparisons in `health.rs` / `cluster_lb.rs` (now `total_cmp`, NaN sorts last).

## Unreleased (after v0.22.15)

Unverified: edited without a Rust toolchain. Run `cargo test --locked --lib` (new `tz_tests` and `porthop::tests`) before use.

### v0.24 design ideas implemented (see `docs/DESIGN_v0.24_FA.md`)
Unverified: edited without a Rust toolchain (brackets checked, nothing compiled). Run `cargo test --locked --lib`; new tests in `transport_rank`, `stealth`, `predict`, `bootstrap`, `bond`, `camo` (chaff).
1. **Transport health ranking** (`transport_rank.rs`): `auto://` orders udp / ktunnel / wss / tcp+camo by a live per-exit score (success EWMA, RTT, decaying failure penalty). Never excludes a carrier; scores decay back to the default order. `PEYVAND_TRANSPORT_RANK=off` disables.
2. **Idle chaff + padding levels** (`camo.rs`): `PEYVAND_PADDING=off|light|heavy` (default off). Chaff = a camo record with real length 0 (already ignored by every peer, so no protocol change); only while idle, at most 6 in a row.
3. **Day-zero bootstrap** (`bootstrap.rs`, CLI `bootstrap-sign` / `bootstrap-fetch`): HMAC-authenticated exit bundles over DNS TXT (UDP), plain http:// or a file. Shared-key HMAC, not public-key; no DoH (no TLS client). The entry auto-discovers after 90 s of outage and writes `PEYVAND_BOOTSTRAP_OUT`.
4. **Link bonding core** (`bond.rs`): weighted scheduler, re-order buffer, frame header, all tested. **Not wired into `mux`** (needs a protocol change).
5. **Predictive reconnect** (`predict.rs`): hour-of-week outage history (60 days, atomic file) from `netwatch`; before a historically outage-prone hour all dialers fill the pool. `PEYVAND_PREDICTIVE_RECONNECT=on` (default off); silent until 14 days of history.
6. **Stealth idle** (`stealth.rs`): `PEYVAND_STEALTH_IDLE=on` closes pooled links after `PEYVAND_STEALTH_IDLE_TIMEOUT_SECS` (default 180) without traffic and rebuilds on the next SOCKS request with a 0-300 ms random delay. Pool mode only; mux carriers are not closed. `netwatch` does not count it as an outage.

### Hostile-network upgrades (Iran / China / Russia / Korea style filtering, short internet windows)
Unverified: edited without a Rust toolchain (brackets checked, nothing compiled). Run `cargo test --locked --lib`; new tests: `evasion::tests`, `netwatch::tests`, `util::durability_and_dns_tests`.
1. **ClientHello fragmentation** (`evasion.rs`, used by `camo::client`): the camo TLS hello is sent as 2-10 TCP segments (first piece 5-40 bytes, before the SNI) with 1-8 ms gaps. Filters that match the SNI in the first segment and do not reassemble TCP no longer see it. Servers need no change (they already read with `read_exact`). `PEYVAND_FRAGMENT=off` disables it.
2. **Staggered address racing** (`util::connect_race`, used by tcp, tcp+camo, auto and wss dials): when an exit name resolves to several addresses (typically blocked IPv4 + working IPv6, or several A records) the next address starts after 250 ms or immediately on a fast failure; the first success wins. One black-holed address no longer burns the whole connect timeout.
3. **Fast-resume watcher** (`netwatch.rs`): while the tunnel is down, the exits' TCP ports are SYN-probed about once a second; the moment one answers, every dialer sleeping in backoff (up to 30 s) is woken, spread over 0-350 ms. Zero cost while healthy. `PEYVAND_NETWATCH=off` disables it; `PEYVAND_NETWATCH_TARGETS=host:port,...` adds targets (needed for UDP-only exits, which cannot be SYN-probed).
4. **SNI pool**: `--camo-sni a.example,b.example,c.example` - each hello picks one at random, so blocking one name breaks only a fraction of connections. The server never inspects the client SNI, so servers need no change (server certificate sizing and the WS Host header use the first entry).
5. **Timing de-fingerprinting**: the idle-link keepalive sweeper ran on a fixed 8 s period (a beacon pattern); it is now 5.5-10.5 s random. Reconnects after a wake are spread over 0-350 ms instead of firing in lockstep.
6. **Window telemetry** (`/metrics`): `peyvand_tunnel_up`, `peyvand_netwatch_outages_total`, `peyvand_netwatch_wakes_total`, `peyvand_last_outage_seconds`, `peyvand_last_resume_ms`, plus a log line "tunnel back after Ns outage; resumed X ms after the exit answered". Lets you measure how much of each short window is actually usable.
Limits: nothing here is a guarantee against a censor; fragmentation does not help against filters that reassemble TCP, and the SYN probe is visible as a short connect/close to the exit while the tunnel is down.

### Backend: 6 reliability / performance / observability upgrades
Unverified: edited without a Rust toolchain (brackets checked, nothing compiled). Run `cargo test --locked --lib` first; new tests are in `util.rs` (`durability_and_dns_tests`) and `stats.rs` (`metrics_format_tests`).
1. **Graceful shutdown on SIGTERM/SIGINT** (`control::spawn_signal_handler`, wired into entry, exit and bridge). `systemctl stop|restart` used to kill the process and cut every live stream although the drain logic already existed. The first signal now drains (stops accepting, lets active streams finish, up to 15 s); a second signal or an 18 s deadline forces the exit, inside the units' `TimeoutStopSec=20`.
2. **accept() loops no longer die or spin.** The main exit TCP listener and the entry SOCKS listener used `accept().await?`, so one `EMFILE`/`ECONNABORTED` ended the whole role; other loops used `continue`, burning a core while descriptors were exhausted. All listeners (exit, entry, bridge listener, rescue, control socket, metrics, cluster LB/mesh) now use `util::accept_error_pause`: per-connection errors just yield, resource errors back off 100 ms with a rate-limited log line.
3. **Dead-peer detection** (`link::tune`): keepalive now also sets the probe count (3) and `TCP_USER_TIMEOUT` = idle + interval x probes = 60 s on Linux. A peer that vanishes with unacknowledged data is dropped in ~60 s instead of the kernel's ~15 minutes of retransmissions, so the pool refills faster.
4. **Metrics + health endpoints** (`stats`): every scalar metric gets a `# TYPE` line (`*_total` = counter, rest gauge), plus `peyvand_uptime_seconds` and `peyvand_build_info{version=...}`. `/healthz` (alive) and `/readyz` (an entry needs >= 1 live exit, else 503) are new; every other path still returns metrics, and all scripts that grep metrics keep working.
5. **DNS cache for destination lookups** (`util::resolve_validated`): the exit did a full resolver round trip for every proxied stream. Validated answers are now cached 30 s (`PEYVAND_DNS_CACHE_SECS`, `0` disables; max 1024 entries). The key includes `allow_private`, failures and IP literals are never cached, so the anti-SSRF / anti-rebinding policy is unchanged. The uncached primitive is `resolve_validated_uncached`.
6. **Crash-safe state files** (`util::write_atomic`): temp file created with its final mode, `fsync`, `rename`, then `fsync` of the directory. Now used for the adaptive state, autopilot state, encrypted backups (still 0600) and the L3 MTU state file. Before, only some writers synced; a power cut could leave an empty state file or a truncated backup.

### Changed
- **Timezone for autopilot quiet hours**: `PEYVAND_TZ_OFFSET_MIN` is still honoured (now clamped to +-14 h). When it is unset the offset is read from the server clock (`date +%z`), so the quiet window is right in any city. If detection fails the old default (210, Iran) is used, so existing deployments do not change behaviour.

### Tunnel Suite and `ltm` (peyvand_light + classic tunnels) audit
Unverified: edited without a Rust toolchain (brackets checked, nothing compiled). Run the tests listed in the release notes.
- **peyvand_light, CPU/latency:** both forwarding threads slept 50 us in a loop on EAGAIN, about 20,000 wake-ups per second per thread even when idle. They now block in `poll(2)` (500 ms cap) and wake the moment data arrives. Write-side backpressure keeps the short park.
- **peyvand_light, SECURITY:** `/etc/peyvand-light/config.json` (holds the shared key) was written world-readable; it is now written atomically with mode 0600. `hjson::write_atomic` itself now creates the temp file 0600 from the first byte (it chmod-ed after writing, leaving a readable window).
- **peyvand_light, SECURITY:** `gen_secret()` was derived from the nanosecond clock only (guessable from install time); now 128 bits from the OS RNG. Setup refuses keys shorter than 8 characters, and `light` warns at start if an old short key is in use.
- **peyvand_light config:** save/load now round-trips secrets containing quotes, backslashes, or digits-only values (before, `"00123"` was written bare and `a"b` was truncated on load). Old files still load. Key order is stable.
- **peyvand_light robustness:** `validate()` checks role, interface name, inner IPs, prefix, `remote`/`listen` as ip:port at setup and at start (a typo used to become a 2-second systemd crash loop). If the TUN reader thread dies the process now exits so systemd restarts it (before it kept running half-dead). A configured MTU below 1280 no longer truncates every packet read. Repeated `tun write`/`udp send` errors are rate-limited. Socket-buffer sysctls are only raised, never lowered.
- **classic tunnels (`ltm` drivers):** `setup` starts with `ip link del dev <dev>`, so a typo in an address destroyed the working tunnel and then failed to build the new one. Addresses, inner IPs (must differ) and MTU (576-9000) are validated first.
- **persistence:** `tunnels.json` is written atomically (a power cut used to truncate it and lose every saved tunnel); the boot restore unit uses the running binary's path instead of a hardcoded `/usr/local/bin/peyvand`; restore retries each tunnel 5 times, 3 s apart (the public address can appear after `network-online`), and exits non-zero if any tunnel never came up.
- **QoS (`tc`):** interface name and rate are validated before being passed to `tc`.
- **BBR tuning:** `ops tune` set `tcp_congestion_control=bbr` without loading `tcp_bbr` (the sysctl failed silently and BBR never became active, also after reboot). It now runs `modprobe tcp_bbr` and writes `/etc/modules-load.d/peyvand-bbr.conf`.
- **`mesh hub-fwd`:** the printed commands put DNAT rules in chain `PEYVAND-HUBFWD` but never jumped to it from PREROUTING, so pasting them forwarded nothing. Now it enables `ip_forward`, hooks the chain, and is re-runnable (flush own chain, delete-then-add for hook and MASQUERADE). The peer must be a valid IPv4. nft LB rules reject IPv6 backends (`dnat ip to` is IPv4-only).
- **peyvand-manager (Tunnel Suite menu):** items 3, 4 and 11 validate IPv4 input before calling the binary.
- Known limit, not changed: peyvand_light authenticates only with a static 6-byte token (a hash of the key) and does not encrypt. Anyone who captures one packet can inject traffic or take over the server's return path by sending a packet from their own address. Use it only inside an encrypted layer (WireGuard/IPsec) or prefer the Noise-based Peyvand tunnels for sensitive traffic. Fixing it needs a new wire format (per-packet MAC), which breaks interoperability with deployed peers.
- Not reviewed line by line: `spoof_carrier.rs`, `xray_engine.rs`, `carrier_swap.rs`, `l3_wraps.rs`, `engines.rs`, `setup_bundle.rs`.

### peyvand-manager: Telegram bot menu (Manage -> 11) fixed
- **Symptom:** pressing 11 only showed "Press Enter..." and went back to the menu, with no prompt for token or chat id.
- **Cause:** `roles()` ended with a failing `has_role bridge` on servers that have only `entry` or only `exit`, so it returned 1; `role_pick` passed that on, and `role=$(role_pick) || return` left `menu_tgbot` silently. On top of that, `warn` printed to stdout, so its message was swallowed by `$(...)`. Same hidden failure affected "Follow logs" (Manage -> 4).
- **Fix:** `roles()` returns 0, `role_pick` warns on stderr (visible), `menu_tgbot` falls back to a control socket when no role `.conf` exists, validates token (`123456:ABC...`), admin ids (numbers) and role name, omits `BindsTo=` when no role, and checks that the service really started.
- Tested in a sandbox with fake `systemctl` for entry-only, exit-only, bridge-only, two roles and no role. Not tested against a real systemd or a real bot.

### Tunnel audit (ws, camo, udp, ssh, sshfwd)
- **SECURITY ssh carrier: option injection fixed.** `ssh://-oProxyCommand=...@host/443` made the whole `user@host` argument start with `-`, so `ssh` treated it as an option, i.e. command execution from a crafted link or bundle. User and host are now validated (letters, digits, `. _ -`, host also `:`, never starting with `-`, length-limited) and both ssh argument builders put `--` before the destination.
- **SECURITY sshfwd: systemd unit injection fixed.** `remote_host`, `ssh_user` and `key_path` were pasted unquoted into `ExecStart=`; a space added ssh options and a newline added whole systemd directives (run as root). `validate()` now rejects unsafe characters.
- **wss/ws throughput:** `write_ws_frame` builds header and payload in one buffer and does one write. Before, every frame was two writes, which over wss produced a tiny TLS record (header only) before each data record. New test covers masked/unmasked frames at every length class (0, 1, 125, 126, 300, 65535).
- **camo replay cache cap 4096 -> 65536.** Only nonces that already passed HMAC auth are stored, so an attacker cannot fill it. At 4096, more than about 17 handshakes/s sustained (240 s window) made the Exit send real clients to the decoy, e.g. a mass reconnect after an outage.
- **UDP carrier window is tunable:** `PEYVAND_UDP_WINDOW` (16..512, default 64, unchanged). Throughput is capped near `window * 1180 B / RTT`, about 3 Mbit/s at 200 ms with 64. Set it on both ends and only with measurements: the carrier has no congestion control.
- Every remaining `Mutex::lock().unwrap()` in `src/` is now poison-tolerant (70 sites in total across both passes).

### Reviewed, no change needed
- `ktunnel.rs`, `link.rs`: every wire-supplied length is bounded before allocation. `exit.rs`: pre-auth semaphore plus per-peer quota. `udp.rs`: anti-SSRF resolve, per-association idle timeout. `udp_transport.rs`: u32 sequence wraparound handled with signed diffs. `l3.rs`, `l3_wraps.rs`: external commands use argv arrays (no shell), IPs are typed.
- Known limits, not changed: UDP carrier headers are plaintext HMAC-authenticated (fixed layout, easy to fingerprint; a Salamander-style layer would fix it); `ws://` auth tag has no timestamp (replayable, but Noise runs on top); `ping`/`ip route get` targets in `revpath.rs`/`rescue.rs` come from operator config.

### Security / robustness (audit of tgbot and core)
- **tgbot authorization uses the sender id** (`from.id`), not the chat id. Before, listing a group id in `--admin` let every member of that group run `/drain` and `/failback`. Private chats behave as before. **If you listed a group id, list your own user id instead.**
- **tgbot no longer dies on a failed poll** (curl missing, transient spawn error, worker panic): it logs, backs off 3-6-12-24-48-60 s and retries. A normal 25 s long-poll with no updates no longer waits an extra 3 s.
- `/drain` and `/undrain` accept only host/IP[:port] characters (max 255); anything else is treated as an unknown command.
- Send failures are logged instead of ignored.
- Core files (`mux`, `session_resume`, `entry`, `exit`, `health`, `recovery`, `transport_engine`, `udp_transport`, `link`, `adapt`): `Mutex::lock().unwrap()` became poison-tolerant (`unwrap_or_else(|e| e.into_inner())`), so one panicking task no longer cascades into every carrier. The other 24 `lock().unwrap()` sites (cluster, fleet, forward, etc.) are unchanged.
- New tests: `sender_id_is_used_for_groups`, `addr_validation_and_backoff`.

### Added
- `src/porthop.rs`: UDP port-hopping logic (port-spec parser, HMAC-derived time-slot port, accepted neighbour slots) with unit tests. Idea from Hysteria2. Not wired into any carrier yet.
- `docs/COMPETITIVE_REVIEW_FA.md`: feature comparison with Hysteria2, sing-box/Xray and rathole, and what is deliberately not claimed.

### Known open (not changed)
- `throttle_256k` instability: the likely cause is the 2 s head-of-line wait in the `mux.rs` demux (a slow stream blocks the whole carrier, then is reset). A real fix is credit-based flow control, a protocol change needing version negotiation (`docs/FLOW_CONTROL_DESIGN.md`). Not attempted without a compiler and a benchmark.

## v0.22.15 (2026-11-29)

Unverified build: written without a Rust toolchain. Run `cargo test --locked --lib`, `cargo test --locked --test neg_security` and the harsh-network A/B (`tests/stress_harsh.sh` + `scripts/ab_compare.py`) before any release. No performance claim is made without a before/after benchmark.

### Changed
- **Pacing** (`util::Pacer`, used by `link.rs`, `mux.rs`, `forward.rs`): sub-millisecond per-chunk delays are accumulated instead of each calling `sleep` (tokio's timer is 1 ms, so `sleep(500us)` was really 1-2 ms and capped throughput). Oversleep credit is capped (about two chunks) so pacing cannot become a burst generator. Unit tests cover batching, burst bound and long-run average.
- **Link read path**: `LinkReader` uses one long-lived `BufReader` (32 KiB) per link so a frame header and body usually arrive with one `read` syscall instead of two.
- **Network context**: 70 % best path / 30 % worst path instead of worst-case only; a stale path (no valid sample for 120 s) is not taken as the best path while fresh paths exist; censor-pressure floor for a dead path is 0.60 (not 0.80) when a path scores >= 75.
- **Goodput EWMA**: fast attack (alpha >= 0.45) only for a measured but collapsed goodput; a zero (idle / not measured) sample no longer demotes a path.
- `Cargo.toml`: release uses fat LTO; `release-thin` and `release-nolto` profiles added so the three can be benchmarked (roadmap section 27).

### Fixed
- `Cargo.lock` recorded the package as 0.22.7 while `Cargo.toml` said 0.22.14 (`cargo build --locked` would fail). Versions are in sync again.

### Added
- `scripts/compare_builds.sh`: ABBA A/B run of two binaries through `tests/stress_harsh.sh` plus A/A noise-floor comparison via `scripts/ab_compare.py`.
- `scripts/build_lto_profiles.sh`: builds fat/thin/no-LTO and records build time and binary size.
- `docs/FLOW_CONTROL_DESIGN.md` (design only), `docs/TESTING_GUIDE_FA.md`, `docs/ROADMAP_STATUS_FA.md`.

### Not changed (deliberately)
- `PEYVAND_NLP_MODE` stays `shadow` and online learning stays off.
- The 2 s head-of-line wait in the `mux.rs` demux is unchanged: a real fix is credit-based flow control, which is a protocol change and needs version negotiation. See `docs/ROADMAP_STATUS_FA.md`.

## v0.22.8 (2026-11-29)

### Fixed
- **Resume attach race on any path with real latency** (the cause of the netem failures `loss5`, `lat150_jit50`, `lossy_mobile` and of curl rc=97 "connection refused" through bridges). The reattach supervisor (every 120 ms) treated a session whose first `AttachReq` was still in flight as "detached" and sent epoch 2 meanwhile; the Exit then rejected epoch 1 as stale ("stale resume epoch 1 <= 2") and the client got a SOCKS refusal. Sessions now carry an `attaching` flag the supervisor skips, and `AttachAck` only completes the request of the same epoch (a late ack of an older attempt is ignored). Userspace emulation, uploaded 0.22.7 vs 0.22.8: direct mode 13/20 and 15/20 vs 20/20, bridge 11/15 vs 15/15.
- `tests/chaos.sh` left an Exit process on port 4470 after every run, which made the next `server_verify.sh` fail its port preflight (and, with `FORCE=1`, fail 7 of 14 chaos checks against the stale Exit).
- `tests/integration.sh`: the bridge section waited a fixed 2 s; it now waits until the bridge is really connected.

### Changed
- Mux carrier growth under load (more carriers when every carrier holds 8+ streams, up to 32) now happens in the background (`warm`, every 250 ms). A request no longer waits for a new carrier's handshake when a working one exists. Throttle profile (256 KiB/s per connection), 9 steps of 200/250/300 clients: no collapse to 0% any more (0.22.7 and the first 0.22.8 build each had steps at 0%).

### Added
- `tests/protocol_matrix.sh`: one uniform check per userspace carrier (tcp, tcp --no-mux, tcp --no-session-resume, tcp+camo, udp+arq, ktunnel, ws, wss): comes up, 20 sequential requests (p50/p95), 8 MB download speed, 60 concurrent requests; `IMPAIR="--delay .."` runs it through the harsh proxy. Registered as `protocol-matrix` in `scripts/server_verify.sh`.
- `tests/latency_e2e.sh` (no root, no tc): direct mode under 150 ms +-50 and under delay + 8% loss stalls, and bridge + camouflage over impaired hops; also fails if the Exit logs any rejected resume attach. Registered as `latency-e2e` in `scripts/server_verify.sh`.
- Entry logs why a SOCKS CONNECT failed (refused by the exit / no usable link, with the wait time); Exit logs why a resume attach was rejected (authorization, replay ledger, target connect).

## v0.22.7 (2026-11-28)

### Security
- **Resume AttachReq is now cryptographically enforced**: Exit verifies `HMAC(token, exit_static_pub || session_id || epoch)` *before* touching the replay ledger; forged proofs no longer burn the victim's epoch.
- **Resume token is carried in AttachReq and stored on Exit** (no more all-zero token); reattach requires constant-time token + Noise peer match.
- **Empty `peer_noise_pub` bypass removed**; cross-peer session hijack via known `session_id` is rejected.
- **`SessionRegistry::insert` refuses overwrite** of an existing `session_id`.
- **ReplayLedger no longer `clear()`s** under capacity pressure; it evicts oldest proofs FIFO.

### Reliability
- **Fallback mirror propagates RST** (`SO_LINGER=0`) when the decoy resets, closing the plain-HTTP probe gap (FIN vs RST distinguishability).
- **Camo fallback reads a complete short HTTP request** (up to 200ms / CRLF-CRLF) before forwarding to the decoy.

## v0.22.6 (2026-11-28)

### Highlights
- **RFC 6675 SACK Recovery Episode (`src/session_resume.rs`)**: Added `recovery_point` lifecycle (`in_recovery()`, `recovery_point()`, `has_unacked()`) on top of `SeqSack` (`0x15`), Jacobson/Karels RTO, and `IsLost` multi-hole recovery.
- **Zero-Reordering Inbound Data-Plane (`src/session_resume.rs`, `src/mux.rs`)**: Replaced per-frame `tokio::spawn(deliver_from_carrier)` with synchronous wire-order `enqueue_from_carrier()` + single per-session FIFO drainer, eliminating multi-core LIFO reordering and `ooo_recv` overflow under bursty TCP loss recovery (`loss5` bulk download).
- **Immediate Unblock on Close & Clean Exit Drain (`src/session_resume.rs`, `src/mux.rs`)**: Made `SessionOwner::to_socket_tx` droppable in `close()` with `wait_closed()` / `wait_drained()`, added 60s Exit carrier idle timeout + writer abort, bounded live/replay sends (5s / 15s), and fixed `MuxCarrier` stall monitor idle-to-busy false kills (`busy_since_ms`).
- **Session Peer-Key Binding (`src/mux.rs`)**: Bound Exit `SessionOwner` instances to the authenticated Noise static key (`peer_pub`) so another peer cannot hijack an existing `session_id` on reattach.
- **Bridge + Camo Loss Resilience (`src/camo.rs`, `src/bridge.rs`, `src/entry.rs`, `src/exit.rs`)**: Added adaptive timeout floors (15s connect / 12s handshake / 20s Camo & Exit respond / 25s bridge `link::initiate`), reserved half of pure-bridge workers in `LinkPool` for instant failover, and made Resume Supervisor reattach sessions concurrently in bounded batches (closing after 3 explicit rejects).
- **Verification & CI/Release Hardening (`scripts/netns_veth_check.sh`, `scripts/server_verify.sh`, `.github/workflows/*`, `install.sh`)**: Added standalone diagnostic `netns_veth_check.sh` (exit `77` -> `SKIP` when `sch_netem` is absent), fail-closed CI integration and stress completeness gates, job-scoped release permissions with staging audit & manifest, and full helper+binary rollback with explicit trust-state summary in `install.sh`.

# Changelog

All notable changes to Peyvand Tunnel are documented here. Historical version changelogs and audits (`v0.5.0` through `v0.14.0`) are preserved in [`docs/archive/`](docs/archive/).

## [Unreleased on top of 0.22.1] - Release tooling and installer hardening (no Rust changes)

### Added
- `scripts/server_verify.sh`: one command that runs everything a sandbox could not (build with the pinned toolchain, all e2e, netns/tc, GRE, FOU, nft, WireGuard, raw-socket spoof, systemd unit verification, real Telegram Bot API check, chaos, netem, clean+netem stress, harsh shadow vs active, A/B gate, NLP replay, netns A/B). PASS/FAIL/SKIP per step with the reason; a failure never stops the run.
- `scripts/real_path_check.sh`: real Iran <-> abroad path check (origin on the Exit's loopback, load through the tunnel, ping RTT/loss, JSON result).
- `tests/scripts_selftest.sh` + `tests/tools/mini_socks5.py`: tests the stress tooling itself (load generator, impairment proxy, A/B and baseline gates) with no binary and no root; added to CI.
- `docs/PROJECT_MEMORY.md`: current project state, verified/unverified matrix, decisions, open items.
- Release workflow: archive now includes `peyvand-manager`, `install.sh`, `server_verify.sh`, `real_path_check.sh`; amd64 binary is smoke-tested (static, `version`, `keygen`, `transports`).

### Fixed
- systemd units (entry/exit/bridge): added sandboxing (kernel modules/logs/cgroups/clock, namespaces, realtime, SUID, W^X memory, native syscalls, UMask 0077, stop timeout). `PrivateDevices` and capability limits are deliberately NOT set: TUN/raw/GRE modes need them. Verified with `systemd-analyze verify` only; confirm the services start on your server.
- `install.sh` fetched `peyvand-manager`/`peyvand-tui` from the `main` branch and installed them as root on top of a pinned, checksum-verified install. Helpers now come from the verified archive; if missing they are fetched from the same ref as the binary (`PEYVAND_HELPERS_REF` overrides) and syntax-checked.
- `install.sh` silently ignored unknown or mistyped options (a typo of `--revert-tune` would install instead); options that need a value now fail clearly, unknown options are rejected, `--help` added.
- `stress_harsh_300_ab.sh`: veth names (`pv-ve-en-<pid>`) exceeded the 15-character interface limit for 7-digit PIDs; names are now short and bounded. Waits until the tunnel really carries traffic instead of fixed sleeps, removes stale control sockets, kills/waits for children on cleanup.
- `tests/stress.sh` ran the whole load twice per profile (text table, then JSON); now one run, rendered from the JSON.
- `tests/netem.sh` depended on the current directory and ignored a failing `tc`; paths are now script-relative and a `tc` failure is reported.
- `docs/RELEASE_GUIDE.md` was stale (Rust 1.75, rc tag, placeholder owner); README toolchain badge/text now say 1.85.0.

## [0.22.1] - Verified build: stream EOF, frozen-carrier detection, balanced carriers, backups, Telegram bot

### Fixed (found by running the stress suite, not by reading code)
- **Stream EOF never crossed the tunnel** with the default `mux + session-resume`: the `SeqFin` frame was only ever received, never sent, so a `Connection: close` response (or a client half-close) hung until a timeout. EOF now travels in-band as an empty chunk in the same sequence as the data (cannot overtake it, replayed after a carrier switch); once one direction has finished the other gets `HALF_CLOSE_GRACE` (60 s). Regression test: `tests/eof_e2e.sh`.
- **Carrier load was always 0 for resumable streams** (the default). Every new stream picked the same "least loaded" carrier, so one TCP connection carried everything (one throttled connection = the whole tunnel). `MuxCarrier::load()` now counts live resumable sessions.
- **A silently frozen carrier stayed "alive" forever.** A stall monitor pings a quiet carrier that has work in flight (4 s) and replaces it after 15 s of total silence (75 s when idle); resumable sessions move to another carrier.
- Two unit tests used tokens containing `_`, which the `_`-separated setup bundles cannot carry (real tokens are alphanumeric).

### Added
- Carrier growth under load: when every carrier holds 8+ streams, the pool opens more (up to 32); carriers are kept warm at the configured count even when idle.
- `src/backup.rs`: `peyvand backup run|list|verify|restore` — AES-256-GCM, PBKDF2-HMAC-SHA256 (200k rounds), path-checked restore, rotation.
- `src/tgbot.rs`: `peyvand tgbot --token T --admin CHAT_ID` — admin-only Telegram control (`/status /pool /health /autopilot /backups /drain /undrain /failback`).

### Test tooling
- `tests/harsh_proxy.py`: delay is now pipelined like netem (latency moves arrival time, it no longer caps throughput) with bounded in-flight data under `--rate`; old behaviour with `--serial-delay`. The old model capped every connection at ~50 KB/s under 300 ms delay and made multiplexed carriers look broken.
- `tests/stress_harsh.sh`: waits for the proxy and exit before starting the entry; `START_WAIT`, `UP_TRIES`, `ENTRY_EXTRA`.

## [0.22.0] - Pure Tunneling Edition (Web Panel Stripped & Live Micro-NLP Integration)

- **Pure Tunneling Only**: Removed the bundled `panel/` directory (~37 MB Go web panel binaries & source), `src/customers.rs` (reseller billing/quota module), and all panel-only HTTP/UI hooks from `ops_suite.rs`, `node_cluster.rs`, `main.rs`, and `scripts/peyvand-manager`.
- **Live Harsh-Network Micro-NLP Wiring**: Connected `harsh_nlp::HarshNlpController` directly into `AdaptiveRuntime` (`src/recovery.rs`) and Unix-socket RPC (`src/control.rs`: `harsh_nlp.status`, `harsh_nlp.mode`), controllable live via `peyvand harsh-nlp status` and `peyvand harsh-nlp mode shadow|active`.
- **Manager & CLI Completion**: Updated `peyvand --help` (`usage()`) to document the complete tunneling command set and added an interactive `Tunneling Suite` (`ts`) menu in `scripts/peyvand-manager` (100% ASCII, passing `tests/manager.sh`).

## [0.20.0] - Complete Peyvand Tunneling Suite Port (Phases 1-6) & Harsh-Network Micro-NLP

### Phase 3: Cluster Load Balancer, Multi-Hub Sync, DNS Rotation & Node Fleet
- **Cluster LB, Sync & DNS (`src/cluster_lb.rs`)**: 5 LB scheduling modes (`failover`, `balance`, `sticky`, `latency` with streak=10 hysteresis, `least`), live async Tokio TCP LB forwarder, deterministic `127.10.x.y` private bind allocator, `frps`/`backhaul` bind rewriters, nftables LB rule generator, AES-256-GCM sealed multi-hub tunnel delivery, and weighted multi-hub DNS rotation.
- **Node Link, Relay, Migration & Fleet (`src/node_cluster.rs`)**: Bounded JSON `NodeFrame` framing over Tokio, HMAC-SHA256 challenge auth, strict API allowlist HTTP relay, signed `NodeMigrateOffer` zero-downtime migration, and `NodeFleet` registry with live TCP latency probing.

### Phase 4: SSH Forward, Xray-Core Engine, Sentinel, Full Doctor, Kernel Perf & Hardening
- **SSH Forward & Bagher Key Lock (`src/sshfwd.rs`)**: `SshFwdConfig` persistence, locked `authorized_keys` (`command="/bin/false",restrict,port-forwarding` + `permitopen`), legacy key lock upgrader, systemd unit generator, and companion `frps` config.
- **Xray-Core Engine (`src/xray_engine.rs`)**: UUID v4 & REALITY X25519 keygen, 5 censorship-resistant presets (`reality-vision`, `reality-grpc`, `reality-xhttp`, `ws-tls`, `kcp-noise`), `XrayFragment`/`XrayNoise`, full Foreign server & Iran `dokodemo-door` bridge JSON renderer, and `vless://` client URI builder.
- **Ops Suite (`src/ops_suite.rs`)**: Sentinel health/port/eligibility, full kernel `DoctorReport` (`ip_forward`, `rp_filter`, BBR, `fq`, PMTU), `PerfConfig` sysctl BBR+FQ+buffer optimizer, and lock-free `InflightLimiter` hardening.

### Phase 5: Customer Quotas, Rate Limits & Traffic Accounting
- **Customers, Limits & Usage (`src/customers.rs`)**: Multi-engine customer registry (`customers.json`, `hsell-{cid}-{lid}`), expiry & quota enforcement, `LimitRule` (`daily`/`weekly`/`monthly` resets), idempotent `nftables` counter/drop tables, `tc` HTB bandwidth policing, and wrap-safe `UsageStore` (`traffic_peers.json`).

### Phase 6: Compact Harsh-Network Micro-NLP & 200/300 Concurrent-User Netem A/B Suite
- **Micro-NLP Controller (`src/harsh_nlp.rs`)**: Zero-dependency fixed-weight classifier fusing telemetry (`rtt`, `jitter`, `loss`, `retransmit`, `disconnects`, `big_pkt_drop`) + log cues into 6 harsh regimes (`Clean`, `Congested`, `LossyBurst`, `MtuBlackhole`, `DpiReset`, `SevereThrottling`), emitting concrete tuning (`carrier`, `chunk_bytes`, `pacing_kbps`, `fec_parity_pct`, `mtu`), with **Shadow mode default**, **automatic rollback** on regression, and **180s cooldown lockout**.
- **200/300 Stress & Netem A/B Harness (`scripts/stress_harsh_300_ab.sh`)**: Network-namespace + `tc netem` test rig (`good`/`bad`/`harsh` profiles at 200 & 300 concurrent clients) comparing Shadow vs Active Micro-NLP with tabular & JSON metrics (goodput, p50/p95/p99, success rate).

## [0.19.0-phase1-phase2] - Peyvand Port Phases 1 & 2

### Phase 1: Real Spoof Carrier, Live Cluster Mesh & Live Carrier Swap
- **Spoof Carrier (`src/spoof_carrier.rs`)**: Full port of Peyvand `spoof.go` & `spoof_tester.go`, including `spoof.json` persistence, reserved port protection, idempotent `forward.nft` with bidirectional MSS clamping, UFW hooks, WireGuard handshake freshness check, Peyvand `spf1_` bundles (plus backward-compatible `SPOOF1:`), pure-Rust constant-time X25519 pubkey derivation (RFC 7748 verified), and native `RawSpoofEngine` over `socket2` (`IP_HDRINCL`, RFC 1071 checksums) for UDP/TCP/ICMP spoofing.
- **Cluster Mesh (`src/cluster_mesh.rs`)**: Real Tokio HTTP/1.1 mesh server & client on `/_hc/hello`, `/_hc/beat`, `/_hc/adopt` with Peyvand `X-Peyvand-Ts`/`Nonce`/`Sig` HMAC-SHA256 headers, stealth `404` on invalid/replayed requests, pure-Rust AES-256-GCM `sync_seal`/`sync_open` (verified against OpenSSL), `hc1_` join codes, transitive `mesh_meet`, graceful `bye`, EWMA link bps tracker, and 3s heartbeat loop feeding DNS writer election.
- **Live Carrier Swap (`src/carrier_swap.rs`)**: `CarrierChoice` parser, atomic file+unit `UnitSwitchTx` with full rollback, 4-phase Iran<->Foreign `execute_live_swap` coordinator (`foreign -> local -> verify -> automatic revert`), `ForeignSwapAgent` HTTP endpoints (`/api/peer/swap-carrier`, `/api/peer/swap-status`), state persistence (`carrier_swap.json`, `tunnel_links.json`), and manual bundle fallback.

### Phase 2: FRP & Backhaul Engine Managers, Setup Bundles & Auto Pool
- **Setup Bundles (`src/setup_bundle.rs`)**: Full `hsh1_`, `bh1_`, and `gh1_` encode/parse/apply (`+udp<port>` companion, `fou<p1>-<p2>`, `tr-<transport>`), port range & mapping parser (`443, 8080-8090, 2083=8443`), `rewrite_frpc_toml_ports` carrying over per-proxy options, and UFW `ufw.opened` tracking.
- **Engine Managers & Setup (`src/engines.rs`)**: FRP (`frps`/`frpc` TOML for `tcp`/`kcp`/`quic`/`websocket` + PROXY protocol v1/v2, bandwidth cap, TCP health checks), Backhaul (`backhaul-server`/`backhaul-client` TOML for all 7 transports, flat+sectioned TOML parser, live `connection_pool` 1..64 tuning, `backhaul-udp-*` companion), transactional Iran/Foreign setup planner, and `auto_pool_for_clash` / `undo_auto_pools`.

## [0.18.0] - Complete Peyvand Tunneling Suite Port

### Added
- `src/ws_transport.rs`: Pure-Rust RFC 6455 WebSocket (`ws://`) & WSS-over-Camo TLS (`wss://`) carriers with HMAC-SHA256 `X-Peyvand-Auth`, Ping/Pong keepalive, Decoy fallback on WSS, and Exit listeners (`--ws-listen`, `--wss-listen`).
- `src/ssh_carrier.rs`: Bagher SSH tunnel carrier (`ssh://[user@]host[:ssh_port][/remote_port]`) solving OpenSSH `ssh -N` Nagle latency via session-exec `TCP_NODELAY` nudge, IPv6 bracketed `known_hosts`, and multi-link port conflict detection.
- `src/spoof_carrier.rs`: Spoof IP-spoofing pipe + WireGuard overlay carrier (`spoof://10.20.0.2:443`), `spoof-core` JSON, `wg-spoof.conf` (MTU 1280), nftables forwarding rules, and `SPOOF1:` setup bundles (`peyvand spoof gen|parse`).
- `src/l3_wraps.rs`: All 4 Peyvand GRE wraps (`direct` proto 47, `wss`, `6to4` SIT proto 41 + `ip6gre`, `4in6` public IPv6 `ip6gre`), persistent `PathMtuKeeper` (`1380 -> 1360 -> 1340 -> 1300 -> 1280` + TCP MSS clamp), collision-free `/30` `GrePairAllocator`, and `CarrierAdvisor` (`peyvand carrier wrap|mtu|pair|swap`).
- `src/dial_route.rs`: Smart Dial Route (`auto | gre | public`) with automatic GRE->Public fallback, 5 consecutive healthy GRE checks to return, and 30-minute failback lock (`peyvand dial status|set`).
- `src/pathtest.rs`: End-to-end multi-carrier PathTest & Benchmark (`peyvand pathtest serve|run <pt1_CODE>`) testing TCP, UDP, Camo, WS, WSS, UDP+FEC, Ktunnel, TCP over IPv6, and SSH with RTT, Jitter, Loss, Mbps, and 0-100 Peyvand quality scoring.
- `src/revpath.rs`: 6-layer Reverse-Path Doctor & safe Auto-Fix (`peyvand revpath check|fix`) classifying all 11 Peyvand verdicts (`HEALTHY`, `RP_FILTER`, `SRC_SELECT`, `NO_RETURN_ROUTE`, `FW_INPUT`, `MTU_BLACKHOLE`, `CONNTRACK_INVALID`, `ISP_ICMP_ONE_WAY`, `ISP_GRE_BLOCK`, `CLOUD_SG`, `UNKNOWN`).
- `src/cluster_mesh.rs`: Iran-to-Iran Hub Mesh HMAC-SHA256 signed heartbeats with anti-replay nonce cache, emergency DNAT+MASQUERADE hub-forward rules (`peyvand mesh hub-fwd`), deterministic single DNS Writer election, `A`/`AAAA` failover & balance records, and Cloudflare `curl -K -` config generation.
- `src/rescue.rs`: Passive one-way block detector (`peyvand rescue check`) and loopback Tunnel Egress SOCKS5 Bridge (`--egress-bridge` / `peyvand rescue egress`) restricted to `api.telegram.org:443` and `api.cloudflare.com:443` with `--alert-proxy` integration.
- `src/watchdog.rs`: Upgraded with 3-Layer Tunnel Health (`service + session + data probe` -> `PASS | FAIL | UNREACHABLE`, `peyvand health`) and Per-Exit exponential backoff watchdog (`3m -> 6m -> 12m -> 30m`).
- Extended `src/transport.rs`, `src/transport_engine.rs`, `src/autopilot.rs`, `src/control.rs`, `src/entry.rs`, `src/exit.rs`, `src/bridge.rs`, `src/stats.rs`, `src/main.rs` with full scheme routing and zero extra crate dependencies.

## [0.17.0] - Multi-Exit pool, Autopilot, alerts

### Added
- `src/pool.rs`: multi-Exit pool policy. `--pool-mode failover|balance|sticky|latency|least`, `--failback auto|manual`, per-exit options `;w=N;p=N;max=N;standby;drain`. Live control: `peyvand pool status|drain|undrain|failback`. Without these flags behaviour is unchanged.
- `src/autopilot.rs`: `--autopilot` (`--ap-down`, `--ap-cooldown`, `--ap-per-day`, `--ap-no-path-test`, `--ap-quiet FROM-TO`, `--ap-carriers`, `--ap-state`). A tunnel down for N minutes is path-tested over every allowed carrier, moved to the fastest one, verified for 45 s and rolled back on failure; failed carriers go last for 6 h; max 3 carriers per run. History: `peyvand autopilot`.
- `src/alerts.rs`: `--alert-webhook URL`, `--alert-telegram BOT_TOKEN:CHAT_ID` (down / recovered / switched). Alone, they run Autopilot in monitor-only mode.
- `Exits::force`, live-link counting per Exit (`Link::with_guard`), control RPCs `pool.status|drain|undrain|failback`.
- Tests: 17 unit tests, `tests/pool_e2e.sh`, `tests/autopilot_e2e.sh`.

### Notes
- Autopilot needs one `--exit` per carrier (tcp, `udp://`, `ktunnel://`) and an Exit listening on each.
- `sticky` has no client identity at link-dial level yet.
- Quiet hours use `PEYVAND_TZ_OFFSET_MIN` (e.g. 210 for Iran).

## [0.16.0] - One-command setup, clock guard, live dashboard

### Fixed (found in the first real Entry <- Bridge -> Exit test)
- Manager `role: unbound variable` in `apply_role` (line 83); `install.sh` now always installs the latest manager/TUI.
- Clock skew silently killed every Bridge link (`timestamp skew 1093s`): `status`/`doctor` show the skew, `fix-clock` command, automatic `ktime` cron on servers without NTP, clearer error text in the binary.
- Duplicate keys in `ALLOW`/`ALLOW_BRIDGE` (deduplicated on every edit; adding an existing key is refused).
- `Bridge`/`BRIDGE` input accepted (case-insensitive menu choices and modes).
- Garbled `...`/`/1000` characters: the manager is pure ASCII, the TUI falls back to ASCII on non-UTF-8 terminals (`--ascii`).
- TUI sidebar actions now call the manager (Setup Iran/Kharej, Update, Optimize were using an outdated wizard).

### Added
- `install.sh --join CODE` / `--join-bridge CODE`: Exit prints one command; Iran pastes it; keys are pre-exchanged.
- `peyvand-manager push user@ip`: install on Iran over SSH when GitHub is blocked.
- Automatic DIRECT/BRIDGE choice from a path test; multi-Bridge failover codes (menu 8 -> n).
- `peyvand ui` / `peyvand menu` sub-commands.
- TUI keys: space start/stop, R restart, l link, c clock.

### Changed
- Default link pool 8 -> 16 (faster ramp-up; Bridge test started at ~4.7 MB/s), `--pool-max 128`.
- Stronger sysctl tuning profile (32 MB buffers, notsent_lowat, wider port range).

## [0.15.1] — Runtime safety envelope, model accuracy, honest A/B

> Not compiled in the preparation environment (no Rust toolchain). Run `bash scripts/verify_build_and_tests.sh` before tagging.

### Fixed
- **fsync under the runtime lock (`src/kani_nlp.rs`, `src/recovery.rs`):** hourly decay and candidate saves no longer write files inside `gate()` / `record_outcome()`. They serialize to bytes (`PendingWrite`); `AdaptiveRuntime` drops its lock first and writes via `spawn_blocking` (inline outside Tokio). Failures are counted in `peyvand_nlp_persist_failures_total`. Rare operator RPCs (promote/rollback/reset) still write synchronously.
- **Promotion judged on its own training data:** the candidate records its learning stream (`<candidate>.learned.txt`, bounded 4096 lines); `promote-nlp-candidate` refuses with `HoldoutOverlapsTraining` if > 5 % of the holdout overlaps it, and prints the overlap.
- **NaN-unstable sorts (`src/intelligence.rs`):** path ranking and latency percentiles use `total_cmp` with deterministic tie-breaks.

### Model (TinyNetNlp v4.3)
- `dropped/drop/drops` contribute only bigrams, so "speed dropped" is no longer read as MTU.
- Stage-qualified timeout feature (`stage_stream` / `stage_dial` / "mid stream").
- Contrast clauses (`but/however/ولی/اما`): if the clause after the marker contains a fault cue, only that clause is classified; a reassuring tail ("slow but alive") keeps the whole sentence.
- +19 targeted samples (corpus 132; class-interleaved rounds of variable length).

Offline benchmark (Python twin rebuilt from the final `kani_nlp.rs` text, including its corpus; 10 × 300 hostile lines, 20 % junk/normal logs):

| | v0.15.0 | **v0.15.1** |
|---|---|---|
| correct & acting | 85.9 % | **91.9 %** |
| abstained on real symptom | 11.0 % | **6.3 %** |
| wrong action on real symptom | 2.8 % | **1.6 %** |
| action on junk / normal logs | 0.0 % | 0.0 % |
| fresh seeds: correct / wrong | 83.8 / 3.0 % | **89.7 / 2.0 %** |
| never-seen templates: correct / wrong | 73.3 / 0.0 % | **86.4 / 0.0 %** |

These are synthetic logs. Hand-annotated real logs remain the only valid acceptance data.

### Runtime safety envelope (`src/recovery.rs::NlpActionGuard`)
- At most 6 NLP-applied knob changes per rolling minute; one change under evaluation at a time.
- Pre-action baseline (window success ratio, goodput) stored with every change.
- Automatic revert after ≥ 8 events (or 30 s) when success drops ≥ 10 points or goodput ≥ 25 %. Only knobs NLP still owns are restored, so a newer rule-engine decision is never undone. The action kind is then locked for 10 minutes and its learning label is dropped.
- `ReduceChunkSize` steps 14 KiB → 4 KiB → 1200 B instead of jumping straight to survival size.
- One rate-limited (2 lines/s, separate budget) explanation line per change: action, intent, confidence, knob before → after, top evidence words with weights, metrics.
- New metrics, also in `recovery.status`: `peyvand_nlp_reverts_total`, `peyvand_nlp_rate_limited_total`, `peyvand_nlp_persist_failures_total`.

### Tooling
- `tests/stress_harsh.sh`: `REPEATS` (default 3) per profile/step; NLP counters attached to each result.
- `scripts/ab_compare.py` rewritten: medians over repetitions; p95, p99, goodput, NLP actions/reverts; "better/worse" only beyond the run-to-run spread; exit 1 when `active` is worse on `clean`.
- `scripts/make_annotation_set.py`: de-duplicated sampling for hand labelling, plus a template-grouped holdout/dev split in the `promote-nlp-candidate` format.
- Digital twin: seed-derived outage phase and per-period jitter (still deterministic).
- `verify_build_and_tests.sh` and CI run the `v0151_` regression tests; `RUN_AB=1` runs the full A/B.
- Tests that construct `NlpAdvisor` serialize on a shared lock (no environment-variable races).

## [0.15.0] — GitHub-Ready Adaptive Network Intelligence

### Critical Correctness & Security Fixes
- **Locked `Unrelated` class in online learning (`src/kani_nlp.rs`):** `train_online_verified` excludes `NetIntent::Unrelated` from rival-class weight updates so `delta_weights[Unrelated]` and `delta_bias[Unrelated]` remain strictly zero and persisted candidate artifacts always pass loader validation.
- **Zero false positives on bare numbers (`src/kani_nlp.rs`):** `no_known_evidence` requires at least one known network word or atomic `errno` token (`known_words == 0 && !ex.has_atomic`); bare PIDs/ports/hex strings like `"16384"` or `"0x7f3a 0xdeadbeef 12345"` classify safely as `Unrelated` (`KeepNormal`).
- **Rollback preserved across reload (`src/kani_nlp.rs`):** `reload_configured_model` retains both the replaced in-memory model and `.previous.model` on disk so `kani.rollback` remains available after `promote-nlp-candidate` + `kani.reload`.
- **Artifact integrity & durability (`src/kani_nlp.rs`, `src/intelligence.rs`):** `KTMNLP01` v2 adds an 8-byte SHA-256 trailer (backward-compatible with v1 reads), temp-file cleanup on write/rename error, and Unix parent-directory `fsync`.
- **Configured model loading in CLI & RPC (`src/main.rs`, `src/control.rs`):** `diagnose` (single, `--stdin`, `--stdin-combined`) and `kani.diagnose` now honor `PEYVAND_NLP_MODEL_PATH` via `TinyNetNlp::load_configured_or_pretrained()`.

### Adaptive Intelligence & Telemetry Completion
- **Per-path Entry + Bridge intelligence (`src/entry.rs`, `src/bridge.rs`, `src/health.rs`):** Entry `dial_once` records per-exit path IDs and both Entry/Bridge feed scores into `Exits::update_path_intel`. Opt-in `PEYVAND_PATH_INTEL=active` (default `shadow`) applies a bounded ±20% soft tie-breaker on `Closed` circuits with `>=5` observations without bypassing circuit breakers or hysteresis.
- **Windowed goodput & real jitter/UDP loss (`src/recovery.rs`, `src/udp_transport.rs`, `src/stats.rs`):** Replaced single-gap goodput with a 5-second sliding byte-completion window stable under 200–300 concurrent clients; wired `ewma_jitter_ms` into `LinkMetrics.jitter_ms`; published real `UDP_LOSS_PER_MILLE` when UDP sessions are active.
- **Automatic calibration collector (`src/intelligence.rs`, `src/control.rs`):** Added bounded `CalibrationCollector` (30s horizon) and control RPCs `intelligence.paths` and `intelligence.export_calibration`.
- **Unified `src/intelligence.rs` & realistic packet twin:** Removed duplicate legacy primitives, migrated `NetworkIntelligence` to `HardResourceBudget`, added `offered_load_kbps` + bounded `service_credit` to `simulate_packet_twin`, and added `--offered-kbps` / `--compare-capacity-kbps` to `peyvand intelligence-lab`.
- **Built-in `peyvand doctor`:** Local zero-dependency host/clock/ulimit/loopback/artifact readiness check.

### GitHub & Deployment Readiness
- Added `.gitignore`, `.github/workflows/ci.yml`, `.github/workflows/release.yml` (static musl `amd64`/`arm64` + provenance attestation), `.github/ISSUE_TEMPLATE/` (with mandatory key-redaction checkbox), hardened `deploy/systemd/*.service`, `deploy/env/*.env.example`, and `deploy/grafana/peyvand-dashboard.json`.
- Fixed `scripts/ab_compare.py` newline & zero-division handling and added `LABEL_FROM_PROFILE=1` replay labeling in `tests/stress_harsh.sh`.

# Project memory (read this first when continuing work)

Last updated 2026-12-28. Older verification notes below describe their respective versions.

## Mux recovery on 0.60.0-alpha.1 (2026-12-28)

- Size background warm-up from aggregate load on eligible carriers. Keep the 32-carrier limit
  and existing idle targets. Cancelled opens release their slots and closed or replaced resume
  channels let the per-attachment forwarder exit on both ends.
- A timeout probes the oldest unacknowledged hole. SACK evidence still permits up to eight
  repairs per tick. Reattaching to a new carrier still replays the outstanding data.
- The busy monitor wakes the writer for probes. Only carriers with exclusively resumable
  work can fail over after 12 s of silence and two unanswered probes. Plain and mixed
  streams retain the 25 s allowance. Idle timers are unchanged.
- Each adaptive recovery action has its own cooldown. Repeated observations neither
  reapply the previous adjustment nor extend its deadline.
- `tests/autopilot_e2e.sh` validates the Persian outage and recovery webhook titles, including
  the outage duration, against a local receiver.
- The weekly TCP stress run checks exact response bodies. Its `pmtu_retry_4k` profile simulates
  a 1 s stall and smaller writes after an oversized transfer, independently in each direction.
  The proxy must observe a retry. This is a userspace approximation. A real MTU test is still open.
- Use `PROFILES=pmtu_drop_4k` for the older destructive byte-deletion control. Its historical
  results are not comparable with the retry profile. Both keep the 80% threshold.
- To repeat the focused loopback check, build with `cargo build --locked --release` and run
  `PROFILES="clean throttle_256k pmtu_retry_4k" REPEATS=3 bash tests/stress_harsh.sh`.

## What it is
Peyvand Tunnel: a Rust (single `peyvand` binary, edition 2021, toolchain pinned to 1.88.0) censorship-
circumvention tunnel. Entry (Iran) <-> optional Bridge <-> Exit (abroad), Noise_IK, TLS camouflage, mux +
session-resume, adaptive recovery, pool/autopilot, Tunneling Suite (WS/WSS, SSH, Spoof+WG, GRE/FOU wraps,
FRP/Backhaul/Xray managers, Cluster Mesh/LB), Micro-NLP (`harsh_nlp.rs`, shadow by default), backups, Telegram
bot. Web panel and `customers.rs` were removed in 0.22.0 and must stay out.

## Layout
- `src/` 50+ modules (~33k lines). Entry points: `main.rs` (CLI/`Args`), `entry.rs`, `exit.rs`, `bridge.rs`.
  NLP: `kani_nlp.rs` (text/telemetry classifier), `harsh_nlp.rs` (6 regimes, wired in `recovery.rs`,
  RPC in `control.rs`, env `PEYVAND_NLP_MODE=shadow|active|off`).
- `tests/` loopback e2e (`integration`, `eof_e2e`, `pool_e2e`, `autopilot_e2e`, `peyvand_suite_e2e`, `chaos`,
  `netem`, `stress`, `stress_harsh`), `neg_security.rs`, `harsh_proxy.py` (userspace impairment proxy),
  `scripts_selftest.sh` + `tools/mini_socks5.py` (tests the test tooling, no binary needed).
- `scripts/` `server_verify.sh` (everything root-only, one command), `real_path_check.sh` (two real servers),
  `stress_live_300.sh` (loopback-only load generator), `stress_harsh_300_ab.sh` (netns + netem A/B),
  `ab_compare.py`, `check_baseline_regression.py`, `eval_nlp_replay.py`, `peyvand-manager`, `peyvand-tui`.
- `docs/RELEASE_GUIDE.md` is the release procedure. `RELEASE_STATUS.txt` is the honest test status.

## Verified vs not verified (as of this round)
Verified earlier (1 CPU core, Rust 1.75 + older crates): 163 unit + 22 security tests, eof/pool/autopilot/
integration/suite e2e, manager 43/43, CLI smoke, harsh loopback stress (~89% ok over 15,000 requests/mode).
Verified this round (no compiler available): shell/Python syntax, `scripts_selftest.sh` 11/11, raw-socket
spoof primitive, `systemd-analyze verify` on the three units, `real_path_check.sh` against a local SOCKS5.
NOT verified: any Rust change since 0.22.1 (none was made), root-only features on a real host, real Telegram,
real Iran<->abroad path, `chaos.sh`/`netem.sh`/`stress.sh`/`stress_harsh_300_ab.sh` on a real host,
multi-core stress, a real PMTU blackhole (the synthetic `pmtu_drop_4k` profile fails in both modes by design
of the proxy), and any benefit of active NLP over shadow (A/B shows noise-level difference).
=> `sudo bash scripts/server_verify.sh` closes most of this in one run.

## Decisions / conventions
- Never run the load generator against non-loopback targets (guard in `stress_live_300.sh`); real-path tests
  put the origin on the Exit's loopback and reach it through the tunnel.
- Keep NLP in shadow by default; enable active only if `ab_compare.py` gate passes on `clean`.
- Tokens/secrets never on a command line (curl `-K -` config, env, `0600` files).
- `install.sh` must not fetch executable helpers from `main` over a pinned/verified install.
- Every change to Rust needs `cargo test --release --locked` before it ships; scripts need `bash -n`.

## Open items (next round)
1. Run `server_verify.sh` (+ `real_path_check.sh`) and paste results into `RELEASE_STATUS.txt`.
2. Real PMTU blackhole test on a host with a controllable MTU path; decide on a keepalive-size probe fix.
3. NLP: label a real replay dataset (`make_annotation_set.py`) before touching `harsh_nlp.rs` weights.
4. ~~Review `unwrap()` use on network paths~~ DONE in v0.41 (`scripts/audit_hot_paths.py`; every flagged site is guarded, see docs/AUDIT_v0.41_FA.md).
5. Consider a multi-core-aware load generator (the Python origin and generator are the likely bottleneck).

## v0.35.0 Ultra Core pass (2026-12-03)
- Added `baran.rs` (upgraded), `kavir.rs`, `sarab.rs`, `pacer.rs`, `fleet_oracle.rs`; zero new crates.
- Upgraded `fountain.rs`, `sbsx.rs`, `bond.rs`, `porthop.rs`, `evasion.rs`, `cluster_lb.rs`,
  `transport_engine.rs`, `intelligence.rs`, `censor.rs`, `autopilot.rs`, `main.rs` (`fec-bench`),
  `ltm/menu.rs` (v0.35), and `scripts/peyvand-tui` (Tab 7 AUTOPILOT).
- Synced `Cargo.toml` + `Cargo.lock` + `src/lib.rs` to `0.35.0`. Run `cargo test --locked --lib`
  and `cargo test --locked --test neg_security` before tagging `v0.35.0`.

## v0.36.0 Apex Release pass (2026-12-03)
- Added `simorgh.rs` (FlowLifeController, HedgeEngine, TeleportSyncFrame, EntropyBudgetShaper).
- Upgraded `intelligence.rs` (variance-aware discounted bandit, CUSUM `ChangePointDetector`,
  `FlowGuillotineDetector`, `TacticalAdvice::compute_full`, clean `FlightRecorder` formatting).
- Upgraded `autopilot.rs` (`simorgh://`, `hourly_wins` `A|h|c|n`, `plan_shadow_race`,
  `apply_oracle_penalties`), `mux.rs` (`PriorityTxQueue`), `transport_engine.rs`, `censor.rs`,
  `main.rs` (`fec-bench` + `tactical`), `ltm/menu.rs` & `scripts/peyvand-tui` (v0.36.0).
- Synced `Cargo.toml` + `Cargo.lock` + `src/lib.rs` to `0.36.0`. Zero new crates.

## v0.37.0 Omega Wave pass (2026-12-04)
- Merged v5 (`morph.rs`, `sbsx.rs` hysteresis/chaff, `intelligence.rs` persistent bandit + shared-fate + flood guard,
  `autopilot.rs` canary/spares/heals/6h-blocks, `entry.rs`, `control.rs`, `live_ops.rs`, `transport_rank.rs`)
  with v0.36.0 Apex Core, fixing MORPH hot-path allocations (`wrap_in_place`), multi-client `open_wire_with_hint`,
  and flood-guard sudden-censorship flip detection.
- Added `src/radio_wave.rs` (PULSE-FHSS, DSSS-CHIRP, DTN-ARK, BEACON-DNS, WAVE-MESH) and `src/pair_test.rs`
  (2-server paired 15-protocol tester with mutual scoreboard delivery & 1-click Smart Auto-Setup).
- Upgraded `scripts/peyvand-manager` (`conntest`, MORPH/Hot Spare toggles, 117-col dual-panel) and `scripts/peyvand-tui`.
- Synced `Cargo.toml` + `Cargo.lock` + `src/lib.rs` to `0.37.0`. Zero new crates.

## v0.39.0 Sentinel Wave pass (2026-12-06)
- Added `burn_clock.rs`, `thrash_guard.rs`, `brownout.rs`, `entropy_guard.rs` (std + existing hmac/sha2 only).
- `autopilot.rs`: `rank_path_test_learned` (the old path-test ranking ignored all learned state), probe jitter,
  Burn-Clock/Thrash-Guard bookkeeping in `run`, opt-in `voluntary_switch` (brownout `act`, burn-clock `ROTATE=on`).
- `brain.rs`: sections `burn`, `thrash`, `brownout`; `carrier_bonus` includes breaker penalty.
- NOT COMPILED (no toolchain): run `cargo test --locked --lib` first; `scripts/check_logic_ports_v39.py` replays the tests.
- Open: tune thresholds on a real filtered path; wire Entropy-Guard's cover prefix into a carrier (needs both ends).

## v0.41.0 Mirage Wave pass (2026-12-08) -- NOT COMPILED
- SARAB made a real carrier; BADSABA (DNS last resort) added; `replay_guard.rs`; `RttEstimator` wired into shabnam/zalzal/sarab/badsaba.
- Fixed: dup-ACK (shabnam), replay-cache clear(), fixed RTO/4 s death, registry recommending undialable carriers.
- Known unfixed (docs/AUDIT_v0.41_FA.md): shabnam `&ret=` to a foreign socket, write_all stall inside select!, no congestion control, RTP SSRC rotation.
- FIRST TODO next round: `cargo test --locked --lib` and fix whatever the compiler says; then real-path tests for sarab:// and badsaba:// (recursive mode needs NS delegation).

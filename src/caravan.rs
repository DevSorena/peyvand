//! Caravan (کاروان): treat any working international uplink as a shared, scarce resource.
//!
//! When the ordinary international path is gone (total shutdown, or an allowlist that excludes our
//! Exits) the scarce thing is not a protocol but an *uplink*: a satellite terminal, a line that is
//! on the allowlist, a foreign SIM. Today's Entry <-> Bridge <-> Exit layout assumes one
//! Iranian-side server talking to one foreign server. Caravan is the library for the other
//! shape: many clients on the domestic network attach to a few *gateways*, each of which owns some
//! uplink, while the end-to-end Noise session stays between the client and the foreign Exit so a
//! gateway only ever relays ciphertext (the same trust model as the existing Bridge).
//!
//! This module provides the parts that need care and are testable offline:
//!
//!   * `Directory`: gateways with their uplink kind, advertised and *measured* goodput, loss,
//!     load and strikes; `choose` ranks them for a traffic class; failing gateways are banned with
//!     growing backoff; the directory is shared as an Ed25519-signed `kg1` line;
//!   * `FairScheduler`: weighted fair queueing (start-time fair queueing) over (client, class)
//!     flows with Interactive:Normal:Bulk = 8:3:1, so one client flooding bulk traffic cannot starve
//!     another client's chat message on a shared terminal;
//!   * `UplinkGate`: a `brutal::Pacer` plus admission rules (bulk only while the uplink has slack).
//!
//! Operational risk is real and is documented in docs/IDEAS_v0.35_FA.md: possessing satellite
//! equipment is illegal in Iran, a gateway concentrates risk on its operator, and the hop from a
//! client to the gateway is domestic traffic that is observable.

use crate::brutal::Pacer;
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};

pub const MAX_GATEWAYS: usize = 64;
const MAX_QUEUED: usize = 4096;
const BAN_AFTER_STRIKES: u32 = 3;
const BAN_BASE_SECS: u64 = 300;
const BAN_MAX_SECS: u64 = 3600;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Uplink {
    Satellite,
    Allowlisted,
    Cellular,
    Wired,
    Unknown,
}

impl Uplink {
    pub fn as_str(self) -> &'static str {
        match self {
            Uplink::Satellite => "satellite",
            Uplink::Allowlisted => "allowlisted",
            Uplink::Cellular => "cellular",
            Uplink::Wired => "wired",
            Uplink::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Uplink {
        match s.trim().to_ascii_lowercase().as_str() {
            "satellite" | "sat" | "starlink" => Uplink::Satellite,
            "allowlisted" | "allowlist" | "whitelisted" => Uplink::Allowlisted,
            "cellular" | "sim" | "lte" => Uplink::Cellular,
            "wired" | "fixed" => Uplink::Wired,
            _ => Uplink::Unknown,
        }
    }
}

/// Traffic class. Lower number = more urgent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Class {
    Interactive = 0,
    Normal = 1,
    Bulk = 2,
}

impl Class {
    pub fn weight(self) -> f64 {
        match self {
            Class::Interactive => 8.0,
            Class::Normal => 3.0,
            Class::Bulk => 1.0,
        }
    }
}

fn clean(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_whitespace() || matches!(c, '|' | ',' | '~' | ';') {
                '_'
            } else {
                c
            }
        })
        .collect()
}

#[derive(Clone, Debug)]
pub struct Gateway {
    pub id: String,
    pub addr: String,
    pub uplink: Uplink,
    pub advertised_kbps: u32,
    pub capacity_clients: u32,
    measured_kbps: f64,
    loss: f64,
    last_seen: u64,
    strikes: u32,
    banned_until: u64,
    clients: u32,
}

impl Gateway {
    pub fn clients(&self) -> u32 {
        self.clients
    }

    pub fn measured_kbps(&self) -> f64 {
        self.measured_kbps
    }

    pub fn is_banned(&self, now: u64) -> bool {
        now < self.banned_until
    }
}

#[derive(Default, Clone, Debug)]
pub struct Directory {
    gws: HashMap<String, Gateway>,
}

/// Uplink suitability per traffic class (multiplier on the score).
fn class_factor(u: Uplink, c: Class) -> f64 {
    match (u, c) {
        // a satellite hop has high latency: fine for bulk and text, worse for interactive
        (Uplink::Satellite, Class::Interactive) => 0.7,
        (Uplink::Satellite, _) => 1.0,
        (Uplink::Wired, Class::Interactive) => 1.2,
        (Uplink::Allowlisted, Class::Interactive) => 1.1,
        // cellular is usually metered: keep bulk off it unless nothing else exists
        (Uplink::Cellular, Class::Bulk) => 0.5,
        _ => 1.0,
    }
}

impl Directory {
    pub fn new() -> Directory {
        Directory::default()
    }

    pub fn len(&self) -> usize {
        self.gws.len()
    }

    pub fn is_empty(&self) -> bool {
        self.gws.is_empty()
    }

    pub fn get(&self, id: &str) -> Option<&Gateway> {
        self.gws.get(id)
    }

    /// Add or refresh a gateway's advertised data (measurements are kept).
    pub fn upsert(
        &mut self,
        id: &str,
        addr: &str,
        uplink: Uplink,
        advertised_kbps: u32,
        capacity_clients: u32,
        now: u64,
    ) -> bool {
        let id = clean(id);
        let addr = clean(addr);
        if id.is_empty() || addr.is_empty() {
            return false;
        }
        if !self.gws.contains_key(&id) && self.gws.len() >= MAX_GATEWAYS {
            return false;
        }
        let g = self.gws.entry(id.clone()).or_insert_with(|| Gateway {
            id: id.clone(),
            addr: addr.clone(),
            uplink,
            advertised_kbps,
            capacity_clients,
            measured_kbps: 0.0,
            loss: 0.0,
            last_seen: now,
            strikes: 0,
            banned_until: 0,
            clients: 0,
        });
        g.addr = addr;
        g.uplink = uplink;
        g.advertised_kbps = advertised_kbps;
        g.capacity_clients = capacity_clients.max(1);
        g.last_seen = g.last_seen.max(now);
        true
    }

    /// Record the outcome of using a gateway. `kbps` / `loss` are measurements when available.
    pub fn observe(&mut self, id: &str, ok: bool, kbps: Option<u32>, loss: Option<f64>, now: u64) {
        let Some(g) = self.gws.get_mut(id) else {
            return;
        };
        if ok {
            g.strikes = 0;
            g.banned_until = 0;
            g.last_seen = now;
            if let Some(k) = kbps {
                g.measured_kbps = if g.measured_kbps <= 0.0 {
                    k as f64
                } else {
                    g.measured_kbps * 0.7 + k as f64 * 0.3
                };
            }
            if let Some(l) = loss {
                if l.is_finite() {
                    g.loss = g.loss * 0.7 + l.clamp(0.0, 1.0) * 0.3;
                }
            }
        } else {
            g.strikes = g.strikes.saturating_add(1);
            if g.strikes >= BAN_AFTER_STRIKES {
                let shift = (g.strikes - BAN_AFTER_STRIKES).min(6);
                let secs = (BAN_BASE_SECS << shift).min(BAN_MAX_SECS);
                g.banned_until = now + secs;
            }
        }
    }

    /// Reserve a client slot on a gateway; false when it is full, banned or unknown.
    pub fn attach(&mut self, id: &str, now: u64) -> bool {
        match self.gws.get_mut(id) {
            Some(g) if !g.is_banned(now) && g.clients < g.capacity_clients => {
                g.clients += 1;
                true
            }
            _ => false,
        }
    }

    pub fn detach(&mut self, id: &str) {
        if let Some(g) = self.gws.get_mut(id) {
            g.clients = g.clients.saturating_sub(1);
        }
    }

    fn score(g: &Gateway, now: u64, class: Class) -> f64 {
        let kbps = if g.measured_kbps > 0.0 {
            g.measured_kbps
        } else {
            g.advertised_kbps as f64 * 0.5
        };
        let q = (1.0 - g.loss).clamp(0.02, 1.0);
        let load = 1.0 - (g.clients as f64 / g.capacity_clients.max(1) as f64);
        let age = now.saturating_sub(g.last_seen);
        let fresh = if age <= 3600 {
            1.0
        } else if age <= 6 * 3600 {
            0.5
        } else {
            0.2
        };
        kbps * q * q * load.clamp(0.05, 1.0) * fresh * class_factor(g.uplink, class)
    }

    /// Ranked gateway ids for a class: best first; banned and full gateways are left out.
    pub fn ranked(&self, now: u64, class: Class) -> Vec<String> {
        let mut v: Vec<(f64, &Gateway)> = self
            .gws
            .values()
            .filter(|g| !g.is_banned(now) && g.clients < g.capacity_clients)
            .map(|g| (Self::score(g, now, class), g))
            .collect();
        v.sort_by(|a, b| {
            b.0.partial_cmp(&a.0)
                .unwrap_or(Ordering::Equal)
                .then_with(|| a.1.id.cmp(&b.1.id))
        });
        v.into_iter().map(|(_, g)| g.id.clone()).collect()
    }

    pub fn choose(&self, now: u64, class: Class) -> Option<String> {
        self.ranked(now, class).into_iter().next()
    }

    pub fn status(&self, now: u64) -> String {
        let mut ids: Vec<&String> = self.gws.keys().collect();
        ids.sort();
        let mut o = format!("caravan: {} gateway(s)\n", self.gws.len());
        for id in ids {
            let g = &self.gws[id];
            let state = if g.is_banned(now) { "banned" } else { "ok" };
            o.push_str(&format!(
                "  {:<12} {:<11} {:>6.0} kbps  loss {:>3.0}%  clients {}/{}  {}\n",
                g.id,
                g.uplink.as_str(),
                if g.measured_kbps > 0.0 {
                    g.measured_kbps
                } else {
                    g.advertised_kbps as f64
                },
                g.loss * 100.0,
                g.clients,
                g.capacity_clients,
                state
            ));
        }
        o
    }

    // -----------------------------------------------------------------------------------------
    // persistence + signed sharing (`kg1`, kept apart from the `kb2` exit bundle)
    // -----------------------------------------------------------------------------------------

    pub fn to_text(&self) -> String {
        let mut ids: Vec<&String> = self.gws.keys().collect();
        ids.sort();
        let mut o = String::from("caravan|v1\n");
        for id in ids {
            let g = &self.gws[id];
            o.push_str(&format!(
                "gw|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
                g.id,
                g.addr,
                g.uplink.as_str(),
                g.advertised_kbps,
                g.capacity_clients,
                g.measured_kbps.round() as u64,
                (g.loss * 1000.0).round() as u32,
                g.last_seen,
                g.strikes,
                g.banned_until
            ));
        }
        o
    }

    pub fn from_text(s: &str) -> Directory {
        let mut d = Directory::new();
        for line in s.lines() {
            let p: Vec<&str> = line.trim().split('|').collect();
            if p.len() != 11 || p[0] != "gw" || d.gws.len() >= MAX_GATEWAYS {
                continue;
            }
            let (Ok(adv), Ok(cap), Ok(meas), Ok(lossm), Ok(seen), Ok(strikes), Ok(banned)) = (
                p[4].parse::<u32>(),
                p[5].parse::<u32>(),
                p[6].parse::<u64>(),
                p[7].parse::<u32>(),
                p[8].parse::<u64>(),
                p[9].parse::<u32>(),
                p[10].parse::<u64>(),
            ) else {
                continue;
            };
            if p[1].is_empty() || p[2].is_empty() || lossm > 1000 {
                continue;
            }
            d.gws.insert(
                p[1].to_string(),
                Gateway {
                    id: p[1].to_string(),
                    addr: p[2].to_string(),
                    uplink: Uplink::parse(p[3]),
                    advertised_kbps: adv,
                    capacity_clients: cap.max(1),
                    measured_kbps: meas as f64,
                    loss: lossm as f64 / 1000.0,
                    last_seen: seen,
                    strikes,
                    banned_until: banned,
                    clients: 0,
                },
            );
        }
        d
    }

    /// `kg1|ts|gw~id~addr~uplink~kbps~cap,..|sig`: only advertised data is shared, never
    /// measurements (those are local evidence) or client counts.
    pub fn sign_line(&self, seed: &[u8; 32], now: u64) -> Option<String> {
        if self.gws.is_empty() {
            return None;
        }
        let mut ids: Vec<&String> = self.gws.keys().collect();
        ids.sort();
        let entries: Vec<String> = ids
            .into_iter()
            .map(|id| {
                let g = &self.gws[id];
                format!(
                    "gw~{}~{}~{}~{}~{}",
                    g.id,
                    g.addr,
                    g.uplink.as_str(),
                    g.advertised_kbps,
                    g.capacity_clients
                )
            })
            .collect();
        let body = format!("kg1|{}|{}", now, entries.join(","));
        let sig = crate::ed25519::sign(seed, body.as_bytes());
        Some(format!("{}|{}", body, crate::util::hex(&sig)))
    }

    /// Verify a `kg1` line and merge its gateways. Returns how many were added or refreshed.
    pub fn merge_line(
        &mut self,
        pubkey: &[u8; 32],
        line: &str,
        now: u64,
        min_ts: u64,
    ) -> Result<usize, String> {
        let parts: Vec<&str> = line.trim().split('|').collect();
        if parts.len() != 4 || parts[0] != "kg1" {
            return Err("not a kg1 line".to_string());
        }
        let ts: u64 = parts[1].parse().map_err(|_| "bad timestamp".to_string())?;
        if now.abs_diff(ts) > 7 * 24 * 3600 {
            return Err("kg1 line too old or from the future".to_string());
        }
        if ts < min_ts {
            return Err("kg1 line older than one already accepted".to_string());
        }
        let sig_vec = crate::util::unhex(parts[3]).map_err(|_| "bad signature hex".to_string())?;
        let sig: [u8; 64] = sig_vec
            .try_into()
            .map_err(|_| "signature must be 64 bytes".to_string())?;
        let body = format!("{}|{}|{}", parts[0], parts[1], parts[2]);
        if !crate::ed25519::verify(pubkey, body.as_bytes(), &sig) {
            return Err("bad signature".to_string());
        }
        let mut n = 0usize;
        for e in parts[2].split(',') {
            let f: Vec<&str> = e.split('~').collect();
            if f.len() != 6 || f[0] != "gw" {
                continue;
            }
            let (Ok(kbps), Ok(cap)) = (f[4].parse::<u32>(), f[5].parse::<u32>()) else {
                continue;
            };
            if self.upsert(f[1], f[2], Uplink::parse(f[3]), kbps, cap, now) {
                n += 1;
            }
        }
        Ok(n)
    }
}

// ---------------------------------------------------------------------------------------------
// Fair-share scheduling
// ---------------------------------------------------------------------------------------------

struct Entry<T> {
    finish: f64,
    start: f64,
    seq: u64,
    item: T,
}

impl<T> PartialEq for Entry<T> {
    fn eq(&self, o: &Self) -> bool {
        self.seq == o.seq
    }
}
impl<T> Eq for Entry<T> {}
impl<T> PartialOrd for Entry<T> {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}
impl<T> Ord for Entry<T> {
    // BinaryHeap is a max-heap; reverse so the smallest finish tag (then the oldest) pops first
    fn cmp(&self, o: &Self) -> Ordering {
        o.finish
            .total_cmp(&self.finish)
            .then_with(|| o.seq.cmp(&self.seq))
    }
}

/// Start-time fair queueing over `(client, class)` flows. Every flow's share is proportional to
/// its class weight, so equal clients in a class split it evenly and classes split 8:3:1 while
/// backlogged. An idle flow gets no stored credit: its next item starts at the current virtual
/// time.
pub struct FairScheduler<T> {
    heap: BinaryHeap<Entry<T>>,
    last_finish: HashMap<(u64, Class), f64>,
    vtime: f64,
    seq: u64,
}

impl<T> Default for FairScheduler<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> FairScheduler<T> {
    pub fn new() -> FairScheduler<T> {
        FairScheduler {
            heap: BinaryHeap::new(),
            last_finish: HashMap::new(),
            vtime: 0.0,
            seq: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.heap.len()
    }

    pub fn is_empty(&self) -> bool {
        self.heap.is_empty()
    }

    /// Queue `item` of `cost` bytes. Returns the item back when the queue is full.
    pub fn enqueue(&mut self, client: u64, class: Class, cost: usize, item: T) -> Result<(), T> {
        if self.heap.len() >= MAX_QUEUED {
            return Err(item);
        }
        let key = (client, class);
        let prev = self.last_finish.get(&key).copied().unwrap_or(0.0);
        let start = self.vtime.max(prev);
        let finish = start + (cost.max(1) as f64) / class.weight();
        self.last_finish.insert(key, finish);
        self.seq = self.seq.wrapping_add(1);
        self.heap.push(Entry {
            finish,
            start,
            seq: self.seq,
            item,
        });
        Ok(())
    }

    pub fn dequeue(&mut self) -> Option<T> {
        let e = self.heap.pop()?;
        self.vtime = self.vtime.max(e.start);
        if self.heap.is_empty() {
            // nothing queued: all flows are idle, so their tags no longer matter
            self.last_finish.clear();
        } else if self.last_finish.len() > 1024 {
            let v = self.vtime;
            self.last_finish.retain(|_, f| *f > v);
        }
        Some(e.item)
    }
}

// ---------------------------------------------------------------------------------------------
// Uplink admission
// ---------------------------------------------------------------------------------------------

/// Rate cap for one gateway uplink with class-aware admission: bulk is let through only while the
/// bucket is at least 40 % full, normal while 10 % full, interactive whenever tokens exist.
pub struct UplinkGate {
    pacer: Pacer,
}

impl UplinkGate {
    pub fn new(rate_bytes_per_s: f64, burst_bytes: f64, now_ms: u64) -> UplinkGate {
        UplinkGate {
            pacer: Pacer::new(rate_bytes_per_s, burst_bytes, now_ms),
        }
    }

    /// Follow a measured loss rate so the *goodput* target survives it (see `brutal`).
    pub fn follow_loss(&mut self, target_bytes_per_s: f64, loss: f64) {
        self.pacer.follow_loss(target_bytes_per_s, loss);
    }

    pub fn try_send(&mut self, class: Class, bytes: usize, now_ms: u64) -> bool {
        let need = match class {
            Class::Interactive => 0.0,
            Class::Normal => 0.10,
            Class::Bulk => 0.40,
        };
        if self.pacer.fullness_at(now_ms) < need {
            return false;
        }
        self.pacer.allow(bytes, now_ms)
    }
}

/// Blinded Domestic Rendezvous entry (v0.36): allows Caravan relays to discover each other
/// inside an isolated domestic network via HMAC-blinded hourly slots and Ed25519 `kr1` records.
pub const KR1_MAGIC: &str = "kr1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlindedRendezvous {
    pub id: String,
    pub domestic_url: String,
    pub slot_tag: String,
    pub ts: u64,
}

pub fn derive_rendezvous_slot(network_secret: &[u8], epoch_hour: u64) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(network_secret).expect("HMAC key");
    mac.update(b"peyvand-caravan-rendezvous-v1");
    mac.update(&epoch_hour.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    crate::util::hex(&digest[..8])
}

pub fn sign_rendezvous_kr1(
    seed: &[u8; 32],
    ts: u64,
    entries: &[BlindedRendezvous],
) -> Result<String, String> {
    if entries.is_empty() || entries.len() > 16 {
        return Err("kr1 requires 1..=16 entries".into());
    }
    let payload = entries
        .iter()
        .map(|e| format!("{}~{}~{}", e.id, e.domestic_url, e.slot_tag))
        .collect::<Vec<_>>()
        .join(",");
    let body = format!("{KR1_MAGIC}|{ts}|{payload}");
    let sig = crate::ed25519::sign(seed, body.as_bytes());
    Ok(format!("{}|{}", body, crate::util::hex(&sig)))
}

pub fn verify_rendezvous_kr1(
    pubkey: &[u8; 32],
    line: &str,
    now: u64,
) -> Result<Vec<BlindedRendezvous>, String> {
    let p: Vec<&str> = line.trim().split('|').collect();
    if p.len() != 4 || p[0] != KR1_MAGIC {
        return Err("not a kr1 line".into());
    }
    let ts: u64 = p[1].parse().map_err(|_| "bad kr1 ts".to_string())?;
    if now.abs_diff(ts) > 86_400 * 7 {
        return Err("kr1 expired".into());
    }
    let sig_raw = crate::util::unhex(p[3]).map_err(|_| "bad kr1 sig".to_string())?;
    if sig_raw.len() != 64 {
        return Err("bad kr1 sig len".into());
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&sig_raw);
    let body = format!("{}|{}|{}", p[0], p[1], p[2]);
    if !crate::ed25519::verify(pubkey, body.as_bytes(), &sig) {
        return Err("invalid kr1 signature".into());
    }
    let mut out = Vec::new();
    for item in p[2].split(',').filter(|s| !s.is_empty()) {
        let parts: Vec<&str> = item.split('~').collect();
        if parts.len() == 3 {
            out.push(BlindedRendezvous {
                id: parts[0].to_string(),
                domestic_url: parts[1].to_string(),
                slot_tag: parts[2].to_string(),
                ts,
            });
        }
    }
    if out.is_empty() {
        return Err("empty kr1".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> Directory {
        let mut d = Directory::new();
        d.upsert("sat1", "10.0.0.1:443", Uplink::Satellite, 2000, 10, 100);
        d.upsert("wired1", "10.0.0.2:443", Uplink::Wired, 8000, 10, 100);
        d.upsert("sim1", "10.0.0.3:443", Uplink::Cellular, 4000, 10, 100);
        d
    }

    #[test]
    fn choose_prefers_the_fastest_suitable_uplink() {
        let d = dir();
        assert_eq!(d.choose(100, Class::Interactive).as_deref(), Some("wired1"));
        assert_eq!(d.ranked(100, Class::Bulk).len(), 3);
    }

    #[test]
    fn measurements_override_advertising_and_loss_hurts() {
        let mut d = dir();
        // the "fast" wired gateway turns out to be slow and lossy
        for _ in 0..8 {
            d.observe("wired1", true, Some(100), Some(0.6), 200);
            d.observe("sat1", true, Some(1500), Some(0.02), 200);
        }
        assert_eq!(d.choose(200, Class::Bulk).as_deref(), Some("sat1"));
    }

    #[test]
    fn failing_gateways_are_banned_with_growing_backoff() {
        let mut d = dir();
        for _ in 0..3 {
            d.observe("wired1", false, None, None, 1000);
        }
        assert!(d.get("wired1").unwrap().is_banned(1100));
        assert!(!d
            .ranked(1100, Class::Normal)
            .contains(&"wired1".to_string()));
        let first = d.get("wired1").unwrap().banned_until;
        d.observe("wired1", false, None, None, 1000);
        let second = d.get("wired1").unwrap().banned_until;
        assert!(second > first);
        // a success clears it
        d.observe("wired1", true, Some(5000), Some(0.0), 5000);
        assert!(!d.get("wired1").unwrap().is_banned(5001));
    }

    #[test]
    fn capacity_is_enforced_on_attach() {
        let mut d = Directory::new();
        d.upsert("g", "a:1", Uplink::Wired, 1000, 2, 0);
        assert!(d.attach("g", 0));
        assert!(d.attach("g", 0));
        assert!(!d.attach("g", 0));
        assert!(d.ranked(0, Class::Normal).is_empty());
        d.detach("g");
        assert!(d.attach("g", 0));
        assert!(!d.attach("nope", 0));
    }

    #[test]
    fn stale_gateways_lose_to_fresh_ones() {
        let mut d = Directory::new();
        d.upsert("old", "a:1", Uplink::Wired, 4000, 10, 0);
        d.upsert("new", "b:1", Uplink::Wired, 3000, 10, 0);
        d.observe("new", true, None, None, 50_000);
        assert_eq!(d.choose(50_000, Class::Normal).as_deref(), Some("new"));
    }

    #[test]
    fn text_roundtrip_and_garbage() {
        let mut d = dir();
        d.observe("sat1", true, Some(900), Some(0.1), 150);
        let back = Directory::from_text(&d.to_text());
        assert_eq!(back.len(), 3);
        assert_eq!(back.get("sat1").unwrap().uplink, Uplink::Satellite);
        assert!(back.get("sat1").unwrap().measured_kbps() > 800.0);
        assert!(Directory::from_text("gw|x\nhello\ngw||a|wired|1|1|1|1|1|1|1").is_empty());
    }

    #[test]
    fn signed_directory_roundtrip_and_rejections() {
        let (seed, pubkey) = crate::ed25519::keygen();
        let d = dir();
        assert!(Directory::new().sign_line(&seed, 1000).is_none());
        let line = d.sign_line(&seed, 1000).expect("non-empty");
        let mut other = Directory::new();
        assert_eq!(other.merge_line(&pubkey, &line, 1000, 0), Ok(3));
        assert_eq!(other.len(), 3);
        let (_, wrong) = crate::ed25519::keygen();
        assert!(other.merge_line(&wrong, &line, 1000, 0).is_err());
        let tampered = line.replacen("sat1", "evil", 1);
        assert!(other.merge_line(&pubkey, &tampered, 1000, 0).is_err());
        assert!(other.merge_line(&pubkey, &line, 1000, 5000).is_err());
        assert!(other.merge_line(&pubkey, "kb2|1|2|3", 1000, 0).is_err());
    }

    #[test]
    fn classes_share_eight_three_one_while_backlogged() {
        let mut s: FairScheduler<Class> = FairScheduler::new();
        for _ in 0..300 {
            s.enqueue(1, Class::Bulk, 1, Class::Bulk).unwrap();
            s.enqueue(1, Class::Normal, 1, Class::Normal).unwrap();
            s.enqueue(1, Class::Interactive, 1, Class::Interactive)
                .unwrap();
        }
        let mut c = [0usize; 3];
        for _ in 0..120 {
            let x = s.dequeue().unwrap();
            c[x as usize] += 1;
        }
        assert!((78..=82).contains(&c[0]), "{:?}", c);
        assert!((28..=32).contains(&c[1]), "{:?}", c);
        assert!((8..=12).contains(&c[2]), "{:?}", c);
    }

    #[test]
    fn a_flooding_client_cannot_starve_a_small_one() {
        let mut s: FairScheduler<u64> = FairScheduler::new();
        for _ in 0..100 {
            s.enqueue(1, Class::Normal, 1, 1).unwrap();
        }
        for _ in 0..10 {
            s.enqueue(2, Class::Normal, 1, 2).unwrap();
        }
        let mut b = 0;
        for _ in 0..20 {
            if s.dequeue().unwrap() == 2 {
                b += 1;
            }
        }
        assert_eq!(b, 10);
    }

    #[test]
    fn idle_flows_do_not_bank_credit() {
        let mut s: FairScheduler<u64> = FairScheduler::new();
        for _ in 0..50 {
            s.enqueue(1, Class::Normal, 1, 1).unwrap();
        }
        for _ in 0..20 {
            s.dequeue().unwrap();
        }
        for _ in 0..50 {
            s.enqueue(2, Class::Normal, 1, 2).unwrap();
        }
        let (mut a, mut b) = (0, 0);
        for _ in 0..20 {
            match s.dequeue().unwrap() {
                1 => a += 1,
                _ => b += 1,
            }
        }
        assert!(a >= 8 && b >= 8, "a={a} b={b}");
    }

    #[test]
    fn queue_is_bounded_and_returns_the_item() {
        let mut s: FairScheduler<u32> = FairScheduler::new();
        for i in 0..MAX_QUEUED {
            assert!(s.enqueue(1, Class::Bulk, 1, i as u32).is_ok());
        }
        assert_eq!(s.enqueue(1, Class::Bulk, 1, 9999), Err(9999));
        assert_eq!(s.len(), MAX_QUEUED);
        while s.dequeue().is_some() {}
        assert!(s.is_empty());
    }

    #[test]
    fn gate_keeps_bulk_off_a_saturated_uplink() {
        let mut g = UplinkGate::new(1000.0, 1000.0, 0);
        // drain most of the bucket with interactive traffic
        assert!(g.try_send(Class::Interactive, 800, 0));
        // 20 % full: bulk (needs 40 %) is refused, normal (needs 10 %) fits, interactive too
        assert!(!g.try_send(Class::Bulk, 50, 0));
        assert!(g.try_send(Class::Normal, 50, 0));
        assert!(g.try_send(Class::Interactive, 50, 0));
        // an idle second later bulk passes
        assert!(g.try_send(Class::Bulk, 100, 1500));
    }
}

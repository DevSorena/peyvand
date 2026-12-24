//! Cross-burst shard interleaving (std only).
//!
//! SBS-X protects a burst of `K` data shards with `M` parity shards, which survives any `M` lost
//! shards of that burst. Radio fades and DPI "drop for 300 ms" windows do not lose random shards:
//! they lose a CONTIGUOUS run of packets, which wipes out whole bursts however large `M` is.
//!
//! Interleaving fixes that without more parity: `D` consecutive bursts are transmitted shard-major
//! (shard 0 of every burst, then shard 1 of every burst, ...). A run of `L` lost packets then costs
//! each burst at most `ceil(L / D)` shards, so the burst survives when `ceil(L / D) <= M`, i.e.
//! `D >= ceil(L / M)`. Price: `D` bursts of added latency, so `D` is chosen as small as the
//! observed fade length allows (`depth_for_fade`).

/// Transmission order `(burst, shard)` for `bursts` bursts of `n` shards each, shard-major.
pub fn interleave_order(bursts: usize, n: usize) -> Vec<(usize, usize)> {
    let mut v = Vec::with_capacity(bursts * n);
    for s in 0..n {
        for b in 0..bursts {
            v.push((b, s));
        }
    }
    v
}

/// Most shards any single burst loses when `run` consecutive packets of the interleaved schedule
/// are lost (worst case over all start positions).
pub fn worst_case_loss_per_burst(bursts: usize, n: usize, run: usize) -> usize {
    let order = interleave_order(bursts, n);
    if order.is_empty() {
        return 0;
    }
    let run = run.min(order.len());
    let mut worst = 0usize;
    for start in 0..=(order.len() - run) {
        let mut per = vec![0usize; bursts];
        for &(b, _) in &order[start..start + run] {
            per[b] += 1;
        }
        worst = worst.max(per.into_iter().max().unwrap_or(0));
    }
    worst
}

/// Smallest depth `D` (<= `max_depth`) such that a fade of `fade_pkts` consecutive packets costs no
/// burst more than `parity_m` shards. Returns `max_depth` when even that is not enough.
pub fn depth_for_fade(fade_pkts: usize, parity_m: usize, max_depth: usize) -> usize {
    let max_depth = max_depth.max(1);
    if fade_pkts == 0 {
        return 1;
    }
    if parity_m == 0 {
        return max_depth;
    }
    fade_pkts.div_ceil(parity_m).clamp(1, max_depth)
}

/// Collects complete bursts and releases them `depth` at a time in interleaved order.
pub struct Interleaver<T: Clone> {
    depth: usize,
    held: Vec<Vec<T>>,
}

impl<T: Clone> Interleaver<T> {
    pub fn new(depth: usize) -> Self {
        Self {
            depth: depth.max(1),
            held: Vec::new(),
        }
    }

    pub fn set_depth(&mut self, depth: usize) {
        self.depth = depth.max(1);
    }

    pub fn pending_bursts(&self) -> usize {
        self.held.len()
    }

    /// Adds one burst (all its `n` shards). Returns the interleaved packets as
    /// `(burst_index_in_group, shard_index, item)` once `depth` bursts are held.
    pub fn push_burst(&mut self, shards: Vec<T>) -> Option<Vec<(usize, usize, T)>> {
        if shards.is_empty() {
            return None;
        }
        self.held.push(shards);
        if self.held.len() >= self.depth {
            Some(self.flush())
        } else {
            None
        }
    }

    /// Releases whatever is held (call on a latency deadline so a trickle is not delayed forever).
    pub fn flush(&mut self) -> Vec<(usize, usize, T)> {
        let bursts = std::mem::take(&mut self.held);
        let max_n = bursts.iter().map(|b| b.len()).max().unwrap_or(0);
        let mut out = Vec::new();
        for s in 0..max_n {
            for (bi, b) in bursts.iter().enumerate() {
                if let Some(item) = b.get(s) {
                    out.push((bi, s, item.clone()));
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_is_shard_major() {
        let o = interleave_order(3, 2);
        assert_eq!(o, vec![(0, 0), (1, 0), (2, 0), (0, 1), (1, 1), (2, 1)]);
    }

    #[test]
    fn depth_one_is_the_old_behaviour_and_loses_whole_bursts() {
        // K=6 M=2 -> n=8: a run of 8 kills a burst completely without interleaving
        assert_eq!(worst_case_loss_per_burst(1, 8, 8), 8);
    }

    #[test]
    fn interleaving_bounds_every_burst_loss_by_ceil_run_over_depth() {
        for depth in 1..=8usize {
            for run in 0..=30usize {
                let worst = worst_case_loss_per_burst(depth, 8, run);
                assert!(
                    worst <= run.div_ceil(depth),
                    "depth {depth} run {run}: {worst}"
                );
            }
        }
    }

    #[test]
    fn depth_for_fade_makes_all_bursts_recoverable() {
        let (k, m) = (6usize, 2usize);
        for fade in 1..=24usize {
            let d = depth_for_fade(fade, m, 16);
            let worst = worst_case_loss_per_burst(d, k + m, fade);
            assert!(worst <= m, "fade {fade} depth {d} worst {worst}");
            // and it is minimal: one less would break (unless already 1)
            if d > 1 {
                assert!(
                    worst_case_loss_per_burst(d - 1, k + m, fade) > m,
                    "fade {fade} depth {d} not minimal"
                );
            }
        }
        assert_eq!(depth_for_fade(0, 2, 8), 1);
        assert_eq!(depth_for_fade(40, 2, 8), 8); // capped
        assert_eq!(depth_for_fade(5, 0, 8), 8); // no parity: interleaving cannot help, report max
    }

    #[test]
    fn interleaver_groups_and_flushes() {
        let mut il = Interleaver::new(3);
        assert!(il.push_burst(vec!['a', 'b']).is_none());
        assert!(il.push_burst(vec!['c', 'd']).is_none());
        let out = il.push_burst(vec!['e', 'f']).unwrap();
        let items: Vec<char> = out.iter().map(|x| x.2).collect();
        assert_eq!(items, vec!['a', 'c', 'e', 'b', 'd', 'f']);
        assert_eq!(il.pending_bursts(), 0);
        il.push_burst(vec!['x', 'y', 'z']);
        let out = il.flush();
        assert_eq!(out.len(), 3);
        assert!(il.flush().is_empty());
        assert!(il.push_burst(vec![]).is_none());
    }

    #[test]
    fn uneven_bursts_do_not_lose_shards() {
        let mut il = Interleaver::new(2);
        il.push_burst(vec![1, 2, 3, 4]);
        let out = il.push_burst(vec![5, 6]).unwrap();
        assert_eq!(out.len(), 6);
        let mut got: Vec<i32> = out.iter().map(|x| x.2).collect();
        got.sort();
        assert_eq!(got, vec![1, 2, 3, 4, 5, 6]);
    }
}

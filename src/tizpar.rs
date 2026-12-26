//! TIZPAR schedules only frames that are already waiting. One FIFO per stream,
//! two round-robin rings of *heads*. A FIN, small write or ACK cannot jump
//! ahead of earlier data in the same stream. The writer owns all state.

use std::collections::{HashMap, VecDeque};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TunnelMethod {
    #[default]
    Classic,
    Tizpar,
    Yooz,
}

impl TunnelMethod {
    pub fn parse(name: &str) -> Result<Self, &'static str> {
        match name.trim().to_ascii_lowercase().as_str() {
            "classic" => Ok(Self::Classic),
            "tizpar" => Ok(Self::Tizpar),
            "yooz" => Ok(Self::Yooz),
            _ => Err("--method must be classic, tizpar or yooz"),
        }
    }

    /// The optional hint is inside the existing authenticated mux open.
    /// Older Exits dispatch on byte 0 and still return the same [0] ACK.
    pub(crate) fn request(self) -> &'static [u8] {
        match self {
            Self::Classic => &[3],
            Self::Tizpar | Self::Yooz => b"\x03TZ\x01",
        }
    }

    pub(crate) fn from_request(req: &[u8]) -> Self {
        if req == Self::Tizpar.request() {
            Self::Tizpar
        } else {
            Self::Classic
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum Flow {
    Stream(u32),
    Resume([u8; 16]),
}

// Size includes the mux and (where present) resume header. No payload inspection.
const SHORT: usize = 1024;
const MAX_SHORT_RUN: u8 = 4;
pub(crate) const MAX_BATCH: usize = 8;

#[derive(Default)]
pub(crate) struct Scheduler {
    queues: HashMap<Flow, VecDeque<Vec<u8>>>,
    short: VecDeque<Flow>,
    bulk: VecDeque<Flow>,
    short_run: u8,
    len: usize,
}

impl Scheduler {
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    fn activate(&mut self, key: Flow, bytes: usize) {
        if bytes <= SHORT {
            self.short.push_back(key);
        } else {
            self.bulk.push_back(key);
        }
    }

    // Only the writer admits frames, up to its fixed look-ahead limit.
    pub(crate) fn push(&mut self, key: Flow, frame: Vec<u8>) {
        let n = frame.len();
        let q = self.queues.entry(key).or_default();
        q.push_back(frame);
        self.len += 1;
        if q.len() == 1 {
            self.activate(key, n);
        }
    }

    /// Leave the next frame and the fairness budget intact if the batch is full.
    /// Never pick a smaller frame just to fill a gap ahead of a due bulk frame.
    pub(crate) fn pop_fitting(&mut self, room: usize) -> Option<Vec<u8>> {
        let fast =
            !self.short.is_empty() && (self.bulk.is_empty() || self.short_run < MAX_SHORT_RUN);
        let ring = if fast {
            &mut self.short
        } else {
            &mut self.bulk
        };
        let key = *ring.front()?;
        let q = self.queues.get_mut(&key)?;
        if q.front()?.len() > room {
            return None;
        }
        let frame = q.pop_front()?;
        ring.pop_front();
        self.len -= 1;
        self.short_run = if fast && !self.bulk.is_empty() {
            self.short_run + 1
        } else {
            0
        };
        if let Some(size) = q.front().map(Vec::len) {
            self.activate(key, size);
        } else {
            self.queues.remove(&key);
        }
        Some(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Flow::{Resume, Stream};

    #[test]
    fn exact_opt_in_only() {
        for method in [TunnelMethod::Classic, TunnelMethod::Tizpar] {
            assert_eq!(TunnelMethod::from_request(method.request()), method);
        }
        for r in [&[3][..], b"\x03TZ", b"\x03TZ\x02", b"\x03TZ\x01x"] {
            assert_eq!(TunnelMethod::from_request(r), TunnelMethod::Classic);
        }
        assert_eq!(TunnelMethod::parse("TIZPAR"), Ok(TunnelMethod::Tizpar));
        assert_eq!(TunnelMethod::Yooz.request(), TunnelMethod::Tizpar.request());
        assert!(TunnelMethod::parse("turbo").is_err());
    }

    #[test]
    fn stream_and_session_fifos_do_not_alias() {
        let mut s = Scheduler::default();
        let mut b = [0; 16];
        b[15] = 1;
        for (flow, value, len) in [
            (Resume([0; 16]), 1, 2000),
            (Resume([0; 16]), 2, 5),
            (Resume(b), 3, 70),
            (Stream(0), 4, 90),
            (Stream(1), 5, 6000),
            (Stream(1), 6, 5),
        ] {
            s.push(flow, vec![value; len]);
        }
        let got: Vec<_> = std::iter::from_fn(|| s.pop_fitting(usize::MAX))
            .map(|f| f[0])
            .collect();
        assert_eq!(got, [3, 4, 1, 2, 5, 6]);
        assert_eq!(s.len(), 0);
        assert!(s.queues.is_empty());
    }

    #[test]
    fn short_flood_cannot_starve_bulk_or_bypass_a_due_frame() {
        let mut s = Scheduler::default();
        for _ in 0..5 {
            s.push(Stream(1), vec![1; 1500]);
            s.push(Stream(2), vec![2; 2200]);
        }
        for i in 0..10 {
            for _ in 0..4 {
                s.push(Stream(3), vec![3; 10]);
                assert_eq!(s.pop_fitting(10).unwrap()[0], 3);
            }
            s.push(Stream(3), vec![3; 10]);
            assert!(s.pop_fitting(1400).is_none());
            assert_eq!(s.pop_fitting(2200).unwrap()[0], 1 + i % 2);
        }
    }

    #[test]
    fn mixed_sizes_preserve_every_byte_across_refills() {
        let mut s = Scheduler::default();
        let mut want = vec![VecDeque::new(); 37];
        let mut seed = 41u32;
        for i in 0..10000u32 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            let id = (seed % 37) as usize;
            let mut data = vec![id as u8; (seed % 3000) as usize + 5];
            data[1..5].copy_from_slice(&i.to_be_bytes());
            want[id].push_back(data.clone());
            s.push(Stream(id as u32), data);
            while s.len() > (seed % 128) as usize {
                let frame = s.pop_fitting(usize::MAX).unwrap();
                assert_eq!(want[frame[0] as usize].pop_front(), Some(frame));
            }
        }
        while let Some(frame) = s.pop_fitting(usize::MAX) {
            assert_eq!(want[frame[0] as usize].pop_front(), Some(frame));
        }
        assert!(want.iter().all(VecDeque::is_empty));
        assert_eq!(s.len(), 0);
    }
}

//! Spectral-Shape (v0.38): Anti-ML Flow Distribution & Budgeted Chaff Traffic Shaper.
//!
//! Deep-learning flow classifiers (GNN/CNN/XGBoost) rely on packet-size histograms and
//! inter-arrival time (IAT) distributions. Spectral-Shape maps outgoing tunnel chunks onto
//! realistic benign profiles (`WebH2`, `HlsVideo`, `WebRtcVoice`, `ApiTelemetry`) while
//! strictly enforcing a configurable chaff overhead cap.

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TrafficMimicProfile {
    WebH2,
    HlsVideo,
    WebRtcVoice,
    ApiTelemetry,
}

impl TrafficMimicProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WebH2 => "web_h2",
            Self::HlsVideo => "hls_video",
            Self::WebRtcVoice => "webrtc_voice",
            Self::ApiTelemetry => "api_telemetry",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "hls" | "hlsvideo" | "hls_video" | "video" => Self::HlsVideo,
            "webrtc" | "voice" | "webrtc_voice" | "media" => Self::WebRtcVoice,
            "telemetry" | "api" | "api_telemetry" => Self::ApiTelemetry,
            _ => Self::WebH2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShapeDecision {
    pub target_frame_bytes: usize,
    pub pad_bytes: usize,
    pub delay_ms: u32,
    pub chaff_bytes: usize,
}

#[derive(Clone, Debug)]
pub struct SpectralShaper {
    pub enabled: bool,
    pub profile: TrafficMimicProfile,
    pub max_chaff_pct: u8,
    pub real_bytes: u64,
    pub chaff_bytes: u64,
    pub frames_shaped: u64,
}

impl Default for SpectralShaper {
    fn default() -> Self {
        Self::new()
    }
}

impl SpectralShaper {
    pub fn new() -> Self {
        Self {
            enabled: true,
            profile: TrafficMimicProfile::WebH2,
            max_chaff_pct: 8,
            real_bytes: 0,
            chaff_bytes: 0,
            frames_shaped: 0,
        }
    }

    pub fn set_profile(&mut self, p: TrafficMimicProfile) {
        self.profile = p;
    }

    pub fn overhead_pct(&self) -> f64 {
        if self.real_bytes == 0 {
            return 0.0;
        }
        ((self.chaff_bytes as f64) * 100.0) / (self.real_bytes as f64)
    }

    fn budget_remaining(&self) -> usize {
        let cap = ((self.real_bytes as u128) * (self.max_chaff_pct.min(30) as u128)) / 100;
        let used = self.chaff_bytes as u128;
        if cap <= used {
            0
        } else {
            (cap - used).min(2048) as usize
        }
    }

    /// Compute padding, inter-packet pacing delay, and optional idle chaff for one frame.
    pub fn shape_frame(&mut self, payload_len: usize, idle_ms: u64, entropy: u16) -> ShapeDecision {
        self.frames_shaped = self.frames_shaped.saturating_add(1);
        self.real_bytes = self.real_bytes.saturating_add(payload_len as u64);

        if !self.enabled {
            return ShapeDecision {
                target_frame_bytes: payload_len,
                pad_bytes: 0,
                delay_ms: 0,
                chaff_bytes: 0,
            };
        }

        let lo_byte = (entropy & 0xFF) as usize;
        let hi_byte = ((entropy >> 8) & 0xFF) as u32;

        let (bucket, delay_ms, want_chaff) = match self.profile {
            TrafficMimicProfile::WebH2 => {
                let quantiles = [192usize, 384, 768, 1280, 1420];
                let b = quantiles
                    .iter()
                    .copied()
                    .find(|&q| q >= payload_len)
                    .unwrap_or(payload_len);
                let d = hi_byte % 9;
                let c = if idle_ms >= 250 {
                    96 + (lo_byte % 96)
                } else {
                    0
                };
                (b, d, c)
            }
            TrafficMimicProfile::HlsVideo => {
                let b = if payload_len < 512 {
                    512
                } else {
                    payload_len.max(1360)
                };
                let d = hi_byte % 4;
                let c = if idle_ms >= 400 {
                    160 + (lo_byte % 128)
                } else {
                    0
                };
                (b, d, c)
            }
            TrafficMimicProfile::WebRtcVoice => {
                let b = if payload_len <= 160 { 160 } else { payload_len };
                let d = 17 + (hi_byte % 7);
                let c = if idle_ms >= 25 {
                    80 + (lo_byte % 48)
                } else {
                    0
                };
                (b, d, c)
            }
            TrafficMimicProfile::ApiTelemetry => {
                let b = if payload_len < 256 {
                    256 + (lo_byte % 64)
                } else {
                    payload_len
                };
                let d = 5 + (hi_byte % 16);
                let c = if idle_ms >= 500 {
                    64 + (lo_byte % 64)
                } else {
                    0
                };
                (b, d, c)
            }
        };

        let budget = self.budget_remaining();
        let raw_pad = bucket.saturating_sub(payload_len);
        let pad_bytes = raw_pad.min(budget);
        let rem_after_pad = budget.saturating_sub(pad_bytes);
        let chaff_bytes = want_chaff.min(rem_after_pad);

        self.chaff_bytes = self
            .chaff_bytes
            .saturating_add((pad_bytes + chaff_bytes) as u64);

        ShapeDecision {
            target_frame_bytes: payload_len + pad_bytes,
            pad_bytes,
            delay_ms,
            chaff_bytes,
        }
    }

    pub fn status(&self) -> String {
        format!(
            "spectral: on={} profile={} cap={}% overhead={:.2}% frames={}",
            self.enabled,
            self.profile.as_str(),
            self.max_chaff_pct,
            self.overhead_pct(),
            self.frames_shaped
        )
    }

    pub fn to_text(&self) -> String {
        format!(
            "spectral|v1|{}|{}|{}|{}|{}|{}\n",
            if self.enabled { 1 } else { 0 },
            self.profile.as_str(),
            self.max_chaff_pct,
            self.real_bytes,
            self.chaff_bytes,
            self.frames_shaped
        )
    }

    pub fn from_text(s: &str) -> Self {
        let mut sp = Self::new();
        for line in s.lines() {
            let p: Vec<&str> = line.split('|').collect();
            if p.len() >= 7 && p[0] == "spectral" && p[1] == "v1" {
                sp.enabled = p[2] == "1";
                sp.profile = TrafficMimicProfile::parse(p[3]);
                if let Ok(cap) = p[4].parse::<u8>() {
                    sp.max_chaff_pct = cap.min(30);
                }
                if let Ok(rb) = p[5].parse::<u64>() {
                    sp.real_bytes = rb;
                }
                if let Ok(cb) = p[6].parse::<u64>() {
                    sp.chaff_bytes = cb;
                }
                if p.len() >= 8 {
                    if let Ok(fr) = p[7].parse::<u64>() {
                        sp.frames_shaped = fr;
                    }
                }
            }
        }
        sp
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_chaff_budget_and_distinct_profiles() {
        let mut sp = SpectralShaper::new();
        sp.max_chaff_pct = 10;
        for i in 0..50u16 {
            let _ = sp.shape_frame(1200, 300, i.wrapping_mul(37));
        }
        assert!(sp.overhead_pct() <= 10.5);

        sp.set_profile(TrafficMimicProfile::WebRtcVoice);
        let d = sp.shape_frame(120, 30, 0x0311);
        assert!((17..=23).contains(&d.delay_ms));
    }

    #[test]
    fn text_roundtrip() {
        let mut sp = SpectralShaper::new();
        sp.set_profile(TrafficMimicProfile::HlsVideo);
        sp.max_chaff_pct = 12;
        let _ = sp.shape_frame(1000, 0, 1);
        let sp2 = SpectralShaper::from_text(&sp.to_text());
        assert_eq!(sp2.profile, TrafficMimicProfile::HlsVideo);
        assert_eq!(sp2.max_chaff_pct, 12);
        assert_eq!(sp2.frames_shaped, 1);
    }
}

//! Drop-Box Control-Plane Collector (v0.36).
//!
//! Extracts Ed25519-signed `kb2` / `kg1` / `kr1` / `ki1` control tokens embedded inside
//! allowlisted surfaces (GitHub Releases, Gists, package registries, DNS TXT, or raw HTTP).

use crate::bootstrap::{verify_ed25519, Bundle as ExitBundle};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DropChannelKind {
    DnsTxt,
    GitHubRelease,
    GistMeta,
    PackageRegistry,
    HttpRaw,
}

impl DropChannelKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DnsTxt => "dns_txt",
            Self::GitHubRelease => "gh_release",
            Self::GistMeta => "gist_meta",
            Self::PackageRegistry => "pkg_registry",
            Self::HttpRaw => "http_raw",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim() {
            "gh_release" => Self::GitHubRelease,
            "gist_meta" => Self::GistMeta,
            "pkg_registry" => Self::PackageRegistry,
            "http_raw" => Self::HttpRaw,
            _ => Self::DnsTxt,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignedToken {
    ExitKb2(String),
    CaravanKg1(String),
    RendezvousKr1(String),
    SwarmKi1(String),
}

pub fn extract_signed_tokens(body: &str) -> Vec<SignedToken> {
    let mut out = Vec::new();
    for raw_piece in body.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '<' | '>' | '[' | ']' | '{' | '}' | '(' | ')'
            )
    }) {
        let s = raw_piece.trim_matches(|c: char| matches!(c, ',' | ';' | '`'));
        if s.starts_with("kb2|") && s.matches('|').count() == 3 {
            out.push(SignedToken::ExitKb2(s.to_string()));
        } else if s.starts_with("kg1|") && s.matches('|').count() == 3 {
            out.push(SignedToken::CaravanKg1(s.to_string()));
        } else if s.starts_with("kr1|") && s.matches('|').count() == 3 {
            out.push(SignedToken::RendezvousKr1(s.to_string()));
        } else if s.starts_with("ki1|") && s.matches('|').count() >= 5 {
            out.push(SignedToken::SwarmKi1(s.to_string()));
        }
    }
    out
}

pub fn extract_verified_exit_bundle(
    pubkey: &[u8; 32],
    body: &str,
    now: u64,
    min_ts: u64,
) -> Option<ExitBundle> {
    let mut best: Option<ExitBundle> = None;
    for tok in extract_signed_tokens(body) {
        if let SignedToken::ExitKb2(line) = tok {
            if let Ok(b) = verify_ed25519(pubkey, &line, now, min_ts) {
                if best.as_ref().map_or(true, |cur| b.ts > cur.ts) {
                    best = Some(b);
                }
            }
        }
    }
    best
}

#[derive(Clone, Debug)]
pub struct DropChannel {
    pub id: String,
    pub kind: DropChannelKind,
    pub location: String,
    pub failures: u32,
    pub last_ok: u64,
    pub burned: bool,
}

#[derive(Clone, Debug, Default)]
pub struct DropBoxRegistry {
    channels: Vec<DropChannel>,
}

impl DropBoxRegistry {
    pub fn new() -> Self {
        Self {
            channels: Vec::new(),
        }
    }

    pub fn add(&mut self, id: &str, kind: DropChannelKind, location: &str) {
        if self.channels.len() < 32 && !self.channels.iter().any(|c| c.id == id) {
            self.channels.push(DropChannel {
                id: id.to_string(),
                kind,
                location: location.to_string(),
                failures: 0,
                last_ok: 0,
                burned: false,
            });
        }
    }

    pub fn observe(&mut self, id: &str, ok: bool, now: u64) {
        if let Some(c) = self.channels.iter_mut().find(|c| c.id == id) {
            if ok {
                c.failures = 0;
                c.last_ok = now;
                c.burned = false;
            } else {
                c.failures = c.failures.saturating_add(1);
                if c.failures >= 5 {
                    c.burned = true;
                }
            }
        }
    }

    pub fn active_channels(&self) -> Vec<&DropChannel> {
        self.channels.iter().filter(|c| !c.burned).collect()
    }

    pub fn status(&self) -> String {
        format!(
            "dropbox: {}/{} channels active",
            self.active_channels().len(),
            self.channels.len()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bootstrap::{keygen_ed25519, sign_ed25519};

    #[test]
    fn extracts_and_verifies_kb2_hidden_in_release_json() {
        let (seed, pk) = keygen_ed25519();
        let line = sign_ed25519(
            &seed,
            1_700_000_000,
            &["masque://edge.example:443".to_string()],
        )
        .unwrap();
        let fake_release = format!(
            r#"{{"tag_name":"v1.2.3","body":"Release checksum: {line} and notes kr1|1700000000|rz~r1~https://dom.ir/r|00"}}"#
        );
        let tokens = extract_signed_tokens(&fake_release);
        assert_eq!(tokens.len(), 2);
        let verified = extract_verified_exit_bundle(&pk, &fake_release, 1_700_000_100, 0).unwrap();
        assert_eq!(
            verified.exits,
            vec!["masque://edge.example:443".to_string()]
        );
        let (_, wrong_pk) = keygen_ed25519();
        assert!(extract_verified_exit_bundle(&wrong_pk, &fake_release, 1_700_000_100, 0).is_none());
    }
}

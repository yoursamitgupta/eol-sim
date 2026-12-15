//! Zero-dependency SemVer parser and version comparator.

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BumpKind {
    Patch,
    Minor,
    Major,
    None,
}

impl SemVer {
    /// Parses loose version strings such as `^4.17.15`, `~1.2`, `>=3.8.0`, `v18.12.0`, `2.7.18`.
    pub fn parse_loose(raw: &str) -> Option<Self> {
        let cleaned = raw
            .trim()
            .trim_start_matches(|c: char| !c.is_ascii_digit());
        if cleaned.is_empty() {
            return None;
        }
        // Take only the leading numeric/dot prefix before any `-`, `+`, `,`, or whitespace
        let core: String = cleaned
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        let mut parts = core.split('.').filter(|s| !s.is_empty());
        let major = parts.next()?.parse::<u64>().ok()?;
        let minor = parts
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let patch = parts
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        Some(Self {
            major,
            minor,
            patch,
        })
    }

    pub fn bump_to(&self, target: &Self) -> BumpKind {
        if target <= self {
            BumpKind::None
        } else if target.major > self.major {
            BumpKind::Major
        } else if target.minor > self.minor {
            BumpKind::Minor
        } else {
            BumpKind::Patch
        }
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

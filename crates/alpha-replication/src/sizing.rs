//! Replication sizing function (`F3-1`, v1.1 §8.2):
//! `R = clamp(max(R_tier, R_avail, R_load), R_min, R_max)`, diversity rule, and 20% hysteresis.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageTier {
    Personal,
    Team,
    Enterprise,
}

impl StorageTier {
    #[must_use]
    pub const fn r_tier(self) -> u8 {
        match self {
            Self::Personal => 2,
            Self::Team => 3,
            Self::Enterprise => 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeClass {
    Storage,
    Cache,
    Mobile,
}

impl NodeClass {
    /// Cache and mobile nodes contribute `0` to durability.
    #[must_use]
    pub const fn contributes_durability(self) -> bool {
        matches!(self, Self::Storage)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurabilityGrade {
    Protected,
    Degraded,
    UnderReplicated,
}

#[derive(Debug, Clone)]
pub struct SizingInput {
    pub tier: StorageTier,
    pub a_target: f64,
    /// `(class, availability_p, failure_domain)`
    pub nodes: Vec<(NodeClass, f64, String)>,
    pub r_load: u8,
    pub r_min: u8,
    pub r_max: u8,
    pub current_r: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SizingOutput {
    pub target_r: u8,
    pub r_tier: u8,
    pub r_avail: u8,
    pub r_load: u8,
    pub distinct_domains: usize,
    pub grade: DurabilityGrade,
}

/// Natural log approximation using `libm`-free `f64` series for `no_std` compatibility.
fn ln_approx(x: f64) -> f64 {
    if x <= 0.0 {
        return f64::NEG_INFINITY;
    }
    // Range-reduce x = m * 2^k with m in [sqrt(0.5), sqrt(2)]
    let mut m = x;
    let mut k = 0i32;
    while m > core::f64::consts::SQRT_2 {
        m *= 0.5;
        k += 1;
    }
    while m < core::f64::consts::FRAC_1_SQRT_2 {
        m *= 2.0;
        k -= 1;
    }
    // ln(m) = 2 * (t + t^3/3 + t^5/5 + ...), t = (m-1)/(m+1)
    let t = (m - 1.0) / (m + 1.0);
    let t2 = t * t;
    let mut term = t;
    let mut sum = 0.0;
    let mut n = 1.0;
    for _ in 0..16 {
        sum += term / n;
        term *= t2;
        n += 2.0;
    }
    2.0 * sum + f64::from(k) * core::f64::consts::LN_2
}

fn ceil_positive(x: f64) -> u8 {
    if !x.is_finite() || x <= 0.0 {
        return 1;
    }
    let truncated = x as u64;
    let val = if (x - (truncated as f64)) > 1e-9 {
        truncated.saturating_add(1)
    } else {
        truncated
    };
    u8::try_from(val).unwrap_or(u8::MAX)
}

/// Computes `R_avail` from target availability `A_target` and node availability `p` (`v1.1 §8.2`).
#[must_use]
pub fn r_avail_for_p(a_target: f64, p: f64) -> u8 {
    if p >= 1.0 {
        return 1;
    }
    if p <= 0.0 || !p.is_finite() {
        return u8::MAX;
    }
    let unavail_target = (1.0 - a_target).clamp(1e-12, 0.999_999);
    let unavail_node = (1.0 - p).clamp(1e-12, 0.999_999);
    let ratio = ln_approx(unavail_target) / ln_approx(unavail_node);
    ceil_positive(ratio).max(1)
}

/// Computes target replication factor `R = clamp(max(R_tier, R_avail, R_load), R_min, R_max)`
/// with diversity & 20% hysteresis rules (`F3-1`).
#[must_use]
pub fn compute_replication_target(input: &SizingInput) -> SizingOutput {
    let r_min = input.r_min.max(1);
    let r_max = input.r_max.max(r_min);
    let r_tier = input.tier.r_tier();

    let mut eligible_ps = Vec::new();
    let mut domains = BTreeSet::new();
    for (class, p, dom) in &input.nodes {
        if class.contributes_durability() {
            eligible_ps.push((*p).clamp(0.0, 1.0));
            domains.insert(dom.as_str());
        }
    }

    if eligible_ps.is_empty() {
        return SizingOutput {
            target_r: r_max,
            r_tier,
            r_avail: r_max,
            r_load: input.r_load,
            distinct_domains: 0,
            grade: DurabilityGrade::UnderReplicated,
        };
    }

    let sum_p: f64 = eligible_ps.iter().sum();
    let avg_p = sum_p / (eligible_ps.len() as f64);
    let r_avail = if avg_p <= 0.0 {
        r_max
    } else {
        r_avail_for_p(input.a_target, avg_p)
    };

    let raw_r = r_tier.max(r_avail).max(input.r_load).clamp(r_min, r_max);

    // 20% hysteresis: keep `current_r` if within 20% and still >= r_min and <= r_max.
    let target_r = if let Some(prev) = input.current_r {
        if prev >= r_min && prev <= r_max {
            let diff = raw_r.abs_diff(prev);
            let threshold = (u16::from(prev) * 20).div_ceil(100); // ceil(0.20 * prev)
            if u16::from(diff) <= threshold {
                prev
            } else {
                raw_r
            }
        } else {
            raw_r
        }
    } else {
        raw_r
    };

    let distinct_domains = domains.len();
    let grade = if avg_p <= 0.0
        || eligible_ps.len() < usize::from(r_min)
        || (target_r >= 3 && distinct_domains < 3)
    {
        DurabilityGrade::UnderReplicated
    } else if eligible_ps.len() < usize::from(target_r) || target_r == 1 {
        DurabilityGrade::Degraded
    } else {
        DurabilityGrade::Protected
    };

    SizingOutput {
        target_r,
        r_tier,
        r_avail,
        r_load: input.r_load,
        distinct_domains,
        grade,
    }
}

//! `.alphaignore` parser and deterministic glob matcher (`#` comments, `!` negation,
//! trailing `/` directories, rooted `/`, `*`, `?`, and `**`).

use alloc::string::String;
use alloc::vec::Vec;

#[derive(Debug, Clone)]
struct IgnoreRule {
    pattern: String,
    negated: bool,
    dir_only: bool,
    anchored: bool,
}

/// Parsed `.alphaignore` ruleset. Always ignores `.alpha` and anything inside `.alpha/`.
#[derive(Debug, Clone, Default)]
pub struct AlphaIgnore {
    rules: Vec<IgnoreRule>,
}

impl AlphaIgnore {
    /// Parses `.alphaignore` text into an [`AlphaIgnore`] matcher.
    #[must_use]
    pub fn parse(rules_text: &str) -> Self {
        let mut rules = Vec::new();
        for raw_line in rules_text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (negated, rest) = match line.strip_prefix('!') {
                Some(r) => (true, r),
                None => (false, line),
            };
            let (dir_only, rest) = match rest.strip_suffix('/') {
                Some(r) => (true, r),
                None => (false, rest),
            };
            let (rooted, rest) = match rest.strip_prefix('/') {
                Some(r) => (true, r),
                None => (false, rest),
            };
            if rest.is_empty() {
                continue;
            }
            let anchored = rooted || rest.contains('/');
            rules.push(IgnoreRule {
                pattern: String::from(rest),
                negated,
                dir_only,
                anchored,
            });
        }
        Self { rules }
    }

    /// Returns `true` if `rel_path` (slash-separated, relative to repo root) is ignored.
    #[must_use]
    pub fn is_ignored(&self, rel_path: &str, is_dir: bool) -> bool {
        let clean = rel_path.trim_matches('/');
        if clean.is_empty() {
            return false;
        }
        let segments: Vec<&str> = clean.split('/').collect();
        if segments.contains(&".alpha") || segments.contains(&".DS_Store") {
            return true;
        }

        // Check if any ancestor directory is ignored.
        let mut prefix = String::new();
        for (idx, seg) in segments.iter().enumerate() {
            let is_last = idx + 1 == segments.len();
            if idx > 0 {
                prefix.push('/');
            }
            prefix.push_str(seg);
            if !is_last && self.eval_single(&prefix, seg, true) {
                return true;
            }
        }

        let basename = segments.last().copied().unwrap_or(clean);
        self.eval_single(clean, basename, is_dir)
    }

    fn eval_single(&self, rel_path: &str, basename: &str, is_dir: bool) -> bool {
        let mut ignored = false;
        for rule in &self.rules {
            if rule.dir_only && !is_dir {
                continue;
            }
            let matched = if rule.anchored {
                glob_match_path(&rule.pattern, rel_path)
            } else {
                glob_match_segment(rule.pattern.as_bytes(), basename.as_bytes())
            };
            if matched {
                ignored = !rule.negated;
            }
        }
        ignored
    }
}

fn glob_match_path(pattern: &str, path: &str) -> bool {
    let pat_segs: Vec<&str> = pattern.split('/').collect();
    let path_segs: Vec<&str> = path.split('/').collect();
    match_segments(&pat_segs, &path_segs)
}

fn match_segments(pat: &[&str], path: &[&str]) -> bool {
    if pat.is_empty() {
        return path.is_empty();
    }
    if pat[0] == "**" {
        if match_segments(&pat[1..], path) {
            return true;
        }
        if !path.is_empty() {
            return match_segments(pat, &path[1..]);
        }
        return false;
    }
    if path.is_empty() {
        return false;
    }
    glob_match_segment(pat[0].as_bytes(), path[0].as_bytes())
        && match_segments(&pat[1..], &path[1..])
}

fn glob_match_segment(pat: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < text.len() {
        if pi < pat.len() && (pat[pi] == b'?' || pat[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

#[cfg(test)]
mod tests {
    use super::AlphaIgnore;

    #[test]
    fn ds_store_is_ignored_by_default() {
        let ig = AlphaIgnore::default();
        assert!(ig.is_ignored(".DS_Store", false));
        assert!(ig.is_ignored("src/.DS_Store", false));
        assert!(ig.is_ignored("a/b/c/.DS_Store", false));
        assert!(!ig.is_ignored("src/main.rs", false));
    }
}

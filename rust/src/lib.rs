#![forbid(unsafe_code)]

//! Pure Safe Rust core library for Package URL (PURL) parsing, SemVer range
//! evaluation, and lightweight JSON-line worker IPC.

use std::cmp::Ordering;

/// Parsed Package URL (`pkg:type/namespace/name@version?qualifiers#subpath`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPurl {
    pub ptype: String,
    pub namespace: Option<String>,
    pub name: String,
    pub version: Option<String>,
    pub canonical: String,
}

/// Parsed Semantic Version (`major.minor.patch[-prerelease][+build]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Vec<PreId>,
}

/// Pre-release identifier (numeric or alphanumeric per SemVer 2.0.0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreId {
    Num(u64),
    Alpha(String),
}

impl Ord for PreId {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (PreId::Num(a), PreId::Num(b)) => a.cmp(b),
            (PreId::Num(_), PreId::Alpha(_)) => Ordering::Less,
            (PreId::Alpha(_), PreId::Num(_)) => Ordering::Greater,
            (PreId::Alpha(a), PreId::Alpha(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.prerelease.cmp(&other.prerelease),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Parse a Package URL string according to the PURL specification.
pub fn parse_purl(raw: &str) -> Result<ParsedPurl, String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with("pkg:") {
        return Err("PURL must start with 'pkg:'".to_string());
    }
    let without_scheme = trimmed.strip_prefix("pkg:").unwrap_or("");
    let before_subpath = without_scheme.split('#').next().unwrap_or("");
    let before_qualifiers = before_subpath.split('?').next().unwrap_or("");
    let body = before_qualifiers.trim_start_matches('/');

    let (path_part, version) = match body.rsplit_once('@') {
        Some((left, ver)) => {
            if ver.is_empty() {
                (left, None)
            } else {
                (left, Some(ver.to_string()))
            }
        }
        None => (body, None),
    };

    let segments: Vec<&str> = path_part.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() < 2 {
        return Err("PURL must contain at least type and name".to_string());
    }

    let ptype = segments[0].to_ascii_lowercase();
    if ptype.is_empty() || !ptype.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '+' || c == '-') {
        return Err("Invalid PURL type".to_string());
    }

    let name_raw = segments[segments.len() - 1];
    let name = if matches!(ptype.as_str(), "pypi" | "npm" | "nuget" | "cargo" | "gem") {
        name_raw.to_ascii_lowercase()
    } else {
        name_raw.to_string()
    };

    let namespace = if segments.len() > 2 {
        let ns = segments[1..segments.len() - 1].join("/");
        if matches!(ptype.as_str(), "github" | "bitbucket" | "npm" | "golang") {
            Some(ns.to_ascii_lowercase())
        } else {
            Some(ns)
        }
    } else {
        None
    };

    let mut canonical = format!("pkg:{ptype}");
    if let Some(ref ns) = namespace {
        canonical.push('/');
        canonical.push_str(ns);
    }
    canonical.push('/');
    canonical.push_str(&name);
    if let Some(ref ver) = version {
        canonical.push('@');
        canonical.push_str(ver);
    }

    Ok(ParsedPurl {
        ptype,
        namespace,
        name,
        version,
        canonical,
    })
}

/// Parse a SemVer 2.0.0 string (tolerating optional leading `v` or `V`).
pub fn parse_semver(raw: &str) -> Result<SemVer, String> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    if trimmed.is_empty() {
        return Err("Empty SemVer string".to_string());
    }
    let without_build = trimmed.split('+').next().unwrap_or("");
    let (core, pre_str) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (without_build, None),
    };

    let parts: Vec<&str> = core.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return Err(format!("Invalid SemVer core: {raw}"));
    }

    let major = parts[0]
        .parse::<u64>()
        .map_err(|_| format!("Invalid major version in '{raw}'"))?;
    let minor = if parts.len() >= 2 {
        parts[1]
            .parse::<u64>()
            .map_err(|_| format!("Invalid minor version in '{raw}'"))?
    } else {
        0
    };
    let patch = if parts.len() == 3 {
        parts[2]
            .parse::<u64>()
            .map_err(|_| format!("Invalid patch version in '{raw}'"))?
    } else {
        0
    };

    let mut prerelease = Vec::new();
    if let Some(ps) = pre_str {
        if ps.is_empty() {
            return Err(format!("Empty prerelease in '{raw}'"));
        }
        for seg in ps.split('.') {
            if seg.is_empty() {
                return Err(format!("Empty prerelease segment in '{raw}'"));
            }
            if seg.chars().all(|c| c.is_ascii_digit()) {
                let num = seg
                    .parse::<u64>()
                    .map_err(|_| format!("Invalid numeric prerelease '{seg}'"))?;
                prerelease.push(PreId::Num(num));
            } else {
                prerelease.push(PreId::Alpha(seg.to_string()));
            }
        }
    }

    Ok(SemVer {
        major,
        minor,
        patch,
        prerelease,
    })
}

fn eval_single_constraint(ver: &SemVer, token: &str) -> Result<bool, String> {
    let t = token.trim();
    if t.is_empty() || t == "*" {
        return Ok(true);
    }
    if let Some(rest) = t.strip_prefix(">=") {
        let target = parse_semver(rest)?;
        return Ok(ver >= &target);
    }
    if let Some(rest) = t.strip_prefix("<=") {
        let target = parse_semver(rest)?;
        return Ok(ver <= &target);
    }
    if let Some(rest) = t.strip_prefix("==") {
        let target = parse_semver(rest)?;
        return Ok(ver == &target);
    }
    if let Some(rest) = t.strip_prefix("!=") {
        let target = parse_semver(rest)?;
        return Ok(ver != &target);
    }
    if let Some(rest) = t.strip_prefix('>') {
        let target = parse_semver(rest)?;
        return Ok(ver > &target);
    }
    if let Some(rest) = t.strip_prefix('<') {
        let target = parse_semver(rest)?;
        return Ok(ver < &target);
    }
    if let Some(rest) = t.strip_prefix('=') {
        let target = parse_semver(rest)?;
        return Ok(ver == &target);
    }
    if let Some(rest) = t.strip_prefix('^') {
        let lower = parse_semver(rest)?;
        let upper = if lower.major > 0 {
            SemVer {
                major: lower.major + 1,
                minor: 0,
                patch: 0,
                prerelease: Vec::new(),
            }
        } else if lower.minor > 0 {
            SemVer {
                major: 0,
                minor: lower.minor + 1,
                patch: 0,
                prerelease: Vec::new(),
            }
        } else {
            SemVer {
                major: 0,
                minor: 0,
                patch: lower.patch + 1,
                prerelease: Vec::new(),
            }
        };
        return Ok(ver >= &lower && ver < &upper);
    }
    if let Some(rest) = t.strip_prefix('~') {
        let lower = parse_semver(rest)?;
        let upper = SemVer {
            major: lower.major,
            minor: lower.minor + 1,
            patch: 0,
            prerelease: Vec::new(),
        };
        return Ok(ver >= &lower && ver < &upper);
    }

    let target = parse_semver(t)?;
    Ok(ver == &target)
}

/// Evaluate whether `version` satisfies a SemVer range expression.
/// Supports `||` unions and space/comma-separated intersections.
pub fn semver_matches(version: &str, range: &str) -> Result<bool, String> {
    let ver = parse_semver(version)?;
    let trimmed = range.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return Ok(true);
    }

    for or_clause in trimmed.split("||") {
        let clause = or_clause.trim();
        if clause.is_empty() {
            continue;
        }
        let mut all_ok = true;
        for part in clause.split([',', ' ']).filter(|s| !s.is_empty()) {
            if !eval_single_constraint(&ver, part)? {
                all_ok = false;
                break;
            }
        }
        if all_ok {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Escape a string for safe JSON emission.
pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Extract a JSON string field value for simple flat JSON-line IPC objects.
pub fn extract_json_str(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let idx = line.find(&needle)?;
    let after_key = &line[idx + needle.len()..];
    let colon_idx = after_key.find(':')?;
    let mut rest = after_key[colon_idx + 1..].trim_start();
    if !rest.starts_with('"') {
        return None;
    }
    rest = &rest[1..];
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => {
                let esc = chars.next()?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '/' => out.push('/'),
                    other => out.push(other),
                }
            }
            other => out.push(other),
        }
    }
    None
}

/// Extract a JSON integer/string `id` field as raw JSON token.
pub fn extract_json_id(line: &str) -> String {
    if let Some(s) = extract_json_str(line, "id") {
        return json_escape(&s);
    }
    if let Some(idx) = line.find("\"id\"") {
        let after = &line[idx + 4..];
        if let Some(colon) = after.find(':') {
            let trimmed = after[colon + 1..].trim_start();
            let digits: String = trimmed.chars().take_while(|c| c.is_ascii_digit()).collect();
            if !digits.is_empty() {
                return digits;
            }
        }
    }
    "null".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_purl_canonical() {
        let p = parse_purl("pkg:PyPI/Requests@2.32.3?vcs=git#sub").expect("valid purl");
        assert_eq!(p.ptype, "pypi");
        assert_eq!(p.namespace, None);
        assert_eq!(p.name, "requests");
        assert_eq!(p.version.as_deref(), Some("2.32.3"));
        assert_eq!(p.canonical, "pkg:pypi/requests@2.32.3");
    }

    #[test]
    fn test_parse_purl_with_namespace() {
        let p = parse_purl("pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1").expect("valid");
        assert_eq!(p.ptype, "maven");
        assert_eq!(p.namespace.as_deref(), Some("org.apache.logging.log4j"));
        assert_eq!(p.name, "log4j-core");
        assert_eq!(p.version.as_deref(), Some("2.17.1"));
    }

    #[test]
    fn test_semver_ranges() {
        assert!(semver_matches("1.5.2", ">=1.0.0 <2.0.0").expect("valid"));
        assert!(!semver_matches("2.0.0", ">=1.0.0 <2.0.0").expect("valid"));
        assert!(semver_matches("1.2.5", "^1.2.3").expect("valid"));
        assert!(!semver_matches("2.0.0", "^1.2.3").expect("valid"));
        assert!(semver_matches("1.2.9", "~1.2.3").expect("valid"));
        assert!(!semver_matches("1.3.0", "~1.2.3").expect("valid"));
        assert!(semver_matches("2.1.0", ">=1.0.0 <1.5.0 || >=2.0.0").expect("valid"));
    }

    #[test]
    fn test_semver_prerelease_ordering() {
        assert!(semver_matches("1.0.0-alpha.1", "<1.0.0").expect("valid"));
        assert!(semver_matches("1.0.0-beta", ">1.0.0-alpha.1").expect("valid"));
    }

    #[test]
    fn test_json_extract() {
        let line = r#"{"id": 42, "op": "parse_purl", "purl": "pkg:npm/%40scope/pkg@1.0.0"}"#;
        assert_eq!(extract_json_id(line), "42");
        assert_eq!(extract_json_str(line, "op").as_deref(), Some("parse_purl"));
        assert_eq!(
            extract_json_str(line, "purl").as_deref(),
            Some("pkg:npm/%40scope/pkg@1.0.0")
        );
    }
}

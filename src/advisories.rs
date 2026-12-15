//! Embedded offline-first EOL & CVE Advisory Database + custom JSON overlay support.

use crate::parsers::{Dependency, Ecosystem};
use crate::semver::{BumpKind, SemVer};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Medium,
    High,
    Critical,
    Eol,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdvisoryRule {
    pub id: String,
    pub ecosystem: Ecosystem,
    pub package: String,
    pub affected_below: String,
    pub recommended_version: String,
    pub risk: RiskLevel,
    pub eol_date: Option<String>,
    pub summary: String,
    pub codemod_rule: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdvisoryMatch {
    pub advisory_id: String,
    pub ecosystem: Ecosystem,
    pub package: String,
    pub current_version: String,
    pub recommended_version: String,
    pub bump_kind: BumpKind,
    pub risk: RiskLevel,
    pub eol_date: Option<String>,
    pub source_file: String,
    pub summary: String,
    pub codemod_rule: Option<String>,
}

/// Returns the curated built-in offline advisory database covering high-impact
/// enterprise EOL runtimes, frameworks, and CVEs (DORA / SOC2 audit blockers).
pub fn builtin_advisories() -> Vec<AdvisoryRule> {
    vec![
        AdvisoryRule {
            id: "EOL-NODE-18".into(),
            ecosystem: Ecosystem::Runtime,
            package: "node".into(),
            affected_below: "20.0.0".into(),
            recommended_version: "22.12.0".into(),
            risk: RiskLevel::Eol,
            eol_date: Some("2025-04-30".into()),
            summary: "Node.js < 20 has reached End-of-Life; upgrade to Node.js 22 LTS".into(),
            codemod_rule: Some("node-buffer-url".into()),
        },
        AdvisoryRule {
            id: "EOL-PYTHON-38".into(),
            ecosystem: Ecosystem::Runtime,
            package: "python".into(),
            affected_below: "3.10.0".into(),
            recommended_version: "3.12.8".into(),
            risk: RiskLevel::Eol,
            eol_date: Some("2024-10-07".into()),
            summary: "Python < 3.10 is End-of-Life; upgrade to Python 3.12+".into(),
            codemod_rule: None,
        },
        AdvisoryRule {
            id: "EOL-EXPRESS-4".into(),
            ecosystem: Ecosystem::Npm,
            package: "express".into(),
            affected_below: "5.0.0".into(),
            recommended_version: "5.1.0".into(),
            risk: RiskLevel::High,
            eol_date: None,
            summary: "Express 4.x legacy branch; migrate to Express 5.x for async error handling & security fixes".into(),
            codemod_rule: Some("express-4-to-5".into()),
        },
        AdvisoryRule {
            id: "CVE-2021-23337".into(),
            ecosystem: Ecosystem::Npm,
            package: "lodash".into(),
            affected_below: "4.17.21".into(),
            recommended_version: "4.17.21".into(),
            risk: RiskLevel::Critical,
            eol_date: None,
            summary: "Lodash < 4.17.21 Command Injection & Prototype Pollution".into(),
            codemod_rule: None,
        },
        AdvisoryRule {
            id: "CVE-2023-45857".into(),
            ecosystem: Ecosystem::Npm,
            package: "axios".into(),
            affected_below: "1.7.4".into(),
            recommended_version: "1.7.9".into(),
            risk: RiskLevel::High,
            eol_date: None,
            summary: "Axios < 1.7.4 SSRF & XSRF-TOKEN exposure".into(),
            codemod_rule: None,
        },
        AdvisoryRule {
            id: "EOL-PYDANTIC-1".into(),
            ecosystem: Ecosystem::PyPI,
            package: "pydantic".into(),
            affected_below: "2.0.0".into(),
            recommended_version: "2.10.0".into(),
            risk: RiskLevel::Eol,
            eol_date: Some("2024-06-30".into()),
            summary: "Pydantic v1 is EOL; upgrade to Pydantic v2 (Rust-backed core, breaking API changes)".into(),
            codemod_rule: Some("pydantic-v1-to-v2".into()),
        },
        AdvisoryRule {
            id: "CVE-2024-35195".into(),
            ecosystem: Ecosystem::PyPI,
            package: "requests".into(),
            affected_below: "2.32.2".into(),
            recommended_version: "2.32.3".into(),
            risk: RiskLevel::High,
            eol_date: None,
            summary: "Requests < 2.32.2 TLS cert verification bypass on subsequent requests".into(),
            codemod_rule: None,
        },
        AdvisoryRule {
            id: "EOL-DJANGO-3".into(),
            ecosystem: Ecosystem::PyPI,
            package: "django".into(),
            affected_below: "4.2.0".into(),
            recommended_version: "5.1.4".into(),
            risk: RiskLevel::Eol,
            eol_date: Some("2024-04-01".into()),
            summary: "Django < 4.2 LTS has reached End-of-Life".into(),
            codemod_rule: None,
        },
        AdvisoryRule {
            id: "EOL-FLASK-2".into(),
            ecosystem: Ecosystem::PyPI,
            package: "flask".into(),
            affected_below: "3.0.0".into(),
            recommended_version: "3.1.0".into(),
            risk: RiskLevel::Medium,
            eol_date: None,
            summary: "Flask < 3.0 legacy branch; upgrade to Flask 3.1".into(),
            codemod_rule: None,
        },
        AdvisoryRule {
            id: "EOL-SPRING-BOOT-2".into(),
            ecosystem: Ecosystem::Maven,
            package: "org.springframework.boot:spring-boot-starter-web".into(),
            affected_below: "3.0.0".into(),
            recommended_version: "3.4.1".into(),
            risk: RiskLevel::Eol,
            eol_date: Some("2023-11-24".into()),
            summary: "Spring Boot 2.x OSS support ended; upgrade to Spring Boot 3.x (javax -> jakarta)".into(),
            codemod_rule: Some("javax-to-jakarta".into()),
        },
        AdvisoryRule {
            id: "CVE-2021-44228".into(),
            ecosystem: Ecosystem::Maven,
            package: "org.apache.logging.log4j:log4j-core".into(),
            affected_below: "2.17.1".into(),
            recommended_version: "2.24.3".into(),
            risk: RiskLevel::Critical,
            eol_date: None,
            summary: "Log4Shell Remote Code Execution in log4j-core < 2.17.1".into(),
            codemod_rule: None,
        },
    ]
}

/// Loads custom advisory rules from a JSON file and merges them with built-in rules.
pub fn load_advisories(custom_path: Option<&Path>) -> Result<Vec<AdvisoryRule>> {
    let mut rules = builtin_advisories();
    if let Some(p) = custom_path {
        let raw = fs::read_to_string(p)
            .with_context(|| format!("failed to read custom advisories at {}", p.display()))?;
        let extra: Vec<AdvisoryRule> = serde_json::from_str(&raw)?;
        rules.extend(extra);
    }
    Ok(rules)
}

/// Evaluates discovered dependencies against the advisory database.
pub fn match_advisories(deps: &[Dependency], rules: &[AdvisoryRule]) -> Vec<AdvisoryMatch> {
    let mut matches = Vec::new();
    for dep in deps {
        let Some(cur_ver) = SemVer::parse_loose(&dep.version) else {
            continue;
        };
        let dep_name_lower = dep.name.to_ascii_lowercase();
        for rule in rules {
            if rule.ecosystem != dep.ecosystem {
                continue;
            }
            if rule.package.to_ascii_lowercase() != dep_name_lower {
                continue;
            }
            let Some(threshold) = SemVer::parse_loose(&rule.affected_below) else {
                continue;
            };
            if cur_ver < threshold {
                let rec = SemVer::parse_loose(&rule.recommended_version).unwrap_or(threshold);
                matches.push(AdvisoryMatch {
                    advisory_id: rule.id.clone(),
                    ecosystem: dep.ecosystem.clone(),
                    package: dep.name.clone(),
                    current_version: dep.version.clone(),
                    recommended_version: rule.recommended_version.clone(),
                    bump_kind: cur_ver.bump_to(&rec),
                    risk: rule.risk,
                    eol_date: rule.eol_date.clone(),
                    source_file: dep.source_file.clone(),
                    summary: rule.summary.clone(),
                    codemod_rule: rule.codemod_rule.clone(),
                });
            }
        }
    }
    matches
}

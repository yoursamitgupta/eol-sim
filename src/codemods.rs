//! Deterministic breaking-change codemod engine for legacy framework upgrades.
//!
//! Supported built-in codemod rule packs:
//! - `pydantic-v1-to-v2`: `.dict()` -> `.model_dump()`, `.json()` -> `.model_dump_json()`, `.parse_obj(` -> `.model_validate(`
//! - `express-4-to-5`: `req.param(` -> `req.params[`, `res.sendfile(` -> `res.sendFile(`
//! - `javax-to-jakarta`: `import javax.servlet.` -> `import jakarta.servlet.`, `import javax.persistence.` -> `import jakarta.persistence.`, `import javax.validation.` -> `import jakarta.validation.`
//! - `node-buffer-url`: `new Buffer(` -> `Buffer.from(`

use crate::parsers::collect_source_files;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodemodChange {
    pub rule_id: String,
    pub file: String,
    pub replacements: usize,
}

struct ReplacementRule {
    rule_id: &'static str,
    extensions: &'static [&'static str],
    pairs: &'static [(&'static str, &'static str)],
}

const RULES: &[ReplacementRule] = &[
    ReplacementRule {
        rule_id: "pydantic-v1-to-v2",
        extensions: &["py"],
        pairs: &[
            (".dict(", ".model_dump("),
            (".json(", ".model_dump_json("),
            (".parse_obj(", ".model_validate("),
            (".parse_raw(", ".model_validate_json("),
            (
                "from pydantic import BaseSettings",
                "from pydantic_settings import BaseSettings",
            ),
        ],
    },
    ReplacementRule {
        rule_id: "express-4-to-5",
        extensions: &["js", "ts", "mjs", "cjs"],
        pairs: &[
            ("res.sendfile(", "res.sendFile("),
            ("app.del(", "app.delete("),
            ("req.host", "req.hostname"),
        ],
    },
    ReplacementRule {
        rule_id: "javax-to-jakarta",
        extensions: &["java", "kt"],
        pairs: &[
            ("import javax.servlet.", "import jakarta.servlet."),
            ("import javax.persistence.", "import jakarta.persistence."),
            ("import javax.validation.", "import jakarta.validation."),
            ("import javax.annotation.", "import jakarta.annotation."),
        ],
    },
    ReplacementRule {
        rule_id: "node-buffer-url",
        extensions: &["js", "ts", "mjs", "cjs"],
        pairs: &[("new Buffer(", "Buffer.from(")],
    },
];

pub fn available_rules() -> Vec<&'static str> {
    RULES.iter().map(|r| r.rule_id).collect()
}

/// Applies one or more deterministic codemod rule packs to `root`.
/// When `dry_run` is true, computes changes without modifying files on disk.
pub fn apply_codemods(
    root: &Path,
    rule_ids: &[String],
    dry_run: bool,
) -> Result<Vec<CodemodChange>> {
    let selected: Vec<&ReplacementRule> = if rule_ids.iter().any(|r| r == "auto" || r == "all") {
        RULES.iter().collect()
    } else {
        RULES
            .iter()
            .filter(|r| rule_ids.iter().any(|id| id == r.rule_id))
            .collect()
    };

    let mut changes = Vec::new();
    for rule in selected {
        let files = collect_source_files(root, rule.extensions);
        for file_path in files {
            let Ok(original) = fs::read_to_string(&file_path) else {
                continue;
            };
            let mut updated = original.clone();
            let mut count = 0usize;
            for (from, to) in rule.pairs {
                let hits = updated.matches(from).count();
                if hits > 0 {
                    updated = updated.replace(from, to);
                    count += hits;
                }
            }
            if count > 0 {
                if !dry_run {
                    fs::write(&file_path, &updated)?;
                }
                let rel = file_path
                    .strip_prefix(root)
                    .unwrap_or(&file_path)
                    .to_string_lossy()
                    .to_string();
                changes.push(CodemodChange {
                    rule_id: rule.rule_id.to_string(),
                    file: rel,
                    replacements: count,
                });
            }
        }
    }
    Ok(changes)
}

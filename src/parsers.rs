//! Multi-ecosystem lockfile, manifest, and runtime EOL parser.
//!
//! Supports:
//! - Node.js: `package.json`, `package-lock.json` (v1/v2/v3), `.nvmrc`, `.node-version`
//! - Python: `requirements.txt`, `pyproject.toml`, `.python-version`
//! - Java/Maven: `pom.xml`
//! - Rust: `Cargo.lock`
//! - Containers: `Dockerfile` base images

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ecosystem {
    Npm,
    PyPI,
    Maven,
    Cargo,
    Runtime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Dependency {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: String,
    pub source_file: String,
}

/// Discovers and parses all supported manifests, lockfiles, and runtime pins in `root`.
pub fn scan_repo_dependencies(root: &Path) -> Result<Vec<Dependency>> {
    let mut deps = Vec::new();
    let mut seen: BTreeMap<(Ecosystem, String, String), ()> = BTreeMap::new();

    let mut push_unique = |dep: Dependency| {
        let key = (
            dep.ecosystem.clone(),
            dep.name.to_ascii_lowercase(),
            dep.source_file.clone(),
        );
        if let std::collections::btree_map::Entry::Vacant(e) = seen.entry(key) {
            e.insert(());
            deps.push(dep);
        }
    };

    // Node.js
    let pkg_lock = root.join("package-lock.json");
    if pkg_lock.is_file() {
        for d in parse_package_lock(&pkg_lock)? {
            push_unique(d);
        }
    }
    let pkg_json = root.join("package.json");
    if pkg_json.is_file() {
        for d in parse_package_json(&pkg_json)? {
            push_unique(d);
        }
    }

    // Python
    let req_txt = root.join("requirements.txt");
    if req_txt.is_file() {
        for d in parse_requirements_txt(&req_txt)? {
            push_unique(d);
        }
    }
    let pyproject = root.join("pyproject.toml");
    if pyproject.is_file() {
        for d in parse_pyproject_toml(&pyproject)? {
            push_unique(d);
        }
    }

    // Java / Maven
    let pom_xml = root.join("pom.xml");
    if pom_xml.is_file() {
        for d in parse_pom_xml(&pom_xml)? {
            push_unique(d);
        }
    }

    // Rust
    let cargo_lock = root.join("Cargo.lock");
    if cargo_lock.is_file() {
        for d in parse_cargo_lock(&cargo_lock)? {
            push_unique(d);
        }
    }

    // Runtime version pins
    for file in [".nvmrc", ".node-version"] {
        let p = root.join(file);
        if p.is_file()
            && let Ok(raw) = fs::read_to_string(&p)
            && let Some(ver) = raw.lines().find(|l| !l.trim().is_empty())
        {
            push_unique(Dependency {
                ecosystem: Ecosystem::Runtime,
                name: "node".to_string(),
                version: ver.trim().trim_start_matches('v').to_string(),
                source_file: file.to_string(),
            });
        }
    }

    let py_ver = root.join(".python-version");
    if py_ver.is_file()
        && let Ok(raw) = fs::read_to_string(&py_ver)
        && let Some(ver) = raw.lines().find(|l| !l.trim().is_empty())
    {
        push_unique(Dependency {
            ecosystem: Ecosystem::Runtime,
            name: "python".to_string(),
            version: ver.trim().to_string(),
            source_file: ".python-version".to_string(),
        });
    }

    let dockerfile = root.join("Dockerfile");
    if dockerfile.is_file() {
        for d in parse_dockerfile(&dockerfile)? {
            push_unique(d);
        }
    }

    Ok(deps)
}

pub fn parse_package_json(path: &Path) -> Result<Vec<Dependency>> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    let val: Value = serde_json::from_str(&raw)?;
    let mut deps = Vec::new();
    for section in ["dependencies", "devDependencies"] {
        if let Some(obj) = val.get(section).and_then(Value::as_object) {
            for (name, ver) in obj {
                if let Some(v) = ver.as_str() {
                    deps.push(Dependency {
                        ecosystem: Ecosystem::Npm,
                        name: name.clone(),
                        version: v.to_string(),
                        source_file: "package.json".to_string(),
                    });
                }
            }
        }
    }
    Ok(deps)
}

pub fn parse_package_lock(path: &Path) -> Result<Vec<Dependency>> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    let val: Value = serde_json::from_str(&raw)?;
    let mut deps = Vec::new();

    // v2/v3 `packages` map
    if let Some(packages) = val.get("packages").and_then(Value::as_object) {
        for (pkg_path, meta) in packages {
            if pkg_path.is_empty() {
                continue;
            }
            let name = pkg_path
                .rsplit("node_modules/")
                .next()
                .unwrap_or(pkg_path)
                .to_string();
            if let Some(ver) = meta.get("version").and_then(Value::as_str) {
                deps.push(Dependency {
                    ecosystem: Ecosystem::Npm,
                    name,
                    version: ver.to_string(),
                    source_file: "package-lock.json".to_string(),
                });
            }
        }
    }

    // v1 `dependencies` map fallback
    if deps.is_empty()
        && let Some(obj) = val.get("dependencies").and_then(Value::as_object)
    {
        for (name, meta) in obj {
            if let Some(ver) = meta.get("version").and_then(Value::as_str) {
                deps.push(Dependency {
                    ecosystem: Ecosystem::Npm,
                    name: name.clone(),
                    version: ver.to_string(),
                    source_file: "package-lock.json".to_string(),
                });
            }
        }
    }

    Ok(deps)
}

pub fn parse_requirements_txt(path: &Path) -> Result<Vec<Dependency>> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    let mut deps = Vec::new();
    for line in raw.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() || trimmed.starts_with('-') {
            continue;
        }
        if let Some((name, ver)) = split_py_spec(trimmed) {
            deps.push(Dependency {
                ecosystem: Ecosystem::PyPI,
                name,
                version: ver,
                source_file: "requirements.txt".to_string(),
            });
        }
    }
    Ok(deps)
}

pub fn parse_pyproject_toml(path: &Path) -> Result<Vec<Dependency>> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    let mut deps = Vec::new();
    let mut in_deps = false;
    for line in raw.lines() {
        let t = line.trim();
        if t.starts_with("dependencies") && t.contains('[') {
            in_deps = true;
            if t.contains(']') {
                extract_quoted_py_specs(t, &mut deps, "pyproject.toml");
                in_deps = false;
            }
            continue;
        }
        if in_deps {
            extract_quoted_py_specs(t, &mut deps, "pyproject.toml");
            if t.contains(']') {
                in_deps = false;
            }
        }
    }
    Ok(deps)
}

fn extract_quoted_py_specs(line: &str, deps: &mut Vec<Dependency>, source: &str) {
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' || c == '\'' {
            let quote = c;
            let mut spec = String::new();
            for ch in chars.by_ref() {
                if ch == quote {
                    break;
                }
                spec.push(ch);
            }
            if let Some((name, ver)) = split_py_spec(spec.trim()) {
                deps.push(Dependency {
                    ecosystem: Ecosystem::PyPI,
                    name,
                    version: ver,
                    source_file: source.to_string(),
                });
            }
        }
    }
}

fn split_py_spec(spec: &str) -> Option<(String, String)> {
    for sep in ["==", ">=", "~=", "<=", "!=", ">", "<"] {
        if let Some((left, right)) = spec.split_once(sep) {
            let name = left.split('[').next().unwrap_or(left).trim().to_string();
            let ver = right.split(',').next().unwrap_or(right).trim().to_string();
            if !name.is_empty() && !ver.is_empty() {
                return Some((name, ver));
            }
        }
    }
    None
}

pub fn parse_pom_xml(path: &Path) -> Result<Vec<Dependency>> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    let mut deps = Vec::new();
    for block in raw.split("<dependency>").skip(1) {
        let end = block.find("</dependency>").unwrap_or(block.len());
        let chunk = &block[..end];
        let group = extract_xml_tag(chunk, "groupId");
        let artifact = extract_xml_tag(chunk, "artifactId");
        let version = extract_xml_tag(chunk, "version");
        if let (Some(a), Some(v)) = (artifact, version) {
            let name = match group {
                Some(g) => format!("{g}:{a}"),
                None => a,
            };
            deps.push(Dependency {
                ecosystem: Ecosystem::Maven,
                name,
                version: v,
                source_file: "pom.xml".to_string(),
            });
        }
    }
    Ok(deps)
}

fn extract_xml_tag(chunk: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = chunk.find(&open)? + open.len();
    let end = chunk[start..].find(&close)? + start;
    Some(chunk[start..end].trim().to_string())
}

pub fn parse_cargo_lock(path: &Path) -> Result<Vec<Dependency>> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    let mut deps = Vec::new();
    let mut cur_name: Option<String> = None;
    let mut cur_ver: Option<String> = None;

    for line in raw.lines() {
        let t = line.trim();
        if t == "[[package]]" {
            if let (Some(n), Some(v)) = (cur_name.take(), cur_ver.take()) {
                deps.push(Dependency {
                    ecosystem: Ecosystem::Cargo,
                    name: n,
                    version: v,
                    source_file: "Cargo.lock".to_string(),
                });
            }
        } else if let Some(rest) = t.strip_prefix("name = ") {
            cur_name = Some(rest.trim_matches('"').to_string());
        } else if let Some(rest) = t.strip_prefix("version = ") {
            cur_ver = Some(rest.trim_matches('"').to_string());
        }
    }
    if let (Some(n), Some(v)) = (cur_name, cur_ver) {
        deps.push(Dependency {
            ecosystem: Ecosystem::Cargo,
            name: n,
            version: v,
            source_file: "Cargo.lock".to_string(),
        });
    }
    Ok(deps)
}

pub fn parse_dockerfile(path: &Path) -> Result<Vec<Dependency>> {
    let raw =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    let mut deps = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("FROM ").or_else(|| t.strip_prefix("from ")) {
            let image = rest.split_whitespace().next().unwrap_or("");
            if let Some((img, tag)) = image.split_once(':') {
                let base = img.rsplit('/').next().unwrap_or(img).to_ascii_lowercase();
                if matches!(
                    base.as_str(),
                    "node" | "python" | "openjdk" | "eclipse-temurin"
                ) {
                    deps.push(Dependency {
                        ecosystem: Ecosystem::Runtime,
                        name: base,
                        version: tag.to_string(),
                        source_file: "Dockerfile".to_string(),
                    });
                }
            }
        }
    }
    Ok(deps)
}

/// Helper to collect source files recursively while skipping `.git`, `node_modules`, `target`, `.venv`.
pub fn collect_source_files(root: &Path, extensions: &[&str]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    walk_dir_recursive(root, extensions, &mut out);
    out
}

fn walk_dir_recursive(dir: &Path, extensions: &[&str], out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            ".git"
                | "node_modules"
                | "target"
                | ".venv"
                | "venv"
                | "__pycache__"
                | "dist"
                | "build"
        ) {
            continue;
        }
        if path.is_dir() {
            walk_dir_recursive(&path, extensions, out);
        } else if let Some(ext) = path.extension().and_then(|e| e.to_str())
            && extensions.contains(&ext)
        {
            out.push(path);
        }
    }
}

//! Formatting helpers for scan tables, Markdown PR summaries, and DORA audit reports.

use crate::advisories::AdvisoryMatch;
use crate::sandbox::SimulationResult;

pub fn format_scan_table(matches: &[AdvisoryMatch]) -> String {
    if matches.is_empty() {
        return "PASS: No EOL runtimes or vulnerable packages detected.\n".to_string();
    }
    let mut out = String::new();
    out.push_str(&format!(
        "{:<18} {:<10} {:<26} {:<12} {:<12} {:<8} {}\n",
        "ADVISORY", "RISK", "PACKAGE", "CURRENT", "TARGET", "BUMP", "SOURCE"
    ));
    out.push_str(&"-".repeat(104));
    out.push('\n');
    for m in matches {
        out.push_str(&format!(
            "{:<18} {:<10} {:<26} {:<12} {:<12} {:<8} {}\n",
            m.advisory_id,
            format!("{:?}", m.risk).to_uppercase(),
            m.package,
            m.current_version,
            m.recommended_version,
            format!("{:?}", m.bump_kind),
            m.source_file
        ));
    }
    out
}

pub fn format_pr_markdown(matches: &[AdvisoryMatch], sim: &SimulationResult) -> String {
    let final_green = sim
        .post_codemod_tests_passed
        .unwrap_or(sim.post_upgrade_tests_passed);
    let status = if final_green {
        "VERIFIED GREEN"
    } else {
        "NEEDS MANUAL REVIEW"
    };

    let mut md = String::new();
    md.push_str(&format!(
        "## Automated EOL & Dependency Upgrade Report ({status})\n\n"
    ));
    md.push_str(&format!(
        "- **Upgrades applied:** {}\n- **Baseline tests:** {}\n- **Post-upgrade tests:** {}\n",
        sim.upgrades_attempted,
        if sim.baseline_tests_passed {
            "PASS"
        } else {
            "FAIL"
        },
        if sim.post_upgrade_tests_passed {
            "PASS"
        } else {
            "FAIL"
        }
    ));
    if let Some(cm_ok) = sim.post_codemod_tests_passed {
        md.push_str(&format!(
            "- **Post-codemod tests:** {} ({} file(s) updated)\n",
            if cm_ok { "PASS" } else { "FAIL" },
            sim.codemod_changes.len()
        ));
    }
    md.push_str(&format!(
        "- **Simulation duration:** {} ms\n\n",
        sim.duration_ms
    ));

    md.push_str("### Resolved Advisories\n\n");
    md.push_str("| Advisory | Risk | Package | Before | After | Source |\n");
    md.push_str("| :--- | :--- | :--- | :--- | :--- | :--- |\n");
    for m in matches {
        md.push_str(&format!(
            "| `{}` | `{:?}` | `{}` | `{}` | `{}` | `{}` |\n",
            m.advisory_id,
            m.risk,
            m.package,
            m.current_version,
            m.recommended_version,
            m.source_file
        ));
    }

    if !sim.unified_diff.trim().is_empty() {
        md.push_str("\n### Minimal Verified Diff\n\n```diff\n");
        md.push_str(&sim.unified_diff);
        if !sim.unified_diff.ends_with('\n') {
            md.push('\n');
        }
        md.push_str("```\n");
    }
    md
}

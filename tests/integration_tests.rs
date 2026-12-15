use eol_sim::advisories::{RiskLevel, load_advisories, match_advisories};
use eol_sim::codemods::apply_codemods;
use eol_sim::parsers::scan_repo_dependencies;
use eol_sim::sandbox::simulate_upgrades;
use eol_sim::semver::{BumpKind, SemVer};
use std::fs;
use std::process::Command;
use tempfile::tempdir;

#[test]
fn semver_parsing_and_bump_classification() {
    let v1 = SemVer::parse_loose("^4.17.15").unwrap();
    let v2 = SemVer::parse_loose("4.17.21").unwrap();
    let v3 = SemVer::parse_loose("5.0.0").unwrap();
    assert_eq!(v1.bump_to(&v2), BumpKind::Patch);
    assert_eq!(v1.bump_to(&v3), BumpKind::Major);
    assert!(SemVer::parse_loose("v18.19.0").unwrap() < SemVer::parse_loose("20.0.0").unwrap());
}

#[test]
fn scans_multi_ecosystem_manifests_and_flags_eol_and_cves() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("package.json"),
        r#"{"dependencies": {"express": "^4.18.2", "lodash": "4.17.15"}}"#,
    )
    .unwrap();
    fs::write(
        dir.path().join("requirements.txt"),
        "pydantic==1.10.14\nrequests==2.31.0\n",
    )
    .unwrap();
    fs::write(dir.path().join(".nvmrc"), "18.19.0\n").unwrap();
    fs::write(
        dir.path().join("pom.xml"),
        "<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>",
    )
    .unwrap();

    let deps = scan_repo_dependencies(dir.path()).unwrap();
    let rules = load_advisories(None).unwrap();
    let matches = match_advisories(&deps, &rules);

    assert!(
        matches
            .iter()
            .any(|m| m.advisory_id == "EOL-NODE-18" && m.risk == RiskLevel::Eol)
    );
    assert!(
        matches
            .iter()
            .any(|m| m.advisory_id == "CVE-2021-23337" && m.risk == RiskLevel::Critical)
    );
    assert!(matches.iter().any(|m| m.advisory_id == "EOL-PYDANTIC-1"));
    assert!(matches.iter().any(|m| m.advisory_id == "CVE-2021-44228"));
}

#[test]
fn codemod_engine_rewrites_pydantic_and_jakarta_cleanly() {
    let dir = tempdir().unwrap();
    let py = dir.path().join("app.py");
    let java = dir.path().join("Controller.java");
    fs::write(&py, "data = user.dict()\nobj = User.parse_obj(raw)\n").unwrap();
    fs::write(&java, "import javax.servlet.http.HttpServlet;\n").unwrap();

    let changes = apply_codemods(dir.path(), &["auto".to_string()], false).unwrap();
    assert_eq!(changes.len(), 2);
    assert!(fs::read_to_string(&py).unwrap().contains(".model_dump()"));
    assert!(
        fs::read_to_string(&py)
            .unwrap()
            .contains(".model_validate(raw)")
    );
    assert!(
        fs::read_to_string(&java)
            .unwrap()
            .contains("import jakarta.servlet.http.HttpServlet;")
    );
}

#[test]
fn isolated_worktree_simulation_recovers_broken_upgrade_via_codemod_without_mutating_repo() {
    let dir = tempdir().unwrap();
    let root = dir.path();

    fs::write(root.join("requirements.txt"), "pydantic==1.10.14\n").unwrap();
    fs::write(
        root.join("models.py"),
        "def dump(u):\n    return u.dict()\n",
    )
    .unwrap();
    fs::write(
        root.join("check.py"),
        "import pathlib, sys\nreq = pathlib.Path('requirements.txt').read_text()\nsrc = pathlib.Path('models.py').read_text()\nlegacy_api = '.' + 'dict('\nif 'pydantic==2.' in req and legacy_api in src:\n    sys.exit(1)\n",
    )
    .unwrap();

    for args in [
        vec!["init", "-q"],
        vec!["config", "user.email", "test@example.com"],
        vec!["config", "user.name", "Test"],
        vec!["add", "."],
        vec!["commit", "-q", "-m", "init"],
    ] {
        let out = Command::new("git")
            .args(&args)
            .current_dir(root)
            .output()
            .unwrap();
        assert!(out.status.success());
    }

    let deps = scan_repo_dependencies(root).unwrap();
    let rules = load_advisories(None).unwrap();
    let matches = match_advisories(&deps, &rules);

    let sim = simulate_upgrades(
        root,
        &matches,
        &["python3".to_string(), "check.py".to_string()],
        true,
    )
    .unwrap();

    assert!(sim.baseline_tests_passed);
    assert!(!sim.post_upgrade_tests_passed);
    assert_eq!(sim.post_codemod_tests_passed, Some(true));
    assert!(sim.unified_diff.contains("pydantic==2.10.0"));
    assert!(sim.unified_diff.contains(".model_dump()"));

    // Verify developer's working tree was NEVER mutated!
    assert_eq!(
        fs::read_to_string(root.join("requirements.txt")).unwrap(),
        "pydantic==1.10.14\n"
    );
    assert!(
        fs::read_to_string(root.join("models.py"))
            .unwrap()
            .contains(".dict()")
    );
}

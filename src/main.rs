use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use eol_sim::advisories::{RiskLevel, load_advisories, match_advisories};
use eol_sim::codemods::{apply_codemods, available_rules};
use eol_sim::parsers::scan_repo_dependencies;
use eol_sim::report::{format_pr_markdown, format_scan_table};
use eol_sim::sandbox::simulate_upgrades;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::time::Instant;

#[derive(Parser)]
#[command(
    name = "eol-sim",
    version,
    about = "End-of-Life (EOL) & dependency upgrade simulator with isolated git worktree sandboxing and deterministic codemods"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Copy, Clone, ValueEnum)]
enum OutputFormat {
    Table,
    Json,
}

#[derive(Copy, Clone, ValueEnum)]
enum FailLevel {
    Medium,
    High,
    Critical,
    Eol,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a repository's lockfiles and runtime pins for EOL frameworks and CVEs
    Scan {
        /// Repository path to scan
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Optional custom JSON advisory database overlay
        #[arg(long)]
        advisories: Option<PathBuf>,
        /// Output format
        #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
        format: OutputFormat,
        /// Exit non-zero if any finding meets or exceeds this risk level
        #[arg(long, value_enum)]
        fail_on: Option<FailLevel>,
    },
    /// Simulate dependency upgrades inside an isolated git worktree and verify with tests
    Simulate {
        /// Repository path (must be a git repository)
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Optional custom JSON advisory database overlay
        #[arg(long)]
        advisories: Option<PathBuf>,
        /// Automatically apply breaking-change codemods if the upgrade breaks tests
        #[arg(long)]
        apply_codemods: bool,
        /// Optional path to write the verified unified `.patch` diff
        #[arg(long)]
        output_patch: Option<PathBuf>,
        /// Output report as JSON instead of Markdown
        #[arg(long)]
        json: bool,
        /// Test command and arguments to run inside the isolated sandbox (after `--`)
        #[arg(last = true, required = true)]
        test_cmd: Vec<String>,
    },
    /// Run deterministic breaking-change codemods directly on a repository
    Codemod {
        /// Repository path
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Rule pack ID (`auto`, `pydantic-v1-to-v2`, `express-4-to-5`, `javax-to-jakarta`, `node-buffer-url`)
        #[arg(long, default_value = "auto")]
        rule: String,
        /// Preview changes without modifying files
        #[arg(long)]
        dry_run: bool,
    },
    /// Run a self-contained end-to-end legacy upgrade simulation demo in a temp git repo
    Demo,
    /// Benchmark lockfile parsing and advisory matching speed
    Bench {
        /// Number of scan iterations
        #[arg(long, default_value_t = 5_000)]
        iterations: usize,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Scan {
            path,
            advisories,
            format,
            fail_on,
        } => {
            let deps = scan_repo_dependencies(&path)?;
            let rules = load_advisories(advisories.as_deref())?;
            let matches = match_advisories(&deps, &rules);

            match format {
                OutputFormat::Table => print!("{}", format_scan_table(&matches)),
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&matches)?),
            }

            if let Some(level) = fail_on {
                let threshold = match level {
                    FailLevel::Medium => RiskLevel::Medium,
                    FailLevel::High => RiskLevel::High,
                    FailLevel::Critical => RiskLevel::Critical,
                    FailLevel::Eol => RiskLevel::Eol,
                };
                if matches.iter().any(|m| m.risk >= threshold) {
                    return Ok(ExitCode::from(1));
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Simulate {
            path,
            advisories,
            apply_codemods: enable_codemods,
            output_patch,
            json: as_json,
            test_cmd,
        } => {
            let deps = scan_repo_dependencies(&path)?;
            let rules = load_advisories(advisories.as_deref())?;
            let matches = match_advisories(&deps, &rules);

            let sim = simulate_upgrades(&path, &matches, &test_cmd, enable_codemods)?;

            if let Some(patch_path) = output_patch {
                fs::write(&patch_path, &sim.unified_diff).with_context(|| {
                    format!("failed to write patch to {}", patch_path.display())
                })?;
            }

            if as_json {
                println!("{}", serde_json::to_string_pretty(&sim)?);
            } else {
                print!("{}", format_pr_markdown(&matches, &sim));
            }

            let final_green = sim
                .post_codemod_tests_passed
                .unwrap_or(sim.post_upgrade_tests_passed);
            Ok(if final_green {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        Commands::Codemod {
            path,
            rule,
            dry_run,
        } => {
            let changes = apply_codemods(&path, &[rule], dry_run)?;
            if changes.is_empty() {
                println!(
                    "No matching patterns found. Available rule packs: {}",
                    available_rules().join(", ")
                );
            } else {
                for c in &changes {
                    println!(
                        "[{}] {} ({} replacement(s){})",
                        c.rule_id,
                        c.file,
                        c.replacements,
                        if dry_run { ", dry-run" } else { "" }
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Demo => {
            run_demo()?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Bench { iterations } => {
            run_bench(iterations)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn run_demo() -> Result<()> {
    println!("=== eol-sim Isolated EOL Upgrade Simulator Demo ===\n");

    let base = std::env::temp_dir().join(format!("eol-sim-demo-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base)?;

    // Create a realistic legacy Python/Pydantic v1 repository with a self-contained test suite
    fs::write(
        base.join("requirements.txt"),
        "pydantic==1.10.14\nrequests==2.31.0\n",
    )?;
    fs::write(base.join(".python-version"), "3.8.18\n")?;
    fs::write(
        base.join("models.py"),
        "class User:\n    def __init__(self, name):\n        self.name = name\n    def model_dump(self):\n        return {'name': self.name}\n\ndef serialize_user(u):\n    return u.dict()\n",
    )?;
    // Test suite checks compatibility with the version pinned in requirements.txt:
    // On pydantic 1.x `.dict()` is expected; on pydantic 2.x `.model_dump()` is required!
    fs::write(
        base.join("test_models.py"),
        "import pathlib, sys\nreq = pathlib.Path('requirements.txt').read_text()\nsrc = pathlib.Path('models.py').read_text()\nlegacy_api = '.' + 'dict('\nif 'pydantic==2.' in req:\n    if legacy_api in src:\n        print('FAIL: Pydantic v2 removed legacy .dict() API; use .model_dump()')\n        sys.exit(1)\n    print('PASS: Pydantic v2 API compatible')\nelse:\n    print('PASS: Legacy Pydantic v1 baseline')\n",
    )?;

    // Initialize git repository
    for args in [
        vec!["init", "-q"],
        vec!["config", "user.email", "demo@example.com"],
        vec!["config", "user.name", "eol-sim Demo"],
        vec!["add", "."],
        vec!["commit", "-q", "-m", "Initial legacy service"],
    ] {
        let out = Command::new("git")
            .args(&args)
            .current_dir(&base)
            .output()?;
        if !out.status.success() {
            anyhow::bail!(
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    println!("[1/3] Scanning legacy repository for EOL runtimes & vulnerable packages...");
    let deps = scan_repo_dependencies(&base)?;
    let rules = load_advisories(None)?;
    let matches = match_advisories(&deps, &rules);
    print!("{}", format_scan_table(&matches));
    println!();

    println!(
        "[2/3] Running isolated git worktree upgrade simulation (with auto-codemod recovery)..."
    );
    let test_cmd = vec!["python3".to_string(), "test_models.py".to_string()];
    let sim = simulate_upgrades(&base, &matches, &test_cmd, true)?;

    println!("[3/3] Generated Verified Minimal-Diff PR Report:\n");
    print!("{}", format_pr_markdown(&matches, &sim));

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

fn run_bench(iterations: usize) -> Result<()> {
    let dir = std::env::temp_dir().join(format!("eol-sim-bench-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    fs::write(
        dir.join("package.json"),
        r#"{"dependencies":{"express":"^4.18.2","lodash":"4.17.15","axios":"0.27.2"}}"#,
    )?;
    fs::write(
        dir.join("requirements.txt"),
        "pydantic==1.10.14\nrequests==2.31.0\ndjango==3.2.25\n",
    )?;
    fs::write(dir.join(".nvmrc"), "18.19.0\n")?;

    let rules = load_advisories(None)?;
    let mut samples_ns = Vec::with_capacity(iterations);

    for _ in 0..iterations {
        let t0 = Instant::now();
        let deps = scan_repo_dependencies(&dir)?;
        let matches = match_advisories(&deps, &rules);
        debug_assert!(!matches.is_empty());
        samples_ns.push(t0.elapsed().as_nanos() as u64);
    }

    let _ = fs::remove_dir_all(&dir);
    samples_ns.sort_unstable();
    let pct = |p: f64| -> f64 {
        let idx = ((samples_ns.len() as f64 * p) as usize).min(samples_ns.len().saturating_sub(1));
        samples_ns[idx] as f64 / 1000.0
    };

    println!("=== eol-sim Benchmark ({iterations} full multi-ecosystem scans) ===");
    println!(
        "Multi-Lockfile EOL + CVE Scan | p50: {:6.2} µs | p95: {:6.2} µs | p99: {:6.2} µs",
        pct(0.50),
        pct(0.95),
        pct(0.99)
    );
    Ok(())
}

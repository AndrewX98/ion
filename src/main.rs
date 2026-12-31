mod aur;
mod classify;
mod doctor;
mod elf;
mod pacman;
mod paths;
mod store;
mod ui;

use anyhow::{Result, anyhow, bail};
use clap::builder::styling::{Color, RgbColor, Style, Styles};
use clap::{Parser, Subcommand};
use pacman::{PacmanConfig, SyncDb, describe_size};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};
use ui::{Cell, Table, Tone};

const STYLES: Styles = Styles::styled()
    .header(
        Style::new()
            .fg_color(Some(Color::Rgb(RgbColor(214, 137, 92))))
            .bold(),
    )
    .usage(
        Style::new()
            .fg_color(Some(Color::Rgb(RgbColor(214, 137, 92))))
            .bold(),
    )
    .literal(
        Style::new()
            .fg_color(Some(Color::Rgb(RgbColor(232, 226, 214))))
            .bold(),
    )
    .placeholder(Style::new().fg_color(Some(Color::Rgb(RgbColor(156, 148, 136)))))
    .error(
        Style::new()
            .fg_color(Some(Color::Rgb(RgbColor(214, 100, 88))))
            .bold(),
    )
    .valid(
        Style::new()
            .fg_color(Some(Color::Rgb(RgbColor(138, 170, 120))))
            .bold(),
    )
    .invalid(
        Style::new()
            .fg_color(Some(Color::Rgb(RgbColor(222, 170, 86))))
            .bold(),
    );

#[derive(Parser)]
#[command(
    name = "ion",
    version,
    styles = STYLES,
    about = "User-space app and library manager: extracts pacman packages into a deduplicated store, audits glibc/sonames, and migrates installed pacman apps without re-downloading."
)]
struct Cli {
    /// Show verbose output from external tools such as makepkg during AUR builds
    #[arg(long, global = true)]
    verbose: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Search pacman repositories and the local ion store
    #[command(name = "search", alias = "s")]
    Search {
        /// Search query (name, description or provided soname)
        query: String,
        /// Maximum number of repository results
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
    /// Refresh pacman repository metadata into ion's cache (conditional: no download if unchanged)
    #[command(name = "sync", alias = "y")]
    Sync,
    /// Install a package from pacman repositories or the AUR into the ion store
    #[command(name = "install", alias = "i")]
    Install {
        /// Package name(s), optionally prefixed with `aur/` to force the AUR
        #[arg(required = true)]
        packages: Vec<String>,
        /// Reinstall even if already managed by ion
        #[arg(long)]
        reinstall: bool,
    },
    /// Update ion-managed app(s) to the newest versions in the pacman repositories
    #[command(name = "update", alias = "u")]
    Update {
        /// App name(s) to update, or `all` for every installed app
        #[arg(required = true)]
        packages: Vec<String>,
    },
    /// Delete ion-managed app(s) and their unused store packages
    #[command(name = "delete", alias = "d")]
    Delete {
        /// App name(s) to delete
        #[arg(required = true)]
        packages: Vec<String>,
    },
    /// List apps installed in the ion store
    #[command(name = "list", alias = "l")]
    List,
    /// Check for pacman packages that still overlap ion-managed apps
    #[command(name = "check", alias = "c")]
    Check,
    /// Repair the ion store: clean temp/orphan entries, relink loose files, re-wire apps
    #[command(name = "repair", alias = "r")]
    Repair,
    /// Maintain the ion download cache: `ion cache prune` removes archives and partial downloads
    #[command(name = "cache", alias = "k")]
    Cache {
        /// Cache action (default and only supported: prune)
        #[arg(default_value = "prune")]
        action: String,
    },
    /// Migrate an installed pacman package into the ion store, then remove it from pacman
    #[command(name = "migrate", alias = "m")]
    Migrate {
        /// Installed pacman package name(s)
        #[arg(required = true)]
        packages: Vec<String>,
        /// Extend an existing ion app's closure with the package(s) instead of
        /// creating new apps (e.g. optional plugins for an already-migrated app)
        #[arg(long, value_name = "APP")]
        into: Option<String>,
        /// Copy only; do not run pacman -Rns
        #[arg(long)]
        no_remove: bool,
        /// Proceed even if preflight classifies the package as KEEP-PACMAN
        #[arg(long)]
        force: bool,
    },
    /// Audit installed pacman packages for safe migration to ion, or check health:
    /// `ion doctor pacman` (host package manager) / `ion doctor ion` (ion store)
    #[command(name = "doctor", alias = "h")]
    Doctor {
        /// Optional package names; defaults to all explicitly installed packages.
        /// Use `pacman` or `ion` to run a health check instead of the migration audit.
        packages: Vec<String>,
    },
    /// Migrate all installed packages matching a doctor verdict class
    #[command(name = "apply", alias = "a")]
    Apply {
        /// Verdict class(es): safe, caution, toolchain, library, keep or all
        #[arg(required = true, value_name = "CLASS")]
        classes: Vec<String>,
        /// Copy only; do not run pacman -Rns
        #[arg(long)]
        no_remove: bool,
        /// Include hard-blocked KEEP-PACMAN packages
        #[arg(long)]
        force: bool,
    },
}

fn print_help() {
    println!(
        "User-space app and library manager: extracts pacman packages into a deduplicated store, audits glibc/sonames, and migrates installed pacman apps without re-downloading."
    );
    println!();
    println!(
        "{} {}",
        ui::paint("Usage:", ui::C_ACCENT, true),
        ui::paint("ion <COMMAND>", ui::C_TEXT, true)
    );
    println!();
    println!("{}", ui::paint("Commands:", ui::C_ACCENT, true));
    let rows = [
        (
            "search",
            Some("s"),
            "Search pacman repositories and the local ion store",
        ),
        (
            "sync",
            Some("y"),
            "Refresh repository metadata now (conditional: unchanged repos download nothing)",
        ),
        (
            "install",
            Some("i"),
            "Install a package from pacman repositories or the AUR into the ion store",
        ),
        (
            "update",
            Some("u"),
            "Update ion-managed app(s) to the newest repo versions (`ion u all` for every app)",
        ),
        (
            "delete",
            Some("d"),
            "Delete ion-managed app(s) and their unused store packages",
        ),
        ("list", Some("l"), "List apps installed in the ion store"),
        (
            "check",
            Some("c"),
            "Check for pacman packages that still overlap ion-managed apps",
        ),
        (
            "repair",
            Some("r"),
            "Repair the ion store: clean temp/orphan entries, relink loose files, re-wire apps",
        ),
        (
            "cache",
            Some("k"),
            "Maintain the download cache: `ion cache prune` removes archives and partial downloads",
        ),
        (
            "migrate",
            Some("m"),
            "Migrate an installed pacman package into the ion store, then remove it from pacman",
        ),
        (
            "doctor",
            Some("h"),
            "Audit installed packages, or check health: `ion doctor pacman` / `ion doctor ion`",
        ),
        (
            "apply",
            Some("a"),
            "Migrate all installed packages matching a doctor verdict class",
        ),
        (
            "help",
            None,
            "Print this message or the help of the given subcommand(s)",
        ),
    ];
    let labels: Vec<String> = rows
        .iter()
        .map(|(name, alias, _)| match alias {
            Some(a) => format!("{} ({})", name, a),
            None => name.to_string(),
        })
        .collect();
    let width = labels.iter().map(|l| l.len()).max().unwrap_or(0);
    for (label, (name, alias, desc)) in labels.iter().zip(rows.iter()) {
        let pad = width.saturating_sub(label.len());
        let styled = match alias {
            Some(a) => format!(
                "{}{}",
                ui::paint(name, ui::C_TEXT, true),
                ui::muted(format!(" ({})", a))
            ),
            None => ui::paint(name, ui::C_TEXT, true),
        };
        println!("  {}{}  {}", styled, " ".repeat(pad), desc);
    }
    println!();
    println!("{}", ui::paint("Options:", ui::C_ACCENT, true));
    println!(
        "  {}     Print help",
        ui::paint("-h, --help", ui::C_TEXT, true)
    );
    println!(
        "  {}  Print version",
        ui::paint("-V, --version", ui::C_TEXT, true)
    );
    println!(
        "  {}  Show verbose output from external tools during AUR builds",
        ui::paint("    --verbose", ui::C_TEXT, true)
    );
}

fn main() {
    // Behave like a normal Unix CLI when stdout is closed early (e.g. `ion --help | head`).
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 1 || (args.len() == 2 && matches!(args[1].as_str(), "-h" | "--help" | "help"))
    {
        print_help();
        return;
    }
    let cli = Cli::parse();
    let verbose = cli.verbose;
    // All commands that mutate state.json, the store, wrappers or pacman must
    // hold the store lock so two ion processes cannot race each other.
    let lock_res = match &cli.cmd {
        Cmd::Sync
        | Cmd::Install { .. }
        | Cmd::Update { .. }
        | Cmd::Delete { .. }
        | Cmd::Migrate { .. }
        | Cmd::Apply { .. }
        | Cmd::Repair
        | Cmd::Cache { .. } => Some(paths::acquire_lock()),
        _ => None,
    };
    let _lock = match lock_res {
        Some(Ok(lock)) => Some(lock),
        Some(Err(e)) => {
            eprintln!(
                "  {} {}",
                ui::tag("error", ui::C_ERR),
                ui::paint(format!("{:#}", e), ui::C_ERR, false)
            );
            std::process::exit(1);
        }
        None => None,
    };
    let res = match cli.cmd {
        Cmd::Search { query, limit } => cmd_search(&query, limit),
        Cmd::Sync => cmd_sync(),
        Cmd::Install {
            packages,
            reinstall,
        } => cmd_install(&packages, reinstall, verbose),
        Cmd::Update { packages } => cmd_update(&packages, verbose),
        Cmd::Delete { packages } => cmd_delete(&packages),
        Cmd::List => cmd_list(),
        Cmd::Check => cmd_check(),
        Cmd::Repair => cmd_repair(),
        Cmd::Cache { action } => cmd_cache(&action),
        Cmd::Migrate {
            packages,
            into,
            no_remove,
            force,
        } => cmd_copy(&packages, into.as_deref(), no_remove, force),
        Cmd::Doctor { packages } => cmd_doctor(&packages),
        Cmd::Apply {
            classes,
            no_remove,
            force,
        } => cmd_apply(&classes, no_remove, force),
    };
    if let Err(e) = res {
        eprintln!(
            "  {} {}",
            ui::tag("error", ui::C_ERR),
            ui::paint(format!("{:#}", e), ui::C_ERR, false)
        );
        std::process::exit(1);
    }
}

fn plural(n: usize, word: &str) -> String {
    if n == 1 {
        format!("{} {}", n, word)
    } else {
        format!("{} {}s", n, word)
    }
}

fn download_job_count() -> usize {
    std::env::var("ION_DOWNLOAD_JOBS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(4)
        .clamp(1, 16)
}

fn cmd_sync() -> Result<()> {
    paths::ensure_dirs()?;
    title_cmd("sync", "", "repository metadata");
    let summary = pacman::sync_now()?;
    let bytes: u64 = summary.updated.iter().map(|(_, b)| *b).sum();
    let mut parts: Vec<String> = Vec::new();
    if summary.updated.is_empty() {
        parts.push(format!(
            "{} repo(s) checked, nothing downloaded",
            summary.checked
        ));
    } else {
        parts.push(format!(
            "{} updated ({})",
            summary.updated.len(),
            describe_size(bytes)
        ));
        parts.push(format!("{} up to date", summary.unchanged));
    }
    if summary.adopted > 0 {
        parts.push(format!("{} adopted from system", summary.adopted));
    }
    if summary.failed > 0 {
        parts.push(format!("{} failed", summary.failed));
    }
    let (tag, color) = if summary.failed > 0 {
        ("warn", ui::C_WARN)
    } else {
        ("ok", ui::C_OK)
    };
    let state = if summary.updated.is_empty() && summary.failed == 0 {
        "metadata up to date"
    } else {
        "metadata synced"
    };
    println!(
        "  {} {}  {}",
        ui::tag(tag, color),
        ui::bold(state),
        ui::muted(parts.join(" · "))
    );
    if summary.failed > 0 {
        bail!(
            "{} repo(s) unreachable; cached metadata kept",
            summary.failed
        );
    }
    Ok(())
}

fn title_cmd(cmd: &str, args: &str, note: &str) {
    let mut line = format!("  {}", ui::paint(cmd, ui::C_ACCENT, true));
    if !args.is_empty() {
        line.push_str(&format!("  {}", ui::accent(args)));
    }
    if !note.is_empty() {
        line.push_str(&format!("  {}", ui::muted(note)));
    }
    println!("{}", line);
}

fn cmd_search(query: &str, limit: usize) -> Result<()> {
    let q = query.to_lowercase();
    let local = pacman::load_local_db().unwrap_or_default();
    let state = store::load_state().unwrap_or_default();
    let stored = store::store_package_ids();
    let db = SyncDb::load()?;
    let (mut aur_hits, aur_err) = match aur::Client::from_env().search(query) {
        Ok(v) => (v, None),
        Err(e) => (Vec::new(), Some(format!("{:#}", e))),
    };
    let aur_score = |p: &aur::AurPkg| -> u8 {
        let name_l = p.name.to_lowercase();
        let desc_l = p.desc.to_lowercase();
        if name_l == q {
            0
        } else if name_l.starts_with(&q) {
            1
        } else if name_l.contains(&q) {
            2
        } else if p
            .provides
            .iter()
            .any(|x| pacman::dep_name(x).to_lowercase().contains(&q))
        {
            3
        } else if desc_l.contains(&q) {
            4
        } else {
            5
        }
    };
    aur_hits.sort_by(|a, b| {
        aur_score(a)
            .cmp(&aur_score(b))
            .then_with(|| {
                b.popularity
                    .partial_cmp(&a.popularity)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.name.cmp(&b.name))
    });

    let mut hits: Vec<(u8, &pacman::PkgMeta)> = Vec::new();
    for m in db.by_name.values() {
        let name_l = m.name.to_lowercase();
        let desc_l = m.desc.to_lowercase();
        let score = if name_l == q {
            0
        } else if name_l.starts_with(&q) {
            1
        } else if name_l.contains(&q) {
            2
        } else if m
            .provides
            .iter()
            .any(|p| pacman::dep_name(p).to_lowercase().contains(&q))
        {
            3
        } else if desc_l.contains(&q) {
            4
        } else {
            continue;
        };
        hits.push((score, m));
    }
    hits.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.name.cmp(&b.1.name)));

    let mut store_hits: Vec<String> = stored
        .iter()
        .filter(|id| id.to_lowercase().contains(&q))
        .cloned()
        .collect();
    store_hits.sort();

    let total = store_hits.len() + hits.len() + aur_hits.len();
    if total == 0 {
        println!(
            "  {} {} {}",
            ui::tag("none", ui::C_WARN),
            ui::bold("no matches"),
            ui::muted(format!("for \"{}\"", query))
        );
        if let Some(e) = &aur_err {
            println!(
                "  {} {}",
                ui::tag("warn", ui::C_WARN),
                ui::muted(format!("AUR search failed: {}", e))
            );
        }
        return Ok(());
    }
    title_cmd(
        "search",
        &format!("\"{}\"", query),
        &format!("{} results", total),
    );

    let mut table = Table::new(&["PACKAGE", "VERSION", "SIZE", "STATE", "DESCRIPTION"])
        .right_col(2)
        .max_col(0, 34)
        .max_col(1, 18)
        .max_col(2, 10)
        .max_col(3, 9);

    // name lookup for splitting store package ids
    let mut known_names: Vec<String> = local.keys().cloned().collect();
    known_names.extend(db.by_name.keys().cloned());
    known_names.sort_by_key(|n| std::cmp::Reverse(n.len()));

    for id in store_hits.iter().take(limit) {
        let (pkg, ver) = known_names
            .iter()
            .find_map(|n| {
                id.strip_prefix(&format!("{}-", n))
                    .map(|v| (n.clone(), v.to_string()))
            })
            .unwrap_or_else(|| (id.clone(), "—".to_string()));
        let is_top = state
            .installed
            .values()
            .any(|a| a.packages.first().map(|p| p == id).unwrap_or(false));
        let is_dep = state
            .installed
            .values()
            .any(|a| a.packages.iter().any(|p| p == id));
        let (badge, tone) = if is_top {
            ("ion", Tone::Accent2)
        } else if is_dep {
            ("dep", Tone::Accent)
        } else {
            ("local", Tone::Muted)
        };
        let size = store::dir_size(&paths::store_dir().join(id));
        table.push(vec![
            Cell::new(format!("store/{}", pkg))
                .tone(Tone::Accent)
                .bold(),
            Cell::new(ver).muted(),
            Cell::new(describe_size(size)).muted(),
            Cell::new(badge).tone(tone).bold(),
            Cell::new("local store").muted(),
        ]);
    }

    for (_, m) in hits.iter().take(limit) {
        let state_cell = if state.installed.contains_key(&m.name) {
            Cell::new("ion").tone(Tone::Accent2).bold()
        } else if local.contains_key(&m.name) {
            Cell::new("system").tone(Tone::Success).bold()
        } else {
            Cell::new("")
        };
        table.push(vec![
            Cell::new(format!("{}/{}", m.repo, m.name))
                .tone(Tone::Accent)
                .bold(),
            Cell::new(&m.version).muted(),
            Cell::new(describe_size(m.csize)).muted(),
            state_cell,
            Cell::new(&m.desc).muted(),
        ]);
    }
    for a in aur_hits.iter().take(limit) {
        let state_cell = if state.installed.contains_key(&a.name) {
            Cell::new("ion").tone(Tone::Accent2).bold()
        } else if local.contains_key(&a.name) {
            Cell::new("system").tone(Tone::Success).bold()
        } else {
            Cell::new("")
        };
        let desc = if a.out_of_date.is_some() {
            format!("{} (out of date)", a.desc)
        } else {
            a.desc.clone()
        };
        table.push(vec![
            Cell::new(format!("aur/{}", a.name))
                .tone(Tone::Accent)
                .bold(),
            Cell::new(&a.version).muted(),
            Cell::new("—").muted(),
            state_cell,
            Cell::new(desc).muted(),
        ]);
    }
    table.print(2);
    if let Some(e) = &aur_err {
        println!(
            "  {} {}",
            ui::tag("warn", ui::C_WARN),
            ui::muted(format!("AUR search failed: {}", e))
        );
    }
    Ok(())
}

fn verdict_badge(v: classify::Verdict) -> (&'static str, Tone) {
    match v {
        classify::Verdict::Safe => ("SAFE", Tone::Success),
        classify::Verdict::Caution => ("CAUTION", Tone::Warn),
        classify::Verdict::Toolchain => ("TOOLCHAIN", Tone::Accent2),
        classify::Verdict::Library => ("LIBRARY", Tone::Muted),
        classify::Verdict::Keep => ("KEEP", Tone::Error),
    }
}

fn verdict_rank(v: classify::Verdict) -> u8 {
    match v {
        classify::Verdict::Safe => 0,
        classify::Verdict::Caution => 1,
        classify::Verdict::Toolchain => 2,
        classify::Verdict::Library => 3,
        classify::Verdict::Keep => 4,
    }
}

fn cmd_doctor(targets: &[String]) -> Result<()> {
    if targets.len() == 1 {
        match targets[0].as_str() {
            "pacman" => return doctor::pacman_doctor(),
            "ion" => return doctor::ion_doctor(),
            _ => {}
        }
    }
    let mut reports = classify::doctor(targets)?;
    reports.sort_by(|a, b| {
        verdict_rank(a.verdict)
            .cmp(&verdict_rank(b.verdict))
            .then_with(|| b.size.cmp(&a.size))
            .then_with(|| b.total_size.cmp(&a.total_size))
            .then_with(|| a.name.cmp(&b.name))
    });
    title_cmd("doctor", "", &plural(reports.len(), "package"));

    let mut table = Table::new(&["VERDICT", "PACKAGE", "OWN SIZE", "TOTAL", "WHY"])
        .right_col(2)
        .right_col(3)
        .wrap_last(reports.len() <= 12)
        .max_col(0, 11)
        .max_col(1, 34)
        .max_col(2, 10)
        .max_col(3, 10);
    for r in &reports {
        let (badge, tone) = verdict_badge(r.verdict);
        table.push(vec![
            Cell::new(badge).tone(tone).bold(),
            Cell::new(&r.name).bold(),
            Cell::new(describe_size(r.size)).muted(),
            Cell::new(describe_size(r.total_size)).muted(),
            Cell::new(r.reasons.join(" · ")).muted(),
        ]);
    }
    table.print(2);

    let counts = |v: classify::Verdict| reports.iter().filter(|r| r.verdict == v).count();
    let parts = [
        (counts(classify::Verdict::Safe), "safe", Tone::Success),
        (counts(classify::Verdict::Caution), "caution", Tone::Warn),
        (
            counts(classify::Verdict::Toolchain),
            "toolchain",
            Tone::Accent2,
        ),
        (counts(classify::Verdict::Library), "library", Tone::Muted),
        (counts(classify::Verdict::Keep), "keep", Tone::Error),
    ];
    let mut line = Vec::new();
    for (n, label, tone) in parts {
        if n > 0 {
            let color = match tone {
                Tone::Success => ui::C_OK,
                Tone::Warn => ui::C_WARN,
                Tone::Accent2 => ui::C_ACCENT2,
                Tone::Muted => ui::C_MUTED,
                Tone::Error => ui::C_ERR,
                Tone::Accent => ui::C_ACCENT,
                Tone::Normal => ui::C_TEXT,
            };
            line.push(format!(
                "{} {}",
                ui::paint(n.to_string(), color, true),
                ui::muted(label)
            ));
        }
    }
    println!();
    println!("  {}", line.join("  "));
    Ok(())
}

struct InstallEnv {
    state: store::State,
    db: SyncDb,
    cfg: PacmanConfig,
    ctx: store::StoreCtx,
    verbose: bool,
}

impl InstallEnv {
    fn load(verbose: bool) -> Result<Self> {
        paths::ensure_dirs()?;
        Ok(Self {
            state: store::load_state()?,
            db: SyncDb::load()?,
            cfg: PacmanConfig::load()?,
            ctx: store::StoreCtx::new()?,
            verbose,
        })
    }
}

/// Parse an install argument. `aur/<pkg>` forces the AUR path and strips the
/// prefix; any other token is used as written.
fn parse_install_target(raw: &str) -> Result<(&str, bool)> {
    let prefix_len = 4;
    if raw.len() >= prefix_len
        && raw
            .get(..prefix_len)
            .map(|p| p.eq_ignore_ascii_case("aur/"))
            .unwrap_or(false)
    {
        let name = &raw[prefix_len..];
        if name.is_empty() || name.contains('/') {
            bail!("invalid AUR package name '{}'", raw);
        }
        return Ok((name, true));
    }
    if raw.contains('/') {
        bail!(
            "package '{}' has an unsupported prefix; use aur/<pkg> for the AUR or the plain package name",
            raw
        );
    }
    Ok((raw, false))
}

fn cmd_install(targets: &[String], reinstall: bool, verbose: bool) -> Result<()> {
    let mut env = InstallEnv::load(verbose)?;
    for raw in targets {
        let (name, target_aur) = parse_install_target(raw)?;
        install_one(&mut env, name, reinstall, target_aur)?;
    }
    Ok(())
}

#[derive(Default)]
struct MaterializeOutcome {
    newly_added: Vec<String>,
    downloaded_pkgs: usize,
    downloaded_bytes: u64,
    download_elapsed: Duration,
}

/// Download and extract every package in `plan` that is not already in the
/// store. Packages already present are reused silently.
#[allow(clippy::type_complexity)]
fn materialize_plan(
    env: &mut InstallEnv,
    plan: &[(pacman::PkgMeta, String)],
) -> Result<MaterializeOutcome> {
    let store_dir = paths::store_dir();
    let mut pending: Vec<(usize, pacman::PkgMeta)> = Vec::new();
    for (idx, (m, id)) in plan.iter().enumerate() {
        if !store_dir.join(id).is_dir() {
            pending.push((idx, m.clone()));
        }
    }

    let mut archives: HashMap<usize, pacman::ArchiveOutcome> = HashMap::new();
    let mut seen_outcome = MaterializeOutcome::default();
    if !pending.is_empty() {
        let total: u64 = pending.iter().map(|(_, m)| m.csize).sum();
        let cache_dir = paths::cache_dir();
        let n_jobs = download_job_count().min(pending.len());
        let queue = Arc::new(Mutex::new(
            pending
                .iter()
                .cloned()
                .collect::<VecDeque<(usize, pacman::PkgMeta)>>(),
        ));
        let progress_bytes = Arc::new(AtomicU64::new(0));
        let (tx, rx) = mpsc::channel::<(usize, Result<pacman::ArchiveOutcome>)>();
        let agent = pacman::new_http_agent();
        let start = Instant::now();
        let mut handles = Vec::new();
        for _ in 0..n_jobs {
            let queue = Arc::clone(&queue);
            let progress_bytes = Arc::clone(&progress_bytes);
            let tx = tx.clone();
            let agent = agent.clone();
            let cfg = env.cfg.clone();
            let cache_dir = cache_dir.clone();
            handles.push(std::thread::spawn(move || {
                loop {
                    let job = { queue.lock().unwrap().pop_front() };
                    let Some((idx, meta)) = job else { break };
                    let out =
                        pacman::obtain_archive(&meta, &cfg, &cache_dir, &agent, &mut |delta| {
                            progress_bytes.fetch_add(delta, Ordering::Relaxed);
                        });
                    if tx.send((idx, out)).is_err() {
                        break;
                    }
                }
            }));
        }
        drop(tx);

        let label = if pending.len() == 1 {
            pending[0].1.name.clone()
        } else {
            format!("download {}", pending.len())
        };
        let mut prog = if ui::progress_enabled(total) {
            let mut p = ui::Progress::new(&label, total);
            p.set(0);
            Some(p)
        } else {
            None
        };
        let mut first_err: Option<anyhow::Error> = None;
        let mut received = 0usize;
        while received < pending.len() {
            match rx.recv_timeout(Duration::from_millis(80)) {
                Ok((idx, res)) => {
                    received += 1;
                    match res {
                        Ok(out) => {
                            archives.insert(idx, out);
                        }
                        Err(e) => {
                            if first_err.is_none() {
                                first_err = Some(e);
                            }
                        }
                    }
                    if let Some(p) = prog.as_mut() {
                        p.set(progress_bytes.load(Ordering::Relaxed));
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if let Some(p) = prog.as_mut() {
                        p.set(progress_bytes.load(Ordering::Relaxed));
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        for h in handles {
            let _ = h.join();
        }
        seen_outcome.download_elapsed = start.elapsed();
        if let Some(e) = first_err {
            if let Some(p) = prog.as_mut() {
                p.clear();
            }
            return Err(e);
        }
        if received != pending.len() {
            if let Some(p) = prog.as_mut() {
                p.clear();
            }
            bail!("download workers stopped early");
        }
        if let Some(p) = prog.as_mut() {
            p.set(total);
            p.finish();
        }
    }

    let extract_res = (|| -> Result<()> {
        for (idx, m) in &pending {
            let out = archives
                .remove(idx)
                .ok_or_else(|| anyhow!("missing download for {}", m.name))?;
            let (_, id) = &plan[*idx];
            if out.downloaded {
                seen_outcome.downloaded_bytes += out.fetched_bytes;
                seen_outcome.downloaded_pkgs += 1;
                if out.resumed_bytes > 0 {
                    println!(
                        "  {} {} {}  {}",
                        ui::tag("ok", ui::C_OK),
                        ui::bold(&m.name),
                        ui::muted(&m.version),
                        ui::muted(format!(
                            "{} · resumed {}",
                            describe_size(m.csize),
                            describe_size(out.resumed_bytes)
                        ))
                    );
                } else {
                    println!(
                        "  {} {} {}  {}",
                        ui::tag("ok", ui::C_OK),
                        ui::bold(&m.name),
                        ui::muted(&m.version),
                        ui::muted(describe_size(m.csize))
                    );
                }
            } else {
                println!(
                    "  {} {} {}",
                    ui::tag("local", ui::C_MUTED),
                    ui::bold(&m.name),
                    ui::muted(&m.version)
                );
            }
            if env.ctx.extract_archive(&out.path, id)? {
                seen_outcome.newly_added.push(id.clone());
            }
        }
        Ok(())
    })();
    if let Err(e) = extract_res {
        for id in &seen_outcome.newly_added {
            let _ = std::fs::remove_dir_all(store_dir.join(id));
        }
        let _ = env.ctx.gc_objects();
        return Err(e);
    }
    Ok(seen_outcome)
}

fn install_one(env: &mut InstallEnv, name: &str, reinstall: bool, as_aur: bool) -> Result<()> {
    let store_dir = paths::store_dir();
    if let Some(existing) = env.state.installed.get(name)
        && !reinstall
    {
        println!(
            "  {} {} {}  {}",
            ui::tag("ok", ui::C_OK),
            ui::bold(name),
            ui::muted(&existing.version),
            ui::muted("already installed")
        );
        return Ok(());
    }
    let use_aur = as_aur
        || match env.state.installed.get(name) {
            Some(app) => app.source == "aur",
            None => env.db.find_by_name(name).is_none(),
        };
    if use_aur {
        return install_aur_one(env, name);
    }
    let closure = env.db.resolve_closure(name)?;
    title_cmd(name, "", &plural(closure.len(), "package"));

    // Plan: reuse any stored package (same or older version) instead of downloading.
    // An explicit --reinstall fetches the exact repo version of the root package,
    // so a refreshed sync DB can actually pull a new release; deps still reuse.
    let mut plan: Vec<(pacman::PkgMeta, String)> = Vec::new();
    for (i, m) in closure.iter().enumerate() {
        let id = if i == 0 && reinstall {
            m.id()
        } else if let Some((id, _ver)) = pacman::find_stored_package(&m.name, &m.version) {
            id
        } else {
            m.id()
        };
        plan.push((m.clone(), id));
    }

    let outcome = materialize_plan(env, &plan)?;
    let newly_added = outcome.newly_added;

    let dirs: Vec<std::path::PathBuf> = plan.iter().map(|(_, id)| store_dir.join(id)).collect();
    let audit_res = (|| -> Result<()> {
        let top_root = store_dir.join(&plan[0].1);
        store::normalize_absolute_needed(&dirs)?;
        store::normalize_absolute_symlinks(&dirs)?;
        let report = store::audit_closure(&top_root, &dirs)?;
        store::check_audit(&report, &format!("installing {}", name))?;
        store::print_audit_summary(&report);
        Ok(())
    })();
    if let Err(e) = audit_res {
        for id in &newly_added {
            let _ = std::fs::remove_dir_all(store_dir.join(id));
        }
        let _ = env.ctx.gc_objects();
        return Err(e);
    }

    let previous = env.state.installed.get(name).cloned();
    if let Some(prev) = &previous {
        store::remove_app_files(prev)?;
    }
    let closure_ids: Vec<String> = plan.iter().map(|(_, id)| id.clone()).collect();
    let top_id = plan[0].1.clone();
    let version = plan[0].0.version.clone();
    let app = store::wire_app(name, &version, &top_id, &closure_ids, "pacman-extract")?;
    env.state.installed.insert(name.to_string(), app);
    store::save_state(&env.state)?;
    if let Some(prev) = previous {
        let _ = store::purge_unused_packages(&env.state, &prev.packages)?;
    }
    let mut parts = vec![plural(closure_ids.len(), "pkg")];
    if outcome.downloaded_pkgs > 0 {
        parts.push(format!("{} fetched", outcome.downloaded_pkgs));
    }
    parts.push(format!("{} net", describe_size(outcome.downloaded_bytes)));
    if outcome.downloaded_bytes > 0 && !outcome.download_elapsed.is_zero() {
        let avg = outcome.downloaded_bytes as f64 / outcome.download_elapsed.as_secs_f64();
        parts.push(format!("{}/s avg", describe_size(avg as u64)));
    }
    println!(
        "  {} {} {}  {}",
        ui::tag("ok", ui::C_OK),
        ui::bold(name),
        ui::accent(&version),
        ui::muted(parts.join(" · "))
    );
    Ok(())
}

#[derive(Clone, Debug)]
enum ResolvedDep {
    Repo(String),
    Aur(String),
    Host,
}

fn host_satisfies(local: &HashMap<String, pacman::LocalPkg>, name: &str) -> bool {
    if local.contains_key(name) {
        return true;
    }
    local
        .values()
        .any(|p| p.provides.iter().any(|pr| pacman::dep_name(pr) == name))
}

struct DepResolver<'a> {
    db: &'a SyncDb,
    local: &'a HashMap<String, pacman::LocalPkg>,
    nodes: &'a BTreeMap<String, aur::AurPkg>,
    provides: &'a HashMap<String, String>,
    queried: &'a HashSet<String>,
}

impl DepResolver<'_> {
    fn resolve(&self, name: &str, is_make: bool) -> Option<ResolvedDep> {
        if pacman::is_host_pkg(name) {
            return Some(ResolvedDep::Host);
        }
        if is_make && host_satisfies(self.local, name) {
            return Some(ResolvedDep::Host);
        }
        if let Some(prov) = self.db.find_provider(name) {
            if pacman::is_host_pkg(&prov.name) {
                return Some(ResolvedDep::Host);
            }
            return Some(ResolvedDep::Repo(prov.name.clone()));
        }
        if self.nodes.contains_key(name) {
            return Some(ResolvedDep::Aur(name.to_string()));
        }
        if let Some(real) = self.provides.get(name) {
            return Some(ResolvedDep::Aur(real.clone()));
        }
        if !is_make && self.queried.contains(name) && host_satisfies(self.local, name) {
            return Some(ResolvedDep::Host);
        }
        None
    }
}

struct AurGraph {
    nodes: BTreeMap<String, aur::AurPkg>,
    runtime_edges: HashMap<String, Vec<ResolvedDep>>,
    make_edges: HashMap<String, Vec<ResolvedDep>>,
}

fn add_aur_node(
    nodes: &mut BTreeMap<String, aur::AurPkg>,
    provides: &mut HashMap<String, String>,
    pkg: aur::AurPkg,
) {
    for pr in &pkg.provides {
        let n = pacman::dep_name(pr);
        if n != pkg.name {
            provides
                .entry(n.to_string())
                .or_insert_with(|| pkg.name.clone());
        }
    }
    nodes.entry(pkg.name.clone()).or_insert(pkg);
}

fn resolve_aur_graph(
    db: &SyncDb,
    local: &HashMap<String, pacman::LocalPkg>,
    client: &aur::Client,
    root: &str,
) -> Result<AurGraph> {
    let root_pkg = client
        .info_many(&[root.to_string()])?
        .into_iter()
        .find(|p| p.name == root)
        .ok_or_else(|| anyhow!("package '{}' not found in pacman repositories or AUR", root))?;
    let mut nodes: BTreeMap<String, aur::AurPkg> = BTreeMap::new();
    let mut provides: HashMap<String, String> = HashMap::new();
    add_aur_node(&mut nodes, &mut provides, root_pkg);
    let mut queried: HashSet<String> = HashSet::new();
    let mut runtime_edges: HashMap<String, Vec<ResolvedDep>> = HashMap::new();
    let mut make_edges: HashMap<String, Vec<ResolvedDep>> = HashMap::new();
    let mut processed: HashSet<String> = HashSet::new();

    loop {
        let missing: Vec<String> = {
            let resolver = DepResolver {
                db,
                local,
                nodes: &nodes,
                provides: &provides,
                queried: &queried,
            };
            let mut set: BTreeSet<String> = BTreeSet::new();
            for (nname, node) in &nodes {
                if processed.contains(nname) {
                    continue;
                }
                for (specs, is_make) in [(&node.depends, false), (&node.make_depends, true)] {
                    for spec in specs {
                        let dn = pacman::dep_name(spec);
                        if resolver.resolve(dn, is_make).is_none() && !queried.contains(dn) {
                            set.insert(dn.to_string());
                        }
                    }
                }
            }
            set.into_iter().collect()
        };
        if !missing.is_empty() {
            for n in &missing {
                queried.insert(n.clone());
            }
            let found = client.info_many(&missing)?;
            let mut found_names = HashSet::new();
            for p in found {
                found_names.insert(p.name.clone());
                add_aur_node(&mut nodes, &mut provides, p);
            }
            for n in &missing {
                if found_names.contains(n) {
                    continue;
                }
                if let Some(p) = client.find_provider(n)? {
                    found_names.insert(p.name.clone());
                    add_aur_node(&mut nodes, &mut provides, p);
                }
            }
            continue;
        }

        let pending: Vec<(String, aur::AurPkg)> = nodes
            .iter()
            .filter(|(n, _)| !processed.contains(*n))
            .map(|(n, p)| (n.clone(), p.clone()))
            .collect();
        if pending.is_empty() {
            break;
        }
        for (nname, node) in pending {
            let resolver = DepResolver {
                db,
                local,
                nodes: &nodes,
                provides: &provides,
                queried: &queried,
            };
            let mut redges = Vec::new();
            for spec in &node.depends {
                let dn = pacman::dep_name(spec);
                let Some(r) = resolver.resolve(dn, false) else {
                    bail!(
                        "cannot resolve AUR dependency '{}' required by {}",
                        spec,
                        nname
                    );
                };
                redges.push(r);
            }
            let mut medges = Vec::new();
            for spec in &node.make_depends {
                let dn = pacman::dep_name(spec);
                let Some(r) = resolver.resolve(dn, true) else {
                    bail!(
                        "cannot resolve AUR make dependency '{}' required by {}",
                        spec,
                        nname
                    );
                };
                medges.push(r);
            }
            runtime_edges.insert(nname.clone(), redges);
            make_edges.insert(nname.clone(), medges);
            processed.insert(nname);
        }
    }
    Ok(AurGraph {
        nodes,
        runtime_edges,
        make_edges,
    })
}

#[allow(clippy::type_complexity)]
fn aur_build_order(graph: &AurGraph) -> Result<(Vec<String>, BTreeMap<String, BTreeSet<String>>)> {
    let mut base_pkgs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (name, pkg) in &graph.nodes {
        base_pkgs
            .entry(pkg.package_base.clone())
            .or_default()
            .insert(name.clone());
    }
    let mut base_deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (name, pkg) in &graph.nodes {
        let deps = base_deps.entry(pkg.package_base.clone()).or_default();
        for edges in [&graph.runtime_edges[name], &graph.make_edges[name]] {
            for e in edges {
                if let ResolvedDep::Aur(dep) = e
                    && let Some(dep_pkg) = graph.nodes.get(dep)
                    && dep_pkg.package_base != pkg.package_base
                {
                    deps.insert(dep_pkg.package_base.clone());
                }
            }
        }
    }
    fn visit(
        base: &str,
        base_deps: &BTreeMap<String, BTreeSet<String>>,
        base_pkgs: &BTreeMap<String, BTreeSet<String>>,
        state: &mut HashMap<String, u8>,
        stack: &mut Vec<String>,
        order: &mut Vec<String>,
    ) -> Result<()> {
        match state.get(base).copied() {
            Some(1) => {
                let mut cycle = stack.clone();
                cycle.push(base.to_string());
                bail!("AUR build dependency cycle: {}", cycle.join(" -> "));
            }
            Some(2) => return Ok(()),
            _ => {}
        }
        state.insert(base.to_string(), 1);
        stack.push(base.to_string());
        if let Some(deps) = base_deps.get(base) {
            for d in deps {
                visit(d, base_deps, base_pkgs, state, stack, order)?;
            }
        }
        stack.pop();
        state.insert(base.to_string(), 2);
        if base_pkgs.contains_key(base) {
            order.push(base.to_string());
        }
        Ok(())
    }
    let mut state: HashMap<String, u8> = HashMap::new();
    let mut order = Vec::new();
    let bases: Vec<String> = base_pkgs.keys().cloned().collect();
    for b in &bases {
        visit(
            b,
            &base_deps,
            &base_pkgs,
            &mut state,
            &mut Vec::new(),
            &mut order,
        )?;
    }
    Ok((order, base_pkgs))
}

fn aur_runtime_reachable(graph: &AurGraph, root: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut stack = vec![root.to_string()];
    while let Some(n) = stack.pop() {
        if !out.insert(n.clone()) {
            continue;
        }
        if let Some(edges) = graph.runtime_edges.get(&n) {
            for e in edges {
                if let ResolvedDep::Aur(d) = e
                    && graph.nodes.contains_key(d)
                {
                    stack.push(d.clone());
                }
            }
        }
    }
    out
}

fn repo_closure_for(
    db: &SyncDb,
    seeds: &BTreeSet<String>,
) -> Result<BTreeMap<String, pacman::PkgMeta>> {
    let mut out: BTreeMap<String, pacman::PkgMeta> = BTreeMap::new();
    for seed in seeds {
        for m in db.resolve_closure(seed)? {
            out.entry(m.name.clone()).or_insert(m);
        }
    }
    Ok(out)
}

fn install_aur_one(env: &mut InstallEnv, name: &str) -> Result<()> {
    let store_dir = paths::store_dir();
    let local = pacman::load_local_db()?;
    let client = aur::Client::from_env();
    let graph = resolve_aur_graph(&env.db, &local, &client, name)?;
    let root_node = graph
        .nodes
        .get(name)
        .ok_or_else(|| anyhow!("AUR package '{}' was not resolved", name))?
        .clone();
    if root_node.out_of_date.is_some() {
        println!(
            "  {} {} {}",
            ui::tag("warn", ui::C_WARN),
            ui::bold(name),
            ui::muted("marked out-of-date on the AUR")
        );
    }
    let (build_order, base_pkgs) = aur_build_order(&graph)?;
    let runtime_nodes = aur_runtime_reachable(&graph, name);

    let mut runtime_repo_seeds: BTreeSet<String> = BTreeSet::new();
    let mut all_repo_seeds: BTreeSet<String> = BTreeSet::new();
    for (nname, edges) in &graph.runtime_edges {
        for e in edges {
            if let ResolvedDep::Repo(r) = e {
                all_repo_seeds.insert(r.clone());
                if runtime_nodes.contains(nname) {
                    runtime_repo_seeds.insert(r.clone());
                }
            }
        }
    }
    for edges in graph.make_edges.values() {
        for e in edges {
            if let ResolvedDep::Repo(r) = e {
                all_repo_seeds.insert(r.clone());
            }
        }
    }
    let all_repo = repo_closure_for(&env.db, &all_repo_seeds)?;
    let runtime_repo = repo_closure_for(&env.db, &runtime_repo_seeds)?;

    let mut repo_plan: Vec<(pacman::PkgMeta, String)> = Vec::new();
    let mut repo_id_by_name: HashMap<String, String> = HashMap::new();
    for (pname, m) in &all_repo {
        let id = if let Some((id, _)) = pacman::find_stored_package(&m.name, &m.version) {
            id
        } else {
            m.id()
        };
        repo_id_by_name.insert(pname.clone(), id.clone());
        repo_plan.push((m.clone(), id));
    }

    let final_pkg_count = runtime_nodes.len() + runtime_repo.len();
    title_cmd(
        name,
        "aur",
        &format!(
            "{} · {}",
            plural(final_pkg_count, "package"),
            plural(build_order.len(), "build")
        ),
    );

    let mut outcome = materialize_plan(env, &repo_plan)?;
    let mut newly_added = std::mem::take(&mut outcome.newly_added);
    let mut built: HashMap<String, (String, std::path::PathBuf)> = HashMap::new();
    let mut built_ids: Vec<String> = Vec::new();

    let build_res = (|| -> Result<()> {
        for base in &build_order {
            let pkg_names = base_pkgs
                .get(base)
                .ok_or_else(|| anyhow!("missing package list for AUR base {}", base))?;
            let rep_name = pkg_names
                .iter()
                .next()
                .ok_or_else(|| anyhow!("empty package list for AUR base {}", base))?;
            let rep = graph
                .nodes
                .get(rep_name)
                .ok_or_else(|| anyhow!("missing AUR metadata for {}", rep_name))?;
            let mut roots: Vec<std::path::PathBuf> = Vec::new();
            for (_, id) in &repo_plan {
                let p = store_dir.join(id);
                if p.is_dir() {
                    roots.push(p);
                }
            }
            for id in &built_ids {
                let p = store_dir.join(id);
                if p.is_dir() {
                    roots.push(p);
                }
            }
            let env_vars = aur::build_env_vars(&roots);
            let out = aur::build(&client, rep, &env_vars, env.verbose)?;
            for pname in pkg_names {
                let Some((version, archive)) = out.archives.get(pname) else {
                    let mut avail: Vec<&str> = out.archives.keys().map(String::as_str).collect();
                    avail.sort();
                    bail!(
                        "build of {} did not produce package '{}' (produced: {})",
                        base,
                        pname,
                        avail.join(", ")
                    );
                };
                let id = format!("{}-{}", pname, version);
                if env.ctx.extract_archive(archive, &id)? {
                    newly_added.push(id.clone());
                }
                built.insert(pname.clone(), (version.clone(), archive.clone()));
                if !built_ids.contains(&id) {
                    built_ids.push(id);
                }
            }
            aur::cleanup_build(&out);
        }
        Ok(())
    })();
    if let Err(e) = build_res {
        for id in &newly_added {
            let _ = std::fs::remove_dir_all(store_dir.join(id));
        }
        let _ = env.ctx.gc_objects();
        return Err(e);
    }

    let (root_ver, _) = built
        .get(name)
        .ok_or_else(|| anyhow!("AUR build did not produce root package '{}'", name))?;
    let top_id = format!("{}-{}", name, root_ver);
    let mut closure_ids: Vec<String> = vec![top_id.clone()];
    for n in &runtime_nodes {
        if n == name {
            continue;
        }
        let (v, _) = built
            .get(n)
            .ok_or_else(|| anyhow!("AUR build did not produce dependency '{}'", n))?;
        let id = format!("{}-{}", n, v);
        if !closure_ids.contains(&id) {
            closure_ids.push(id);
        }
    }
    for pname in runtime_repo.keys() {
        if let Some(id) = repo_id_by_name.get(pname)
            && !closure_ids.contains(id)
        {
            closure_ids.push(id.clone());
        }
    }

    let dirs: Vec<std::path::PathBuf> = closure_ids.iter().map(|id| store_dir.join(id)).collect();
    let audit_res = (|| -> Result<()> {
        let top_root = store_dir.join(&top_id);
        store::normalize_absolute_needed(&dirs)?;
        store::normalize_absolute_symlinks(&dirs)?;
        let report = store::audit_closure(&top_root, &dirs)?;
        store::check_audit(&report, &format!("installing {}", name))?;
        store::print_audit_summary(&report);
        Ok(())
    })();
    if let Err(e) = audit_res {
        for id in &newly_added {
            let _ = std::fs::remove_dir_all(store_dir.join(id));
        }
        let _ = env.ctx.gc_objects();
        return Err(e);
    }

    let previous = env.state.installed.get(name).cloned();
    if let Some(prev) = &previous {
        store::remove_app_files(prev)?;
    }
    let app = store::wire_app(name, root_ver, &top_id, &closure_ids, "aur")?;
    env.state.installed.insert(name.to_string(), app);
    store::save_state(&env.state)?;

    let mut candidates: Vec<String> = Vec::new();
    if let Some(prev) = &previous {
        candidates.extend(prev.packages.iter().cloned());
    }
    for (_, id) in &repo_plan {
        candidates.push(id.clone());
    }
    candidates.extend(built_ids.iter().cloned());
    let _ = store::purge_unused_packages(&env.state, &candidates)?;

    let mut parts = vec![plural(closure_ids.len(), "pkg")];
    if !build_order.is_empty() {
        parts.push(format!(
            "{} AUR build{}",
            build_order.len(),
            if build_order.len() == 1 { "" } else { "s" }
        ));
    }
    if outcome.downloaded_pkgs > 0 {
        parts.push(format!("{} fetched", outcome.downloaded_pkgs));
    }
    parts.push(format!("{} net", describe_size(outcome.downloaded_bytes)));
    if outcome.downloaded_bytes > 0 && !outcome.download_elapsed.is_zero() {
        let avg = outcome.downloaded_bytes as f64 / outcome.download_elapsed.as_secs_f64();
        parts.push(format!("{}/s avg", describe_size(avg as u64)));
    }
    println!(
        "  {} {} {}  {}",
        ui::tag("ok", ui::C_OK),
        ui::bold(name),
        ui::accent(root_ver),
        ui::muted(parts.join(" · "))
    );
    Ok(())
}

fn cmd_update(targets: &[String], verbose: bool) -> Result<()> {
    let mut env = InstallEnv::load(verbose)?;
    let all = targets.iter().any(|t| t.eq_ignore_ascii_case("all"));
    let names: Vec<String> = if all {
        env.state.installed.keys().cloned().collect()
    } else {
        targets.to_vec()
    };
    if names.is_empty() {
        println!(
            "  {} {}",
            ui::tag("none", ui::C_WARN),
            ui::bold("no apps installed by ion")
        );
        return Ok(());
    }
    let label = if all {
        "all".to_string()
    } else {
        names.join(" ")
    };
    title_cmd("update", &label, &plural(names.len(), "app"));

    let aur_names: Vec<String> = names
        .iter()
        .filter(|n| {
            env.state
                .installed
                .get(*n)
                .map(|a| a.source == "aur")
                .unwrap_or(false)
        })
        .cloned()
        .collect();
    let mut aur_latest: HashMap<String, String> = HashMap::new();
    let mut aur_err: Option<String> = None;
    if !aur_names.is_empty() {
        match aur::Client::from_env().info_many(&aur_names) {
            Ok(pkgs) => {
                for p in pkgs {
                    aur_latest.insert(p.name, p.version);
                }
            }
            Err(e) => aur_err = Some(format!("{:#}", e)),
        }
    }

    let mut outdated: Vec<String> = Vec::new();
    let mut failed: Vec<String> = Vec::new();
    for name in &names {
        let Some(app) = env.state.installed.get(name) else {
            println!(
                "  {} {} {}",
                ui::tag("warn", ui::C_WARN),
                ui::bold(name),
                ui::muted("not managed by ion")
            );
            continue;
        };
        if app.source == "aur" {
            let Some(latest) = aur_latest.get(name) else {
                let msg = match &aur_err {
                    Some(e) => format!("AUR lookup failed · skipped ({})", e),
                    None => "not found in the AUR · skipped".to_string(),
                };
                println!(
                    "  {} {} {}",
                    ui::tag("warn", ui::C_WARN),
                    ui::bold(name),
                    ui::muted(msg)
                );
                continue;
            };
            match pacman::vercmp(latest, &app.version) {
                std::cmp::Ordering::Greater => {
                    println!(
                        "  {} {} {} {}",
                        ui::tag("up", ui::C_ACCENT2),
                        ui::bold(name),
                        ui::muted(&app.version),
                        ui::accent(format!("-> {}", latest))
                    );
                    outdated.push(name.clone());
                }
                std::cmp::Ordering::Equal => {
                    println!(
                        "  {} {} {}  {}",
                        ui::tag("ok", ui::C_OK),
                        ui::bold(name),
                        ui::muted(&app.version),
                        ui::muted("up to date")
                    );
                }
                std::cmp::Ordering::Less => {
                    println!(
                        "  {} {} {}  {}",
                        ui::tag("warn", ui::C_WARN),
                        ui::bold(name),
                        ui::muted(&app.version),
                        ui::muted(format!("newer than AUR {}", latest))
                    );
                }
            }
            continue;
        }
        let Some(meta) = env.db.find_by_name(name) else {
            println!(
                "  {} {} {}",
                ui::tag("warn", ui::C_WARN),
                ui::bold(name),
                ui::muted("not found in pacman sync databases · skipped")
            );
            continue;
        };
        match pacman::vercmp(&meta.version, &app.version) {
            std::cmp::Ordering::Greater => {
                println!(
                    "  {} {} {} {}",
                    ui::tag("up", ui::C_ACCENT2),
                    ui::bold(name),
                    ui::muted(&app.version),
                    ui::accent(format!("-> {}", meta.version))
                );
                outdated.push(name.clone());
            }
            std::cmp::Ordering::Equal => {
                println!(
                    "  {} {} {}  {}",
                    ui::tag("ok", ui::C_OK),
                    ui::bold(name),
                    ui::muted(&app.version),
                    ui::muted("up to date")
                );
            }
            std::cmp::Ordering::Less => {
                println!(
                    "  {} {} {}  {}",
                    ui::tag("warn", ui::C_WARN),
                    ui::bold(name),
                    ui::muted(&app.version),
                    ui::muted(format!("newer than repo {}", meta.version))
                );
            }
        }
    }

    for name in &outdated {
        if let Err(e) = install_one(&mut env, name, true, false) {
            println!(
                "  {} {}  {}",
                ui::tag("fail", ui::C_ERR),
                ui::bold(name),
                ui::err(format!("{:#}", e))
            );
            failed.push(name.clone());
        }
    }
    if !failed.is_empty() {
        bail!(
            "{} app(s) failed to update: {}",
            failed.len(),
            failed.join(", ")
        );
    }
    Ok(())
}

fn cmd_list() -> Result<()> {
    let state = store::load_state()?;
    if state.installed.is_empty() {
        println!(
            "  {} {}",
            ui::tag("none", ui::C_WARN),
            ui::bold("no apps installed by ion")
        );
        return Ok(());
    }
    title_cmd("list", "", &plural(state.installed.len(), "app"));
    let unique_pkgs: HashSet<&str> = state
        .installed
        .values()
        .flat_map(|app| app.packages.iter().map(String::as_str))
        .collect();
    let footprint = doctor::du_kb(&[paths::store_dir(), paths::objects_dir()]).saturating_mul(1024);
    let cache_bytes = store::dir_size(&paths::cache_dir());
    let home = paths::ion_home();
    let disk_path = if home.exists() { home } else { paths::home() };
    let free = doctor::free_bytes(&disk_path)
        .map(|(free, _)| describe_size(free))
        .unwrap_or_else(|| "—".to_string());
    println!();
    ui::cards(
        &[
            ("APPS", state.installed.len().to_string(), Tone::Accent),
            ("PACKAGES", unique_pkgs.len().to_string(), Tone::Accent),
            ("STORE USED", describe_size(footprint), Tone::Accent2),
            ("CACHE", describe_size(cache_bytes), Tone::Normal),
            ("FREE DISK", free, Tone::Success),
        ],
        2,
    );
    println!();
    let mut table = Table::new(&[
        "APP",
        "VERSION",
        "STORE PKGS",
        "OWN SIZE",
        "TOTAL",
        "SOURCE",
    ])
    .right_col(2)
    .right_col(3)
    .right_col(4)
    .max_col(0, 28)
    .max_col(1, 22)
    .max_col(3, 10)
    .max_col(4, 10)
    .max_col(5, 18);
    let store_dir = paths::store_dir();
    let mut pkg_sizes: HashMap<String, u64> = HashMap::new();
    let mut pkg_size = |id: &str| -> u64 {
        *pkg_sizes
            .entry(id.to_string())
            .or_insert_with(|| store::dir_size(&store_dir.join(id)))
    };
    let mut apps: Vec<(&String, &store::InstalledApp, u64, u64)> = state
        .installed
        .iter()
        .map(|(name, app)| {
            let own = app.packages.first().map(|id| pkg_size(id)).unwrap_or(0);
            let total: u64 = app.packages.iter().map(|id| pkg_size(id)).sum();
            (name, app, own, total)
        })
        .collect();
    apps.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| b.3.cmp(&a.3))
            .then_with(|| a.0.cmp(b.0))
    });
    for (name, app, own, total) in apps {
        table.push(vec![
            Cell::new(name.as_str()).bold(),
            Cell::new(&app.version).tone(Tone::Accent),
            Cell::new(app.packages.len().to_string()).muted(),
            Cell::new(describe_size(own)).muted(),
            Cell::new(describe_size(total)).muted(),
            Cell::new(&app.source).muted(),
        ]);
    }
    table.print(2);
    Ok(())
}

fn package_name_from_store_id(id: &str) -> &str {
    let mut parts = id.rsplitn(3, '-');
    let _rel = parts.next();
    let _ver = parts.next();
    parts.next().unwrap_or(id)
}

fn cmd_check() -> Result<()> {
    let state = store::load_state()?;
    title_cmd("check", "", "pacman / ion overlap");
    if state.installed.is_empty() {
        println!("  {} no ion apps installed", ui::tag("ok", ui::C_OK));
        return Ok(());
    }
    let local = pacman::load_local_db()?;
    let mut overlaps = 0usize;
    for (app_name, app) in &state.installed {
        let closure: std::collections::HashSet<String> = app
            .packages
            .iter()
            .map(|id| package_name_from_store_id(id).to_string())
            .filter(|n| !pacman::is_host_pkg(n))
            .collect();
        let prefix = format!("{}-", app_name);
        let libprefix = format!("lib{}", app_name);
        let mut duplicates: Vec<&str> = Vec::new();
        let mut related: Vec<&str> = Vec::new();
        for (name, pkg) in &local {
            let family = name == app_name
                || name.starts_with(&prefix)
                || (name.starts_with(&libprefix) && closure.contains(name));
            if !family {
                continue;
            }
            if closure.contains(name) {
                duplicates.push(name.as_str());
            } else if pkg
                .depends
                .iter()
                .any(|d| closure.contains(pacman::dep_name(d)))
            {
                related.push(name.as_str());
            }
        }
        if duplicates.is_empty() && related.is_empty() {
            continue;
        }
        duplicates.sort();
        related.sort();
        let mut removal: Vec<String> = Vec::new();
        if duplicates
            .iter()
            .any(|n| *n == app_name.as_str() && local[*n].reason == 0)
        {
            removal.push(app_name.clone());
        }
        for n in &related {
            if local[*n].reason == 0 {
                removal.push((*n).to_string());
            }
        }
        for n in &duplicates {
            if local[*n].reason == 0 && !removal.iter().any(|r| r == *n) {
                removal.push((*n).to_string());
            }
        }
        removal.sort();
        removal.dedup();

        // Any installed pacman package outside the candidate set that depends
        // on a candidate will make `pacman -Rns` refuse to remove it.
        let candidates: std::collections::HashSet<&str> =
            duplicates.iter().chain(related.iter()).copied().collect();
        let mut blockers: Vec<String> = Vec::new();
        for (name, pkg) in &local {
            if candidates.contains(name.as_str()) {
                continue;
            }
            for dep in &pkg.depends {
                let dn = pacman::dep_name(dep);
                if candidates.contains(dn) {
                    blockers.push(format!("{} -> {}", name, dn));
                }
            }
        }
        blockers.sort();
        blockers.dedup();

        overlaps += 1;
        println!(
            "  {} {}  {}",
            ui::tag("warn", ui::C_WARN),
            ui::bold(app_name),
            ui::muted(format!(
                "{} pacman package(s) still overlap the ion store",
                duplicates.len() + related.len()
            ))
        );
        if !duplicates.is_empty() {
            println!(
                "      {} {}",
                ui::muted("duplicates:"),
                duplicates.join(", ")
            );
        }
        if !related.is_empty() {
            println!("      {} {}", ui::muted("related:"), related.join(", "));
        }
        if !blockers.is_empty() {
            println!("      {} {}", ui::muted("blockers:"), blockers.join(", "));
        }
        if !removal.is_empty() {
            if blockers.is_empty() {
                println!(
                    "      {} {}",
                    ui::muted("remove:"),
                    ui::accent(format!("sudo pacman -Rns {}", removal.join(" ")))
                );
            } else {
                println!(
                    "      {} {}",
                    ui::muted("hint:"),
                    ui::accent(format!(
                        "migrate or remove the blocker(s) first, then remove: {}",
                        removal.join(" ")
                    ))
                );
            }
        }
        println!(
            "      {}",
            ui::muted("check:: confirm no pacman app still needs these before removing")
        );
    }
    if overlaps == 0 {
        println!(
            "  {} no pacman packages overlap ion apps",
            ui::tag("ok", ui::C_OK)
        );
    }
    Ok(())
}

fn cmd_repair() -> Result<()> {
    paths::ensure_dirs()?;
    title_cmd("repair", "", "ion store");
    let mut state = store::load_state()?;
    let stats = store::repair_store_integrity(&state)?;
    let store_dir = paths::store_dir();
    let mut rewired = 0usize;
    let mut failed: Vec<String> = Vec::new();
    let names: Vec<String> = state.installed.keys().cloned().collect();
    for name in names {
        let Some(app) = state.installed.get(&name).cloned() else {
            continue;
        };
        if app.packages.is_empty() || app.packages.iter().any(|p| !store_dir.join(p).is_dir()) {
            continue;
        }
        match store::wire_app(
            &name,
            &app.version,
            &app.packages[0],
            &app.packages,
            &app.source,
        ) {
            Ok(new_app) => {
                for old in app
                    .wrappers
                    .iter()
                    .chain(app.desktops.iter())
                    .chain(app.units.iter())
                {
                    let still_used = new_app
                        .wrappers
                        .iter()
                        .chain(new_app.desktops.iter())
                        .chain(new_app.units.iter())
                        .any(|new| new == old);
                    if !still_used {
                        let p = Path::new(old);
                        if p.exists() && store::is_ion_managed(p) {
                            let _ = std::fs::remove_file(p);
                        }
                    }
                }
                state.installed.insert(name, new_app);
                rewired += 1;
            }
            Err(e) => {
                println!(
                    "  {} {}  {}",
                    ui::tag("fail", ui::C_ERR),
                    ui::bold(&name),
                    ui::err(format!("{:#}", e))
                );
                failed.push(name);
            }
        }
    }
    if rewired > 0 {
        store::save_state(&state)?;
    }
    println!(
        "  {} {}  {}",
        ui::tag("ok", ui::C_OK),
        ui::bold("store repaired"),
        ui::muted(format!(
            "{} temp entr{} removed ({}), {} orphan root(s) ({}), {} loose file(s) relinked, {} object(s) gc'd ({}), {} app(s) re-wired",
            stats.tmp_removed,
            if stats.tmp_removed == 1 { "y" } else { "ies" },
            describe_size(stats.tmp_bytes),
            stats.orphan_roots,
            describe_size(stats.orphan_bytes),
            stats.relinked,
            stats.gc_objects,
            describe_size(stats.gc_bytes),
            rewired
        ))
    );
    if !stats.missing.is_empty() {
        println!(
            "  {} {} {}",
            ui::tag("warn", ui::C_WARN),
            ui::bold("missing store packages"),
            ui::muted(format!(
                "{} referenced package(s) absent — reinstall those apps: {}",
                stats.missing.len(),
                stats.missing.join(", ")
            ))
        );
    }
    if !failed.is_empty() {
        bail!(
            "failed to re-wire {} app(s): {}",
            failed.len(),
            failed.join(", ")
        );
    }
    if !stats.missing.is_empty() {
        bail!(
            "{} referenced package(s) missing from the store",
            stats.missing.len()
        );
    }
    Ok(())
}

fn cmd_cache(action: &str) -> Result<()> {
    if action != "prune" {
        bail!("unknown cache action '{}' (use: ion cache prune)", action);
    }
    paths::ensure_dirs()?;
    title_cmd("cache", "prune", "");
    let cache = paths::cache_dir();
    let mut removed = 0usize;
    let mut bytes = 0u64;
    let mut prune_dir = |dir: &Path, temp_only: bool| {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        let mut paths: Vec<std::path::PathBuf> = rd.flatten().map(|e| e.path()).collect();
        paths.sort();
        for p in paths {
            if p.is_dir() {
                continue;
            }
            let name = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_string();
            if temp_only {
                let is_temp =
                    name.ends_with(".tmp") || name.ends_with(".part") || name.ends_with(".adopt");
                if !is_temp {
                    continue;
                }
            } else if name == "doctor-cache.json" {
                continue;
            }
            let sz = std::fs::symlink_metadata(&p).map(|m| m.len()).unwrap_or(0);
            if std::fs::remove_file(&p).is_ok() {
                removed += 1;
                bytes += sz;
            }
        }
    };
    prune_dir(&cache, false);
    prune_dir(&paths::sync_cache_dir(), true);
    let aur_cache = cache.join("aur");
    if aur_cache.is_dir() {
        prune_cache_tree(&aur_cache, &mut removed, &mut bytes);
        let _ = std::fs::remove_dir_all(&aur_cache);
    }
    if removed == 0 {
        println!(
            "  {} {}",
            ui::tag("ok", ui::C_OK),
            ui::muted("cache already clean")
        );
    } else {
        println!(
            "  {} {} {}",
            ui::tag("ok", ui::C_OK),
            ui::bold("pruned cache"),
            ui::muted(format!(
                "{} file(s) · freed {}",
                removed,
                describe_size(bytes)
            ))
        );
    }
    Ok(())
}

fn prune_cache_tree(dir: &Path, removed: &mut usize, bytes: &mut u64) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<std::path::PathBuf> = rd.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        if p.is_dir() {
            prune_cache_tree(&p, removed, bytes);
        } else {
            let sz = std::fs::symlink_metadata(&p).map(|m| m.len()).unwrap_or(0);
            if std::fs::remove_file(&p).is_ok() {
                *removed += 1;
                *bytes += sz;
            }
        }
    }
}

fn cmd_delete(targets: &[String]) -> Result<()> {
    paths::ensure_dirs()?;
    let mut state = store::load_state()?;
    let mut any = false;
    for name in targets {
        let Some(app) = state.installed.remove(name) else {
            println!(
                "  {} {} {}",
                ui::tag("warn", ui::C_WARN),
                ui::bold(name),
                ui::muted("not managed by ion")
            );
            continue;
        };
        any = true;
        store::remove_app_files(&app)?;
        let freed = store::purge_unused_packages(&state, &app.packages)?;
        println!(
            "  {} {} {}  {}",
            ui::tag("ok", ui::C_OK),
            ui::bold(name),
            ui::muted(&app.version),
            ui::muted(format!("freed {}", describe_size(freed)))
        );
    }
    if any {
        store::save_state(&state)?;
    }
    Ok(())
}

fn cmd_copy(targets: &[String], into: Option<&str>, no_remove: bool, force: bool) -> Result<()> {
    match into {
        Some(app) => copy_into_app(app, targets, no_remove),
        None => copy_packages(targets, no_remove, force, None, true),
    }
}

/// Add installed pacman package(s) to an existing ion app's closure, re-audit
/// the combined closure, re-wire the app, and optionally remove the packages
/// from pacman. Used for optional plugins/codecs that are not closure deps.
fn copy_into_app(into: &str, targets: &[String], no_remove: bool) -> Result<()> {
    paths::ensure_dirs()?;
    let mut state = store::load_state()?;
    let Some(existing) = state.installed.get(into).cloned() else {
        bail!("no ion app named '{}'", into);
    };
    if existing.packages.is_empty() {
        bail!("ion app '{}' has no packages", into);
    }
    let local = pacman::load_local_db()?;
    let mut ctx = store::StoreCtx::new()?;
    let store_dir = paths::store_dir();
    let top_id = existing.packages[0].clone();
    let mut closure_ids = existing.packages.clone();
    let mut seen: std::collections::HashSet<String> = closure_ids.iter().cloned().collect();
    let mut newly_added: Vec<String> = Vec::new();
    let mut to_remove: Vec<String> = Vec::new();

    let copy_res = (|| -> Result<()> {
        for name in targets {
            let closure = pacman::resolve_local_closure(name, &local)?;
            title_cmd(
                name,
                &format!("-> {}", into),
                &plural(closure.len(), "package"),
            );
            let total: u64 = closure.iter().map(|lp| lp.size).sum();
            let mut prog = ui::Progress::new(&format!("copy {} into {}", name, into), total);
            let mut done = 0u64;
            for lp in &closure {
                let id = lp.id();
                if !store_dir.join(&id).is_dir() && ctx.copy_local_package(lp, &mut prog, done)? {
                    newly_added.push(id.clone());
                }
                done += lp.size;
                prog.set(done);
                if seen.insert(id.clone()) {
                    closure_ids.push(id);
                }
            }
            prog.finish();
            to_remove.push(name.clone());
        }
        let dirs: Vec<std::path::PathBuf> =
            closure_ids.iter().map(|id| store_dir.join(id)).collect();
        let new_dirs: Vec<std::path::PathBuf> = closure_ids
            .iter()
            .filter(|id| !existing.packages.contains(id))
            .map(|id| store_dir.join(id))
            .collect();
        store::normalize_absolute_needed(&new_dirs)?;
        store::normalize_absolute_symlinks(&new_dirs)?;
        let report = store::audit_closure(&store_dir.join(&top_id), &dirs)?;
        store::check_audit(&report, &format!("extending {}", into))?;
        Ok(())
    })();
    if let Err(e) = copy_res {
        for id in &newly_added {
            let _ = std::fs::remove_dir_all(store_dir.join(id));
        }
        let _ = ctx.gc_objects();
        return Err(e);
    }

    let app = store::wire_app(
        into,
        &existing.version,
        &top_id,
        &closure_ids,
        &existing.source,
    )?;
    for old in existing
        .wrappers
        .iter()
        .chain(existing.desktops.iter())
        .chain(existing.units.iter())
    {
        let still_used = app
            .wrappers
            .iter()
            .chain(app.desktops.iter())
            .chain(app.units.iter())
            .any(|new| new == old);
        if !still_used {
            let p = Path::new(old);
            if p.exists() && store::is_ion_managed(p) {
                let _ = std::fs::remove_file(p);
            }
        }
    }
    let added = closure_ids.len() - existing.packages.len();
    let n_wrappers = app.wrappers.len();
    let n_desktops = app.desktops.len();
    let n_units = app.units.len();
    state.installed.insert(into.to_string(), app);
    store::save_state(&state)?;
    let mut parts = vec![
        plural(added, "pkg"),
        plural(n_wrappers, "wrapper"),
        plural(n_desktops, "desktop"),
    ];
    if n_units > 0 {
        parts.push(plural(n_units, "user unit"));
    }
    println!(
        "  {} {} {} {}  {}",
        ui::tag("ok", ui::C_OK),
        ui::bold("extended"),
        ui::bold(into),
        ui::accent(&existing.version),
        ui::muted(parts.join(" · "))
    );
    remove_or_report_pacman(&to_remove, no_remove);
    Ok(())
}

fn remove_or_report_pacman(to_remove: &[String], no_remove: bool) {
    if to_remove.is_empty() {
        return;
    }
    if no_remove {
        println!(
            "  {} {}  {}",
            ui::tag("warn", ui::C_WARN),
            ui::bold("left in pacman"),
            ui::muted(format!("sudo pacman -Rns {}", to_remove.join(" ")))
        );
    } else {
        match store::remove_pacman_packages(to_remove) {
            Ok(()) => println!(
                "  {} {} {}",
                ui::tag("ok", ui::C_OK),
                ui::bold("removed from pacman"),
                ui::muted(to_remove.join(", "))
            ),
            Err(e) => {
                println!(
                    "  {} {}  {}",
                    ui::tag("warn", ui::C_WARN),
                    ui::warn("pacman removal failed"),
                    ui::muted(format!("{:#}", e))
                );
                if Path::new("/var/lib/pacman/db.lck").exists() {
                    println!(
                        "  {} {}",
                        ui::muted("note:"),
                        ui::muted("stale /var/lib/pacman/db.lck -> sudo rm /var/lib/pacman/db.lck")
                    );
                }
            }
        }
    }
}

fn copy_packages(
    targets: &[String],
    no_remove: bool,
    force: bool,
    reports: Option<&HashMap<String, classify::PkgReport>>,
    titles: bool,
) -> Result<()> {
    paths::ensure_dirs()?;
    let mut state = store::load_state()?;
    let local = pacman::load_local_db()?;
    let mut ctx = store::StoreCtx::new()?;
    let store_dir = paths::store_dir();
    let mut to_remove: Vec<String> = Vec::new();
    let mut blocked: Vec<String> = Vec::new();
    let mut failed: Vec<String> = Vec::new();
    let show_preflight = reports.is_none();

    for name in targets {
        if let Some(existing) = state.installed.get(name) {
            println!(
                "  {} {} {}  {}",
                ui::tag("ok", ui::C_OK),
                ui::bold(name),
                ui::muted(&existing.version),
                ui::muted("already managed")
            );
            continue;
        }
        let rep = match reports {
            Some(map) => map.get(name).cloned(),
            None => classify::preflight(name)?,
        };
        if let Some(rep) = rep {
            if rep.hard_block && !force {
                if show_preflight {
                    println!(
                        "  {} {}  {} · {}",
                        ui::tag("fail", ui::C_ERR),
                        ui::bold(&rep.name),
                        ui::err(rep.verdict.label()),
                        ui::muted(rep.reasons.join(" · "))
                    );
                }
                blocked.push(name.clone());
                continue;
            }
            if show_preflight
                && rep.verdict != classify::Verdict::Safe
                && rep.verdict != classify::Verdict::Library
            {
                let (color, tag) = if rep.hard_block {
                    (ui::C_ERR, "fail")
                } else {
                    (ui::C_WARN, "warn")
                };
                println!(
                    "  {} {}  {} · {}",
                    ui::tag(tag, color),
                    ui::bold(&rep.name),
                    ui::paint(rep.verdict.label(), color, true),
                    ui::muted(rep.reasons.join(" · "))
                );
            }
        }
        let closure = pacman::resolve_local_closure(name, &local)?;
        if titles {
            title_cmd(name, "", &plural(closure.len(), "package"));
        }
        let total: u64 = closure.iter().map(|lp| lp.size).sum();
        let mut prog = ui::Progress::new(&format!("copy {}", name), total);
        let mut done = 0u64;
        let mut plan: Vec<(pacman::LocalPkg, String)> = Vec::new();
        let mut newly_added: Vec<String> = Vec::new();
        let copy_res = (|| -> Result<()> {
            for lp in &closure {
                let id = lp.id();
                if !store_dir.join(&id).is_dir() && ctx.copy_local_package(lp, &mut prog, done)? {
                    newly_added.push(id.clone());
                }
                done += lp.size;
                prog.set(done);
                plan.push((lp.clone(), id));
            }
            Ok(())
        })();
        if let Err(e) = copy_res {
            prog.clear();
            for id in &newly_added {
                let _ = std::fs::remove_dir_all(store_dir.join(id));
            }
            let _ = ctx.gc_objects();
            println!(
                "  {} {}  {}",
                ui::tag("fail", ui::C_ERR),
                ui::bold(name),
                ui::err(format!("{:#}", e))
            );
            failed.push(name.clone());
            continue;
        }
        prog.finish();

        let dirs: Vec<std::path::PathBuf> = plan.iter().map(|(_, id)| store_dir.join(id)).collect();
        let audit_res = (|| -> Result<()> {
            let top_root = store_dir.join(&plan[0].1);
            store::normalize_absolute_needed(&dirs)?;
            store::normalize_absolute_symlinks(&dirs)?;
            let report = store::audit_closure(&top_root, &dirs)?;
            store::check_audit(&report, &format!("copying {}", name))?;
            Ok(())
        })();
        if let Err(e) = audit_res {
            for id in &newly_added {
                let _ = std::fs::remove_dir_all(store_dir.join(id));
            }
            let _ = ctx.gc_objects();
            println!(
                "  {} {}  {}",
                ui::tag("fail", ui::C_ERR),
                ui::bold(name),
                ui::err(format!("{:#}", e))
            );
            failed.push(name.clone());
            continue;
        }

        let closure_ids: Vec<String> = plan.iter().map(|(_, id)| id.clone()).collect();
        let top_id = plan[0].1.clone();
        let version = plan[0].0.version.clone();
        let app = store::wire_app(name, &version, &top_id, &closure_ids, "pacman-copy")?;
        let n_wrappers = app.wrappers.len();
        let n_desktops = app.desktops.len();
        let n_units = app.units.len();
        state.installed.insert(name.clone(), app);
        store::save_state(&state)?;
        let mut parts = vec![plural(closure_ids.len(), "pkg")];
        if n_wrappers > 0 {
            parts.push(plural(n_wrappers, "wrapper"));
        }
        if n_desktops > 0 {
            parts.push(plural(n_desktops, "desktop"));
        }
        if n_units > 0 {
            parts.push(plural(n_units, "user unit"));
        }
        println!(
            "  {} {} {} {}  {}",
            ui::tag("ok", ui::C_OK),
            ui::bold("copied"),
            ui::bold(name),
            ui::accent(&version),
            ui::muted(parts.join(" · "))
        );
        to_remove.push(name.clone());
    }

    remove_or_report_pacman(&to_remove, no_remove);
    if !blocked.is_empty() {
        bail!(
            "refused {} package(s) without --force: {}",
            blocked.len(),
            blocked.join(", ")
        );
    }
    if !failed.is_empty() {
        bail!(
            "{} package(s) failed preflight/copy: {}",
            failed.len(),
            failed.join(", ")
        );
    }
    Ok(())
}

fn cmd_apply(classes: &[String], no_remove: bool, force: bool) -> Result<()> {
    let mut wanted: Vec<classify::Verdict> = Vec::new();
    let mut all = false;
    for class in classes {
        if class.eq_ignore_ascii_case("all") {
            all = true;
            continue;
        }
        let Some(verdict) = classify::Verdict::from_arg(class) else {
            bail!(
                "unknown verdict class '{}' (use safe, caution, toolchain, library, keep or all)",
                class
            );
        };
        if !wanted.contains(&verdict) {
            wanted.push(verdict);
        }
    }

    let mut reports = classify::doctor(&[])?;
    reports.sort_by(|a, b| {
        verdict_rank(a.verdict)
            .cmp(&verdict_rank(b.verdict))
            .then_with(|| a.name.cmp(&b.name))
    });
    let report_map: HashMap<String, classify::PkgReport> = reports
        .iter()
        .map(|r| (r.name.clone(), r.clone()))
        .collect();

    let matching: Vec<&classify::PkgReport> = reports
        .iter()
        .filter(|r| all || wanted.contains(&r.verdict))
        .collect();
    let mut selected: Vec<String> = Vec::new();
    let mut skipped: Vec<&classify::PkgReport> = Vec::new();
    for rep in matching {
        if force || !rep.hard_block {
            selected.push(rep.name.clone());
        } else {
            skipped.push(rep);
        }
    }

    if selected.is_empty() {
        if !skipped.is_empty() {
            bail!(
                "{} matching package(s) are hard-blocked (KEEP-PACMAN); pass --force to copy them",
                skipped.len()
            );
        }
        let note = if all {
            "all".to_string()
        } else {
            wanted
                .iter()
                .map(|v| v.key())
                .collect::<Vec<_>>()
                .join(", ")
        };
        println!(
            "  {} {} {}",
            ui::tag("none", ui::C_WARN),
            ui::bold("no packages match"),
            ui::muted(note)
        );
        return Ok(());
    }

    let label = if all {
        "all".to_string()
    } else {
        wanted.iter().map(|v| v.key()).collect::<Vec<_>>().join(" ")
    };
    title_cmd("apply", &label, &plural(selected.len(), "package"));
    if !skipped.is_empty() {
        println!(
            "  {} {} {}",
            ui::tag("warn", ui::C_WARN),
            ui::bold("skipped"),
            ui::muted(format!(
                "{} hard-blocked package(s) (use --force to include)",
                skipped.len()
            ))
        );
    }
    copy_packages(&selected, no_remove, force, Some(&report_map), false)
}

#[cfg(test)]
mod tests {
    use super::parse_install_target;

    #[test]
    fn parses_aur_install_prefix() {
        assert_eq!(parse_install_target("aurox").unwrap(), ("aurox", false));
        assert_eq!(parse_install_target("aur/aurox").unwrap(), ("aurox", true));
        assert_eq!(parse_install_target("AUR/aurox").unwrap(), ("aurox", true));
        assert!(parse_install_target("aur/").is_err());
        assert!(parse_install_target("other/aurox").is_err());
    }
}

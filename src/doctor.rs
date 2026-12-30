use crate::pacman::{self, describe_size};
use crate::paths;
use crate::store;
use crate::ui;
use anyhow::Result;
use std::collections::HashSet;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

struct Checker {
    fails: usize,
    warns: usize,
}

impl Checker {
    fn new() -> Self {
        Checker { fails: 0, warns: 0 }
    }

    fn ok(&self, msg: impl AsRef<str>) {
        println!(
            "  {} {}",
            ui::tag("ok", ui::C_OK),
            ui::paint(msg.as_ref(), ui::C_TEXT, false)
        );
    }

    fn warn(&mut self, msg: impl AsRef<str>) {
        self.warns += 1;
        println!(
            "  {} {}",
            ui::tag("warn", ui::C_WARN),
            ui::paint(msg.as_ref(), ui::C_WARN, true)
        );
    }

    fn fail(&mut self, msg: impl AsRef<str>) {
        self.fails += 1;
        println!(
            "  {} {}",
            ui::tag("fail", ui::C_ERR),
            ui::paint(msg.as_ref(), ui::C_ERR, true)
        );
    }

    fn detail(&self, msg: impl AsRef<str>) {
        println!("      {}", ui::muted(msg.as_ref()));
    }

    fn note(&self, msg: impl AsRef<str>) {
        println!("  {} {}", ui::muted("·"), ui::muted(msg.as_ref()));
    }

    fn finish(&self, label: &str) {
        println!();
        if self.fails == 0 && self.warns == 0 {
            println!("  {} {}", ui::bold(label), ui::muted("all good = work."));
        } else if self.fails == 0 {
            println!(
                "  {} warning(s), no errors. {}",
                self.warns,
                ui::muted("run the command next to anything yellow.")
            );
        } else {
            println!(
                "  {} error(s), {} warning(s). {}",
                self.fails,
                self.warns,
                ui::muted("run the command next to each red line.")
            );
        }
        println!();
    }
}

fn command_output(cmd: &str, args: &[&str]) -> Option<String> {
    Command::new(cmd)
        .args(args)
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

fn command_lines(cmd: &str, args: &[&str]) -> Option<(bool, Vec<String>)> {
    Command::new(cmd).args(args).output().ok().map(|o| {
        let mut lines = Vec::new();
        for part in [&o.stdout, &o.stderr] {
            for line in String::from_utf8_lossy(part).lines() {
                if !line.trim().is_empty() {
                    lines.push(line.trim_end().to_string());
                }
            }
        }
        (o.status.success(), lines)
    })
}

fn command_stdout_lines(cmd: &str, args: &[&str]) -> Option<Vec<String>> {
    command_lines(cmd, args).map(|(_, lines)| lines)
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok()
}

fn human_kb(kb: u64) -> String {
    describe_size(kb.saturating_mul(1024))
}

pub(crate) fn du_kb(paths: &[PathBuf]) -> u64 {
    let existing: Vec<&PathBuf> = paths.iter().filter(|p| p.exists()).collect();
    if existing.is_empty() {
        return 0;
    }
    let Ok(out) = Command::new("du")
        .arg("-sk")
        .arg("--")
        .args(&existing)
        .output()
    else {
        return 0;
    };
    let mut total = 0u64;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(first) = line.split_whitespace().next()
            && let Ok(v) = first.parse::<u64>()
        {
            total += v;
        }
    }
    total
}

pub(crate) fn free_bytes(path: &Path) -> Option<(u64, u64)> {
    let c = CString::new(path.as_os_str().as_bytes()).ok()?;
    unsafe {
        let mut s: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c.as_ptr(), &mut s) != 0 {
            return None;
        }
        let block = s.f_frsize as u64;
        let free = s.f_bavail as u64 * block;
        let blocks = s.f_blocks as u64;
        let used = blocks.saturating_sub(s.f_bfree as u64);
        let used_pct = used.saturating_mul(100).checked_div(blocks).unwrap_or(0);
        Some((free, used_pct))
    }
}

fn running_procs(names: &[&str]) -> bool {
    names.iter().any(|n| {
        Command::new("pgrep")
            .args(["-x", n])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    })
}

fn other_ion_processes() -> Vec<String> {
    let Some(out) = command_output("pgrep", &["-x", "ion"]) else {
        return Vec::new();
    };
    let me = std::process::id().to_string();
    out.lines()
        .map(|l| l.trim().to_string())
        .filter(|p| !p.is_empty() && *p != me)
        .collect()
}

fn epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn head_sample(items: &[String], n: usize) -> Vec<&str> {
    items.iter().take(n).map(|s| s.as_str()).collect()
}

pub fn pacman_doctor() -> Result<()> {
    println!(
        "  {}  {}  {}",
        ui::paint("doctor", ui::C_ACCENT, true),
        ui::accent("pacman"),
        ui::muted("health check")
    );
    println!();

    let mut c = Checker::new();
    let Some((_, version_lines)) = command_lines("pacman", &["-V"]) else {
        c.fail("pacman not found in PATH");
        c.finish("pacman doctor");
        return Ok(());
    };
    let pver = version_lines
        .iter()
        .find_map(|l| {
            l.find("Pacman v").map(|i| {
                let mut it = l[i..].split_whitespace();
                match (it.next(), it.next()) {
                    (Some(a), Some(b)) => format!("{} {}", a, b),
                    (Some(a), None) => a.to_string(),
                    _ => String::new(),
                }
            })
        })
        .unwrap_or_default();
    c.ok(format!(
        "pacman installed{}",
        if pver.is_empty() {
            String::new()
        } else {
            format!(" ({})", pver)
        }
    ));

    let conf_ok = match Command::new("pacman-conf")
        .args(["--config", "/etc/pacman.conf"])
        .output()
    {
        Ok(o) => o.status.success(),
        Err(_) => Path::new("/etc/pacman.conf").is_file(),
    };
    if conf_ok && Path::new("/etc/pacman.conf").is_file() {
        c.ok("config /etc/pacman.conf parses");
    } else {
        c.fail("config /etc/pacman.conf missing or unreadable");
    }

    let local_db = pacman::load_local_db().unwrap_or_default();
    let local_dir = paths::pacman_local_dir();
    if local_dir.is_dir() {
        c.ok(format!("local db: {} packages", local_db.len()));
    } else {
        c.fail(format!("local db missing: {}", local_dir.display()));
    }

    // database lock
    let lock = Path::new("/var/lib/pacman/db.lck");
    if lock.exists() {
        if running_procs(&["pacman", "paru", "yay", "pikaur"]) {
            c.ok("db.lck held by a running pacman transaction");
        } else {
            c.fail(
                "stale db lock at /var/lib/pacman/db.lck — remove: sudo rm /var/lib/pacman/db.lck",
            );
        }
    } else {
        c.ok("no stale db lock");
    }

    // sync databases
    let sync_dbs: Vec<(String, u64)> = fs::read_dir(paths::pacman_sync_dir())
        .ok()
        .map(|rd| {
            rd.flatten()
                .filter_map(|ent| {
                    let p = ent.path();
                    if p.extension().and_then(|e| e.to_str()) != Some("db") {
                        return None;
                    }
                    let mtime = ent
                        .metadata()
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    Some((ent.file_name().to_string_lossy().into_owned(), mtime))
                })
                .collect()
        })
        .unwrap_or_default();
    if sync_dbs.is_empty() {
        c.fail("no sync databases in /var/lib/pacman/sync — run: sudo pacman -Sy");
    } else {
        let now = epoch_secs();
        let (mut oldest_age, mut oldest_name) = (0u64, "");
        for (name, mtime) in &sync_dbs {
            let age = now.saturating_sub(*mtime) / 86400;
            if age > oldest_age {
                oldest_age = age;
                oldest_name = name;
            }
        }
        if oldest_age > 14 {
            c.fail(format!(
                "sync databases stale: oldest {} is {}d old — run: sudo pacman -Syy",
                oldest_name, oldest_age
            ));
        } else if oldest_age > 7 {
            c.warn(format!(
                "sync databases aging: oldest {} is {}d old — run: sudo pacman -Sy",
                oldest_name, oldest_age
            ));
        } else {
            c.ok(format!(
                "sync databases fresh: {} repos, oldest {}d ({})",
                sync_dbs.len(),
                oldest_age,
                oldest_name
            ));
        }
    }

    // mirrors
    let mirror = Path::new("/etc/pacman.d/mirrorlist");
    if let Some(txt) = read_trimmed(mirror) {
        let n = txt
            .lines()
            .filter(|l| l.trim_start().starts_with("Server"))
            .count();
        if n == 0 {
            c.fail("mirrorlist has no enabled Server entries: /etc/pacman.d/mirrorlist");
        } else {
            c.ok(format!("mirrorlist: {} enabled server(s)", n));
        }
    } else {
        c.warn("no readable mirrorlist at /etc/pacman.d/mirrorlist");
    }

    // keyring
    if local_db.contains_key("archlinux-keyring") {
        let trustdb = fs::metadata("/etc/pacman.d/gnupg/trustdb.gpg")
            .map(|m| m.len() > 0)
            .unwrap_or(false);
        if trustdb {
            let keys = command_output("pacman-key", &["--list-keys"])
                .map(|s| s.lines().filter(|l| l.starts_with("pub")).count())
                .unwrap_or(0);
            c.ok(format!(
                "keyring: archlinux-keyring installed, trustdb present, {} keys",
                keys
            ));
        } else {
            c.fail(
                "keyring not initialized — run: sudo pacman-key --init && sudo pacman-key --populate archlinux",
            );
        }
    } else {
        c.fail("archlinux-keyring not installed");
    }

    // dependency graph
    if let Some((success, lines)) = command_lines("pacman", &["-Dk"]) {
        let errs: Vec<String> = lines
            .iter()
            .filter(|l| l.starts_with("error:"))
            .cloned()
            .collect();
        if success && errs.is_empty() {
            c.ok("dependency graph consistent (pacman -Dk)");
        } else {
            let details: Vec<String> = if errs.is_empty() { lines } else { errs };
            c.fail(format!(
                "dependency problems: {} reported by pacman -Dk — try: sudo pacman -Syu",
                details.len()
            ));
            for l in details.iter().take(5) {
                c.detail(l);
            }
            if details.len() > 5 {
                c.detail(format!("… {} more", details.len() - 5));
            }
        }
    } else {
        c.fail("could not run pacman -Dk");
    }

    // pending upgrades / partial-upgrade risk
    let outdated: Vec<String> = command_output("pacman", &["-Qu"])
        .unwrap_or_default()
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    if outdated.is_empty() {
        c.ok("installed packages match sync databases");
    } else {
        c.warn(format!(
            "{} package(s) behind sync databases (partial upgrades can cause missing libs) — run: sudo pacman -Syu",
            outdated.len()
        ));
        c.detail(format!("e.g. {}", head_sample(&outdated, 4).join(" · ")));
    }

    // duplicate local-db entries
    let pkgs = command_output("pacman", &["-Qq"]).unwrap_or_default();
    let mut seen: HashSet<&str> = HashSet::new();
    let mut dups: Vec<&str> = Vec::new();
    for name in pkgs.lines() {
        if !seen.insert(name) {
            dups.push(name);
        }
    }
    if dups.is_empty() {
        c.ok("no duplicate local-db entries");
    } else {
        c.fail(format!("duplicate entries in local db: {}", dups.join(" ")));
    }

    // orphans / foreign
    let orphans = command_stdout_lines("pacman", &["-Qdtq"]).unwrap_or_default();
    if orphans.is_empty() {
        c.ok("no orphaned dependencies");
    } else {
        c.warn(format!(
            "orphaned packages: {} — review: pacman -Qdt; remove: sudo pacman -Rns $(pacman -Qdtq)",
            orphans.len()
        ));
        c.detail(format!("e.g. {}", head_sample(&orphans, 6).join(" ")));
    }

    let foreign = command_stdout_lines("pacman", &["-Qmq"]).unwrap_or_default();
    if foreign.is_empty() {
        c.ok("foreign packages: none");
    } else {
        c.ok(format!(
            "foreign packages: {} (AUR/manual — informational, update separately)",
            foreign.len()
        ));
    }

    // pacnew / pacsave / pacorig
    let pac_files: Vec<String> = command_output(
        "find",
        &[
            "/etc",
            "-xdev",
            "(",
            "-name",
            "*.pacnew",
            "-o",
            "-name",
            "*.pacsave",
            "-o",
            "-name",
            "*.pacorig",
            ")",
            "-print",
        ],
    )
    .map(|s| {
        let mut v: Vec<String> = s
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
        v.sort();
        v
    })
    .unwrap_or_default();
    if pac_files.is_empty() {
        c.ok("no .pacnew/.pacsave/.pacorig files in /etc");
    } else {
        c.warn(format!(
            "config files need merge: {} (.pacnew/.pacsave/.pacorig) — merge with pacdiff (pacman-contrib)",
            pac_files.len()
        ));
        for p in pac_files.iter().take(8) {
            c.detail(p);
        }
        if pac_files.len() > 8 {
            c.detail(format!("… {} more", pac_files.len() - 8));
        }
    }

    // held-back packages
    let ignored: Vec<String> = read_trimmed(Path::new("/etc/pacman.conf"))
        .map(|txt| {
            txt.lines()
                .map(|l| l.trim())
                .filter(|l| {
                    !l.starts_with('#')
                        && (l.starts_with("IgnorePkg") || l.starts_with("IgnoreGroup"))
                        && l.contains('=')
                })
                .map(|l| l.to_string())
                .collect()
        })
        .unwrap_or_default();
    if ignored.is_empty() {
        c.ok("no IgnorePkg/IgnoreGroup overrides");
    } else {
        c.warn(format!(
            "packages held back in /etc/pacman.conf: {}",
            ignored.join("; ")
        ));
    }

    // package cache
    let cache = paths::pacman_cache_dir();
    if cache.is_dir() {
        let kb = du_kb(std::slice::from_ref(&cache));
        let archives = fs::read_dir(&cache)
            .ok()
            .map(|rd| {
                rd.flatten()
                    .filter(|e| {
                        let name = e.file_name().to_string_lossy().into_owned();
                        e.path().is_file() && name.contains(".pkg.tar.")
                    })
                    .count()
            })
            .unwrap_or(0);
        let msg = format!(
            "package cache: {} · {} archives ({})",
            human_kb(kb),
            archives,
            cache.display()
        );
        if kb > 5 * 1024 * 1024 {
            c.warn(format!(
                "{} — clean with: sudo pacman -Sc (or paccache -rk1)",
                msg
            ));
        } else if kb > 2 * 1024 * 1024 {
            c.warn(format!(
                "{} — getting large; consider: sudo pacman -Sc",
                msg
            ));
        } else {
            c.ok(msg);
        }
    } else {
        c.ok("no package cache directory");
    }

    // disk space
    if let Some((free, pct)) = free_bytes(Path::new("/var/lib/pacman")) {
        if free < 1024 * 1024 * 1024 {
            c.fail(format!(
                "low disk on /: {} free ({}% used)",
                describe_size(free),
                pct
            ));
        } else if free < 5 * 1024 * 1024 * 1024 {
            c.warn(format!(
                "disk getting full on /: {} free ({}% used)",
                describe_size(free),
                pct
            ));
        } else {
            c.ok(format!(
                "disk: {} free ({}% used)",
                describe_size(free),
                pct
            ));
        }
    }

    c.finish("pacman doctor");
    Ok(())
}

fn is_managed_wrapper(path: &Path) -> bool {
    let Ok(md) = fs::metadata(path) else {
        return false;
    };
    if !md.is_file() || md.len() > 1024 * 1024 {
        return false;
    }
    let Ok(b) = fs::read(path) else {
        return false;
    };
    // Skip ELF binaries: the ion binary itself contains these marker strings.
    if b.starts_with(b"\x7fELF") {
        return false;
    }
    let head = &b[..b.len().min(1024)];
    head.windows(b"ion-managed".len())
        .any(|w| w == b"ion-managed")
}

fn is_managed_desktop(path: &Path) -> bool {
    let Ok(md) = fs::metadata(path) else {
        return false;
    };
    if !md.is_file() || md.len() > 2 * 1024 * 1024 {
        return false;
    }
    let Ok(b) = fs::read(path) else {
        return false;
    };
    if b.starts_with(b"\x7fELF") {
        return false;
    }
    let marker = |needle: &[u8]| b.windows(needle.len()).any(|w| w == needle);
    marker(b"X-Ion-Managed") || marker(b"ion-managed")
}

fn exec_target_from_wrapper(txt: &str) -> Option<&str> {
    txt.lines()
        .filter_map(|l| l.strip_prefix("exec '"))
        .filter_map(|r| r.split('\'').next())
        .next_back()
}

pub fn ion_doctor() -> Result<()> {
    println!(
        "  {}  {}  {}",
        ui::paint("doctor", ui::C_ACCENT, true),
        ui::accent("ion"),
        ui::muted("store health check")
    );
    println!();

    let mut c = Checker::new();

    // ---- binary / environment
    let ion_bin = std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|d| d.join("ion"))
            .find(|p| {
                p.is_file()
                    && p.metadata()
                        .map(|m| m.permissions().mode() & 0o111 != 0)
                        .unwrap_or(false)
            })
    });
    match &ion_bin {
        Some(p) => {
            let ver = command_output(&p.to_string_lossy(), &["--version"]).unwrap_or_default();
            c.ok(format!(
                "ion binary: {}{}",
                p.display(),
                if ver.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", ver)
                }
            ));
        }
        None => c.fail("ion binary not found in PATH"),
    }
    let bin_dir = paths::bin_dir();
    let on_path = std::env::var("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d == bin_dir))
        .unwrap_or(false);
    if on_path {
        c.ok(format!("{} on PATH", bin_dir.display()));
    } else {
        c.warn(format!(
            "{} is not on PATH — wrappers won't be found",
            bin_dir.display()
        ));
    }
    let others = other_ion_processes();
    if !others.is_empty() {
        c.note(format!(
            "another ion process is running (pid {}) — state may be changing",
            others.join(", ")
        ));
    }

    // ---- state
    let state_file = paths::state_file();
    let state = if state_file.exists() {
        match store::load_state() {
            Ok(s) => s,
            Err(e) => {
                c.fail(format!(
                    "state unreadable: {}: {:#}",
                    state_file.display(),
                    e
                ));
                store::State::default()
            }
        }
    } else {
        c.note(format!(
            "no ion state yet ({}) — nothing installed by ion",
            state_file.display()
        ));
        store::State::default()
    };

    let mut refs: HashSet<String> = HashSet::new();
    let mut wrappers: HashSet<String> = HashSet::new();
    let mut desktops: HashSet<String> = HashSet::new();
    let mut units: HashSet<String> = HashSet::new();
    for app in state.installed.values() {
        refs.extend(app.packages.iter().cloned());
        wrappers.extend(app.wrappers.iter().cloned());
        desktops.extend(app.desktops.iter().cloned());
        units.extend(app.units.iter().cloned());
    }
    if !state.installed.is_empty() {
        c.ok(format!(
            "state: {} apps · {} store packages · {} wrappers · {} desktops · {} user units",
            state.installed.len(),
            refs.len(),
            wrappers.len(),
            desktops.len(),
            units.len()
        ));
    } else if state_file.exists() {
        c.ok("state: no apps installed");
    }
    let state_tmp = PathBuf::from(format!("{}.tmp", state_file.display()));
    if state_tmp.exists() {
        c.warn(format!(
            "leftover temp state file: {} (interrupted write?)",
            state_tmp.display()
        ));
    }

    // ---- store roots vs state
    let store_root = paths::store_dir();
    let store_ids: HashSet<String> = store::store_package_ids().into_iter().collect();
    let mut missing: Vec<String> = refs.difference(&store_ids).cloned().collect();
    missing.sort();
    if !missing.is_empty() {
        let mut affected = Vec::new();
        for (name, app) in &state.installed {
            let n = app
                .packages
                .iter()
                .filter(|p| !store_ids.contains(*p))
                .count();
            if n > 0 {
                affected.push(format!("{} ({})", name, n));
            }
        }
        c.fail(format!(
            "missing store packages: {} — apps affected: {}",
            missing.len(),
            affected.join(", ")
        ));
        c.detail(format!("e.g. {}", head_sample(&missing, 6).join(", ")));
    } else if !refs.is_empty() {
        c.ok(format!(
            "all {} referenced package roots present",
            refs.len()
        ));
    }
    let mut orphans: Vec<String> = store_ids.difference(&refs).cloned().collect();
    orphans.sort();
    if !orphans.is_empty() {
        c.warn(format!(
            "orphaned store roots: {} not used by any app — e.g. {}",
            orphans.len(),
            head_sample(&orphans, 5).join(", ")
        ));
    } else if !refs.is_empty() {
        c.ok("no orphaned store roots");
    }

    // ---- wrappers
    let prefix = format!("{}/", store_root.display());
    let mut broken: Vec<String> = Vec::new();
    let mut stale_refs: Vec<String> = Vec::new();
    let mut no_marker: Vec<String> = Vec::new();
    let mut sorted_wrappers: Vec<&String> = wrappers.iter().collect();
    sorted_wrappers.sort();
    for w in &sorted_wrappers {
        let p = Path::new(w.as_str());
        if !p.exists() {
            broken.push(format!("{} (missing)", w));
            continue;
        }
        let exec_ok = fs::metadata(p)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false);
        if !exec_ok {
            broken.push(format!("{} (not executable)", w));
        }
        let Ok(txt) = fs::read_to_string(p) else {
            broken.push(format!("{} (unreadable)", w));
            continue;
        };
        if !txt.contains("ion-managed") {
            no_marker.push((*w).clone());
        }
        if let Some(target) = exec_target_from_wrapper(&txt) {
            let tp = Path::new(target);
            if !tp.exists() {
                broken.push(format!("{} -> missing target {}", w, target));
            } else if fs::metadata(tp)
                .map(|m| m.permissions().mode() & 0o111 == 0)
                .unwrap_or(false)
            {
                broken.push(format!("{} -> target not executable {}", w, target));
            }
        }
        let mut refs_in: HashSet<String> = HashSet::new();
        let mut pos = 0usize;
        while let Some(idx) = txt[pos..].find(&prefix) {
            let start = pos + idx + prefix.len();
            let name = txt[start..].split('/').next().unwrap_or("");
            if !name.is_empty() {
                refs_in.insert(name.to_string());
            }
            pos = start;
        }
        let mut miss: Vec<String> = refs_in
            .into_iter()
            .filter(|n| !store_root.join(n).exists())
            .collect();
        if !miss.is_empty() {
            miss.sort();
            stale_refs.push(format!(
                "{} -> {} stale store path(s), e.g. {}",
                w,
                miss.len(),
                miss[0]
            ));
        }
    }
    if broken.is_empty() {
        if !wrappers.is_empty() {
            c.ok(format!("wrappers: {} ok (targets resolve)", wrappers.len()));
        }
    } else {
        c.fail(format!(
            "wrappers: {} broken of {}",
            broken.len(),
            wrappers.len()
        ));
        for line in broken.iter().take(8) {
            c.detail(line);
        }
        if broken.len() > 8 {
            c.detail(format!("… {} more", broken.len() - 8));
        }
    }
    if !stale_refs.is_empty() {
        c.fail(format!(
            "wrappers with stale store paths: {}",
            stale_refs.len()
        ));
        for line in stale_refs.iter().take(8) {
            c.detail(line);
        }
        if stale_refs.len() > 8 {
            c.detail(format!("… {} more", stale_refs.len() - 8));
        }
    }
    if !no_marker.is_empty() {
        c.warn(format!(
            "wrappers without ion marker: {} — e.g. {}",
            no_marker.len(),
            head_sample(&no_marker, 4).join(", ")
        ));
    }

    // stray ion-managed wrappers on disk
    let mut disk_managed: HashSet<String> = HashSet::new();
    if bin_dir.is_dir()
        && let Ok(rd) = fs::read_dir(&bin_dir)
    {
        for ent in rd.flatten() {
            let p = ent.path();
            if is_managed_wrapper(&p) {
                disk_managed.insert(p.to_string_lossy().into_owned());
            }
        }
    }
    let mut stray: Vec<String> = disk_managed.difference(&wrappers).cloned().collect();
    stray.sort();
    if !stray.is_empty() {
        let names: Vec<String> = stray
            .iter()
            .take(5)
            .map(|p| {
                Path::new(p)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default()
            })
            .collect();
        c.warn(format!(
            "stray ion-managed wrappers in {}: {} — e.g. {}",
            bin_dir.display(),
            stray.len(),
            names.join(", ")
        ));
    }

    // ---- desktop entries
    let mut sorted_desktops: Vec<&String> = desktops.iter().collect();
    sorted_desktops.sort();
    let mut missing_d: Vec<String> = Vec::new();
    let mut bad_d: Vec<String> = Vec::new();
    let mut no_marker_d: Vec<String> = Vec::new();
    for d in &sorted_desktops {
        let p = Path::new(d);
        if !p.exists() {
            missing_d.push((*d).clone());
            continue;
        }
        let Ok(txt) = fs::read_to_string(p) else {
            bad_d.push(format!("{} (unreadable)", d));
            continue;
        };
        if !txt.contains("X-Ion-Managed") && !txt.contains("ion-managed") {
            no_marker_d.push((*d).clone());
        }
        let dname = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        for line in txt.lines() {
            if let Some(rest) = line.strip_prefix("Exec=") {
                for tok in rest.split_whitespace() {
                    let t = tok.trim_matches('"').trim_matches('\'');
                    if t.starts_with('/') {
                        if !Path::new(t).exists() {
                            bad_d.push(format!("{} Exec -> missing {}", dname, t));
                        }
                        break;
                    }
                }
            } else if let Some(rest) = line.strip_prefix("Icon=") {
                let icon = rest.trim().trim_matches('"').trim_matches('\'');
                if icon.starts_with('/') && !Path::new(icon).exists() {
                    bad_d.push(format!("{} Icon -> missing {}", dname, icon));
                }
            }
        }
    }
    if !missing_d.is_empty() {
        c.fail(format!(
            "desktop entries missing: {} of {}",
            missing_d.len(),
            desktops.len()
        ));
        for line in missing_d.iter().take(8) {
            c.detail(line);
        }
    } else if !desktops.is_empty() {
        c.ok(format!("desktop entries: {} present", desktops.len()));
    }
    if !bad_d.is_empty() {
        c.fail(format!(
            "desktop entries with missing targets: {}",
            bad_d.len()
        ));
        for line in bad_d.iter().take(8) {
            c.detail(line);
        }
        if bad_d.len() > 8 {
            c.detail(format!("… {} more", bad_d.len() - 8));
        }
    }
    if !no_marker_d.is_empty() {
        c.warn(format!(
            "desktop entries without ion marker: {} — e.g. {}",
            no_marker_d.len(),
            head_sample(&no_marker_d, 4).join(", ")
        ));
    }
    let apps_dir = paths::apps_dir();
    let mut stray_d: Vec<String> = Vec::new();
    if apps_dir.is_dir()
        && let Ok(rd) = fs::read_dir(&apps_dir)
    {
        for ent in rd.flatten() {
            let p = ent.path();
            let s = p.to_string_lossy().into_owned();
            if desktops.contains(&s) {
                continue;
            }
            if is_managed_desktop(&p) {
                stray_d.push(s);
            }
        }
    }
    stray_d.sort();
    if !stray_d.is_empty() {
        let names: Vec<String> = stray_d
            .iter()
            .take(5)
            .map(|p| {
                Path::new(p)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default()
            })
            .collect();
        c.warn(format!(
            "stray ion-managed desktop entries: {} — e.g. {}",
            stray_d.len(),
            names.join(", ")
        ));
    }

    // ---- store integrity
    let mut dangling: Vec<String> = Vec::new();
    let mut loose = 0usize;
    let mut tmp_entries: HashSet<String> = HashSet::new();
    for (rel, abs) in store::walk_entries(&store_root) {
        let rel_s = rel.to_string_lossy();
        if rel_s.split('/').any(|comp| comp.starts_with(".tmp-")) {
            tmp_entries.insert(rel_s.into_owned());
        }
        let Ok(md) = fs::symlink_metadata(&abs) else {
            continue;
        };
        if md.file_type().is_symlink() {
            if fs::metadata(&abs).is_err() {
                dangling.push(rel.to_string_lossy().into_owned());
            }
        } else if md.is_file() && md.nlink() == 1 {
            loose += 1;
        }
    }
    if store_root.is_dir()
        && let Ok(rd) = fs::read_dir(&store_root)
    {
        for ent in rd.flatten() {
            if ent.file_name().to_string_lossy().starts_with(".tmp-") {
                tmp_entries.insert(ent.file_name().to_string_lossy().into_owned());
            }
        }
    }
    dangling.sort();
    if !dangling.is_empty() {
        c.warn(format!(
            "dangling symlinks in store: {} — mostly cross-package relative links",
            dangling.len()
        ));
        for rel in dangling.iter().take(4) {
            let abs = store_root.join(rel);
            let target = fs::read_link(&abs)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            c.detail(format!("{} -> {}", rel, target));
        }
        if dangling.len() > 4 {
            c.detail(format!("… {} more", dangling.len() - 4));
        }
    }
    if loose > 0 {
        c.warn(format!(
            "store files not hardlinked to object store: {} (nlink=1)",
            loose
        ));
    }
    let objects_root = paths::objects_dir();
    let mut obj_count = 0usize;
    let mut orphan_objs = 0usize;
    let mut orphan_bytes = 0u64;
    for (_, abs) in store::walk_entries(&objects_root) {
        let Ok(md) = fs::symlink_metadata(&abs) else {
            continue;
        };
        if !md.is_file() {
            continue;
        }
        obj_count += 1;
        if md.nlink() == 1 {
            orphan_objs += 1;
            orphan_bytes += md.len();
        }
    }
    if orphan_objs > 0 {
        c.warn(format!(
            "orphan objects: {} · {} unreferenced — gc runs on next ion d",
            orphan_objs,
            describe_size(orphan_bytes)
        ));
    }
    let mut tmp_list: Vec<String> = tmp_entries.into_iter().collect();
    tmp_list.sort();
    if !tmp_list.is_empty() {
        c.warn(format!(
            "leftover .tmp-* entries in store: {} — e.g. {}",
            tmp_list.len(),
            Path::new(&tmp_list[0])
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        ));
    }
    if dangling.is_empty() && loose == 0 && orphan_objs == 0 && tmp_list.is_empty() {
        c.ok(format!(
            "store integrity: {} objects hardlinked, no dangling links or orphans",
            obj_count
        ));
    }

    // ---- cache / disk
    let cache_dir = paths::cache_dir();
    let mut cache_bytes = 0u64;
    let mut parts: Vec<(String, u64)> = Vec::new();
    for (rel, abs) in store::walk_entries(&cache_dir) {
        let size = fs::symlink_metadata(&abs).map(|m| m.len()).unwrap_or(0);
        cache_bytes += size;
        if rel.to_string_lossy().ends_with(".part") {
            parts.push((rel.to_string_lossy().into_owned(), size));
        }
    }
    if !parts.is_empty() {
        let part_bytes: u64 = parts.iter().map(|(_, s)| *s).sum();
        if others.is_empty() {
            c.warn(format!(
                "partial downloads in cache: {} · {} — rerun ion i <pkg>",
                parts.len(),
                describe_size(part_bytes)
            ));
        } else {
            c.note(format!(
                "cache: {} · {} download(s) in progress ({})",
                describe_size(cache_bytes),
                parts.len(),
                describe_size(part_bytes)
            ));
        }
    } else if cache_dir.is_dir() {
        c.ok(format!(
            "cache: {} ({})",
            describe_size(cache_bytes),
            cache_dir.display()
        ));
    }

    let footprint_kb = du_kb(&[store_root.clone(), objects_root]);
    if footprint_kb > 0 {
        c.ok(format!(
            "store footprint: {} (hardlinks counted once)",
            human_kb(footprint_kb)
        ));
    }
    let home = paths::ion_home();
    let disk_path = if home.exists() { home } else { paths::home() };
    if let Some((free, _)) = free_bytes(&disk_path) {
        if free < 1024 * 1024 * 1024 {
            c.warn(format!(
                "low disk: {} free for {}",
                describe_size(free),
                disk_path.display()
            ));
        } else {
            c.ok(format!("disk: {} free", describe_size(free)));
        }
    }

    // ---- overlap with pacman
    if !state.installed.is_empty() {
        let pac_q: HashSet<String> = command_output("pacman", &["-Qq"])
            .map(|s| s.lines().map(|l| l.to_string()).collect())
            .unwrap_or_default();
        if !pac_q.is_empty() {
            let mut still: Vec<&String> = state
                .installed
                .keys()
                .filter(|n| pac_q.contains(*n))
                .collect();
            still.sort();
            if !still.is_empty() {
                let names: Vec<&str> = still.iter().map(|s| s.as_str()).collect();
                let shown: Vec<&str> = names.iter().take(4).copied().collect();
                c.warn(format!(
                    "also installed in pacman: {} — verify wrapper works, then remove: sudo pacman -Rns {}{}",
                    still.len(),
                    shown.join(" "),
                    if still.len() > 4 { " …" } else { "" }
                ));
                let list_shown: Vec<&str> = names.iter().take(10).copied().collect();
                c.detail(format!(
                    "apps: {}{}",
                    list_shown.join(", "),
                    if names.len() > 10 { " …" } else { "" }
                ));
            } else {
                c.ok("no ion app root still installed in pacman");
            }
        }
    }

    c.finish("ion doctor");
    println!(
        "  {}",
        ui::muted(
            "ion doctor ion checks the store; `ion doctor` audits pacman packages for migration."
        )
    );
    println!();
    Ok(())
}

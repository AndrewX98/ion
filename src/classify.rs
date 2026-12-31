use crate::elf;
use crate::pacman::{LocalPkg, dep_name, is_host_pkg, load_local_db, providers_map};
use crate::paths;
use crate::store;
use crate::ui;
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Safe,
    Caution,
    Keep,
    Toolchain,
    Library,
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Safe => "SAFE-TO-TRY",
            Verdict::Caution => "CAUTION",
            Verdict::Keep => "KEEP-PACMAN",
            Verdict::Toolchain => "TOOLCHAIN",
            Verdict::Library => "LIBRARY",
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Verdict::Safe => "safe",
            Verdict::Caution => "caution",
            Verdict::Keep => "keep",
            Verdict::Toolchain => "toolchain",
            Verdict::Library => "library",
        }
    }

    pub fn from_arg(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "safe" | "safe-to-try" => Some(Verdict::Safe),
            "caution" => Some(Verdict::Caution),
            "keep" | "keep-pacman" => Some(Verdict::Keep),
            "toolchain" => Some(Verdict::Toolchain),
            "library" | "lib" => Some(Verdict::Library),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct PkgReport {
    pub name: String,
    pub verdict: Verdict,
    pub reasons: Vec<String>,
    pub hard_block: bool,
    pub size: u64,
    pub total_size: u64,
}

struct Scan {
    has_bin: bool,
    has_desktop: bool,
    sysd_system: bool,
    user_unit: bool,
    udev: bool,
    dbus_system: bool,
    dbus_session: bool,
    units_wireable: bool,
    polkit: bool,
    kmod: bool,
    setuid_files: Vec<String>,
    abs_symlink: bool,
    cap_path: Option<String>,
}

fn unprivileged_userns_enabled() -> bool {
    let read = |path: &str| fs::read_to_string(path).ok().map(|s| s.trim().to_string());
    if matches!(
        read("/proc/sys/kernel/unprivileged_userns_clone").as_deref(),
        Some("0")
    ) {
        return false;
    }
    if matches!(
        read("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").as_deref(),
        Some("1")
    ) {
        return false;
    }
    match read("/proc/sys/user/max_user_namespaces") {
        Some(v) => v.parse::<u64>().map(|n| n > 0).unwrap_or(true),
        None => true,
    }
}

fn capability_files() -> HashSet<String> {
    let mut set = HashSet::new();
    if let Ok(out) = Command::new("getcap")
        .args(["-r", "/usr/bin", "/usr/sbin", "/opt"])
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if let Some(path) = line.split_whitespace().next() {
                set.insert(path.trim_start_matches('/').to_string());
            }
        }
    }
    set
}

fn scan_files(files: &[String], caps: &HashSet<String>) -> Scan {
    let mut s = Scan {
        has_bin: false,
        has_desktop: false,
        sysd_system: false,
        user_unit: false,
        udev: false,
        dbus_system: false,
        dbus_session: false,
        units_wireable: false,
        polkit: false,
        kmod: false,
        setuid_files: Vec::new(),
        abs_symlink: false,
        cap_path: None,
    };
    for f in files {
        if s.cap_path.is_none() && caps.contains(f.as_str()) {
            s.cap_path = Some(f.clone());
        }
        if f.starts_with("usr/lib/systemd/system/")
            || f.starts_with("etc/systemd/system/")
            || f.starts_with("usr/lib/systemd/user/")
            || f.starts_with("etc/systemd/user/")
        {
            if f.starts_with("usr/lib/systemd/system/") || f.starts_with("etc/systemd/system/") {
                s.sysd_system = true;
            } else {
                s.user_unit = true;
            }
        }
        if f.starts_with("usr/lib/udev/") || f.starts_with("etc/udev/") {
            s.udev = true;
        }
        if f.starts_with("usr/share/dbus-1/system-services/")
            || f.starts_with("usr/share/dbus-1/system.d/")
            || f.starts_with("etc/dbus-1/system.d/")
        {
            s.dbus_system = true;
        }
        if f.starts_with("usr/share/dbus-1/services/") {
            s.dbus_session = true;
        }
        if f.starts_with("usr/share/polkit-1/") || f.starts_with("etc/polkit-1/") {
            s.polkit = true;
        }
        if (f.starts_with("usr/lib/modules/") || f.starts_with("lib/modules/"))
            && (f.ends_with(".ko") || f.ends_with(".ko.zst") || f.ends_with(".ko.xz"))
        {
            s.kmod = true;
        }
        if f.ends_with(".desktop") && f.contains("share/applications/") {
            s.has_desktop = true;
        }
        let is_bin = (f.starts_with("usr/bin/") && f.matches('/').count() == 2)
            || (f.starts_with("usr/sbin/") && f.matches('/').count() == 2)
            || (f.starts_with("opt/") && (f.contains("/bin/") || f.matches('/').count() == 2));
        if is_bin {
            s.has_bin = true;
        }
        // Check actual filesystem metadata for setuid/setgid and dangling
        // absolute symlinks. Absolute symlinks to files inside the closure are
        // rewritten to relative links when copied into the store.
        if f.starts_with("usr/bin/")
            || f.starts_with("usr/sbin/")
            || f.starts_with("usr/libexec/")
            || f.starts_with("opt/")
            || f.starts_with("usr/lib/")
        {
            let p = crate::paths::root_dir().join(f);
            if let Ok(md) = fs::symlink_metadata(&p) {
                if md.file_type().is_symlink() {
                    if let Ok(t) = fs::read_link(&p)
                        && t.is_absolute()
                        && !crate::paths::root_dir()
                            .join(t.to_string_lossy().trim_start_matches('/'))
                            .exists()
                    {
                        s.abs_symlink = true;
                    }
                } else if md.is_file() {
                    let mode = md.permissions().mode();
                    if mode & 0o6000 != 0 {
                        s.setuid_files.push(f.clone());
                    }
                }
            }
        }
    }
    s.units_wireable = units_wireable(files);
    s
}

/// True when every systemd user unit / D-Bus session service shipped by the
/// package only launches absolute paths that ion also copies and wraps.
fn units_wireable(files: &[String]) -> bool {
    let mut found = false;
    for f in files {
        let is_unit = f.starts_with("usr/lib/systemd/user/")
            || f.starts_with("etc/systemd/user/")
            || f.starts_with("usr/share/dbus-1/services/");
        if !is_unit || f.ends_with('/') {
            continue;
        }
        let Ok(content) = fs::read_to_string(crate::paths::root_dir().join(f)) else {
            continue;
        };
        for line in content.lines() {
            let line = line.trim();
            let is_exec = line.starts_with("Exec=")
                || line.starts_with("ExecStart=")
                || line.starts_with("ExecStartPre=")
                || line.starts_with("ExecStartPost=")
                || line.starts_with("ExecStop=")
                || line.starts_with("ExecStopPost=")
                || line.starts_with("ExecReload=");
            if !is_exec {
                continue;
            }
            let Some((_, val)) = line.split_once('=') else {
                continue;
            };
            let mut rest = val.trim_start();
            // systemd allows prefix characters like - @ + ! :
            rest = rest.trim_start_matches(['-', '@', '+', '!', ':']);
            let token = if let Some(after) = rest.strip_prefix('"') {
                after.split('"').next().unwrap_or("")
            } else {
                rest.split_whitespace().next().unwrap_or("")
            };
            if !token.starts_with('/') {
                continue;
            }
            found = true;
            if !files.iter().any(|p| p == token.trim_start_matches('/')) {
                return false;
            }
        }
    }
    found
}

fn is_base_pkg(name: &str) -> bool {
    if is_host_pkg(name) {
        return true;
    }
    if name.starts_with("illogical-impulse-")
        || name.starts_with("linux-")
        || name.starts_with("cachyos-")
        || name.starts_with("lib32-")
        || name.starts_with("proton-")
    {
        return true;
    }
    matches!(
        name,
        "base"
            | "base-devel"
            | "amd-ucode"
            | "linux-firmware"
            | "grub"
            | "efibootmgr"
            | "btrfs-progs"
            | "dosfstools"
            | "vulkan-radeon"
            | "opencl-mesa"
            | "fuse2"
            | "webkit2gtk-4.1"
            | "steam"
            | "steamcmd"
            | "umu-launcher"
            | "gamemode"
            | "mangohud"
            | "gamescope"
            | "waydroid"
            | "docker"
            | "qemu-desktop"
            | "flatpak"
            | "quickshell"
            | "rofi"
            | "nm-connection-editor"
            | "plasma-browser-integration"
            | "power-profiles-daemon"
            | "blueman"
            | "bluez-obex"
            | "bluez-utils"
            | "input-remapper-bin"
            | "yay-bin"
            | "git"
            | "acpi"
            | "dmidecode"
            | "progress"
    )
}

fn is_system_tool(name: &str) -> bool {
    matches!(
        name,
        "aircrack-ng"
            | "arp-scan"
            | "hashcat"
            | "hcxdumptool"
            | "hcxtools"
            | "hostapd"
            | "nmap"
            | "wireshark-cli"
    )
}

fn is_jdk(name: &str) -> bool {
    name.starts_with("jdk") || name.ends_with("-openjdk")
}

fn is_texlive(name: &str) -> bool {
    name.starts_with("texlive-")
}

fn is_toolchain(name: &str) -> bool {
    name.starts_with("android-")
        || matches!(
            name,
            "mono" | "emsdk" | "rust-src" | "rustup" | "nvm" | "gdb"
        )
}

fn is_dev_lib(name: &str) -> bool {
    matches!(
        name,
        "abseil-cpp" | "drogon-git" | "gd" | "nlohmann-json" | "opencv" | "raylib"
    )
}

fn explicit_packages() -> Vec<String> {
    if std::env::var_os("ION_PACMAN_LOCAL").is_none()
        && let Ok(out) = Command::new("pacman").arg("-Qqe").output()
        && out.status.success()
    {
        let s = String::from_utf8_lossy(&out.stdout);
        let mut v: Vec<String> = s
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
        if !v.is_empty() {
            v.sort();
            return v;
        }
    }
    let mut v: Vec<String> = load_local_db()
        .map(|m| {
            m.into_iter()
                .filter(|(_, p)| p.reason == 0)
                .map(|(k, _)| k)
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

fn analyze(
    name: &str,
    local: &HashMap<String, LocalPkg>,
    providers: &HashMap<String, Vec<String>>,
    required_by: &HashMap<String, Vec<String>>,
    explicit: &HashSet<String>,
    caps: &HashSet<String>,
    audit_cache: &mut store::AuditCache,
) -> Option<PkgReport> {
    let lp = local.get(name)?;
    let size = lp.size;
    let total_size = crate::pacman::resolve_local_closure_names(name, local, providers)
        .map(|names| {
            names
                .iter()
                .filter_map(|n| local.get(n))
                .map(|p| p.size)
                .sum()
        })
        .unwrap_or(size);
    let scan = scan_files(&lp.files, caps);
    let mut reasons: Vec<String> = Vec::new();
    let mut hard = false;
    let mut verdict;

    let base = is_base_pkg(name);
    let req = required_by.get(name).cloned().unwrap_or_default();
    let req_non_explicit: Vec<&String> = req.iter().filter(|r| !explicit.contains(*r)).collect();
    let req_base: Vec<&String> = req.iter().filter(|r| is_base_pkg(r)).collect();

    if base {
        reasons.push("base/system".to_string());
        verdict = Verdict::Keep;
        hard = true;
    } else if is_system_tool(name) {
        reasons.push("root/hardware tool".to_string());
        verdict = Verdict::Keep;
        hard = true;
    } else {
        // System integration that a user-space store cannot wire.
        let mut sys: Vec<String> = Vec::new();
        if scan.sysd_system {
            sys.push("systemd system unit".to_string());
        }
        if scan.udev {
            sys.push("udev rules".to_string());
        }
        if scan.dbus_system {
            sys.push("D-Bus system service".to_string());
        }
        if scan.polkit {
            sys.push("polkit policy".to_string());
        }
        if scan.kmod {
            sys.push("kernel module".to_string());
        }
        let holder_list = |v: &[&String]| {
            v.iter()
                .take(3)
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        if !req_base.is_empty() {
            sys.push(format!("required by base: {}", holder_list(&req_base)));
        } else if !req_non_explicit.is_empty() {
            sys.push(format!("required by {}", holder_list(&req_non_explicit)));
        }
        if !sys.is_empty() {
            reasons.push(sys.join(" · "));
            verdict = Verdict::Keep;
            hard = true;
        } else {
            // Caution notes.
            let mut notes: Vec<String> = Vec::new();
            if !req.is_empty() {
                let deps: Vec<&str> = req.iter().take(4).map(|s| s.as_str()).collect();
                notes.push(format!("required by {}", deps.join(", ")));
            }
            // Chromium's chrome-sandbox setuid helper is optional: when the
            // kernel allows unprivileged user namespaces the browser falls
            // back to the namespace sandbox, so dropping setuid is harmless.
            let only_chrome_sandbox = !scan.setuid_files.is_empty()
                && scan
                    .setuid_files
                    .iter()
                    .all(|f| f.ends_with("/chrome-sandbox") || f == "chrome-sandbox");
            let setuid_ok = only_chrome_sandbox && unprivileged_userns_enabled();
            if !scan.setuid_files.is_empty() && !setuid_ok {
                notes.push("setuid/setgid not preserved".to_string());
            }
            if let Some(cf) = &scan.cap_path {
                notes.push(format!("caps lost: /{}", cf));
            }
            if scan.user_unit && !scan.units_wireable {
                notes.push("systemd user unit".to_string());
            }
            if scan.dbus_session && !scan.units_wireable {
                notes.push("D-Bus session service".to_string());
            }
            if scan.abs_symlink {
                notes.push("dangling absolute symlink(s)".to_string());
            }
            if name == "dotnet-sdk" {
                notes.push("standalone apps need DOTNET_ROOT".to_string());
            }
            let has_jvm_bin = lp
                .files
                .iter()
                .any(|f| f.starts_with("usr/lib/jvm/") && f.ends_with("/bin/java"));
            if is_jdk(name) && has_jvm_bin {
                notes.retain(|n| n != "dangling absolute symlink(s)");
            }
            if is_texlive(name) {
                let mut r = vec![
                    "toolchain · TeX Live layout supported (merge packages into one app with migrate --into)"
                        .to_string(),
                ];
                r.extend(notes);
                reasons = r;
                verdict = Verdict::Toolchain;
            } else if is_toolchain(name) {
                let mut r = vec!["toolchain · needs env/paths".to_string()];
                r.extend(notes);
                reasons = r;
                verdict = Verdict::Toolchain;
            } else if is_dev_lib(name)
                || (!scan.has_bin && !scan.has_desktop && !has_jvm_bin && name != "dotnet-sdk")
            {
                reasons.push("library/data".to_string());
                verdict = Verdict::Library;
            } else if notes.is_empty() {
                reasons.push("user-space app".to_string());
                verdict = Verdict::Safe;
            } else {
                reasons = notes;
                verdict = Verdict::Caution;
            }
        }
    }

    if verdict != Verdict::Keep {
        match store::audit_installed(name, local, audit_cache) {
            Ok(report) => {
                let mut issues: Vec<String> = Vec::new();
                if let Some(req) = &report.max_glibc
                    && elf::version_gt(req, &report.host_glibc)
                {
                    issues.push(format!(
                        "needs GLIBC_{} but host is {}",
                        req, report.host_glibc
                    ));
                }
                if !report.missing_needed.is_empty() {
                    let mut missing: Vec<&str> = Vec::new();
                    for (_, soname) in &report.missing_needed {
                        if !missing.contains(&soname.as_str()) {
                            missing.push(soname.as_str());
                        }
                    }
                    let shown = missing
                        .iter()
                        .take(3)
                        .copied()
                        .collect::<Vec<_>>()
                        .join(", ");
                    let more = missing.len().saturating_sub(3);
                    let suffix = if more > 0 {
                        format!(" +{} more", more)
                    } else {
                        String::new()
                    };
                    issues.push(format!("missing host libraries: {}{}", shown, suffix));
                }
                if !issues.is_empty() {
                    let mut new_reasons = vec![format!(
                        "host incompatible: {} (run: sudo pacman -Syu)",
                        issues.join(" · ")
                    )];
                    new_reasons.extend(reasons);
                    reasons = new_reasons;
                    verdict = Verdict::Keep;
                    hard = true;
                }
            }
            Err(e) => {
                let mut new_reasons = vec![format!("cannot audit closure: {:#}", e)];
                new_reasons.extend(reasons);
                reasons = new_reasons;
                verdict = Verdict::Keep;
                hard = true;
            }
        }
    }

    if reasons.is_empty() {
        reasons.push("inspect manually".to_string());
    }
    if verdict == Verdict::Keep {
        hard = true;
    }
    Some(PkgReport {
        name: name.to_string(),
        verdict,
        reasons,
        hard_block: hard,
        size,
        total_size,
    })
}

const REPORT_CACHE_VERSION: u32 = 7;

#[derive(Serialize, Deserialize, Default)]
struct ReportDisk {
    version: u32,
    host_fp: String,
    entries: HashMap<String, CachedReport>,
}

#[derive(Serialize, Deserialize, Clone)]
struct CachedReport {
    sig: String,
    verdict: String,
    reasons: Vec<String>,
    hard_block: bool,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    total_size: u64,
}

struct ReportCache {
    disk: ReportDisk,
    dirty: bool,
}

impl ReportCache {
    fn load(host_fp: &str) -> Self {
        let path = paths::cache_dir().join("doctor-cache.json");
        if let Ok(txt) = fs::read_to_string(&path)
            && let Ok(d) = serde_json::from_str::<ReportDisk>(&txt)
            && d.version == REPORT_CACHE_VERSION
            && d.host_fp == host_fp
        {
            return Self {
                disk: d,
                dirty: false,
            };
        }
        Self {
            disk: ReportDisk {
                version: REPORT_CACHE_VERSION,
                host_fp: host_fp.to_string(),
                entries: HashMap::new(),
            },
            dirty: true,
        }
    }

    fn get(&self, name: &str, sig: &str) -> Option<PkgReport> {
        let e = self.disk.entries.get(name)?;
        if e.sig != sig {
            return None;
        }
        let verdict = Verdict::from_arg(&e.verdict)?;
        Some(PkgReport {
            name: name.to_string(),
            verdict,
            reasons: e.reasons.clone(),
            hard_block: e.hard_block,
            size: e.size,
            total_size: e.total_size,
        })
    }

    fn put(&mut self, report: &PkgReport, sig: String) {
        self.disk.entries.insert(
            report.name.clone(),
            CachedReport {
                sig,
                verdict: report.verdict.key().to_string(),
                reasons: report.reasons.clone(),
                hard_block: report.hard_block,
                size: report.size,
                total_size: report.total_size,
            },
        );
        self.dirty = true;
    }

    fn save(&self) -> Result<()> {
        if !self.dirty {
            return Ok(());
        }
        let dir = paths::cache_dir();
        fs::create_dir_all(&dir)?;
        let tmp = dir.join(format!("doctor-cache.json.tmp.{}", std::process::id()));
        fs::write(&tmp, serde_json::to_vec(&self.disk)?)?;
        fs::rename(&tmp, dir.join("doctor-cache.json"))?;
        Ok(())
    }
}

fn caps_signature(caps: &HashSet<String>) -> String {
    let mut v: Vec<&String> = caps.iter().collect();
    v.sort();
    let mut h = Sha256::new();
    for c in v {
        h.update(c.as_bytes());
        h.update(b"\n");
    }
    hex::encode(h.finalize())
}

fn report_signature(
    name: &str,
    local: &HashMap<String, LocalPkg>,
    providers: &HashMap<String, Vec<String>>,
    required_by: &HashMap<String, Vec<String>>,
    explicit: &HashSet<String>,
    caps_sig: &str,
    host_fp: &str,
) -> Option<String> {
    let lp = local.get(name)?;
    let closure_sig = match store::closure_signature(name, local, providers) {
        Some(s) => s,
        None if is_base_pkg(name) => format!("root:{}:{}:{}", lp.name, lp.version, lp.files.len()),
        None => return None,
    };
    let mut h = Sha256::new();
    h.update(b"ion-doctor-v1\0");
    h.update(REPORT_CACHE_VERSION.to_le_bytes());
    h.update(host_fp.as_bytes());
    h.update(b"\0");
    h.update(caps_sig.as_bytes());
    h.update(b"\0");
    h.update(name.as_bytes());
    h.update(b"\0");
    h.update(lp.version.as_bytes());
    h.update(b"\0");
    h.update(lp.size.to_le_bytes());
    h.update(b"\0");
    for f in &lp.files {
        h.update(f.as_bytes());
        h.update(b"\0");
    }
    h.update(b"\x01");
    h.update(closure_sig.as_bytes());
    h.update(b"\0");
    if let Some(rev) = required_by.get(name) {
        let mut rev_sorted = rev.clone();
        rev_sorted.sort();
        for r in rev_sorted {
            h.update(r.as_bytes());
            h.update(b"\0");
            if let Some(rp) = local.get(&r) {
                h.update(rp.version.as_bytes());
                h.update(b"\0");
            }
            h.update(if explicit.contains(&r) { b"1" } else { b"0" });
            h.update(b"\0");
        }
    }
    Some(hex::encode(h.finalize()))
}

pub fn doctor(packages: &[String]) -> Result<Vec<PkgReport>> {
    let local = load_local_db()?;
    if !packages.is_empty() {
        let missing: Vec<&str> = packages
            .iter()
            .filter(|n| !local.contains_key(n.as_str()))
            .map(String::as_str)
            .collect();
        if !missing.is_empty() {
            bail!("package(s) not installed by pacman: {}", missing.join(", "));
        }
    }
    let explicit_vec = explicit_packages();
    let explicit: HashSet<String> = explicit_vec.iter().cloned().collect();

    // providers and reverse dependencies
    let providers = providers_map(&local);
    let mut required_by: HashMap<String, Vec<String>> = HashMap::new();
    for (name, p) in &local {
        for dep in &p.depends {
            let dn = dep_name(dep);
            let targets: Vec<String> = if local.contains_key(dn) {
                vec![dn.to_string()]
            } else {
                providers.get(dn).cloned().unwrap_or_default()
            };
            for t in targets {
                if t != *name {
                    let e = required_by.entry(t).or_default();
                    if !e.contains(name) {
                        e.push(name.clone());
                    }
                }
            }
        }
    }
    for v in required_by.values_mut() {
        v.sort();
    }

    let caps = capability_files();
    let caps_sig = caps_signature(&caps);
    let list: Vec<String> = if packages.is_empty() {
        explicit_vec
    } else {
        packages.to_vec()
    };
    let mut audit_cache = store::AuditCache::new();
    let host_fp = audit_cache.host_fingerprint();
    let mut report_cache = ReportCache::load(&host_fp);
    let mut progress = ui::Progress::counts("doctor", list.len() as u64);
    let mut out = Vec::with_capacity(list.len());
    for (idx, name) in list.iter().enumerate() {
        let sig = report_signature(
            name,
            &local,
            &providers,
            &required_by,
            &explicit,
            &caps_sig,
            &host_fp,
        );
        let cached = sig.as_deref().and_then(|s| report_cache.get(name, s));
        let report = if let Some(r) = cached {
            r
        } else {
            let r = match analyze(
                name,
                &local,
                &providers,
                &required_by,
                &explicit,
                &caps,
                &mut audit_cache,
            ) {
                Some(r) => r,
                None => PkgReport {
                    name: name.clone(),
                    verdict: Verdict::Keep,
                    reasons: vec!["not installed".to_string()],
                    hard_block: true,
                    size: 0,
                    total_size: 0,
                },
            };
            if let Some(s) = sig {
                report_cache.put(&r, s);
            }
            r
        };
        out.push(report);
        progress.set((idx + 1) as u64);
    }
    progress.finish();
    let _ = report_cache.save();
    Ok(out)
}

pub fn preflight(name: &str) -> Result<Option<PkgReport>> {
    let mut r = doctor(&[name.to_string()])?;
    Ok(r.pop())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(name: &str, version: &str, files: &[&str], depends: &[&str]) -> LocalPkg {
        LocalPkg {
            name: name.to_string(),
            version: version.to_string(),
            size: 0,
            reason: 0,
            depends: depends.iter().map(|s| s.to_string()).collect(),
            provides: Vec::new(),
            files: files.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn report_signature_invalidates_on_relevant_changes() {
        let mut local = HashMap::new();
        local.insert(
            "app".to_string(),
            pkg("app", "1", &["usr/bin/app"], &["lib"]),
        );
        local.insert("lib".to_string(), pkg("lib", "1", &["usr/lib/lib.so"], &[]));
        let providers = providers_map(&local);
        let mut required_by: HashMap<String, Vec<String>> = HashMap::new();
        required_by.insert("lib".to_string(), vec!["app".to_string()]);
        let explicit: HashSet<String> = ["app".to_string()].into_iter().collect();

        let sig = |local: &HashMap<String, LocalPkg>,
                   required_by: &HashMap<String, Vec<String>>,
                   explicit: &HashSet<String>,
                   caps: &str,
                   host: &str| {
            report_signature("app", local, &providers, required_by, explicit, caps, host).unwrap()
        };

        let base = sig(&local, &required_by, &explicit, "caps", "host");
        assert_eq!(base, sig(&local, &required_by, &explicit, "caps", "host"));
        assert_ne!(base, sig(&local, &required_by, &explicit, "caps2", "host"));
        assert_ne!(base, sig(&local, &required_by, &explicit, "caps", "host2"));

        let mut dep_updated = local.clone();
        dep_updated.get_mut("lib").unwrap().version = "2".to_string();
        assert_ne!(
            base,
            sig(&dep_updated, &required_by, &explicit, "caps", "host")
        );

        let mut rev_added = required_by.clone();
        rev_added.insert("app".to_string(), vec!["other".to_string()]);
        assert_ne!(base, sig(&local, &rev_added, &explicit, "caps", "host"));

        let mut explicit_changed = explicit.clone();
        explicit_changed.insert("other".to_string());
        // adding an unrelated explicit package doesn't affect app; changing a
        // reverse dependency's explicit flag does.
        let mut rev_other = required_by.clone();
        rev_other.insert("app".to_string(), vec!["other".to_string()]);
        let s_other = sig(&local, &rev_other, &explicit, "caps", "host");
        assert_ne!(
            s_other,
            sig(&local, &rev_other, &explicit_changed, "caps", "host")
        );

        let mut app_updated = local.clone();
        app_updated
            .get_mut("app")
            .unwrap()
            .files
            .push("usr/share/x".into());
        assert_ne!(
            base,
            sig(&app_updated, &required_by, &explicit, "caps", "host")
        );
    }
}

use crate::{paths, ui};
use anyhow::{Context, Result, anyhow, bail};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Packages owned by the host base (glibc, GPU/driver/display plumbing, core system).
/// These are never extracted into the per-app store.
pub const HOST_WHITELIST: &[&str] = &[
    "glibc",
    "lib32-glibc",
    "filesystem",
    "linux-api-headers",
    "tzdata",
    "gcc-libs",
    "libgcc",
    "libstdc++",
    "systemd",
    "systemd-libs",
    "dbus",
    "dbus-broker",
    "dbus-units",
    "mesa",
    "vulkan-radeon",
    "vulkan-icd-loader",
    "libdrm",
    "libglvnd",
    "wayland",
    "wayland-protocols",
    "libx11",
    "libxext",
    "libxau",
    "libxcb",
    "libxdmcp",
    "libxfixes",
    "libxrender",
    "libxrandr",
    "libxi",
    "libxcursor",
    "libxinerama",
    "libxss",
    "libxtst",
    "libxkbcommon",
    "xkeyboard-config",
    "pipewire",
    "libpulse",
    "alsa-lib",
    "fontconfig",
    "freetype2",
    "expat",
    "pam",
    "shadow",
    "util-linux",
    "util-linux-libs",
    "coreutils",
    "bash",
];

pub fn is_host_pkg(name: &str) -> bool {
    HOST_WHITELIST.contains(&name)
}

#[derive(Clone, Debug)]
pub struct PkgMeta {
    pub repo: String,
    pub name: String,
    pub version: String,
    pub desc: String,
    pub filename: String,
    pub csize: u64,
    pub sha256: String,
    pub depends: Vec<String>,
    pub provides: Vec<String>,
}

impl PkgMeta {
    pub fn id(&self) -> String {
        format!("{}-{}", self.name, self.version)
    }
}

#[derive(Clone, Debug, Default)]
pub struct LocalPkg {
    pub name: String,
    pub version: String,
    pub size: u64,
    /// 0 = explicitly installed, 1 = installed as a dependency.
    pub reason: u32,
    pub depends: Vec<String>,
    pub provides: Vec<String>,
    pub files: Vec<String>,
}

impl LocalPkg {
    pub fn id(&self) -> String {
        format!("{}-{}", self.name, self.version)
    }
}

pub fn parse_desc_fields(text: &str) -> HashMap<String, Vec<String>> {
    let mut out: HashMap<String, Vec<String>> = HashMap::new();
    let mut cur: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim_end();
        if trimmed.starts_with('%') && trimmed.ends_with('%') && trimmed.len() > 2 {
            let key = trimmed[1..trimmed.len() - 1].to_string();
            out.entry(key.clone()).or_default();
            cur = Some(key);
        } else if let Some(k) = &cur
            && !trimmed.is_empty()
        {
            out.get_mut(k).unwrap().push(trimmed.to_string());
        }
    }
    out
}

fn field1(fields: &HashMap<String, Vec<String>>, key: &str) -> String {
    fields
        .get(key)
        .and_then(|v| v.first())
        .cloned()
        .unwrap_or_default()
}

pub fn dep_name(spec: &str) -> &str {
    let idx = spec.find(['<', '>', '=']);
    match idx {
        Some(i) => &spec[..i],
        None => spec,
    }
}

pub fn parse_sync_db(path: &Path, repo: &str) -> Result<Vec<PkgMeta>> {
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)
        .with_context(|| format!("reading {}", path.display()))?;
    file.seek(std::io::SeekFrom::Start(0))?;
    let reader = BufReader::new(file);
    let dec: Box<dyn Read> = if magic[0] == 0x1f && magic[1] == 0x8b {
        Box::new(flate2::read::GzDecoder::new(reader))
    } else {
        Box::new(zstd::stream::read::Decoder::new(reader)?)
    };
    let mut ar = tar::Archive::new(dec);
    let mut out = Vec::new();
    for entry in ar.entries()? {
        let mut entry = entry?;
        let p = entry.path()?.to_string_lossy().into_owned();
        if !p.ends_with("/desc") {
            continue;
        }
        let mut text = String::new();
        entry.read_to_string(&mut text)?;
        let f = parse_desc_fields(&text);
        let name = field1(&f, "NAME");
        if name.is_empty() {
            continue;
        }
        let version = field1(&f, "VERSION");
        let filename = field1(&f, "FILENAME");
        if filename.is_empty() {
            continue;
        }
        out.push(PkgMeta {
            repo: repo.to_string(),
            name,
            version,
            desc: field1(&f, "DESC"),
            filename,
            csize: field1(&f, "CSIZE").parse().unwrap_or(0),
            sha256: field1(&f, "SHA256SUM"),
            depends: f.get("DEPENDS").cloned().unwrap_or_default(),
            provides: f.get("PROVIDES").cloned().unwrap_or_default(),
        });
    }
    Ok(out)
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(default)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn read_secs(path: &Path) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn write_secs(path: &Path, v: u64) {
    let _ = std::fs::write(path, v.to_string());
}

fn has_databases(dir: &Path) -> bool {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten().any(|e| {
                e.path().extension().and_then(|x| x.to_str()) == Some("db") && e.path().is_file()
            })
        })
        .unwrap_or(false)
}

fn set_mtime_from(path: &Path, meta: &std::fs::Metadata) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    let Ok(c) = CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    let times = [
        libc::timespec {
            tv_sec: meta.atime(),
            tv_nsec: meta.atime_nsec() as _,
        },
        libc::timespec {
            tv_sec: meta.mtime(),
            tv_nsec: meta.mtime_nsec() as _,
        },
    ];
    unsafe {
        libc::utimensat(libc::AT_FDCWD, c.as_ptr(), times.as_ptr(), 0);
    }
}

/// Reuse a newer sync database downloaded by pacman itself, so ion never
/// re-downloads metadata that already exists locally.
fn adopt_system_db(repo: &str, cache_dir: &Path) -> bool {
    let sys = paths::pacman_sync_dir().join(format!("{repo}.db"));
    let dest = cache_dir.join(format!("{repo}.db"));
    let Ok(smeta) = std::fs::metadata(&sys) else {
        return false;
    };
    let newer = match std::fs::metadata(&dest) {
        Ok(dmeta) => match (smeta.modified(), dmeta.modified()) {
            (Ok(s), Ok(d)) => s > d,
            _ => true,
        },
        Err(_) => true,
    };
    if !newer {
        return false;
    }
    if parse_sync_db(&sys, repo).is_err() {
        return false;
    }
    let part = cache_dir.join(format!("{repo}.db.adopt"));
    let _ = std::fs::remove_file(&part);
    if std::fs::copy(&sys, &part).is_err() {
        let _ = std::fs::remove_file(&part);
        return false;
    }
    set_mtime_from(&part, &smeta);
    if std::fs::rename(&part, &dest).is_ok() {
        let _ = std::fs::remove_file(cache_dir.join(format!("{repo}.etag")));
        true
    } else {
        let _ = std::fs::remove_file(&part);
        false
    }
}

fn http_date(secs: u64) -> String {
    unsafe {
        let t = secs as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::gmtime_r(&t, &mut tm).is_null() {
            return String::new();
        }
        let mut buf = [0u8; 64];
        let fmt = b"%a, %d %b %Y %H:%M:%S GMT\0";
        let n = libc::strftime(
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            fmt.as_ptr() as *const libc::c_char,
            &tm,
        );
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }
}

/// Blocking HTTP agent with connection pooling, system TLS (native-tls) and
/// stall/total timeouts.
pub fn new_http_agent() -> ureq::Agent {
    use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
    ureq::Agent::config_builder()
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::NativeTls)
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_recv_response(Some(Duration::from_secs(120)))
        .timeout_per_read(Some(Duration::from_secs(60)))
        .http_status_as_error(false)
        .build()
        .into()
}

fn stream_to_file<R: Read>(
    mut reader: R,
    file: &mut File,
    on_bytes: &mut dyn FnMut(u64),
) -> std::io::Result<u64> {
    let mut buf = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        file.write_all(&buf[..n])?;
        total += n as u64;
        on_bytes(n as u64);
    }
    file.flush()?;
    Ok(total)
}

enum FetchOutcome {
    NotModified,
    Downloaded { bytes: u64, showed_progress: bool },
}

fn fetch_db(
    agent: &ureq::Agent,
    url: &str,
    repo: &str,
    dest: &Path,
    etag: &Path,
    part: &Path,
    etag_tmp: &Path,
) -> Result<FetchOutcome> {
    let _ = std::fs::remove_file(part);
    let _ = std::fs::remove_file(etag_tmp);
    let stored_etag = std::fs::read_to_string(etag)
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());
    let mut req = agent.get(url);
    if let Some(txt) = &stored_etag {
        req = req.header("If-None-Match", txt);
    }
    if let Ok(md) = std::fs::metadata(dest)
        && let Ok(mtime) = md.modified()
        && let Ok(d) = mtime.duration_since(UNIX_EPOCH)
    {
        let date = http_date(d.as_secs());
        if !date.is_empty() {
            req = req.header("If-Modified-Since", &date);
        }
    }
    let mut resp = req
        .call()
        .map_err(|e| anyhow!("sync download failed for {}: {}", url, e))?;
    let status = resp.status().as_u16();
    if status == 304 {
        let _ = std::fs::remove_file(etag_tmp);
        return Ok(FetchOutcome::NotModified);
    }
    if status != 200 {
        return Err(anyhow!(
            "sync download failed for {} (http {})",
            url,
            status
        ));
    }
    let remote_etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    // Some mirrors (e.g. CachyOS CDN) ignore If-None-Match and answer 200
    // even for an unchanged database. Their ETag is still in the response
    // headers, so compare it before reading the body and skip the download.
    if let (Some(stored), Some(remote)) = (&stored_etag, &remote_etag)
        && stored == remote
    {
        let _ = std::fs::remove_file(etag_tmp);
        return Ok(FetchOutcome::NotModified);
    }
    if let Some(etag_val) = &remote_etag {
        let _ = std::fs::write(etag_tmp, etag_val);
    }
    let len = resp
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());
    let mut prog = None;
    if let Some(l) = len
        && l > 0
    {
        let mut p = ui::Progress::new(&format!("sync {}", repo), l);
        if p.is_enabled() {
            p.set(0);
            prog = Some(p);
        }
    }
    let mut file = File::create(part).with_context(|| format!("creating {}", part.display()))?;
    let mut done = 0u64;
    let stream_res = {
        let reader = resp.body_mut().as_reader();
        stream_to_file(reader, &mut file, &mut |n| {
            done += n;
            if let Some(p) = prog.as_mut() {
                p.set(done);
            }
        })
    };
    if let Err(e) = stream_res {
        if let Some(p) = prog.as_mut() {
            p.clear();
        }
        let _ = std::fs::remove_file(part);
        let _ = std::fs::remove_file(etag_tmp);
        bail!("sync download failed for {}: {}", url, e);
    }
    let showed_progress = prog.is_some();
    if let Some(p) = prog.as_mut() {
        p.finish();
    }
    let bytes = std::fs::metadata(part).map(|m| m.len()).unwrap_or(done);
    Ok(FetchOutcome::Downloaded {
        bytes,
        showed_progress,
    })
}

fn refresh_repo(
    agent: &ureq::Agent,
    repo: &str,
    cfg: &PacmanConfig,
    dir: &Path,
) -> Result<Option<(u64, bool)>> {
    let dest = dir.join(format!("{repo}.db"));
    let etag = dir.join(format!("{repo}.etag"));
    let part = dir.join(format!("{repo}.db.part"));
    let etag_tmp = dir.join(format!("{repo}.etag.tmp"));
    let urls = cfg.urls_for(repo, &format!("{repo}.db"));
    let mut last_err = None;
    for url in urls {
        match fetch_db(agent, &url, repo, &dest, &etag, &part, &etag_tmp) {
            Ok(FetchOutcome::NotModified) => {
                return Ok(None);
            }
            Ok(FetchOutcome::Downloaded {
                bytes,
                showed_progress,
            }) => {
                if parse_sync_db(&part, repo).is_ok() {
                    if let Err(e) = std::fs::rename(&part, &dest) {
                        last_err = Some(anyhow!("replacing {}: {}", dest.display(), e));
                        continue;
                    }
                    if std::fs::metadata(&etag_tmp)
                        .map(|m| m.len() > 0)
                        .unwrap_or(false)
                    {
                        let _ = std::fs::rename(&etag_tmp, &etag);
                    } else {
                        let _ = std::fs::remove_file(&etag_tmp);
                    }
                    return Ok(Some((bytes, showed_progress)));
                }
                last_err = Some(anyhow!("invalid sync database from {}", url));
                let _ = std::fs::remove_file(&part);
                let _ = std::fs::remove_file(&etag_tmp);
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }
    let _ = std::fs::remove_file(&part);
    let _ = std::fs::remove_file(&etag_tmp);
    Err(last_err.unwrap_or_else(|| anyhow!("no mirrors configured for {}", repo)))
}

/// Summary of one metadata sync pass.
#[derive(Default, Debug)]
pub struct SyncSummary {
    /// Repos actually queried (had at least one mirror configured).
    pub checked: usize,
    /// `(repo, bytes)` for repos whose database was downloaded.
    pub updated: Vec<(String, u64)>,
    /// Repos that answered 304 Not Modified.
    pub unchanged: usize,
    /// Repos whose refresh failed.
    pub failed: usize,
    /// Newer system databases copied locally from /var/lib/pacman/sync.
    pub adopted: usize,
    /// True when the TTL/retry window skipped querying mirrors.
    pub skipped: bool,
}

fn sync_databases(cfg: &PacmanConfig, force: bool) -> Result<SyncSummary> {
    let dir = paths::sync_cache_dir();
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let ttl = env_u64("ION_SYNC_TTL", 6 * 3600);
    let retry = env_u64("ION_SYNC_RETRY", 300);
    let now = now_secs();
    let mut summary = SyncSummary::default();
    for repo in &cfg.repo_order {
        if adopt_system_db(repo, &dir) {
            summary.adopted += 1;
        }
    }
    if !force {
        if let Some(last) = read_secs(&dir.join(".last-check"))
            && now.saturating_sub(last) < ttl
        {
            summary.skipped = true;
            return Ok(summary);
        }
        if let Some(fail) = read_secs(&dir.join(".last-fail"))
            && now.saturating_sub(fail) < retry
        {
            summary.skipped = true;
            return Ok(summary);
        }
    }
    let mut ok = false;
    let mut updates: Vec<(String, u64, bool)> = Vec::new();
    let agent = new_http_agent();
    for repo in &cfg.repo_order {
        if cfg.urls_for(repo, &format!("{repo}.db")).is_empty() {
            continue;
        }
        summary.checked += 1;
        match refresh_repo(&agent, repo, cfg, &dir) {
            Ok(Some((bytes, showed))) => {
                ok = true;
                updates.push((repo.clone(), bytes, showed));
                summary.updated.push((repo.clone(), bytes));
            }
            Ok(None) => {
                ok = true;
                summary.unchanged += 1;
            }
            Err(_) => {
                summary.failed += 1;
            }
        }
    }
    if ok {
        write_secs(&dir.join(".last-check"), now);
        let _ = std::fs::remove_file(dir.join(".last-fail"));
    } else if summary.failed > 0 {
        write_secs(&dir.join(".last-fail"), now);
    }
    for (repo, bytes, showed) in updates {
        if !showed {
            println!(
                "  {} {}  {}",
                ui::tag("sync", ui::C_ACCENT2),
                ui::bold(&repo),
                ui::muted(format!("updated {}", describe_size(bytes)))
            );
        }
    }
    if summary.failed > 0 {
        println!(
            "  {} {}",
            ui::tag("warn", ui::C_WARN),
            ui::muted(format!(
                "{} repo{} unreachable · using cached metadata",
                summary.failed,
                if summary.failed == 1 { "" } else { "s" }
            ))
        );
        if !has_databases(&dir) && !has_databases(&paths::pacman_sync_dir()) {
            bail!("could not refresh sync databases and no cached copy exists");
        }
    }
    Ok(summary)
}

/// Refresh sync databases into ion's cache at most once per TTL. Mirrors are
/// queried conditionally (ETag / Last-Modified), so unchanged repos cost a
/// couple of header bytes; only databases that actually changed are downloaded.
pub fn ensure_sync(cfg: &PacmanConfig) -> Result<()> {
    sync_databases(cfg, false)?;
    Ok(())
}

/// Explicit `ion sync`: ignore the TTL and conditionally query every repo now.
/// Unchanged repos answer 304 and download nothing.
pub fn sync_now() -> Result<SyncSummary> {
    let cfg = PacmanConfig::load()?;
    sync_databases(&cfg, true)
}

pub struct SyncDb {
    pub by_name: HashMap<String, PkgMeta>,
    pub providers: HashMap<String, Vec<String>>,
}

impl SyncDb {
    pub fn load() -> Result<Self> {
        let cfg = PacmanConfig::load()?;
        ensure_sync(&cfg)?;
        let mut repo_rank: HashMap<String, usize> = HashMap::new();
        for (i, r) in cfg.repo_order.iter().enumerate() {
            repo_rank.insert(r.clone(), i);
        }
        let cached = paths::sync_cache_dir();
        let sync_dir = if has_databases(&cached) {
            cached
        } else {
            paths::pacman_sync_dir()
        };
        let mut dbs: Vec<(String, PathBuf)> = Vec::new();
        if sync_dir.exists() {
            for ent in std::fs::read_dir(&sync_dir)? {
                let ent = ent?;
                let p = ent.path();
                if p.extension().and_then(|e| e.to_str()) == Some("db") {
                    let repo = p
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or_default()
                        .to_string();
                    dbs.push((repo, p));
                }
            }
        }
        dbs.sort_by_key(|(repo, _)| {
            (
                repo_rank.get(repo).copied().unwrap_or(usize::MAX),
                repo.clone(),
            )
        });
        let mut by_name: HashMap<String, PkgMeta> = HashMap::new();
        for (repo, path) in dbs {
            let metas = parse_sync_db(&path, &repo)
                .with_context(|| format!("parsing sync database {}", path.display()))?;
            for m in metas {
                match by_name.get(&m.name) {
                    Some(existing) => {
                        let new_rank = repo_rank.get(&m.repo).copied().unwrap_or(usize::MAX);
                        let old_rank = repo_rank.get(&existing.repo).copied().unwrap_or(usize::MAX);
                        // First repository in pacman.conf wins; unknown repos sort last.
                        if (new_rank, &m.repo) < (old_rank, &existing.repo) {
                            by_name.insert(m.name.clone(), m);
                        }
                    }
                    None => {
                        by_name.insert(m.name.clone(), m);
                    }
                }
            }
        }
        // Provider map: package names sorted by repo priority.
        let mut providers: HashMap<String, Vec<String>> = HashMap::new();
        for (name, m) in &by_name {
            for p in &m.provides {
                let pn = dep_name(p);
                if pn != name {
                    providers
                        .entry(pn.to_string())
                        .or_default()
                        .push(name.clone());
                }
            }
        }
        let rank_of = |pkg_name: &str| -> (usize, String) {
            let repo = by_name
                .get(pkg_name)
                .map(|m| m.repo.clone())
                .unwrap_or_default();
            (
                repo_rank.get(&repo).copied().unwrap_or(usize::MAX),
                pkg_name.to_string(),
            )
        };
        for v in providers.values_mut() {
            v.sort_by_key(|n| rank_of(n));
            v.dedup();
        }
        Ok(SyncDb { by_name, providers })
    }

    pub fn find_by_name(&self, name: &str) -> Option<&PkgMeta> {
        self.by_name.get(name)
    }

    pub fn find_provider(&self, name: &str) -> Option<&PkgMeta> {
        if let Some(p) = self.by_name.get(name) {
            return Some(p);
        }
        if let Some(cands) = self.providers.get(name) {
            for c in cands {
                if let Some(m) = self.by_name.get(c) {
                    return Some(m);
                }
            }
        }
        None
    }

    /// Resolve root + non-host dependency closure from sync DBs.
    pub fn resolve_closure(&self, root_name: &str) -> Result<Vec<PkgMeta>> {
        let root = self
            .find_by_name(root_name)
            .ok_or_else(|| anyhow!("package '{}' not found in pacman sync databases", root_name))?;
        if is_host_pkg(&root.name) {
            bail!(
                "'{}' is part of the host base whitelist and stays managed by pacman",
                root.name
            );
        }
        let mut out = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<PkgMeta> = VecDeque::new();
        queue.push_back(root.clone());
        seen.insert(root.name.clone());
        while let Some(pkg) = queue.pop_front() {
            for dep in &pkg.depends {
                let dn = dep_name(dep);
                if is_host_pkg(dn) || seen.contains(dn) {
                    continue;
                }
                let Some(prov) = self.find_provider(dn) else {
                    bail!(
                        "cannot resolve dependency '{}' required by {}",
                        dep,
                        pkg.name
                    );
                };
                if is_host_pkg(&prov.name) {
                    continue;
                }
                let name = prov.name.clone();
                if seen.insert(name) {
                    queue.push_back(prov.clone());
                }
            }
            out.push(pkg);
        }
        Ok(out)
    }
}

pub fn load_local_db() -> Result<HashMap<String, LocalPkg>> {
    let dir = paths::pacman_local_dir();
    let mut out = HashMap::new();
    if !dir.exists() {
        return Ok(out);
    }
    for ent in std::fs::read_dir(&dir)? {
        let ent = ent?;
        let p = ent.path();
        if !p.is_dir() {
            continue;
        }
        let desc_path = p.join("desc");
        if !desc_path.exists() {
            continue;
        }
        let text = std::fs::read_to_string(&desc_path)?;
        let f = parse_desc_fields(&text);
        let name = field1(&f, "NAME");
        if name.is_empty() {
            continue;
        }
        let mut files = Vec::new();
        let files_path = p.join("files");
        if files_path.exists() {
            let ftxt = std::fs::read_to_string(&files_path)?;
            for line in ftxt.lines() {
                if line.starts_with('%') {
                    if line.starts_with("%BACKUP%") {
                        break;
                    }
                    continue;
                }
                if line.is_empty() || line.ends_with('/') {
                    continue;
                }
                files.push(line.to_string());
            }
        }
        out.insert(
            name.clone(),
            LocalPkg {
                name,
                version: field1(&f, "VERSION"),
                size: field1(&f, "SIZE").parse().unwrap_or(0),
                reason: field1(&f, "REASON").parse().unwrap_or(0),
                depends: f.get("DEPENDS").cloned().unwrap_or_default(),
                provides: f.get("PROVIDES").cloned().unwrap_or_default(),
                files,
            },
        );
    }
    Ok(out)
}

/// Map of virtual dependency / provided name -> installed package names,
/// deterministically sorted so closure resolution is reproducible.
pub fn providers_map(local: &HashMap<String, LocalPkg>) -> HashMap<String, Vec<String>> {
    let mut providers: HashMap<String, Vec<String>> = HashMap::new();
    for (name, pkg) in local {
        for p in &pkg.provides {
            let pn = dep_name(p);
            if pn != name {
                providers
                    .entry(pn.to_string())
                    .or_default()
                    .push(name.clone());
            }
        }
    }
    for v in providers.values_mut() {
        v.sort();
    }
    providers
}

/// Resolve only the package names in the installed dependency closure of
/// `root_name` (cheap: no file lists cloned).
pub fn resolve_local_closure_names(
    root_name: &str,
    local: &HashMap<String, LocalPkg>,
    providers: &HashMap<String, Vec<String>>,
) -> Result<Vec<String>> {
    let root = local
        .get(root_name)
        .ok_or_else(|| anyhow!("package '{}' is not installed by pacman", root_name))?;
    if is_host_pkg(root.name.as_str()) {
        bail!(
            "'{}' is part of the host base whitelist and must stay managed by pacman",
            root.name
        );
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(root.name.clone());
    seen.insert(root.name.clone());
    while let Some(name) = queue.pop_front() {
        let pkg = &local[&name];
        out.push(name);
        for dep in &pkg.depends {
            let dn = dep_name(dep);
            if is_host_pkg(dn) || seen.contains(dn) {
                continue;
            }
            let candidate = if local.contains_key(dn) {
                Some(dn.to_string())
            } else {
                providers.get(dn).and_then(|cs| cs.first()).cloned()
            };
            match candidate {
                Some(cand) => {
                    if is_host_pkg(cand.as_str()) {
                        continue;
                    }
                    if seen.insert(cand.clone()) {
                        queue.push_back(cand);
                    }
                }
                None => bail!(
                    "cannot resolve installed dependency '{}' required by {}",
                    dep,
                    pkg.name
                ),
            }
        }
    }
    Ok(out)
}

pub fn resolve_local_closure(
    root_name: &str,
    local: &HashMap<String, LocalPkg>,
) -> Result<Vec<LocalPkg>> {
    let providers = providers_map(local);
    let names = resolve_local_closure_names(root_name, local, &providers)?;
    Ok(names
        .into_iter()
        .filter_map(|n| local.get(&n).cloned())
        .collect())
}

#[derive(Clone, Debug, Default)]
pub struct PacmanConfig {
    pub repo_order: Vec<String>,
    pub mirrors: HashMap<String, Vec<String>>,
}

impl PacmanConfig {
    pub fn load() -> Result<Self> {
        let conf = std::fs::read_to_string(paths::pacman_conf()).unwrap_or_default();
        let mut cfg = PacmanConfig::default();
        let mut cur_repo: Option<String> = None;
        for raw in conf.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                let sec = line[1..line.len() - 1].to_string();
                if sec != "options" {
                    cfg.repo_order.push(sec.clone());
                    cur_repo = Some(sec);
                } else {
                    cur_repo = None;
                }
                continue;
            }
            if let Some(repo) = &cur_repo {
                if let Some(rest) = line.strip_prefix("Include") {
                    if let Some(path) = rest.trim_start().strip_prefix('=') {
                        let path = path.trim();
                        if let Ok(text) = std::fs::read_to_string(path) {
                            let entry = cfg.mirrors.entry(repo.clone()).or_default();
                            for l in text.lines() {
                                let l = l.trim();
                                if l.starts_with('#') || l.is_empty() {
                                    continue;
                                }
                                if let Some(s) = l.strip_prefix("Server")
                                    && let Some(v) = s.trim_start().strip_prefix('=')
                                {
                                    entry.push(v.trim().to_string());
                                }
                            }
                        }
                    }
                } else if let Some(rest) = line.strip_prefix("Server")
                    && let Some(v) = rest.trim_start().strip_prefix('=')
                {
                    cfg.mirrors
                        .entry(repo.clone())
                        .or_default()
                        .push(v.trim().to_string());
                }
            }
        }
        Ok(cfg)
    }

    pub fn urls_for(&self, repo: &str, filename: &str) -> Vec<String> {
        let templates = self.mirrors.get(repo).cloned().unwrap_or_default();
        let mut urls = Vec::new();
        for t in templates {
            let expanded = t
                .replace("$arch_v3", "x86_64_v3")
                .replace("$arch_v4", "x86_64_v4")
                .replace("$arch", "x86_64")
                .replace("$repo", repo);
            let base = expanded.trim_end_matches('/');
            urls.push(format!("{}/{}", base, filename));
        }
        urls.dedup();
        urls
    }
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 128 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

pub struct ArchiveOutcome {
    pub path: PathBuf,
    pub downloaded: bool,
    pub fetched_bytes: u64,
    pub resumed_bytes: u64,
}

/// Returns a verified local archive path, reusing the ion cache, pacman's
/// cache, or resuming/starting a download into `cache_dir`.
pub fn obtain_archive(
    meta: &PkgMeta,
    cfg: &PacmanConfig,
    cache_dir: &Path,
    agent: &ureq::Agent,
    on_bytes: &mut dyn FnMut(u64),
) -> Result<ArchiveOutcome> {
    let cache_file = cache_dir.join(&meta.filename);
    if cache_file.exists() && (meta.sha256.is_empty() || sha256_file(&cache_file)? == meta.sha256) {
        on_bytes(meta.csize);
        return Ok(ArchiveOutcome {
            path: cache_file,
            downloaded: false,
            fetched_bytes: 0,
            resumed_bytes: 0,
        });
    }
    let pac_cache = paths::pacman_cache_dir().join(&meta.filename);
    if pac_cache.exists() && (meta.sha256.is_empty() || sha256_file(&pac_cache)? == meta.sha256) {
        on_bytes(meta.csize);
        return Ok(ArchiveOutcome {
            path: pac_cache,
            downloaded: false,
            fetched_bytes: 0,
            resumed_bytes: 0,
        });
    }
    let part = cache_dir.join(format!("{}.part", meta.filename));
    if let Ok(md) = std::fs::metadata(&part)
        && meta.csize > 0
        && md.len() > meta.csize
    {
        let _ = std::fs::remove_file(&part);
    }
    // A previously completed part file (interrupted before rename) can be adopted.
    if let Ok(md) = std::fs::metadata(&part) {
        let plen = md.len();
        if meta.csize > 0
            && plen == meta.csize
            && !meta.sha256.is_empty()
            && sha256_file(&part)? == meta.sha256
        {
            std::fs::rename(&part, &cache_file)?;
            on_bytes(meta.csize);
            return Ok(ArchiveOutcome {
                path: cache_file,
                downloaded: false,
                fetched_bytes: 0,
                resumed_bytes: plen,
            });
        }
    }
    // Count already-downloaded bytes once, so an aggregate progress bar starts
    // where the interrupted run left off. Later mirror retries resume from the
    // updated part length without re-reporting those bytes.
    let initial_offset = std::fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
    if initial_offset > 0 {
        on_bytes(initial_offset);
    }
    let urls = cfg.urls_for(&meta.repo, &meta.filename);
    if urls.is_empty() {
        bail!("no mirror configured for repository '{}'", meta.repo);
    }
    let mut last_err = None;
    let mut total_fetched = 0u64;
    for url in urls {
        let offset = std::fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
        let mut req = agent.get(&url);
        if offset > 0 {
            req = req.header("Range", &format!("bytes={}-", offset));
        }
        let mut resp = match req.call() {
            Ok(r) => r,
            Err(e) => {
                last_err = Some(anyhow!("download failed for {}: {}", url, e));
                continue;
            }
        };
        let status = resp.status().as_u16();
        let mut file: File;
        let mut resumed: u64 = 0;
        if status == 206 && offset > 0 {
            let cr = resp
                .headers()
                .get("content-range")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !cr.starts_with(&format!("bytes {}-", offset)) {
                last_err = Some(anyhow!("unexpected Content-Range from {}: {}", url, cr));
                let _ = std::fs::remove_file(&part);
                continue;
            }
            file = OpenOptions::new().append(true).open(&part)?;
            resumed = offset;
        } else if status == 200 {
            file = File::create(&part)?;
        } else if status == 416 && offset > 0 {
            let _ = std::fs::remove_file(&part);
            last_err = Some(anyhow!(
                "range not satisfiable from {}; will retry fresh",
                url
            ));
            continue;
        } else {
            last_err = Some(anyhow!("download failed for {} (http {})", url, status));
            continue;
        }
        let mut fetched = 0u64;
        let body_res = {
            let reader = resp.body_mut().as_reader();
            stream_to_file(reader, &mut file, &mut |n| {
                fetched += n;
                on_bytes(n);
            })
        };
        drop(file);
        total_fetched += fetched;
        match body_res {
            Ok(_) => {
                if !meta.sha256.is_empty() {
                    let actual = sha256_file(&part)?;
                    if actual != meta.sha256 {
                        let _ = std::fs::remove_file(&part);
                        last_err = Some(anyhow!("sha256 mismatch from {}", url));
                        continue;
                    }
                }
                std::fs::rename(&part, &cache_file)
                    .with_context(|| format!("saving {}", cache_file.display()))?;
                return Ok(ArchiveOutcome {
                    path: cache_file,
                    downloaded: true,
                    fetched_bytes: total_fetched,
                    resumed_bytes: resumed,
                });
            }
            Err(e) => {
                // Keep the partial file so the next mirror or next run resumes.
                last_err = Some(anyhow!("download failed for {}: {}", url, e));
                continue;
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("download failed for {}", meta.filename)))
}

/// Compare two pacman version strings (`[epoch:]pkgver[-pkgrel]`) using the
/// usual alpm rules: epoch, then pkgver, then pkgrel, joining numeric and
/// alphabetic runs separately.
pub fn vercmp(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;

    fn split_epoch(v: &str) -> (u64, &str) {
        if let Some((epoch, rest)) = v.split_once(':')
            && let Ok(n) = epoch.parse::<u64>()
        {
            return (n, rest);
        }
        (0, v)
    }

    fn split_pkgrel(v: &str) -> (&str, &str) {
        match v.rsplit_once('-') {
            Some((pkgver, pkgrel)) => (pkgver, pkgrel),
            None => (v, ""),
        }
    }

    fn cmp_segment(a: &str, b: &str) -> Ordering {
        let (ab, bb) = (a.as_bytes(), b.as_bytes());
        let (mut i, mut j) = (0usize, 0usize);
        loop {
            while i < ab.len() && !ab[i].is_ascii_alphanumeric() {
                i += 1;
            }
            while j < bb.len() && !bb[j].is_ascii_alphanumeric() {
                j += 1;
            }
            let a_done = i == ab.len();
            let b_done = j == bb.len();
            if a_done || b_done {
                return match (a_done, b_done) {
                    (true, true) => Ordering::Equal,
                    (true, false) => Ordering::Less,
                    (false, true) => Ordering::Greater,
                    _ => unreachable!(),
                };
            }
            let a_digit = ab[i].is_ascii_digit();
            let b_digit = bb[j].is_ascii_digit();
            if a_digit != b_digit {
                return if a_digit {
                    Ordering::Greater
                } else {
                    Ordering::Less
                };
            }
            let (si, sj) = (i, j);
            if a_digit {
                while i < ab.len() && ab[i].is_ascii_digit() {
                    i += 1;
                }
                while j < bb.len() && bb[j].is_ascii_digit() {
                    j += 1;
                }
                let a_num = a[si..i].trim_start_matches('0');
                let b_num = b[sj..j].trim_start_matches('0');
                match a_num.len().cmp(&b_num.len()).then_with(|| a_num.cmp(b_num)) {
                    Ordering::Equal => continue,
                    ord => return ord,
                }
            } else {
                while i < ab.len() && ab[i].is_ascii_alphabetic() {
                    i += 1;
                }
                while j < bb.len() && bb[j].is_ascii_alphabetic() {
                    j += 1;
                }
                match a[si..i].cmp(&b[sj..j]) {
                    Ordering::Equal => continue,
                    ord => return ord,
                }
            }
        }
    }

    let (ea, va) = split_epoch(a);
    let (eb, vb) = split_epoch(b);
    let (pa, ra) = split_pkgrel(va);
    let (pb, rb) = split_pkgrel(vb);
    ea.cmp(&eb)
        .then_with(|| cmp_segment(pa, pb))
        .then_with(|| cmp_segment(ra, rb))
}

/// Find a stored package for `name` (exact repo version preferred, otherwise
/// any already-stored version so we do not re-download what we already have).
pub fn find_stored_package(name: &str, wanted_version: &str) -> Option<(String, String)> {
    let store = paths::store_dir();
    let prefix = format!("{}-", name);
    let exact_version = wanted_version.to_string();
    let mut candidates: Vec<(String, String)> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&store) {
        for ent in rd.flatten() {
            let fname = ent.file_name().to_string_lossy().into_owned();
            if !ent.path().is_dir() || fname.starts_with('.') {
                continue;
            }
            if let Some(ver) = fname.strip_prefix(&prefix) {
                let ver = ver.to_string();
                candidates.push((fname, ver));
            }
        }
    }
    if let Some((id, _)) = candidates.iter().find(|(_, v)| *v == exact_version) {
        return Some((id.clone(), wanted_version.to_string()));
    }
    // Prefer newest-looking version string (sort by mtime as a proxy for copy time).
    candidates.sort_by_key(|(id, _)| {
        std::fs::metadata(store.join(id))
            .and_then(|m| m.modified())
            .ok()
    });
    candidates.pop()
}

pub fn describe_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{} {}", bytes, UNITS[i])
    } else {
        format!("{:.1} {}", v, UNITS[i])
    }
}

#[cfg(test)]
mod tests {
    use super::vercmp;
    use std::cmp::Ordering::{Equal, Greater, Less};

    #[test]
    fn version_ordering() {
        assert_eq!(vercmp("1.0", "1.0"), Equal);
        assert_eq!(vercmp("1.1", "1.0"), Greater);
        assert_eq!(vercmp("1.10", "1.9"), Greater);
        assert_eq!(vercmp("1:1.0-1", "2.0-1"), Greater);
        assert_eq!(vercmp("1.0-2", "1.0-1"), Greater);
        assert_eq!(vercmp("1.0-1", "1.0"), Greater);
        assert_eq!(vercmp("1.0a", "1.0"), Greater);
        assert_eq!(vercmp("26.2.3-3.1", "26.2.3-3"), Greater);
        assert_eq!(vercmp("2.6.4-1.1", "2.6.7-1.1"), Less);
        assert_eq!(vercmp("1.3.14-1", "1.3.14-1"), Equal);
    }
}

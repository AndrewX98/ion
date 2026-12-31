use crate::{pacman, paths, ui};
use anyhow::{Context, Result, anyhow, bail};
use serde::Deserialize;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, IsTerminal, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub const DEFAULT_RPC: &str = "https://aur.archlinux.org/rpc/v5";
pub const DEFAULT_SNAPSHOT: &str = "https://aur.archlinux.org/cgit/aur.git/snapshot/{base}.tar.gz";

#[derive(Clone, Debug)]
pub struct AurPkg {
    pub name: String,
    pub version: String,
    pub desc: String,
    pub package_base: String,
    pub depends: Vec<String>,
    pub make_depends: Vec<String>,
    pub provides: Vec<String>,
    pub out_of_date: Option<i64>,
    pub popularity: f64,
}

fn null_default<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Deserialize)]
struct RawPkg {
    #[serde(rename = "Name", default)]
    name: String,
    #[serde(rename = "Version", default)]
    version: String,
    #[serde(rename = "Description", default, deserialize_with = "null_default")]
    desc: String,
    #[serde(rename = "PackageBase", default)]
    package_base: String,
    #[serde(rename = "Depends", default, deserialize_with = "null_default")]
    depends: Vec<String>,
    #[serde(rename = "MakeDepends", default, deserialize_with = "null_default")]
    make_depends: Vec<String>,
    #[serde(rename = "Provides", default, deserialize_with = "null_default")]
    provides: Vec<String>,
    #[serde(rename = "OutOfDate", default)]
    out_of_date: Option<i64>,
    #[serde(rename = "Popularity", default)]
    popularity: f64,
}

impl RawPkg {
    fn into_pkg(self) -> AurPkg {
        let package_base = if self.package_base.is_empty() {
            self.name.clone()
        } else {
            self.package_base
        };
        AurPkg {
            name: self.name,
            version: self.version,
            desc: self.desc,
            package_base,
            depends: self.depends,
            make_depends: self.make_depends,
            provides: self.provides,
            out_of_date: self.out_of_date,
            popularity: self.popularity,
        }
    }
}

#[derive(Deserialize)]
struct RpcResponse {
    #[serde(default)]
    results: Vec<RawPkg>,
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

#[derive(Clone)]
pub struct Client {
    rpc: String,
    snapshot: String,
    agent: ureq::Agent,
}

impl Client {
    pub fn from_env() -> Self {
        let rpc = std::env::var("ION_AUR_RPC")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_RPC.to_string());
        let snapshot = std::env::var("ION_AUR_SNAPSHOT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_SNAPSHOT.to_string());
        Client {
            rpc: rpc.trim_end_matches('/').to_string(),
            snapshot,
            agent: pacman::new_http_agent(),
        }
    }

    fn get_json(&self, url: &str) -> Result<RpcResponse> {
        let mut resp = self
            .agent
            .get(url)
            .call()
            .map_err(|e| anyhow!("AUR request failed: {} ({})", e, url))?;
        let status = resp.status().as_u16();
        let mut body = String::new();
        resp.body_mut()
            .as_reader()
            .read_to_string(&mut body)
            .with_context(|| format!("reading AUR response from {}", url))?;
        if status != 200 {
            bail!("AUR request failed (http {}) for {}", status, url);
        }
        serde_json::from_str(&body).with_context(|| format!("parsing AUR response from {}", url))
    }

    pub fn info_many(&self, names: &[String]) -> Result<Vec<AurPkg>> {
        if names.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for chunk in names.chunks(100) {
            let mut url = format!("{}/info?", self.rpc);
            for (i, n) in chunk.iter().enumerate() {
                if i > 0 {
                    url.push('&');
                }
                url.push_str("arg%5B%5D=");
                url.push_str(&url_encode(n));
            }
            let resp = self.get_json(&url)?;
            out.extend(
                resp.results
                    .into_iter()
                    .map(RawPkg::into_pkg)
                    .filter(|p| !p.name.is_empty()),
            );
        }
        Ok(out)
    }

    pub fn search(&self, query: &str) -> Result<Vec<AurPkg>> {
        let url = format!(
            "{}/search/{}?by=name-desc",
            self.rpc,
            url_encode(query.trim())
        );
        let resp = self.get_json(&url)?;
        Ok(resp
            .results
            .into_iter()
            .map(RawPkg::into_pkg)
            .filter(|p| !p.name.is_empty())
            .collect())
    }

    /// Search AUR for a package that provides `dep` (exact name first).
    pub fn find_provider(&self, dep: &str) -> Result<Option<AurPkg>> {
        let hits = self.search(dep)?;
        let mut candidates: Vec<AurPkg> = hits
            .into_iter()
            .filter(|p| p.name == dep || p.provides.iter().any(|x| pacman::dep_name(x) == dep))
            .collect();
        candidates.sort_by(|a, b| {
            (if a.name == dep { 0 } else { 1 })
                .cmp(&(if b.name == dep { 0 } else { 1 }))
                .then_with(|| {
                    b.popularity
                        .partial_cmp(&a.popularity)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| a.name.cmp(&b.name))
        });
        Ok(candidates.into_iter().next())
    }

    fn snapshot_url(&self, pkg: &AurPkg) -> String {
        if self.snapshot.contains("{base}") {
            self.snapshot.replace("{base}", &pkg.package_base)
        } else {
            format!(
                "{}/{}",
                self.snapshot.trim_end_matches('/'),
                pkg.package_base
            )
        }
    }

    /// Download (or reuse) the AUR snapshot tarball for a package base into
    /// `$ION_CACHE/aur/snapshots`.
    pub fn ensure_snapshot(&self, pkg: &AurPkg) -> Result<PathBuf> {
        let dir = paths::cache_dir().join("aur/snapshots");
        fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let file = dir.join(format!("{}-{}.tar.gz", pkg.package_base, pkg.version));
        if fs::metadata(&file).map(|m| m.len() > 0).unwrap_or(false) {
            return Ok(file);
        }
        let url = self.snapshot_url(pkg);
        let part = dir.join(format!("{}-{}.tar.gz.part", pkg.package_base, pkg.version));
        let _ = fs::remove_file(&part);
        let mut resp = self
            .agent
            .get(&url)
            .call()
            .map_err(|e| anyhow!("downloading AUR snapshot {} failed: {}", url, e))?;
        let status = resp.status().as_u16();
        if status != 200 {
            bail!("downloading AUR snapshot {} failed (http {})", url, status);
        }
        let total = resp
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let mut prog = ui::Progress::new(&format!("snapshot {}", pkg.package_base), total);
        let res = (|| -> Result<()> {
            let mut out =
                File::create(&part).with_context(|| format!("creating {}", part.display()))?;
            let mut reader = resp.body_mut().as_reader();
            let mut buf = [0u8; 128 * 1024];
            let mut done = 0u64;
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                out.write_all(&buf[..n])?;
                done += n as u64;
                if prog.is_enabled() {
                    prog.set(done);
                }
            }
            out.flush()?;
            Ok(())
        })();
        match res {
            Ok(()) => {
                if prog.is_enabled() {
                    prog.finish();
                }
                if fs::metadata(&part).map(|m| m.len()).unwrap_or(0) == 0 {
                    let _ = fs::remove_file(&part);
                    bail!("AUR snapshot {} was empty", url);
                }
                fs::rename(&part, &file)
                    .with_context(|| format!("saving AUR snapshot {}", file.display()))?;
                Ok(file)
            }
            Err(e) => {
                if prog.is_enabled() {
                    prog.clear();
                }
                let _ = fs::remove_file(&part);
                Err(e)
            }
        }
    }
}

fn extract_snapshot(snapshot: &Path, dest: &Path) -> Result<()> {
    if dest.exists() {
        fs::remove_dir_all(dest).with_context(|| format!("cleaning {}", dest.display()))?;
    }
    fs::create_dir_all(dest).with_context(|| format!("creating {}", dest.display()))?;
    let file = File::open(snapshot).with_context(|| format!("opening {}", snapshot.display()))?;
    let dec = flate2::read::GzDecoder::new(file);
    let mut ar = tar::Archive::new(dec);
    for entry in ar.entries()? {
        let mut entry = entry?;
        let raw = entry.path()?.to_path_buf();
        let rel = match crate::store::sanitize_rel(&raw) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if rel.as_os_str().is_empty() {
            continue;
        }
        let out = dest.join(&rel);
        let mode = entry.header().mode().unwrap_or(0o644) & 0o7777;
        match entry.header().entry_type() {
            tar::EntryType::Directory => {
                fs::create_dir_all(&out)?;
                let _ = fs::set_permissions(&out, fs::Permissions::from_mode(mode | 0o700));
            }
            tar::EntryType::Symlink => {
                if let Some(target) = entry.link_name()? {
                    if let Some(parent) = out.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let _ = fs::remove_file(&out);
                    std::os::unix::fs::symlink(target.as_ref(), &out)?;
                }
            }
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                if let Some(parent) = out.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut f = File::create(&out)?;
                std::io::copy(&mut entry, &mut f)?;
                let _ = fs::set_permissions(&out, fs::Permissions::from_mode(mode));
            }
            _ => {}
        }
    }
    Ok(())
}

fn find_pkgbuild_dir(root: &Path) -> Option<PathBuf> {
    if root.join("PKGBUILD").is_file() {
        return Some(root.to_path_buf());
    }
    let mut dirs: Vec<PathBuf> = fs::read_dir(root)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    for d in dirs {
        if d.join("PKGBUILD").is_file() {
            return Some(d);
        }
        if let Ok(rd) = fs::read_dir(&d) {
            let mut subs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            subs.sort();
            for s in subs {
                if s.is_dir() && s.join("PKGBUILD").is_file() {
                    return Some(s);
                }
            }
        }
    }
    None
}

fn makepkg_bin() -> String {
    std::env::var("ION_MAKEPKG")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "makepkg".to_string())
}

pub struct BuildOutput {
    pub src_dir: PathBuf,
    pub build_dir: PathBuf,
    pub pkg_dir: PathBuf,
    /// package name -> (version from .PKGINFO, archive path)
    pub archives: HashMap<String, (String, PathBuf)>,
}

pub fn read_pkginfo(archive: &Path) -> Result<HashMap<String, String>> {
    let file = File::open(archive).with_context(|| format!("opening {}", archive.display()))?;
    let name = archive
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    let dec: Box<dyn Read> = if name.ends_with(".zst") {
        Box::new(zstd::stream::read::Decoder::new(file)?)
    } else if name.ends_with(".gz") {
        Box::new(flate2::read::GzDecoder::new(file))
    } else {
        bail!(
            "unsupported package archive format for {} (need .pkg.tar.zst)",
            archive.display()
        );
    };
    let mut ar = tar::Archive::new(dec);
    for entry in ar.entries()? {
        let mut entry = entry?;
        if entry.path()? != Path::new(".PKGINFO") {
            continue;
        }
        let mut text = String::new();
        entry.read_to_string(&mut text)?;
        let mut out = HashMap::new();
        for line in text.lines() {
            if let Some((k, v)) = line.split_once('=') {
                out.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
        return Ok(out);
    }
    bail!("missing .PKGINFO in {}", archive.display())
}

fn phase_from_line(line: &str) -> Option<&'static str> {
    let rest = line.trim_start().strip_prefix("==>")?.trim();
    if rest.starts_with("WARNING:") || rest.starts_with("ERROR:") {
        return None;
    }
    let phase = if rest.starts_with("Making package") {
        "Making package"
    } else if rest.starts_with("Retrieving sources") {
        "Retrieving sources"
    } else if rest.starts_with("Validating source files") {
        "Validating sources"
    } else if rest.starts_with("Extracting sources") {
        "Extracting sources"
    } else if rest.starts_with("Removing existing") {
        "Preparing build"
    } else if rest.starts_with("Starting build") {
        "Starting build"
    } else if rest.starts_with("Starting check") {
        "Starting check"
    } else if rest.starts_with("Starting package") {
        "Starting package"
    } else if rest.starts_with("Entering fakeroot") {
        "Entering fakeroot"
    } else if rest.starts_with("Leaving fakeroot") {
        "Leaving fakeroot"
    } else if rest.starts_with("Tidying install") {
        "Tidying install"
    } else if rest.starts_with("Checking for packaging") {
        "Checking package"
    } else if rest.starts_with("Generating .PKGINFO") {
        "Generating metadata"
    } else if rest.starts_with("Compressing package") {
        "Compressing package"
    } else if rest.starts_with("Creating package") {
        "Creating package"
    } else if rest.starts_with("Finished making") {
        "Finished making"
    } else if rest.starts_with("Cleaning up") {
        "Cleaning up"
    } else {
        return None;
    };
    Some(phase)
}

fn fmt_elapsed(d: Duration) -> String {
    let secs = d.as_secs();
    if secs < 60 {
        format!("{:.1}s", d.as_secs_f64())
    } else {
        format!("{}m{:02}s", secs / 60, secs % 60)
    }
}

/// Build the package base of `pkg` with makepkg (`--nodeps`, `--nocheck`),
/// returning the produced archives. `build_env` is applied to the makepkg
/// environment so dependencies staged in the ion store are visible.
pub fn build(
    client: &Client,
    pkg: &AurPkg,
    build_env: &[(String, String)],
    verbose: bool,
) -> Result<BuildOutput> {
    let snapshot = client.ensure_snapshot(pkg)?;
    let root = paths::cache_dir().join("aur");
    let tag = format!("{}-{}", pkg.package_base, pkg.version);
    let src_dir = root.join("src").join(&tag);
    let build_dir = root.join("build").join(&tag);
    let pkg_dir = root.join("pkgs").join(&tag);
    let sources_dir = root.join("sources");
    let logs_dir = root.join("logs");
    for d in [&build_dir, &pkg_dir, &sources_dir, &logs_dir] {
        fs::create_dir_all(d).with_context(|| format!("creating {}", d.display()))?;
    }
    let _ = fs::remove_dir_all(&pkg_dir);
    fs::create_dir_all(&pkg_dir)?;
    extract_snapshot(&snapshot, &src_dir)?;
    let workdir = find_pkgbuild_dir(&src_dir)
        .ok_or_else(|| anyhow!("AUR snapshot for {} contains no PKGBUILD", pkg.package_base))?;

    let bin = makepkg_bin();
    let mut cmd = Command::new(&bin);
    cmd.current_dir(&workdir);
    cmd.arg("--nodeps")
        .arg("--noconfirm")
        .arg("--force")
        .arg("--cleanbuild")
        .arg("--clean")
        .arg("--nocheck")
        .arg("--log");
    cmd.arg(format!("PKGDEST={}", pkg_dir.display()));
    cmd.arg(format!("BUILDDIR={}", build_dir.display()));
    cmd.arg(format!("SRCDEST={}", sources_dir.display()));
    cmd.arg(format!("LOGDEST={}", logs_dir.display()));
    cmd.arg("PKGEXT=.pkg.tar.zst");
    for (k, v) in build_env {
        cmd.env(k, v);
    }
    let spawn_err = |e: std::io::Error| {
        if e.kind() == std::io::ErrorKind::NotFound {
            anyhow!(
                "makepkg not found (install the pacman package and base-devel, or set ION_MAKEPKG): {}",
                bin
            )
        } else {
            anyhow!("running {} failed: {}", bin, e)
        }
    };
    let status = if verbose {
        cmd.status().map_err(spawn_err)?
    } else {
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn().map_err(spawn_err)?;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let (tx, rx) = mpsc::channel::<String>();
        let out_thread = {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let Some(stream) = stdout else { return };
                for line in BufReader::new(stream).lines() {
                    let Ok(line) = line else { break };
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            })
        };
        let err_thread = {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let Some(stream) = stderr else { return };
                for line in BufReader::new(stream).lines() {
                    let Ok(line) = line else { break };
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            })
        };
        drop(tx);
        let stderr_tty = std::io::stderr().is_terminal();
        let frames = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
        let mut frame = 0usize;
        let mut phase = "starting";
        let mut captured: Vec<String> = Vec::new();
        let start = Instant::now();
        let draw = |phase: &str, frame: usize, elapsed: Duration| {
            if !stderr_tty {
                return;
            }
            let spin = frames[frame % frames.len()];
            eprint!(
                "\r\x1b[2K  {} {} {}  {}  {}",
                ui::tag("build", ui::C_ACCENT2),
                ui::bold(&pkg.package_base),
                ui::accent(&pkg.version),
                ui::muted(format!("{} {}", spin, phase)),
                ui::muted(fmt_elapsed(elapsed))
            );
            let _ = std::io::stderr().flush();
        };
        draw(phase, frame, Duration::ZERO);
        loop {
            match rx.recv_timeout(Duration::from_millis(90)) {
                Ok(line) => {
                    if let Some(p) = phase_from_line(&line) {
                        phase = p;
                    }
                    captured.push(line);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
            frame = frame.wrapping_add(1);
            draw(phase, frame, start.elapsed());
        }
        let _ = out_thread.join();
        let _ = err_thread.join();
        let status = child
            .wait()
            .map_err(|e| anyhow!("waiting for makepkg: {}", e))?;
        if stderr_tty {
            eprint!("\r\x1b[2K");
            let _ = std::io::stderr().flush();
        }
        if status.success() {
            println!(
                "  {} {} {} {}  {}",
                ui::tag("ok", ui::C_OK),
                ui::bold("build"),
                ui::bold(&pkg.package_base),
                ui::accent(&pkg.version),
                ui::muted(fmt_elapsed(start.elapsed()))
            );
        } else {
            let stderr = std::io::stderr();
            let mut lock = stderr.lock();
            for line in &captured {
                let _ = writeln!(lock, "{}", line);
            }
        }
        status
    };
    if !status.success() {
        bail!(
            "makepkg failed for {}-{} (exit {}); build directory kept at {} (logs in {})",
            pkg.package_base,
            pkg.version,
            status.code().unwrap_or(-1),
            src_dir.display(),
            logs_dir.display()
        );
    }

    let mut archives = HashMap::new();
    for ent in fs::read_dir(&pkg_dir)? {
        let ent = ent?;
        let path = ent.path();
        if !path.is_file() {
            continue;
        }
        let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !fname.contains(".pkg.tar") || fname.ends_with(".sig") {
            continue;
        }
        let info = read_pkginfo(&path)
            .with_context(|| format!("reading package metadata from {}", path.display()))?;
        let name = info.get("pkgname").cloned().unwrap_or_default();
        let version = info.get("pkgver").cloned().unwrap_or_default();
        if name.is_empty() || version.is_empty() {
            bail!("{} has no pkgname/pkgver in .PKGINFO", path.display());
        }
        archives.insert(name, (version, path));
    }
    if archives.is_empty() {
        bail!(
            "makepkg for {} produced no package archives in {}",
            pkg.package_base,
            pkg_dir.display()
        );
    }
    Ok(BuildOutput {
        src_dir,
        build_dir,
        pkg_dir,
        archives,
    })
}

/// Remove build scratch directories after the built packages were extracted.
/// Snapshots, downloaded sources, and logs stay in the cache for reuse/debugging
/// until `ion cache prune`.
pub fn cleanup_build(out: &BuildOutput) {
    let _ = fs::remove_dir_all(&out.src_dir);
    let _ = fs::remove_dir_all(&out.build_dir);
    let _ = fs::remove_dir_all(&out.pkg_dir);
}

/// Build the environment variables that expose packages extracted in the ion
/// store to makepkg: PATH, library/include/pkg-config/cmake search paths, and
/// language module paths.
pub fn build_env_vars(roots: &[PathBuf]) -> Vec<(String, String)> {
    let mut bins: Vec<PathBuf> = Vec::new();
    let mut libs: Vec<PathBuf> = Vec::new();
    let mut shares: Vec<PathBuf> = Vec::new();
    let mut includes: Vec<PathBuf> = Vec::new();
    let mut pkgconfig: Vec<PathBuf> = Vec::new();
    let mut python: Vec<PathBuf> = Vec::new();
    let mut perl: Vec<PathBuf> = Vec::new();
    let mut node: Vec<PathBuf> = Vec::new();
    let seen = |v: &mut Vec<PathBuf>, p: PathBuf| {
        if !v.contains(&p) {
            v.push(p);
        }
    };
    for root in roots {
        if !root.is_dir() {
            continue;
        }
        for cand in ["usr/bin", "usr/sbin", "bin", "sbin"] {
            let p = root.join(cand);
            if p.is_dir() {
                seen(&mut bins, p);
            }
        }
        if let Ok(rd) = fs::read_dir(root.join("opt")) {
            for ent in rd.flatten() {
                let b = ent.path().join("bin");
                if b.is_dir() {
                    seen(&mut bins, b);
                }
                let s = ent.path().join("share");
                if s.is_dir() {
                    seen(&mut shares, s);
                }
                let n = ent.path().join("lib/node_modules");
                if n.is_dir() {
                    seen(&mut node, n);
                }
            }
        }
        for (_, abs) in crate::store::walk_entries(root) {
            let Some(rel) = abs.strip_prefix(root).ok() else {
                continue;
            };
            let Some(fname) = rel.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(parent) = abs.parent() else {
                continue;
            };
            if fname.contains(".so") && parent != root {
                seen(&mut libs, parent.to_path_buf());
            }
            if fname.ends_with(".pc") && parent != root {
                seen(&mut pkgconfig, parent.to_path_buf());
            }
        }
        for cand in [
            "usr/include",
            "include",
            "usr/lib",
            "usr/lib64",
            "lib",
            "lib64",
            "usr/share",
            "usr/share/aclocal",
            "usr/lib/pkgconfig",
            "usr/share/pkgconfig",
            "usr/lib64/pkgconfig",
        ] {
            let p = root.join(cand);
            if p.is_dir() {
                match cand {
                    "usr/include" | "include" => seen(&mut includes, p),
                    "usr/share" => seen(&mut shares, p),
                    "usr/share/aclocal" => {
                        // exposed via ACLOCAL_PATH below
                        let _ = p;
                    }
                    c if c.ends_with("pkgconfig") => seen(&mut pkgconfig, p),
                    _ => seen(&mut libs, p),
                }
            }
        }
        if let Ok(rd) = fs::read_dir(root.join("usr/lib")) {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if name.starts_with("python") {
                    for sub in ["site-packages", "dist-packages"] {
                        let p = ent.path().join(sub);
                        if p.is_dir() {
                            seen(&mut python, p);
                        }
                    }
                }
            }
        }
        for cand in [
            "usr/share/perl5",
            "usr/lib/perl5",
            "usr/lib/perl5/vendor_perl",
            "usr/lib/perl5/core_perl",
            "usr/share/perl5/vendor_perl",
        ] {
            let p = root.join(cand);
            if p.is_dir() {
                seen(&mut perl, p);
            }
        }
        let n = root.join("usr/lib/node_modules");
        if n.is_dir() {
            seen(&mut node, n);
        }
    }
    let join = |v: &[PathBuf]| {
        v.iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(":")
    };
    let prepend_env = |var: &str, dirs: &[PathBuf]| -> Option<(String, String)> {
        if dirs.is_empty() {
            return None;
        }
        let prefix = join(dirs);
        let val = match std::env::var(var) {
            Ok(old) if !old.is_empty() => format!("{}:{}", prefix, old),
            _ => prefix,
        };
        Some((var.to_string(), val))
    };
    let mut out = Vec::new();
    if let Some(v) = prepend_env("PATH", &bins) {
        out.push(v);
    }
    if let Some(v) = prepend_env("LD_LIBRARY_PATH", &libs) {
        out.push(v);
    }
    if let Some(v) = prepend_env("LIBRARY_PATH", &libs) {
        out.push(v);
    }
    if let Some(v) = prepend_env("CPATH", &includes) {
        out.push(v);
    }
    if let Some(v) = prepend_env("C_INCLUDE_PATH", &includes) {
        out.push(v);
    }
    if let Some(v) = prepend_env("CPLUS_INCLUDE_PATH", &includes) {
        out.push(v);
    }
    if let Some(v) = prepend_env("PKG_CONFIG_PATH", &pkgconfig) {
        out.push(v);
    }
    if let Some(v) = prepend_env("PYTHONPATH", &python) {
        out.push(v);
    }
    if let Some(v) = prepend_env("PERL5LIB", &perl) {
        out.push(v);
    }
    if let Some(v) = prepend_env("NODE_PATH", &node) {
        out.push(v);
    }
    if !shares.is_empty() {
        let prefix = join(&shares);
        let val = match std::env::var("XDG_DATA_DIRS") {
            Ok(old) if !old.is_empty() => format!("{}:{}", prefix, old),
            _ => format!("{}:/usr/local/share:/usr/share", prefix),
        };
        out.push(("XDG_DATA_DIRS".to_string(), val));
    }
    let cmake: Vec<PathBuf> = roots
        .iter()
        .filter(|r| r.is_dir())
        .map(|r| r.join("usr"))
        .collect();
    if let Some(v) = prepend_env("CMAKE_PREFIX_PATH", &cmake) {
        out.push(v);
    }
    let aclocal: Vec<PathBuf> = roots
        .iter()
        .map(|r| r.join("usr/share/aclocal"))
        .filter(|p| p.is_dir())
        .collect();
    if let Some(v) = prepend_env("ACLOCAL_PATH", &aclocal) {
        out.push(v);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{phase_from_line, url_encode};

    #[test]
    fn recognizes_makepkg_phases() {
        assert_eq!(
            phase_from_line("==> Making package: pfetch 1.11.0-1 (Thu)"),
            Some("Making package")
        );
        assert_eq!(
            phase_from_line("==> Starting build()..."),
            Some("Starting build")
        );
        assert_eq!(phase_from_line("==> WARNING: skipped"), None);
        assert_eq!(phase_from_line("gcc -O2 foo.c"), None);
    }

    #[test]
    fn encodes_query_values() {
        assert_eq!(url_encode("yay-bin"), "yay-bin");
        assert_eq!(url_encode("foo+bar"), "foo%2Bbar");
        assert_eq!(url_encode("a b"), "a%20b");
    }
}

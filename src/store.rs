use crate::elf;
use crate::pacman::LocalPkg;
use crate::paths;
use crate::ui;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

#[derive(Serialize, Deserialize, Default, Clone)]
pub struct State {
    pub installed: BTreeMap<String, InstalledApp>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct InstalledApp {
    pub name: String,
    pub version: String,
    pub packages: Vec<String>,
    pub wrappers: Vec<String>,
    pub desktops: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub units: Vec<String>,
    pub source: String,
}

pub fn load_state() -> Result<State> {
    let p = paths::state_file();
    if !p.exists() {
        return Ok(State::default());
    }
    let txt = fs::read_to_string(&p)?;
    if txt.trim().is_empty() {
        return Ok(State::default());
    }
    serde_json::from_str(&txt).with_context(|| format!("parsing {}", p.display()))
}

pub fn save_state(state: &State) -> Result<()> {
    let p = paths::state_file();
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = p.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_vec_pretty(state)?)?;
    fs::rename(&tmp, &p)?;
    Ok(())
}

/// Content-addressed object store with hardlinks into per-package roots.
pub struct StoreCtx {
    objects: PathBuf,
    store: PathBuf,
    counter: u64,
}

impl StoreCtx {
    pub fn new() -> Result<Self> {
        paths::ensure_dirs()?;
        Ok(StoreCtx {
            objects: paths::objects_dir(),
            store: paths::store_dir(),
            counter: 0,
        })
    }

    fn make_temp(&mut self, dir: &Path) -> Result<PathBuf> {
        self.counter += 1;
        let p = dir.join(format!(".tmp-{}-{}", std::process::id(), self.counter));
        Ok(p)
    }

    fn object_path(&self, hash: &str, mode: u32) -> PathBuf {
        let base = self.objects.join(&hash[..2]).join(hash);
        if let Ok(meta) = fs::metadata(&base) {
            if meta.permissions().mode() & 0o777 == mode {
                return base;
            }
            return self
                .objects
                .join(&hash[..2])
                .join(format!("{}-{:o}", hash, mode));
        }
        base
    }

    fn link_or_copy(src: &Path, dest: &Path) -> Result<()> {
        if dest.exists() || dest.symlink_metadata().is_ok() {
            let _ = fs::remove_file(dest);
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        if fs::hard_link(src, dest).is_err() {
            fs::copy(src, dest)?;
        }
        Ok(())
    }

    /// Add a regular file to a package root, deduplicating content into objects.
    pub fn add_file_from_reader(
        &mut self,
        pkg_root: &Path,
        rel: &Path,
        reader: &mut dyn Read,
        mode: u32,
    ) -> Result<()> {
        let mode = mode & 0o777;
        let tmp = self.make_temp(&self.objects.clone())?;
        if let Some(parent) = tmp.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut out = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp)
            .with_context(|| format!("creating temp object {}", tmp.display()))?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 128 * 1024];
        let mut total = 0u64;
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n])?;
            total += n as u64;
        }
        out.flush()?;
        drop(out);
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
        let hash = hex::encode(hasher.finalize());
        let obj = self.object_path(&hash, mode);
        if !obj.exists() {
            if let Some(parent) = obj.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::rename(&tmp, &obj).with_context(|| {
                format!("installing object {} ({} bytes)", obj.display(), total)
            })?;
        } else {
            let _ = fs::remove_file(&tmp);
        }
        let dest = pkg_root.join(rel);
        Self::link_or_copy(&obj, &dest)?;
        Ok(())
    }

    pub fn add_file_from_path(
        &mut self,
        pkg_root: &Path,
        rel: &Path,
        src: &Path,
        mode: u32,
    ) -> Result<()> {
        let mode = mode & 0o777;
        let hash = hash_file(src)?;
        let obj = self.object_path(&hash, mode);
        if !obj.exists() {
            if let Some(parent) = obj.parent() {
                fs::create_dir_all(parent)?;
            }
            let tmp = self.make_temp(&self.objects.clone())?;
            if let Err(e) = install_object_from_path(src, &tmp, mode) {
                let _ = fs::remove_file(&tmp);
                return Err(e)
                    .with_context(|| format!("staging object from {}", src.display()));
            }
            if let Err(e) = fs::rename(&tmp, &obj) {
                let _ = fs::remove_file(&tmp);
                return Err(e).with_context(|| {
                    format!("installing object {} from {}", obj.display(), src.display())
                });
            }
        }
        let dest = pkg_root.join(rel);
        Self::link_or_copy(&obj, &dest)?;
        Ok(())
    }

    fn clean_temp(&mut self) -> Result<()> {
        if self.objects.exists() {
            for ent in fs::read_dir(&self.objects)? {
                let ent = ent?;
                let name = ent.file_name().to_string_lossy().into_owned();
                if name.starts_with(".tmp-") {
                    let _ = fs::remove_file(ent.path());
                }
            }
        }
        Ok(())
    }

    pub fn gc_objects(&mut self) -> Result<(usize, u64)> {
        self.clean_temp()?;
        let mut removed = 0usize;
        let mut bytes = 0u64;
        if self.objects.exists() {
            for bucket in fs::read_dir(&self.objects)? {
                let bucket = bucket?;
                if !bucket.path().is_dir() {
                    continue;
                }
                for ent in fs::read_dir(bucket.path())? {
                    let ent = ent?;
                    let md = ent.metadata()?;
                    if md.is_file() && md.nlink() <= 1 {
                        bytes += md.len();
                        if fs::remove_file(ent.path()).is_ok() {
                            removed += 1;
                        }
                    }
                }
                if fs::read_dir(bucket.path())
                    .map(|mut it| it.next().is_none())
                    .unwrap_or(false)
                {
                    let _ = fs::remove_dir(bucket.path());
                }
            }
        }
        Ok((removed, bytes))
    }

    /// Extract a .pkg.tar.zst archive into store/<pkg_id> atomically.
    /// Returns true if newly created, false if already present.
    pub fn extract_archive(&mut self, archive: &Path, pkg_id: &str) -> Result<bool> {
        let final_dir = self.store.join(pkg_id);
        if final_dir.is_dir() {
            return Ok(false);
        }
        let staging = self
            .store
            .join(format!(".tmp-{}-{}", pkg_id, std::process::id()));
        let _ = fs::remove_dir_all(&staging);
        fs::create_dir_all(&staging)?;
        let total = fs::metadata(archive).map(|m| m.len()).unwrap_or(0);
        let mut prog = ui::Progress::new(&format!("unpack {}", pkg_id), total);
        let res = (|| -> Result<()> {
            let file = File::open(archive)?;
            let buffered = std::io::BufReader::new(file);
            if prog.is_enabled() {
                let pr = ProgReader {
                    inner: buffered,
                    pos: 0,
                    prog: &mut prog,
                };
                extract_stream(pr, &staging, self)
            } else {
                extract_stream(buffered, &staging, self)
            }
        })();
        match &res {
            Ok(()) => prog.finish(),
            Err(_) => prog.clear(),
        }
        if let Err(e) = res {
            let _ = fs::remove_dir_all(&staging);
            return Err(e);
        }
        if let Some(parent) = final_dir.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::rename(&staging, &final_dir)
            .with_context(|| format!("finalizing package {}", final_dir.display()))?;
        Ok(true)
    }

    /// Copy an installed pacman package's files into the ion store without
    /// downloading anything.
    pub fn copy_local_package(
        &mut self,
        pkg: &LocalPkg,
        prog: &mut ui::Progress,
        base: u64,
    ) -> Result<bool> {
        let pkg_id = pkg.id();
        let final_dir = self.store.join(&pkg_id);
        if final_dir.is_dir() {
            return Ok(false);
        }
        let staging = self
            .store
            .join(format!(".tmp-{}-{}", pkg_id, std::process::id()));
        let _ = fs::remove_dir_all(&staging);
        fs::create_dir_all(&staging)?;
        let mut copied = 0u64;
        let res = (|| -> Result<()> {
            for rel_str in &pkg.files {
                let rel = sanitize_rel(Path::new(rel_str))?;
                let src = paths::root_dir().join(&rel);
                let Ok(md) = fs::symlink_metadata(&src) else {
                    continue; // file removed by user / not present
                };
                let dest = staging.join(&rel);
                if md.is_dir() {
                    fs::create_dir_all(&dest)?;
                    continue;
                }
                if md.file_type().is_symlink() {
                    let target = fs::read_link(&src)?;
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let _ = fs::remove_file(&dest);
                    std::os::unix::fs::symlink(&target, &dest)?;
                    continue;
                }
                if md.is_file() {
                    let mode = md.permissions().mode() & 0o777;
                    self.add_file_from_path(&staging, &rel, &src, mode)?;
                    copied += md.len();
                    prog.set(base + copied);
                }
            }
            Ok(())
        })();
        if let Err(e) = res {
            let _ = fs::remove_dir_all(&staging);
            return Err(e);
        }
        fs::rename(&staging, &final_dir)
            .with_context(|| format!("copying {} into store", pkg_id))?;
        Ok(true)
    }

    /// Re-link a store file with nlink=1 back into the content-addressed
    /// object store, adopting it as a new object if its content is unknown.
    fn relink_loose_file(&mut self, file: &Path) -> Result<bool> {
        let md = fs::symlink_metadata(file)?;
        if !md.is_file() || md.nlink() != 1 {
            return Ok(false);
        }
        let mode = md.permissions().mode() & 0o777;
        let hash = hash_file(file)?;
        let obj = self.object_path(&hash, mode);
        if !obj.exists() {
            if let Some(parent) = obj.parent() {
                fs::create_dir_all(parent)?;
            }
            let tmp = self.make_temp(&self.objects.clone())?;
            if let Err(e) = install_object_from_path(file, &tmp, mode) {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
            if let Err(e) = fs::rename(&tmp, &obj) {
                let _ = fs::remove_file(&tmp);
                return Err(e.into());
            }
        }
        self.counter += 1;
        let link = file.with_file_name(format!(
            ".ion-relink-{}-{}",
            std::process::id(),
            self.counter
        ));
        let _ = fs::remove_file(&link);
        if fs::hard_link(&obj, &link).is_err() {
            fs::copy(&obj, &link)?;
            let _ = fs::set_permissions(&link, fs::Permissions::from_mode(mode));
        }
        if let Err(e) = fs::rename(&link, file) {
            let _ = fs::remove_file(&link);
            return Err(e.into());
        }
        Ok(true)
    }
}

fn hash_file(path: &Path) -> Result<String> {
    let mut f = File::open(path).with_context(|| format!("reading {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 128 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Place the contents of `src` at the fresh path `dest`.
/// Prefers a copy-on-write reflink, then a safe hardlink, then a plain copy.
fn install_object_from_path(src: &Path, dest: &Path, mode: u32) -> Result<()> {
    let _ = fs::remove_file(dest);
    // Reflink: distinct inode sharing extents copy-on-write. Fast and safe
    // even if the source is later modified or unlinked.
    if reflink(src, dest).is_ok() {
        fs::set_permissions(dest, fs::Permissions::from_mode(mode))?;
        return Ok(());
    }
    let _ = fs::remove_file(dest);
    // Hardlink: only when the source already has exactly the target
    // permission bits, so we never chmod the live /usr file we are sharing.
    if let Ok(md) = fs::symlink_metadata(src)
        && md.file_type().is_file()
            && (md.mode() & 0o7777) == mode
            && fs::hard_link(src, dest).is_ok()
        {
            return Ok(());
        }
    let _ = fs::remove_file(dest);
    fs::copy(src, dest).with_context(|| format!("copying {}", src.display()))?;
    fs::set_permissions(dest, fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn reflink(src: &Path, dest: &Path) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    const FICLONE: libc::c_ulong = 0x4004_9409;
    let sf = File::open(src)?;
    let df = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)?;
    let rc = unsafe { libc::ioctl(df.as_raw_fd(), FICLONE as _, sf.as_raw_fd()) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn reflink(_src: &Path, _dest: &Path) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "reflink unsupported",
    ))
}

struct ProgReader<'a, R: Read> {
    inner: R,
    pos: u64,
    prog: &'a mut ui::Progress,
}

impl<R: Read> Read for ProgReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.pos += n as u64;
        self.prog.set(self.pos);
        Ok(n)
    }
}

fn extract_stream<R: Read>(reader: R, staging: &Path, ctx: &mut StoreCtx) -> Result<()> {
    let dec = zstd::stream::read::Decoder::new(reader)?;
    let mut ar = tar::Archive::new(dec);
    for entry in ar.entries()? {
        let mut entry = entry?;
        let raw_path = entry.path()?.to_path_buf();
        let rel = sanitize_rel(&raw_path)?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let mut comps = rel.components();
        if let Some(Component::Normal(first)) = comps.next()
            && first.to_string_lossy().starts_with('.') {
                continue; // skip .PKGINFO, .MTREE, .INSTALL, .BUILDINFO
            }
        let etype = entry.header().entry_type();
        let mode = entry.header().mode().unwrap_or(0o644);
        let dest = staging.join(&rel);
        match etype {
            tar::EntryType::Directory => {
                fs::create_dir_all(&dest)?;
                let _ =
                    fs::set_permissions(&dest, fs::Permissions::from_mode((mode & 0o777) | 0o700));
            }
            tar::EntryType::Symlink => {
                if let Some(target) = entry.link_name()? {
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let _ = fs::remove_file(&dest);
                    std::os::unix::fs::symlink(target.as_ref(), &dest)?;
                }
            }
            tar::EntryType::Link => {
                if let Some(target) = entry.link_name()? {
                    let trel = sanitize_rel(target.as_ref())?;
                    let tdest = staging.join(&trel);
                    if let Some(parent) = dest.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let _ = fs::remove_file(&dest);
                    if fs::hard_link(&tdest, &dest).is_err() {
                        fs::copy(&tdest, &dest)?;
                    }
                }
            }
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                ctx.add_file_from_reader(staging, &rel, &mut entry, mode)?;
            }
            _ => {}
        }
    }
    Ok(())
}

pub fn sanitize_rel(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        bail!("absolute path in package: {}", path.display());
    }
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::Normal(s) => out.push(s),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("unsafe path in package: {}", path.display())
            }
        }
    }
    Ok(out)
}

pub fn walk_entries(root: &Path) -> Vec<(PathBuf, PathBuf)> {
    let mut out = Vec::new();
    fn rec(root: &Path, dir: &Path, out: &mut Vec<(PathBuf, PathBuf)>) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for ent in entries {
            let p = ent.path();
            let Ok(md) = fs::symlink_metadata(&p) else {
                continue;
            };
            if md.is_dir() {
                rec(root, &p, out);
            } else {
                if let Ok(rel) = p.strip_prefix(root) {
                    out.push((rel.to_path_buf(), p));
                }
            }
        }
    }
    rec(root, root, &mut out);
    out
}

pub struct AuditReport {
    pub host_glibc: String,
    pub max_glibc: Option<String>,
    pub max_from: Option<PathBuf>,
    pub missing_needed: Vec<(PathBuf, String)>,
    pub checked_elfs: usize,
}

fn host_glibc_version() -> String {
    if let Ok(out) = Command::new("getconf").arg("GNU_LIBC_VERSION").output()
        && out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout);
            if let Some(v) = s.split_whitespace().last() {
                return v.to_string();
            }
        }
    "0".to_string()
}

fn host_sonames() -> HashSet<String> {
    let mut set = HashSet::new();
    if let Ok(out) = Command::new("ldconfig").arg("-p").output()
        && out.status.success() {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let line = line.trim();
                if let Some(tok) = line.split_whitespace().next()
                    && !tok.is_empty() && tok != "ldconfig" {
                        set.insert(tok.to_string());
                    }
            }
        }
    for s in ["ld-linux-x86-64.so.2", "linux-vdso.so.1", "libc.so.6"] {
        set.insert(s.to_string());
    }
    set
}

/// Paths that hold dynamically loaded or optional components (Qt/KDE plugins,
/// Python extension modules, loaders, helper plugins). Their DT_NEEDED entries
/// may point at optional dependencies that are not part of the package closure.
fn is_optional_component_path(rel: &Path) -> bool {
    let s = rel.to_string_lossy();
    [
        "/plugins/",
        "/qml/",
        "/loaders/",
        "/lib-dynload/",
        "/site-packages/",
        "/dist-packages/",
        "/modules/",
        "/gdk-pixbuf-2.0/",
        "/gstreamer-1.0/",
        "glycin-loaders/",
    ]
    .iter()
    .any(|p| s.contains(p))
}

fn is_wrapper_candidate(rel: &Path, abs: &Path) -> bool {
    let comps: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    if comps.is_empty() {
        return false;
    }
    let fname = comps.last().unwrap();
    if fname.contains(".so") || fname.starts_with('.') {
        return false;
    }
    (comps.len() == 3 && comps[0] == "usr" && comps[1] == "bin")
        || (comps.len() >= 4 && comps[0] == "opt" && comps[comps.len() - 2] == "bin")
        || (comps.len() == 3
            && comps[0] == "opt"
            && fs::symlink_metadata(abs)
                .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
                .unwrap_or(false))
}

fn desktop_exec_targets(
    top_entries: &[(PathBuf, PathBuf)],
    desktop_base: &Path,
) -> HashSet<PathBuf> {
    let mut out = HashSet::new();
    for (rel, abs) in top_entries {
        let rel_s = rel.to_string_lossy();
        if !rel_s.ends_with(".desktop") || !rel_s.contains("share/applications") {
            continue;
        }
        let Ok(content) = fs::read_to_string(abs) else {
            continue;
        };
        for line in content.lines() {
            let Some(val) = line.strip_prefix("Exec=") else {
                continue;
            };
            let rest = val.trim_start();
            let token = if let Some(after) = rest.strip_prefix('"') {
                match after.find('"') {
                    Some(i) => &after[..i],
                    None => rest,
                }
            } else {
                let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
                &rest[..end]
            };
            if token.starts_with('/') {
                let target = desktop_base.join(token.trim_start_matches('/'));
                if target.is_file() {
                    let resolved = fs::canonicalize(&target).unwrap_or(target);
                    out.insert(resolved);
                }
            }
        }
    }
    out
}

pub struct HostEnv {
    pub glibc: String,
    pub sonames: HashSet<String>,
    pub sonames_hash: String,
}

impl HostEnv {
    fn detect() -> Self {
        let glibc = host_glibc_version();
        let sonames = host_sonames();
        let sonames_hash = hash_sonames(&sonames);
        HostEnv {
            glibc,
            sonames,
            sonames_hash,
        }
    }
}

fn hash_sonames(set: &HashSet<String>) -> String {
    let mut names: Vec<&String> = set.iter().collect();
    names.sort();
    let mut h = Sha256::new();
    for n in names {
        h.update(n.as_bytes());
        h.update(b"\n");
    }
    hex::encode(h.finalize())
}

/// Cache of parsed ELF metadata and host compatibility state shared across
/// package audits within one run.
pub struct AuditCache {
    elfs: HashMap<PathBuf, Option<elf::ElfInfo>>,
    host: HostEnv,
}

impl AuditCache {
    pub fn new() -> Self {
        Self {
            elfs: HashMap::new(),
            host: HostEnv::detect(),
        }
    }

    /// Stable fingerprint of the host glibc version and ldconfig soname set.
    pub fn host_fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"ion-host-v1\0");
        h.update(self.host.glibc.as_bytes());
        h.update(b"\0");
        h.update(self.host.sonames_hash.as_bytes());
        hex::encode(h.finalize())
    }

    fn elf_info(&mut self, path: &Path) -> Option<elf::ElfInfo> {
        self.elfs
            .entry(path.to_path_buf())
            .or_insert_with(|| elf::parse_elf(path))
            .clone()
    }
}

/// Deterministic signature of an installed package's resolved dependency
/// closure (package names, versions and file-list sizes).
pub fn closure_signature(
    name: &str,
    local: &HashMap<String, LocalPkg>,
    providers: &HashMap<String, Vec<String>>,
) -> Option<String> {
    let names = crate::pacman::resolve_local_closure_names(name, local, providers).ok()?;
    let mut pkgs: Vec<(&str, &str, usize)> = names
        .iter()
        .filter_map(|n| local.get(n))
        .map(|p| (p.name.as_str(), p.version.as_str(), p.files.len()))
        .collect();
    pkgs.sort();
    pkgs.dedup();
    let mut h = Sha256::new();
    h.update(b"ion-closure-v1\0");
    for (pname, ver, nfiles) in pkgs {
        h.update(pname.as_bytes());
        h.update(b"\0");
        h.update(ver.as_bytes());
        h.update(b"\0");
        h.update((nfiles as u64).to_le_bytes());
    }
    Some(hex::encode(h.finalize()))
}

fn audit_entries(
    top_entries: &[(PathBuf, PathBuf)],
    closure_entries: &[(PathBuf, PathBuf)],
    desktop_base: &Path,
    canon_roots: &[PathBuf],
    cache: &mut AuditCache,
) -> Result<AuditReport> {
    let host_glibc = cache.host.glibc.clone();
    let host_so = cache.host.sonames.clone();
    let mut closure_so: HashSet<String> = HashSet::new();
    let mut by_name: HashMap<String, PathBuf> = HashMap::new();
    let mut elf_cache: HashMap<PathBuf, elf::ElfInfo> = HashMap::new();
    let mut symlinks: Vec<(String, PathBuf)> = Vec::new();
    for (_, abs) in closure_entries {
        if let Some(name) = abs.file_name().and_then(|s| s.to_str()) {
            closure_so.insert(name.to_string());
        }
        let md = match fs::symlink_metadata(abs) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if md.file_type().is_symlink() {
            if let Ok(t) = fs::read_link(abs)
                && let Some(n) = t.file_name().and_then(|s| s.to_str()) {
                    closure_so.insert(n.to_string());
                }
            if let Some(n) = abs.file_name().and_then(|s| s.to_str()) {
                symlinks.push((n.to_string(), abs.clone()));
            }
            continue;
        }
        if !md.is_file() {
            continue;
        }
        let Some(info) = cache.elf_info(abs) else {
            continue;
        };
        let path = fs::canonicalize(abs).unwrap_or_else(|_| abs.clone());
        if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
            by_name
                .entry(name.to_string())
                .or_insert_with(|| path.clone());
        }
        if let Some(name) = abs.file_name().and_then(|s| s.to_str()) {
            by_name
                .entry(name.to_string())
                .or_insert_with(|| path.clone());
        }
        elf_cache.entry(path).or_insert(info);
    }
    for (name, link_path) in symlinks {
        if by_name.contains_key(&name) {
            continue;
        }
        let Ok(target) = fs::canonicalize(&link_path) else {
            continue;
        };
        if !canon_roots.iter().any(|r| target.starts_with(r)) {
            continue;
        }
        if elf_cache.contains_key(&target) {
            by_name.insert(name, target);
        } else if let Some(tname) = target.file_name().and_then(|s| s.to_str())
            && let Some(p) = by_name.get(tname).cloned() {
                by_name.insert(name, p);
            }
    }

    let desktop_targets = desktop_exec_targets(top_entries, desktop_base);
    let mut roots: Vec<PathBuf> = Vec::new();
    for (rel, abs) in top_entries {
        let resolved = fs::canonicalize(abs).unwrap_or_else(|_| abs.clone());
        if !is_wrapper_candidate(rel, abs) && !desktop_targets.contains(&resolved) {
            continue;
        }
        if let Some(info) = elf_cache.get(&resolved)
            && info.is_exec && !roots.contains(&resolved) {
                roots.push(resolved);
            }
    }
    if roots.is_empty() {
        // Packages whose shell wrapper hides the real binary (e.g. soffice
        // launching program/soffice.bin) still have executable ELFs. Prefer
        // those as entry points so optional plugin libraries are not audited
        // as if they were reachable.
        for (rel, abs) in top_entries {
            if is_optional_component_path(rel) {
                continue;
            }
            let resolved = fs::canonicalize(abs).unwrap_or_else(|_| abs.clone());
            if let Some(info) = elf_cache.get(&resolved)
                && info.is_exec && !roots.contains(&resolved) {
                    roots.push(resolved);
                }
        }
    }
    if roots.is_empty() {
        // Pure library/data package (no entry-point binaries): audit its own
        // ELFs, but still skip optional plugin/loader locations.
        for (rel, abs) in top_entries {
            if is_optional_component_path(rel) {
                continue;
            }
            let resolved = fs::canonicalize(abs).unwrap_or_else(|_| abs.clone());
            if elf_cache.contains_key(&resolved) && !roots.contains(&resolved) {
                roots.push(resolved);
            }
        }
    }

    let mut report = AuditReport {
        host_glibc,
        max_glibc: None,
        max_from: None,
        missing_needed: Vec::new(),
        checked_elfs: 0,
    };
    let mut reachable: HashSet<PathBuf> = HashSet::new();
    let mut queue: VecDeque<PathBuf> = VecDeque::new();
    for r in roots {
        if reachable.insert(r.clone()) {
            queue.push_back(r);
        }
    }
    while let Some(path) = queue.pop_front() {
        let Some(info) = elf_cache.get(&path) else {
            continue;
        };
        report.checked_elfs += 1;
        for v in &info.glibc_versions {
            let is_newer = match &report.max_glibc {
                None => true,
                Some(cur) => elf::version_gt(v, cur),
            };
            if is_newer {
                report.max_glibc = Some(v.clone());
                report.max_from = Some(path.clone());
            }
        }
        for n in &info.needed {
            if let Some(target) = by_name.get(n) {
                if reachable.insert(target.clone()) {
                    queue.push_back(target.clone());
                }
            } else if Path::new(n).is_absolute() {
                // A DT_NEEDED entry containing a slash is opened directly by
                // the dynamic linker. normalize_absolute_needed() rewrites it
                // to its basename when the closure provides that library, so
                // it is resolved if the basename is in the closure; otherwise
                // it must exist at the literal host path.
                let base = Path::new(n).file_name().and_then(|s| s.to_str());
                if let Some(base) = base.and_then(|b| by_name.get(b)) {
                    if reachable.insert(base.clone()) {
                        queue.push_back(base.clone());
                    }
                } else if base.map(|b| closure_so.contains(b)).unwrap_or(false)
                    || Path::new(n).exists()
                {
                    // Resolved via closure symlink or remaining host file.
                } else {
                    report.missing_needed.push((path.clone(), n.clone()));
                }
            } else if closure_so.contains(n) || host_so.contains(n) {
                // Resolved via a host library or an unparseable symlink.
            } else {
                report.missing_needed.push((path.clone(), n.clone()));
            }
        }
    }
    Ok(report)
}

/// Check the ELFs reachable from the app's entry points: GLIBC symbol versions
/// <= host glibc and every DT_NEEDED soname resolvable from the closure or the
/// host. Optional plugins, helper binaries and bindings that are not linked
/// from an entry point are ignored so optional dependencies don't block a copy.
pub fn audit_closure(top_root: &Path, pkg_dirs: &[PathBuf]) -> Result<AuditReport> {
    let mut top_entries: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut closure_entries: Vec<(PathBuf, PathBuf)> = Vec::new();
    for (idx, root) in pkg_dirs.iter().enumerate() {
        let entries = walk_entries(root);
        if idx == 0 {
            top_entries.extend(entries.iter().cloned());
        }
        closure_entries.extend(entries);
    }
    let canon_roots: Vec<PathBuf> = pkg_dirs
        .iter()
        .map(|r| fs::canonicalize(r).unwrap_or_else(|_| r.clone()))
        .collect();
    let mut cache = AuditCache::new();
    audit_entries(
        &top_entries,
        &closure_entries,
        top_root,
        &canon_roots,
        &mut cache,
    )
}

/// Audit an installed pacman package's closure in place (without copying it).
/// Used by `doctor`/preflight so host library or glibc mismatches are reported
/// before a package is classified as safe to migrate.
pub fn audit_installed(
    name: &str,
    local: &HashMap<String, LocalPkg>,
    cache: &mut AuditCache,
) -> Result<AuditReport> {
    let closure = crate::pacman::resolve_local_closure(name, local)?;
    let root = paths::root_dir();
    let mut top_entries: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut closure_entries: Vec<(PathBuf, PathBuf)> = Vec::new();
    for (idx, pkg) in closure.iter().enumerate() {
        for f in &pkg.files {
            let rel = PathBuf::from(f);
            let abs = root.join(&rel);
            if idx == 0 {
                top_entries.push((rel.clone(), abs.clone()));
            }
            closure_entries.push((rel, abs));
        }
    }
    audit_entries(
        &top_entries,
        &closure_entries,
        &root,
        std::slice::from_ref(&root),
        cache,
    )
}

/// Rewrite absolute `DT_NEEDED` entries in store ELFs to bare sonames when the
/// library is present in the closure (breaking the hardlink first so the
/// content-addressed object is not modified). This lets wrappers resolve such
/// libraries through LD_LIBRARY_PATH. Returns the number of entries rewritten.
pub fn normalize_absolute_needed(dirs: &[PathBuf]) -> Result<usize> {
    let mut available: HashSet<String> = HashSet::new();
    for dir in dirs {
        for (_, abs) in walk_entries(dir) {
            if let Some(name) = abs.file_name().and_then(|s| s.to_str()) {
                available.insert(name.to_string());
            }
            if let Ok(target) = fs::read_link(&abs)
                && let Some(name) = target.file_name().and_then(|s| s.to_str()) {
                    available.insert(name.to_string());
                }
        }
    }
    let mut counter = 0u64;
    let mut changed = 0usize;
    for dir in dirs {
        for (_, abs) in walk_entries(dir) {
            let Ok(md) = fs::symlink_metadata(&abs) else {
                continue;
            };
            if !md.is_file() {
                continue;
            }
            let Some(info) = elf::parse_elf(&abs) else {
                continue;
            };
            if !info.needed.iter().any(|n| n.starts_with('/')) {
                continue;
            }
            let mut data = fs::read(&abs)?;
            let rewritten = elf::rewrite_absolute_needed(&mut data, &available);
            if rewritten.is_empty() {
                continue;
            }
            counter += 1;
            let tmp = abs.with_file_name(format!(
                ".ion-elf-{}-{}",
                std::process::id(),
                counter
            ));
            fs::write(&tmp, &data)?;
            fs::set_permissions(&tmp, md.permissions())?;
            fs::rename(&tmp, &abs)?;
            changed += rewritten.len();
        }
    }
    Ok(changed)
}

fn relative_link_target(link_rel: &Path, target_rel: &Path) -> PathBuf {
    let link_comps: Vec<_> = link_rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_os_string()),
            _ => None,
        })
        .collect();
    let target_comps: Vec<_> = target_rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_os_string()),
            _ => None,
        })
        .collect();
    let parent_len = link_comps.len().saturating_sub(1);
    let mut common = 0;
    while common < parent_len
        && common < target_comps.len()
        && link_comps[common] == target_comps[common]
    {
        common += 1;
    }
    let mut out = PathBuf::new();
    for _ in common..parent_len {
        out.push("..");
    }
    for c in &target_comps[common..] {
        out.push(c);
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

/// Rewrite absolute symlinks in store copies to relative paths when their
/// target exists inside the closure (e.g. `/usr/bin/bunx -> /usr/bin/bun`).
/// Symlinks pointing outside the closure (host files) are left untouched.
pub fn normalize_absolute_symlinks(dirs: &[PathBuf]) -> Result<usize> {
    let mut available: HashSet<PathBuf> = HashSet::new();
    for dir in dirs {
        for (rel, _) in walk_entries(dir) {
            let mut cur = rel;
            loop {
                available.insert(cur.clone());
                match cur.parent() {
                    Some(p) if !p.as_os_str().is_empty() => cur = p.to_path_buf(),
                    _ => break,
                }
            }
        }
    }
    let mut counter = 0u64;
    let mut changed = 0usize;
    for dir in dirs {
        for (rel, abs) in walk_entries(dir) {
            let Ok(md) = fs::symlink_metadata(&abs) else {
                continue;
            };
            if !md.file_type().is_symlink() {
                continue;
            }
            let Ok(target) = fs::read_link(&abs) else {
                continue;
            };
            if !target.is_absolute() {
                continue;
            }
            let Some(tstr) = target.to_str() else {
                continue;
            };
            let Some(stripped) = tstr.strip_prefix('/') else {
                continue;
            };
            let target_rel = PathBuf::from(stripped);
            if !available.contains(&target_rel) {
                continue;
            }
            let new_target = relative_link_target(&rel, &target_rel);
            counter += 1;
            let tmp = abs.with_file_name(format!(
                ".ion-link-{}-{}",
                std::process::id(),
                counter
            ));
            let _ = fs::remove_file(&tmp);
            std::os::unix::fs::symlink(&new_target, &tmp)?;
            fs::rename(&tmp, &abs)?;
            changed += 1;
        }
    }
    Ok(changed)
}

pub fn check_audit(report: &AuditReport, context: &str) -> Result<()> {
    if let Some(req) = &report.max_glibc
        && elf::version_gt(req, &report.host_glibc) {
            let from = report
                .max_from
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            bail!(
                "{}: requires GLIBC_{} but host glibc is {} ({}); update the base system first \
                 (sudo pacman -Syu) or use an older build",
                context,
                req,
                report.host_glibc,
                from
            );
        }
    if !report.missing_needed.is_empty() {
        let mut msg = String::new();
        for (p, n) in report.missing_needed.iter().take(8) {
            msg.push_str(&format!("\n  {} needs missing soname {}", p.display(), n));
        }
        bail!(
            "{}: unresolved shared libraries ({}):{}",
            context,
            report.missing_needed.len(),
            msg
        );
    }
    Ok(())
}

fn shq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn wrapper_script(app: &str, pkg_id: &str, target: &Path, env: &EnvDirs) -> String {
    let join = |dirs: &[PathBuf]| {
        dirs.iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(":")
    };
    let lib_join = join(&env.libs);
    let bin_join = join(&env.bins);
    let share_join = join(&env.shares);
    let py_join = join(&env.python);
    let pl_join = join(&env.perl);
    let node_join = join(&env.node);
    let mut s = String::new();
    s.push_str("#!/bin/sh\n");
    s.push_str(&format!("# ion-managed by ion: {} ({})\n", app, pkg_id));
    // VLC looks for modules under <path>/plugins; use closure copies only so
    // host pacman plugin versions can never mix with the app's libraries.
    if !env.vlc.is_empty() {
        let dirs: Vec<String> = env.vlc.iter().map(|p| p.display().to_string()).collect();
        s.push_str(&format!(
            "VLC_PLUGIN_PATH={}${{VLC_PLUGIN_PATH:+:$VLC_PLUGIN_PATH}}\n",
            shq(&dirs.join(":"))
        ));
        s.push_str("export VLC_PLUGIN_PATH\n");
    }
    if !lib_join.is_empty() {
        s.push_str(&format!(
            "LD_LIBRARY_PATH={}${{LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}}\n",
            shq(&format!("{}:", lib_join))
        ));
        s.push_str("export LD_LIBRARY_PATH\n");
    }
    if !bin_join.is_empty() {
        s.push_str(&format!("PATH={}:$PATH\n", shq(&bin_join)));
        s.push_str("export PATH\n");
    }
    if !share_join.is_empty() {
        s.push_str(&format!(
            "if [ -n \"${{XDG_DATA_DIRS:-}}\" ]; then XDG_DATA_DIRS={}:$XDG_DATA_DIRS; else XDG_DATA_DIRS={}:/usr/local/share:/usr/share; fi\n",
            shq(&share_join),
            shq(&share_join)
        ));
        s.push_str("export XDG_DATA_DIRS\n");
    }
    if !py_join.is_empty() {
        s.push_str(&format!(
            "PYTHONPATH={}${{PYTHONPATH:+:$PYTHONPATH}}\n",
            shq(&format!("{}:", py_join))
        ));
        s.push_str("export PYTHONPATH\n");
    }
    if !pl_join.is_empty() {
        s.push_str(&format!(
            "PERL5LIB={}${{PERL5LIB:+:$PERL5LIB}}\n",
            shq(&format!("{}:", pl_join))
        ));
        s.push_str("export PERL5LIB\n");
    }
    if !node_join.is_empty() {
        s.push_str(&format!(
            "NODE_PATH={}${{NODE_PATH:+:$NODE_PATH}}\n",
            shq(&node_join)
        ));
        s.push_str("export NODE_PATH\n");
    }
    if let Some(root) = &env.dotnet {
        let root_s = shq(&root.to_string_lossy());
        s.push_str(&format!("DOTNET_ROOT={}\n", root_s));
        s.push_str(&format!("DOTNET_ROOT_X64={}\n", root_s));
        s.push_str("export DOTNET_ROOT DOTNET_ROOT_X64\n");
    }
    if let Some(jh) = &env.java_home {
        s.push_str(&format!("JAVA_HOME={}\n", shq(&jh.to_string_lossy())));
        s.push_str("export JAVA_HOME\n");
        let jbin = jh.join("bin");
        s.push_str(&format!(
            "PATH={}:$PATH\nexport PATH\n",
            shq(&jbin.to_string_lossy())
        ));
    }
    if let Some(tex) = &env.tex {
        let root = tex.to_string_lossy();
        let cnf = format!("{}/etc/texmf/web2c:{}/usr/share/texmf-dist/web2c", root, root);
        let dist = format!("{}/usr/share/texmf-dist", root);
        let sysconf = format!("{}/etc/texmf", root);
        let sysvar = format!("{}/var/lib/texmf", root);
        s.push_str(&format!("TEXMFCNF={}\n", shq(&cnf)));
        s.push_str(&format!("TEXMFDIST={}\n", shq(&dist)));
        s.push_str(&format!("TEXMFSYSCONFIG={}\n", shq(&sysconf)));
        s.push_str(&format!("TEXMFSYSVAR={}\n", shq(&sysvar)));
        s.push_str("export TEXMFCNF TEXMFDIST TEXMFSYSCONFIG TEXMFSYSVAR\n");
    }
    s.push_str(&format!("exec {} \"$@\"\n", shq(&target.to_string_lossy())));
    s
}

pub fn is_ion_managed(path: &Path) -> bool {
    fs::read_to_string(path)
        .map(|s| s.contains("ion-managed by ion") || s.contains("X-Ion-Managed=true"))
        .unwrap_or(false)
}

struct EnvDirs {
    libs: Vec<PathBuf>,
    bins: Vec<PathBuf>,
    shares: Vec<PathBuf>,
    python: Vec<PathBuf>,
    perl: Vec<PathBuf>,
    node: Vec<PathBuf>,
    vlc: Vec<PathBuf>,
    dotnet: Option<PathBuf>,
    java_home: Option<PathBuf>,
    tex: Option<PathBuf>,
}

fn collect_env_dirs(closure_dirs: &[PathBuf]) -> EnvDirs {
    let mut env = EnvDirs {
        libs: Vec::new(),
        bins: Vec::new(),
        shares: Vec::new(),
        python: Vec::new(),
        perl: Vec::new(),
        node: Vec::new(),
        vlc: Vec::new(),
        dotnet: None,
        java_home: None,
        tex: None,
    };
    let mut seen_lib: HashSet<PathBuf> = HashSet::new();
    let mut seen_bin: HashSet<PathBuf> = HashSet::new();
    let mut seen_share: HashSet<PathBuf> = HashSet::new();
    let mut seen_py: HashSet<PathBuf> = HashSet::new();
    let mut seen_pl: HashSet<PathBuf> = HashSet::new();
    let mut seen_node: HashSet<PathBuf> = HashSet::new();
    let mut seen_vlc: HashSet<PathBuf> = HashSet::new();
    for root in closure_dirs {
        for (rel, _) in walk_entries(root) {
            // lib dirs: directories under the package that contain .so* files
            if let Some(parent) = rel.parent() {
                let fname = rel.file_name().and_then(|s| s.to_str()).unwrap_or_default();
                if fname.contains(".so") {
                    let d = root.join(parent);
                    if seen_lib.insert(d.clone()) {
                        env.libs.push(d);
                    }
                }
            }
        }
        let usr_bin = root.join("usr/bin");
        if usr_bin.is_dir() && seen_bin.insert(usr_bin.clone()) {
            env.bins.push(usr_bin);
        }
        let vlc_root = root.join("usr/lib/vlc");
        if vlc_root.is_dir() && seen_vlc.insert(vlc_root.clone()) {
            env.vlc.push(vlc_root);
        }
        let usr_share = root.join("usr/share");
        if usr_share.is_dir() && seen_share.insert(usr_share.clone()) {
            env.shares.push(usr_share);
        }
        if let Ok(rd) = fs::read_dir(root.join("usr/lib")) {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if name.starts_with("python") {
                    for sub in ["site-packages", "dist-packages"] {
                        let p = ent.path().join(sub);
                        if p.is_dir() && seen_py.insert(p.clone()) {
                            env.python.push(p);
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
            if p.is_dir() && seen_pl.insert(p.clone()) {
                env.perl.push(p);
            }
        }
        let node_root = root.join("usr/lib/node_modules");
        if node_root.is_dir() && seen_node.insert(node_root.clone()) {
            env.node.push(node_root);
        }
        if let Ok(rd) = fs::read_dir(root.join("opt")) {
            for ent in rd.flatten() {
                let b = ent.path().join("bin");
                if b.is_dir() && seen_bin.insert(b.clone()) {
                    env.bins.push(b);
                }
                let s = ent.path().join("share");
                if s.is_dir() && seen_share.insert(s.clone()) {
                    env.shares.push(s);
                }
                let n = ent.path().join("lib/node_modules");
                if n.is_dir() && seen_node.insert(n.clone()) {
                    env.node.push(n);
                }
            }
        }
    }
    env
}

fn merge_tree(src: &Path, dest: &Path) -> Result<()> {
    for ent in fs::read_dir(src)? {
        let ent = ent?;
        let p = ent.path();
        let target = dest.join(ent.file_name());
        let md = fs::symlink_metadata(&p)?;
        if md.is_dir() {
            fs::create_dir_all(&target)?;
            merge_tree(&p, &target)?;
        } else if md.file_type().is_symlink() {
            if fs::symlink_metadata(&target).is_err() {
                let link = fs::read_link(&p)?;
                std::os::unix::fs::symlink(link, &target)?;
            }
        } else if md.is_file() && fs::symlink_metadata(&target).is_err()
            && fs::hard_link(&p, &target).is_err() {
                fs::copy(&p, &target)?;
                let _ = fs::set_permissions(&target, md.permissions());
            }
    }
    Ok(())
}

/// .NET packages split one logical DOTNET_ROOT across several Arch packages
/// (host, runtime, sdk, targeting pack). Build a hardlinked per-app view so
/// the muxer finds `host`, `shared`, `packs` and `sdk` together.
fn prepare_dotnet_root(app: &str, closure_dirs: &[PathBuf]) -> Result<Option<PathBuf>> {
    let mut sources: Vec<PathBuf> = Vec::new();
    for root in closure_dirs {
        let d = root.join("usr/share/dotnet");
        if d.is_dir() {
            sources.push(d);
        }
    }
    if !sources.iter().any(|d| d.join("dotnet").is_file()) {
        return Ok(None);
    }
    let dest = paths::ion_home()
        .join("merged")
        .join(format!("{}-dotnet", app));
    if dest.exists() {
        fs::remove_dir_all(&dest)?;
    }
    fs::create_dir_all(&dest)?;
    for src in &sources {
        merge_tree(src, &dest)?;
    }
    Ok(Some(dest))
}

struct JdkLayout {
    home: PathBuf,
    from_top: bool,
}

/// Locate a JDK tree inside the closure (`usr/lib/jvm/<name>/bin/java`).
/// Arch keeps the whole JDK in one package, so the store path is used
/// directly; if several packages contribute to the same JVM name, they are
/// merged into a hardlinked per-app view. Wrappers export JAVA_HOME and put
/// `$JAVA_HOME/bin` on PATH.
fn prepare_jdk_layout(
    app: &str,
    closure_dirs: &[PathBuf],
    top_root: &Path,
) -> Result<Option<JdkLayout>> {
    let mut found: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    for root in closure_dirs {
        let jvm = root.join("usr/lib/jvm");
        let Ok(rd) = fs::read_dir(&jvm) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let is_real_dir = fs::symlink_metadata(&p)
                .map(|m| m.file_type().is_dir())
                .unwrap_or(false);
            if is_real_dir && p.join("bin/java").is_file() {
                let name = ent.file_name().to_string_lossy().into_owned();
                found.entry(name).or_default().push(p);
            }
        }
    }
    if found.is_empty() {
        return Ok(None);
    }
    let choose_name = found
        .iter()
        .find(|(_, dirs)| dirs.iter().any(|d| d.starts_with(top_root)))
        .map(|(n, _)| n.clone())
        .unwrap_or_else(|| found.keys().next().unwrap().clone());
    let dirs = &found[&choose_name];
    let from_top = dirs.iter().any(|d| d.starts_with(top_root));
    let home = if dirs.len() == 1 {
        dirs[0].clone()
    } else {
        let dest = paths::ion_home()
            .join("merged")
            .join(format!("{}-jvm", app));
        if dest.exists() {
            fs::remove_dir_all(&dest)?;
        }
        fs::create_dir_all(&dest)?;
        for root in closure_dirs {
            let src = root.join("usr/lib/jvm").join(&choose_name);
            if src.is_dir() {
                let target = dest.join("usr/lib/jvm").join(&choose_name);
                fs::create_dir_all(&target)?;
                merge_tree(&src, &target)?;
            }
            let etc = root.join("etc");
            let Ok(rd) = fs::read_dir(&etc) else {
                continue;
            };
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if !name.starts_with("java") {
                    continue;
                }
                let p = ent.path();
                let target = dest.join("etc").join(&name);
                let md = fs::symlink_metadata(&p)?;
                if md.is_dir() {
                    fs::create_dir_all(&target)?;
                    merge_tree(&p, &target)?;
                } else if !target.exists() {
                    if md.file_type().is_symlink() {
                        if let Some(parent) = target.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        std::os::unix::fs::symlink(fs::read_link(&p)?, &target)?;
                    } else if md.is_file() {
                        if let Some(parent) = target.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        if fs::hard_link(&p, &target).is_err() {
                            fs::copy(&p, &target)?;
                        }
                    }
                }
            }
        }
        dest.join("usr/lib/jvm").join(&choose_name)
    };
    Ok(Some(JdkLayout { home, from_top }))
}

/// Build a merged TeX Live tree for an app closure: TeX's kpathsea expects
/// a single `texmf-dist`, `etc/texmf` and `var/lib/texmf` tree, while Arch
/// splits them over several texlive-* packages. Generated formats/maps from
/// the host root are included as well. Wrappers point TEXMFCNF, TEXMFDIST,
/// TEXMFSYSCONFIG and TEXMFSYSVAR at the merged tree.
fn prepare_tex_layout(app: &str, closure_dirs: &[PathBuf]) -> Result<Option<PathBuf>> {
    let relevant = closure_dirs.iter().any(|r| {
        r.join("usr/share/texmf-dist").is_dir() || r.join("etc/texmf").is_dir()
    });
    if !relevant {
        return Ok(None);
    }
    let dest = paths::ion_home()
        .join("merged")
        .join(format!("{}-texmf", app));
    if dest.exists() {
        fs::remove_dir_all(&dest)?;
    }
    fs::create_dir_all(&dest)?;
    let parts = [
        "usr/share/texmf-dist",
        "usr/share/texmf",
        "etc/texmf",
        "usr/lib/texmf",
        "var/lib/texmf",
    ];
    for root in closure_dirs {
        for rel in parts {
            let src = root.join(rel);
            if src.is_dir() {
                let target = dest.join(rel);
                fs::create_dir_all(&target)?;
                merge_tree(&src, &target)?;
            }
        }
    }
    // Generated state (formats, font maps, ls-R, updmap.cfg) lives in the
    // host root outside package files. Merge it once, at migration time.
    let host_root = paths::root_dir();
    for rel in ["var/lib/texmf", "etc/texmf"] {
        let src = host_root.join(rel);
        if src.is_dir() {
            let target = dest.join(rel);
            fs::create_dir_all(&target)?;
            merge_tree(&src, &target)?;
        }
    }
    let lsr = host_root.join("usr/share/texmf-dist/ls-R");
    if lsr.is_file() {
        let target = dest.join("usr/share/texmf-dist/ls-R");
        if !target.exists() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            if fs::hard_link(&lsr, &target).is_err() {
                fs::copy(&lsr, &target)?;
            }
        }
    }
    Ok(Some(dest))
}

fn write_wrapper(
    app: &str,
    pkg_id: &str,
    target: &Path,
    name: &str,
    env: &EnvDirs,
    wrappers: &mut Vec<String>,
) -> Result<Option<PathBuf>> {
    let dir = paths::bin_dir();
    fs::create_dir_all(&dir)?;
    let wpath = dir.join(name);
    if (wpath.exists() || wpath.symlink_metadata().is_ok())
        && !is_ion_managed(&wpath) {
            eprintln!(
                "warning: not overwriting existing non-ion file {}",
                wpath.display()
            );
            return Ok(None);
        }
    let script = wrapper_script(app, pkg_id, target, env);
    fs::write(&wpath, script)?;
    fs::set_permissions(&wpath, fs::Permissions::from_mode(0o755))?;
    let s = wpath.to_string_lossy().into_owned();
    if !wrappers.contains(&s) {
        wrappers.push(s);
    }
    Ok(Some(wpath))
}

fn find_icon(pkg_root: &Path, icon: &str) -> Option<PathBuf> {
    let exts = [".png", ".svg", ".xpm"];
    let mut best: Option<(u64, PathBuf)> = None;
    for (rel, abs) in walk_entries(pkg_root) {
        let fname = rel.file_name().and_then(|s| s.to_str()).unwrap_or("");
        for ext in exts {
            if fname == format!("{}{}", icon, ext) {
                let size = fs::metadata(&abs).map(|m| m.len()).unwrap_or(0);
                if best.as_ref().map(|(s, _)| size > *s).unwrap_or(true) {
                    best = Some((size, abs.clone()));
                }
            }
        }
    }
    best.map(|(_, p)| p)
}

#[allow(clippy::too_many_arguments)]
fn rewrite_desktop(
    content: &str,
    app: &str,
    top_pkg_id: &str,
    top_root: &Path,
    closure_dirs: &[PathBuf],
    env: &EnvDirs,
    wrappers: &mut Vec<String>,
    wrapper_map: &mut BTreeMap<String, PathBuf>,
) -> Result<String> {
    let mut out_lines: Vec<String> = Vec::new();
    let mut managed_marker = false;
    for line in content.lines() {
        if line.starts_with("TryExec=") {
            continue;
        }
        if line == "X-Ion-Managed=true" {
            managed_marker = true;
        }
        if let Some(val) = line.strip_prefix("Exec=") {
            let lead = val.len() - val.trim_start().len();
            let rest = &val[lead..];
            let (token, tlen) = if let Some(after) = rest.strip_prefix('"') {
                match after.find('"') {
                    Some(i) => (after[..i].to_string(), i + 2),
                    None => (rest.to_string(), rest.len()),
                }
            } else {
                let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
                (rest[..end].to_string(), end)
            };
            let mut new_token = token.clone();
            let bin_name = Path::new(&token)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            if !token.contains('/') {
                if let Some(wp) = wrapper_map.get(&bin_name) {
                    new_token = wp.to_string_lossy().into_owned();
                }
            } else {
                let rel = token.trim_start_matches('/');
                // The binary may live in a dependency package (e.g. vlc is a
                // metapackage whose /usr/bin/vlc comes from vlc-cli).
                let target = closure_dirs
                    .iter()
                    .map(|r| r.join(rel))
                    .find(|p| p.is_file());
                if let Some(target) = target {
                    if let Some(wp) = wrapper_map.get(&bin_name) {
                        new_token = wp.to_string_lossy().into_owned();
                    } else if let Some(wp) =
                        write_wrapper(app, top_pkg_id, &target, &bin_name, env, wrappers)?
                    {
                        wrapper_map.insert(bin_name.clone(), wp.clone());
                        new_token = wp.to_string_lossy().into_owned();
                    }
                }
            }
            let new_token = if new_token.contains(' ') {
                format!("\"{}\"", new_token)
            } else {
                new_token
            };
            let tail = &rest[tlen..];
            out_lines.push(format!("Exec={}{}{}", &val[..lead], new_token, tail));
            continue;
        }
        if let Some(icon) = line.strip_prefix("Icon=") {
            let icon = icon.trim();
            if !icon.is_empty() {
                let mut found: Option<PathBuf> = None;
                if icon.starts_with('/') {
                    let rel = icon.trim_start_matches('/');
                    let cand = top_root.join(rel);
                    if cand.is_file() {
                        found = Some(cand);
                    }
                }
                if found.is_none() {
                    let base = Path::new(icon)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or(icon);
                    found = find_icon(top_root, base);
                }
                if let Some(p) = found {
                    out_lines.push(format!("Icon={}", p.display()));
                    continue;
                }
            }
        }
        out_lines.push(line.to_string());
    }
    if !managed_marker {
        out_lines.push("X-Ion-Managed=true".to_string());
    }
    let mut text = out_lines.join("\n");
    text.push('\n');
    Ok(text)
}

fn rewrite_unit_exec(
    value: &str,
    app: &str,
    top_pkg_id: &str,
    closure_dirs: &[PathBuf],
    env: &EnvDirs,
    wrappers: &mut Vec<String>,
    wrapper_map: &mut BTreeMap<String, PathBuf>,
) -> Result<String> {
    let lead_len = value.len() - value.trim_start().len();
    let lead = &value[..lead_len];
    let rest = &value[lead_len..];
    let prefix_len = rest
        .chars()
        .take_while(|c| matches!(c, '-' | '@' | '+' | '!' | ':'))
        .map(|c| c.len_utf8())
        .sum::<usize>();
    let (prefix, body) = rest.split_at(prefix_len);
    let (token, tlen) = if let Some(after) = body.strip_prefix('"') {
        match after.find('"') {
            Some(i) => (after[..i].to_string(), i + 2),
            None => (body.to_string(), body.len()),
        }
    } else {
        let end = body.find(char::is_whitespace).unwrap_or(body.len());
        (body[..end].to_string(), end)
    };
    if !token.starts_with('/') {
        return Ok(value.to_string());
    }
    let rel = token.trim_start_matches('/');
    let target = closure_dirs
        .iter()
        .map(|r| r.join(rel))
        .find(|p| p.is_file());
    let Some(target) = target else {
        return Ok(value.to_string());
    };
    let bin_name = Path::new(&token)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    let new_token = if let Some(wp) = wrapper_map.get(&bin_name) {
        wp.to_string_lossy().into_owned()
    } else if let Some(wp) = write_wrapper(app, top_pkg_id, &target, &bin_name, env, wrappers)? {
        wrapper_map.insert(bin_name, wp.clone());
        wp.to_string_lossy().into_owned()
    } else {
        token.clone()
    };
    let new_token = if new_token.contains(' ') {
        format!("\"{}\"", new_token)
    } else {
        new_token
    };
    let tail = &body[tlen..];
    Ok(format!("{}{}{}{}", lead, prefix, new_token, tail))
}

/// Wire bundled systemd user units and D-Bus session services to ion wrappers.
fn wire_units(
    app: &str,
    top_pkg_id: &str,
    top_root: &Path,
    closure_dirs: &[PathBuf],
    env: &EnvDirs,
    wrappers: &mut Vec<String>,
    wrapper_map: &mut BTreeMap<String, PathBuf>,
) -> Result<Vec<String>> {
    let mut written: Vec<String> = Vec::new();
    let config_user = paths::config_home().join("systemd/user");
    let dbus_services = paths::data_home().join("dbus-1/services");
    for (rel, abs) in walk_entries(top_root) {
        if !abs.is_file() {
            continue;
        }
        let rel_s = rel.to_string_lossy();
        let (dest_dir, sub) = if let Some(p) = rel_s.strip_prefix("usr/lib/systemd/user/") {
            (config_user.clone(), p.to_string())
        } else if let Some(p) = rel_s.strip_prefix("etc/systemd/user/") {
            (config_user.clone(), p.to_string())
        } else if let Some(p) = rel_s.strip_prefix("usr/share/dbus-1/services/") {
            (dbus_services.clone(), p.to_string())
        } else {
            continue;
        };
        let Ok(content) = fs::read_to_string(&abs) else {
            continue;
        };
        let mut out_lines: Vec<String> = Vec::new();
        for line in content.lines() {
            if let Some((key, val)) = line.split_once('=') {
                let is_exec = matches!(
                    key,
                    "Exec"
                        | "ExecStart"
                        | "ExecStartPre"
                        | "ExecStartPost"
                        | "ExecStop"
                        | "ExecStopPost"
                        | "ExecReload"
                        | "ExecCondition"
                );
                if is_exec {
                    let new_val = rewrite_unit_exec(
                        val,
                        app,
                        top_pkg_id,
                        closure_dirs,
                        env,
                        wrappers,
                        wrapper_map,
                    )?;
                    out_lines.push(format!("{}={}", key, new_val));
                    continue;
                }
            }
            out_lines.push(line.to_string());
        }
        let mut text = out_lines.join("\n");
        text.push('\n');
        if !text.contains("ion-managed by ion") {
            text = format!("# ion-managed by ion: {}\n{}", app, text);
        }
        let dest = dest_dir.join(&sub);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        if fs::symlink_metadata(&dest).is_ok() && !is_ion_managed(&dest) {
            eprintln!(
                "warning: not overwriting existing non-ion file {}",
                dest.display()
            );
            continue;
        }
        fs::write(&dest, text)?;
        written.push(dest.to_string_lossy().into_owned());
    }
    if !written.is_empty() {
        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .output();
        let _ = Command::new("dbus-send")
            .args([
                "--session",
                "--dest=org.freedesktop.DBus",
                "--type=method_call",
                "/",
                "org.freedesktop.DBus.ReloadConfig",
            ])
            .output();
    }
    Ok(written)
}

/// Create wrappers and desktop entries for an installed top-level package.
pub fn wire_app(
    app_name: &str,
    version: &str,
    top_pkg_id: &str,
    closure_ids: &[String],
    source: &str,
) -> Result<InstalledApp> {
    let store = paths::store_dir();
    let top_root = store.join(top_pkg_id);
    let mut closure_dirs: Vec<PathBuf> = Vec::new();
    closure_dirs.push(top_root.clone());
    for id in closure_ids {
        if id != top_pkg_id {
            let p = store.join(id);
            if p.is_dir() {
                closure_dirs.push(p);
            }
        }
    }
    let mut env = collect_env_dirs(&closure_dirs);
    env.dotnet = prepare_dotnet_root(app_name, &closure_dirs)?;
    let jdk = prepare_jdk_layout(app_name, &closure_dirs, &top_root)?;
    let expose_jdk_bins = jdk.as_ref().map(|j| j.from_top).unwrap_or(false);
    env.java_home = jdk.map(|j| j.home);
    env.tex = prepare_tex_layout(app_name, &closure_dirs)?;
    let mut wrappers: Vec<String> = Vec::new();
    let mut wrapper_map: BTreeMap<String, PathBuf> = BTreeMap::new();

    // Expose binaries in usr/bin, opt/**/bin, and opt/<dir>/<exe>
    for (rel, abs) in walk_entries(&top_root) {
        let comps: Vec<String> = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        if comps.is_empty() {
            continue;
        }
        let fname = comps.last().unwrap().clone();
        if fname.contains(".so") || fname.starts_with('.') {
            continue;
        }
        let is_bin = (comps.len() == 3 && comps[0] == "usr" && comps[1] == "bin")
            || (comps.len() >= 4 && comps[0] == "opt" && comps[comps.len() - 2] == "bin")
            || (comps.len() == 3
                && comps[0] == "opt"
                && fs::symlink_metadata(&abs)
                    .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
                    .unwrap_or(false));
        if !is_bin {
            continue;
        }
        if wrapper_map.contains_key(&fname) {
            continue;
        }
        if let Some(wp) = write_wrapper(app_name, top_pkg_id, &abs, &fname, &env, &mut wrappers)? {
            wrapper_map.insert(fname, wp);
        }
    }
    if let Some(root) = &env.dotnet
        && !wrapper_map.contains_key("dotnet") && root.join("dotnet").is_file()
            && let Some(wp) = write_wrapper(
                app_name,
                top_pkg_id,
                &root.join("dotnet"),
                "dotnet",
                &env,
                &mut wrappers,
            )? {
                wrapper_map.insert("dotnet".to_string(), wp);
            }
    if expose_jdk_bins
        && let Some(jh) = &env.java_home {
            let bin = jh.join("bin");
            if bin.is_dir() {
                for (rel, abs) in walk_entries(&bin) {
                    let Some(fname) = rel.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if fname.starts_with('.') || wrapper_map.contains_key(fname) {
                        continue;
                    }
                    if !fs::metadata(&abs)
                        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                        .unwrap_or(false)
                    {
                        continue;
                    }
                    if let Some(wp) =
                        write_wrapper(app_name, top_pkg_id, &abs, fname, &env, &mut wrappers)?
                    {
                        wrapper_map.insert(fname.to_string(), wp);
                    }
                }
            }
        }
    if env.tex.is_some() {
        for root in &closure_dirs {
            let id = root
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            let bin = root.join("usr/bin");
            let tex_root = id.starts_with("texlive-")
                || bin.join("kpsewhich").is_file()
                || bin.join("pdftex").is_file();
            if !tex_root || !bin.is_dir() {
                continue;
            }
            for (rel, abs) in walk_entries(&bin) {
                let Some(fname) = rel.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if fname.starts_with('.') || wrapper_map.contains_key(fname) {
                    continue;
                }
                if !fs::metadata(&abs)
                    .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                    .unwrap_or(false)
                {
                    continue;
                }
                if let Some(wp) =
                    write_wrapper(app_name, top_pkg_id, &abs, fname, &env, &mut wrappers)?
                {
                    wrapper_map.insert(fname.to_string(), wp);
                }
            }
        }
    }

    // Desktop entries
    let mut desktops: Vec<String> = Vec::new();
    let apps_dir = paths::apps_dir();
    for (rel, abs) in walk_entries(&top_root) {
        let rel_s = rel.to_string_lossy();
        if !rel_s.ends_with(".desktop") || !rel_s.contains("share/applications") {
            continue;
        }
        let content = match fs::read_to_string(&abs) {
            Ok(c) => c,
            Err(_) => continue,
        };
        let rewritten = rewrite_desktop(
            &content,
            app_name,
            top_pkg_id,
            &top_root,
            &closure_dirs,
            &env,
            &mut wrappers,
            &mut wrapper_map,
        )?;
        fs::create_dir_all(&apps_dir)?;
        let fname = rel
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| format!("{}.desktop", app_name));
        let mut dest = apps_dir.join(&fname);
        if dest.exists() && !is_ion_managed(&dest) {
            dest = apps_dir.join(format!("ion-{}-{}", app_name, fname));
        }
        fs::write(&dest, rewritten)?;
        desktops.push(dest.to_string_lossy().into_owned());
    }

    let units = wire_units(
        app_name,
        top_pkg_id,
        &top_root,
        &closure_dirs,
        &env,
        &mut wrappers,
        &mut wrapper_map,
    )?;

    Ok(InstalledApp {
        name: app_name.to_string(),
        version: version.to_string(),
        packages: closure_ids.to_vec(),
        wrappers,
        desktops,
        units,
        source: source.to_string(),
    })
}

pub fn remove_app_files(app: &InstalledApp) -> Result<()> {
    for w in &app.wrappers {
        let p = Path::new(w);
        if p.exists() && is_ion_managed(p) {
            let _ = fs::remove_file(p);
        }
    }
    for d in &app.desktops {
        let p = Path::new(d);
        if p.exists() && is_ion_managed(p) {
            let _ = fs::remove_file(p);
        }
    }
    let mut removed_unit = false;
    for u in &app.units {
        let p = Path::new(u);
        if p.exists() && is_ion_managed(p)
            && fs::remove_file(p).is_ok() {
                removed_unit = true;
            }
    }
    if removed_unit {
        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .output();
    }
    let merged = paths::ion_home().join("merged");
    for suffix in ["dotnet", "jvm", "texmf"] {
        let dir = merged.join(format!("{}-{}", app.name, suffix));
        if dir.is_dir() {
            let _ = fs::remove_dir_all(&dir);
        }
    }
    Ok(())
}

pub fn purge_unused_packages(state: &State, candidate_ids: &[String]) -> Result<u64> {
    let mut referenced: HashSet<String> = HashSet::new();
    for app in state.installed.values() {
        for p in &app.packages {
            referenced.insert(p.clone());
        }
    }
    let store = paths::store_dir();
    let mut freed = 0u64;
    for id in candidate_ids {
        if referenced.contains(id) {
            continue;
        }
        let p = store.join(id);
        if p.is_dir() {
            // Hardlinked files free no bytes until the object itself is
            // collected below; only count copied/loose files here.
            for (_, abs) in walk_entries(&p) {
                if let Ok(md) = fs::symlink_metadata(&abs)
                    && md.is_file() && md.nlink() == 1 {
                        freed += md.len();
                    }
            }
            let _ = fs::remove_dir_all(&p);
        }
    }
    let mut ctx = StoreCtx::new()?;
    let (_removed, obj_bytes) = ctx.gc_objects()?;
    freed += obj_bytes;
    Ok(freed)
}

#[derive(Default)]
pub struct RepairStats {
    pub tmp_removed: usize,
    pub tmp_bytes: u64,
    pub orphan_roots: usize,
    pub orphan_bytes: u64,
    pub relinked: usize,
    pub gc_objects: usize,
    pub gc_bytes: u64,
    pub missing: Vec<String>,
}

/// Repair store-level inconsistencies: leftover .tmp-* entries, orphan
/// package roots no state entry references, loose files not linked to the
/// object store, and unreferenced objects. Wrappers/desktops are repaired by
/// re-wiring apps in the caller.
pub fn repair_store_integrity(state: &State) -> Result<RepairStats> {
    let mut stats = RepairStats::default();
    let store = paths::store_dir();
    let objects = paths::objects_dir();

    // 1. leftover temp entries at the top of store/ and objects/
    for dir in [&store, &objects] {
        let Ok(rd) = fs::read_dir(dir) else {
            continue;
        };
        let mut temps: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with(".tmp-"))
                    .unwrap_or(false)
            })
            .collect();
        temps.sort();
        for p in temps {
            let bytes = if p.is_dir() {
                dir_size(&p)
            } else {
                fs::symlink_metadata(&p).map(|m| m.len()).unwrap_or(0)
            };
            let ok = if p.is_dir() {
                fs::remove_dir_all(&p).is_ok()
            } else {
                fs::remove_file(&p).is_ok()
            };
            if ok {
                stats.tmp_removed += 1;
                stats.tmp_bytes += bytes;
            }
        }
    }

    // 2. orphan store roots (and stray files) not referenced by state
    let refs: HashSet<String> = state
        .installed
        .values()
        .flat_map(|a| a.packages.iter().cloned())
        .collect();
    if let Ok(rd) = fs::read_dir(&store) {
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for p in entries {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name.is_empty() || name.starts_with('.') || refs.contains(name) {
                continue;
            }
            let bytes = if p.is_dir() {
                dir_size(&p)
            } else {
                fs::symlink_metadata(&p).map(|m| m.len()).unwrap_or(0)
            };
            let ok = if p.is_dir() {
                fs::remove_dir_all(&p).is_ok()
            } else {
                fs::remove_file(&p).is_ok()
            };
            if ok {
                stats.orphan_roots += 1;
                stats.orphan_bytes += bytes;
            }
        }
    }

    // missing referenced packages can only be reported, not repaired
    let existing: HashSet<String> = store_package_ids().into_iter().collect();
    let mut missing: Vec<String> = refs.difference(&existing).cloned().collect();
    missing.sort();
    stats.missing = missing;

    // 3. loose regular files in the store
    let mut ctx = StoreCtx::new()?;
    let mut loose: Vec<PathBuf> = Vec::new();
    for (_, abs) in walk_entries(&store) {
        if let Ok(md) = fs::symlink_metadata(&abs)
            && md.is_file() && md.nlink() == 1 {
                loose.push(abs);
            }
    }
    for abs in loose {
        if ctx.relink_loose_file(&abs)? {
            stats.relinked += 1;
        }
    }

    // 4. collect unreferenced objects
    let (n, bytes) = ctx.gc_objects()?;
    stats.gc_objects = n;
    stats.gc_bytes = bytes;
    Ok(stats)
}

pub fn dir_size(p: &Path) -> u64 {
    let mut total = 0;
    for (_, abs) in walk_entries(p) {
        if let Ok(md) = fs::symlink_metadata(&abs)
            && md.is_file() {
                total += md.len();
            }
    }
    total
}

pub fn print_audit_summary(report: &AuditReport) {
    if !report.missing_needed.is_empty() {
        return;
    }
    let msg = if let Some(req) = &report.max_glibc {
        format!(
            "{} ELF · GLIBC_{} ≤ host {}",
            report.checked_elfs, req, report.host_glibc
        )
    } else {
        format!("{} ELF", report.checked_elfs)
    };
    println!(
        "  {} {}  {}",
        ui::tag("ok", ui::C_OK),
        ui::bold("audit"),
        ui::muted(msg)
    );
}

pub fn remove_pacman_packages(names: &[String]) -> Result<()> {
    let uid = Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<u32>()
                .ok()
        })
        .unwrap_or(1);
    let mut cmd = if uid == 0 {
        Command::new("pacman")
    } else {
        let mut c = Command::new("sudo");
        c.arg("pacman");
        c
    };
    cmd.arg("-Rns").arg("--noconfirm").arg("--");
    for n in names {
        cmd.arg(n);
    }
    let status = cmd
        .status()
        .with_context(|| "running pacman removal (is sudo available?)")?;
    if !status.success() {
        bail!(
            "pacman removal failed; run manually: sudo pacman -Rns {}",
            names.join(" ")
        );
    }
    Ok(())
}

pub fn store_package_ids() -> Vec<String> {
    let mut ids = Vec::new();
    if let Ok(rd) = fs::read_dir(paths::store_dir()) {
        for ent in rd.flatten() {
            if ent.path().is_dir() {
                let n = ent.file_name().to_string_lossy().into_owned();
                if !n.starts_with('.') {
                    ids.push(n);
                }
            }
        }
    }
    ids.sort();
    ids
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    fn put_u16(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u64(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn tiny_elf_with_absolute_needed() -> Vec<u8> {
        let mut data = vec![0u8; 0x180];
        data[0..4].copy_from_slice(b"\x7fELF");
        data[4] = 2;
        data[5] = 1;
        put_u64(&mut data, 0x28, 0x40);
        put_u16(&mut data, 0x3a, 64);
        put_u16(&mut data, 0x3c, 3);
        put_u32(&mut data, 0x80 + 4, 3);
        put_u64(&mut data, 0x80 + 24, 0x140);
        put_u64(&mut data, 0x80 + 32, 0x30);
        put_u32(&mut data, 0xC0 + 4, 6);
        put_u64(&mut data, 0xC0 + 24, 0x100);
        put_u64(&mut data, 0xC0 + 32, 32);
        put_u32(&mut data, 0xC0 + 40, 1);
        put_u64(&mut data, 0x100, 1);
        put_u64(&mut data, 0x108, 0);
        let s = b"/usr/lib/libmujs.so";
        data[0x140..0x140 + s.len()].copy_from_slice(s);
        data[0x140 + s.len()] = 0;
        data
    }

    #[test]
    fn normalize_rewrites_absolute_needed_and_breaks_hardlink() {
        let base = std::env::temp_dir().join(format!(
            "ion-normalize-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let store = base.join("store");
        fs::create_dir_all(store.join("pkg/usr/bin")).unwrap();
        fs::create_dir_all(store.join("dep/usr/lib")).unwrap();
        let obj = base.join("object");
        fs::write(&obj, tiny_elf_with_absolute_needed()).unwrap();
        let bin = store.join("pkg/usr/bin/tool");
        fs::hard_link(&obj, &bin).unwrap();
        fs::write(store.join("dep/usr/lib/libmujs.so"), b"fake").unwrap();

        let dirs = vec![store.join("pkg"), store.join("dep")];
        let n = normalize_absolute_needed(&dirs).unwrap();
        assert_eq!(n, 1);

        let patched = fs::read(&bin).unwrap();
        assert!(patched.windows(10).any(|w| w == b"libmujs.so"));
        let original = fs::read(&obj).unwrap();
        assert!(original.windows(19).any(|w| w == b"/usr/lib/libmujs.so"));
        assert_ne!(
            fs::metadata(&bin).unwrap().ino(),
            fs::metadata(&obj).unwrap().ino()
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn normalizes_internal_absolute_symlinks_only() {
        let base = std::env::temp_dir().join(format!(
            "ion-symlink-normalize-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let pkg = base.join("pkg");
        fs::create_dir_all(pkg.join("usr/bin")).unwrap();
        fs::create_dir_all(pkg.join("usr/share/app")).unwrap();
        fs::write(pkg.join("usr/bin/bun"), b"fake").unwrap();
        fs::write(pkg.join("usr/share/app/run"), b"fake").unwrap();
        let bunx = pkg.join("usr/bin/bunx");
        std::os::unix::fs::symlink("/usr/bin/bun", &bunx).unwrap();
        let app = pkg.join("usr/bin/app");
        std::os::unix::fs::symlink("/usr/share/app/run", &app).unwrap();
        let ext = pkg.join("usr/bin/ext");
        std::os::unix::fs::symlink("/usr/bin/host-tool", &ext).unwrap();

        let n = normalize_absolute_symlinks(std::slice::from_ref(&pkg)).unwrap();
        assert_eq!(n, 2);
        assert_eq!(fs::read_link(&bunx).unwrap(), PathBuf::from("bun"));
        assert_eq!(
            fs::read_link(&app).unwrap(),
            PathBuf::from("../share/app/run")
        );
        assert_eq!(
            fs::read_link(&ext).unwrap(),
            PathBuf::from("/usr/bin/host-tool")
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn add_file_from_path_reuses_objects_and_preserves_source() {
        let base = std::env::temp_dir().join(format!(
            "ion-addpath-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let objects = base.join("objects");
        let store = base.join("store");
        fs::create_dir_all(&objects).unwrap();
        fs::create_dir_all(&store).unwrap();
        let mut ctx = StoreCtx {
            objects: objects.clone(),
            store: store.clone(),
            counter: 0,
        };
        let src1 = base.join("src1");
        let src2 = base.join("src2");
        let payload = b"same bytes in two files";
        fs::write(&src1, payload).unwrap();
        fs::write(&src2, payload).unwrap();
        fs::set_permissions(&src1, fs::Permissions::from_mode(0o640)).unwrap();
        fs::set_permissions(&src2, fs::Permissions::from_mode(0o640)).unwrap();

        let pkg1 = store.join("a");
        let pkg2 = store.join("b");
        ctx.add_file_from_path(&pkg1, Path::new("usr/bin/a"), &src1, 0o640)
            .unwrap();
        ctx.add_file_from_path(&pkg2, Path::new("usr/bin/b"), &src2, 0o640)
            .unwrap();

        let a = pkg1.join("usr/bin/a");
        let b = pkg2.join("usr/bin/b");
        assert_eq!(fs::read(&a).unwrap(), payload);
        assert_eq!(fs::read(&b).unwrap(), payload);
        assert_eq!(
            fs::metadata(&a).unwrap().ino(),
            fs::metadata(&b).unwrap().ino()
        );
        assert_eq!(fs::metadata(&a).unwrap().permissions().mode() & 0o777, 0o640);

        let mut objs = Vec::new();
        for bucket in fs::read_dir(&objects).unwrap() {
            let bucket = bucket.unwrap();
            if bucket.path().is_dir() {
                for ent in fs::read_dir(bucket.path()).unwrap() {
                    objs.push(ent.unwrap().path());
                }
            }
        }
        assert_eq!(objs.len(), 1);
        assert_eq!(
            fs::metadata(&objs[0]).unwrap().ino(),
            fs::metadata(&a).unwrap().ino()
        );
        assert_eq!(
            fs::metadata(&src1).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(fs::read(&src1).unwrap(), payload);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn reflink_clone_is_independent_when_supported() {
        let base = std::env::temp_dir().join(format!(
            "ion-reflink-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let src = base.join("src");
        let dst = base.join("dst");
        fs::write(&src, b"clone me").unwrap();
        if reflink(&src, &dst).is_ok() {
            assert_eq!(fs::read(&dst).unwrap(), b"clone me");
            assert_ne!(
                fs::metadata(&src).unwrap().ino(),
                fs::metadata(&dst).unwrap().ino()
            );
        }
        let _ = fs::remove_dir_all(&base);
    }
}

#![allow(dead_code)]

use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
pub struct SyncPkg {
    pub name: String,
    pub version: String,
    pub desc: String,
    pub filename: String,
    pub depends: Vec<String>,
    pub provides: Vec<String>,
    pub sha256: String,
    pub csize: u64,
}

/// Hermetic test environment: temp ION_* paths, fake pacman local/sync
/// databases, fake pacman cache, fake filesystem root for installed files,
/// and a pacman.conf with a single offline repository.
pub struct TestEnv {
    pub base: PathBuf,
    pub home: PathBuf,
    pub ion_home: PathBuf,
    pub cache: PathBuf,
    pub bin: PathBuf,
    pub apps: PathBuf,
    pub config: PathBuf,
    pub data: PathBuf,
    pub pacman_local: PathBuf,
    pub pacman_sync: PathBuf,
    pub pacman_cache: PathBuf,
    pub root: PathBuf,
    sync_pkgs: BTreeMap<String, Vec<SyncPkg>>,
}

impl TestEnv {
    pub fn new(label: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let base =
            std::env::temp_dir().join(format!("ion-it-{}-{}-{}", label, std::process::id(), n));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let ion_home = base.join("ion");
        let cache = base.join("cache");
        let bin = base.join("bin");
        let apps = base.join("apps");
        let config = base.join("config");
        let data = base.join("data");
        let pacman_local = base.join("pacman-local");
        let pacman_sync = base.join("pacman-sync");
        let pacman_cache = base.join("pacman-cache");
        let root = base.join("root");
        for d in [
            &home,
            &ion_home,
            &cache,
            &bin,
            &apps,
            &config,
            &data,
            &pacman_local,
            &pacman_sync,
            &pacman_cache,
            &root,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        fs::create_dir_all(cache.join("sync")).unwrap();
        let fake_bin = base.join("fake-bin");
        fs::create_dir_all(&fake_bin).unwrap();
        let sudo = fake_bin.join("sudo");
        fs::write(&sudo, "#!/bin/sh\nexit 0\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sudo, fs::Permissions::from_mode(0o755)).unwrap();
        // Pretend the sync databases were checked recently so no network
        // refresh is ever attempted.
        fs::write(cache.join("sync/.last-check"), u64::MAX.to_string()).unwrap();
        fs::write(
            base.join("pacman.conf"),
            "[options]\nArchitecture = auto\n\n[testrepo]\nServer = file:///nonexistent\n",
        )
        .unwrap();
        TestEnv {
            base,
            home,
            ion_home,
            cache,
            bin,
            apps,
            config,
            data,
            pacman_local,
            pacman_sync,
            pacman_cache,
            root,
            sync_pkgs: BTreeMap::new(),
        }
    }

    pub fn path(&self, rel: &str) -> PathBuf {
        self.base.join(rel)
    }

    pub fn env_pairs(&self) -> Vec<(String, String)> {
        let path = match std::env::var("PATH") {
            Ok(p) if !p.is_empty() => format!("{}:{}", self.base.join("fake-bin").display(), p),
            _ => self.base.join("fake-bin").display().to_string(),
        };
        vec![
            ("PATH".into(), path),
            ("HOME".into(), self.home.display().to_string()),
            ("XDG_CONFIG_HOME".into(), self.config.display().to_string()),
            ("XDG_DATA_HOME".into(), self.data.display().to_string()),
            ("ION_HOME".into(), self.ion_home.display().to_string()),
            ("ION_CACHE".into(), self.cache.display().to_string()),
            ("ION_BIN".into(), self.bin.display().to_string()),
            ("ION_APPS".into(), self.apps.display().to_string()),
            (
                "ION_PACMAN_LOCAL".into(),
                self.pacman_local.display().to_string(),
            ),
            (
                "ION_PACMAN_SYNC".into(),
                self.pacman_sync.display().to_string(),
            ),
            (
                "ION_PACMAN_CACHE".into(),
                self.pacman_cache.display().to_string(),
            ),
            (
                "ION_PACMAN_CONF".into(),
                self.path("pacman.conf").display().to_string(),
            ),
            ("ION_ROOT".into(), self.root.display().to_string()),
            ("ION_SYNC_TTL".into(), "999999999".into()),
            ("NO_COLOR".into(), "1".into()),
            ("TERM".into(), "dumb".into()),
        ]
    }

    pub fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ion"));
        cmd.args(args);
        cmd.envs(self.env_pairs());
        cmd.current_dir(&self.base);
        cmd
    }

    pub fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("failed to run ion")
    }

    pub fn run_ok(&self, args: &[&str]) -> Output {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "ion {:?} failed ({:?})\nstdout:\n{}\nstderr:\n{}",
            args,
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    pub fn stdout(&self, args: &[&str]) -> String {
        let out = self.run_ok(args);
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    pub fn write_root_file(&self, rel: &str, content: &[u8], mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        let p = self.root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Add a package to the fake pacman local database.
    pub fn add_local_pkg(
        &self,
        name: &str,
        version: &str,
        depends: &[&str],
        provides: &[&str],
        files: &[&str],
    ) {
        let dir = self.pacman_local.join(format!("{}-{}", name, version));
        fs::create_dir_all(&dir).unwrap();
        let mut desc = String::new();
        let mut field = |k: &str, val: &str| {
            desc.push_str(&format!("%{}%\n{}\n\n", k, val));
        };
        field("NAME", name);
        field("VERSION", version);
        field("SIZE", "1024");
        if !depends.is_empty() {
            field("DEPENDS", &depends.join("\n"));
        }
        if !provides.is_empty() {
            field("PROVIDES", &provides.join("\n"));
        }
        fs::write(dir.join("desc"), desc).unwrap();
        let mut files_txt = String::from("%FILES%\n");
        for f in files {
            files_txt.push_str(f);
            files_txt.push('\n');
        }
        files_txt.push('\n');
        fs::write(dir.join("files"), files_txt).unwrap();
    }

    pub fn add_sync_pkg(
        &mut self,
        repo: &str,
        name: &str,
        version: &str,
        desc: &str,
        depends: &[&str],
        provides: &[&str],
    ) {
        let filename = format!("{}-{}-x86_64.pkg.tar.zst", name, version);
        let entry = self.sync_pkgs.entry(repo.to_string()).or_default();
        entry.push(SyncPkg {
            name: name.to_string(),
            version: version.to_string(),
            desc: desc.to_string(),
            filename,
            depends: depends.iter().map(|s| s.to_string()).collect(),
            provides: provides.iter().map(|s| s.to_string()).collect(),
            sha256: "0".repeat(64),
            csize: 1234,
        });
        self.write_sync_db(repo);
    }

    /// Add a sync package whose archive is already present in the fake pacman
    /// cache, with a matching SHA256 in the sync database.
    #[allow(clippy::too_many_arguments)]
    pub fn add_sync_pkg_archive(
        &mut self,
        repo: &str,
        name: &str,
        version: &str,
        desc: &str,
        depends: &[&str],
        provides: &[&str],
        archive: &[u8],
    ) {
        let filename = format!("{}-{}-x86_64.pkg.tar.zst", name, version);
        fs::create_dir_all(&self.pacman_cache).unwrap();
        fs::write(self.pacman_cache.join(&filename), archive).unwrap();
        let hash = hex::encode(Sha256::digest(archive));
        let entry = self.sync_pkgs.entry(repo.to_string()).or_default();
        entry.push(SyncPkg {
            name: name.to_string(),
            version: version.to_string(),
            desc: desc.to_string(),
            filename,
            depends: depends.iter().map(|s| s.to_string()).collect(),
            provides: provides.iter().map(|s| s.to_string()).collect(),
            sha256: hash,
            csize: archive.len() as u64,
        });
        self.write_sync_db(repo);
    }

    pub fn write_sync_db(&self, repo: &str) {
        let pkgs = self.sync_pkgs.get(repo).cloned().unwrap_or_default();
        let gz = GzEncoder::new(Vec::new(), Compression::default());
        let mut tar = tar::Builder::new(gz);
        for p in &pkgs {
            let mut text = String::new();
            let mut field = |k: &str, val: &str| {
                text.push_str(&format!("%{}%\n{}\n\n", k, val));
            };
            field("NAME", &p.name);
            field("VERSION", &p.version);
            field("DESC", &p.desc);
            field("FILENAME", &p.filename);
            field("CSIZE", &p.csize.to_string());
            field("SHA256SUM", &p.sha256);
            if !p.depends.is_empty() {
                field("DEPENDS", &p.depends.join("\n"));
            }
            if !p.provides.is_empty() {
                field("PROVIDES", &p.provides.join("\n"));
            }
            let mut header = tar::Header::new_gnu();
            header.set_size(text.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(
                &mut header,
                format!("{}-{}/desc", p.name, p.version),
                text.as_bytes(),
            )
            .unwrap();
        }
        let gz = tar.into_inner().unwrap();
        let bytes = gz.finish().unwrap();
        fs::create_dir_all(self.cache.join("sync")).unwrap();
        fs::write(self.cache.join("sync").join(format!("{}.db", repo)), bytes).unwrap();
    }

    pub fn state(&self) -> serde_json::Value {
        let p = self.ion_home.join("state.json");
        serde_json::from_str(&fs::read_to_string(p).unwrap_or_else(|_| "{}".into())).unwrap()
    }

    pub fn state_path(&self) -> PathBuf {
        self.ion_home.join("state.json")
    }

    pub fn store_dir(&self) -> PathBuf {
        self.ion_home.join("store")
    }

    pub fn objects_dir(&self) -> PathBuf {
        self.ion_home.join("objects")
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

pub fn exists(p: &Path) -> bool {
    p.exists() || p.symlink_metadata().is_ok()
}

mod common;

use common::TestEnv;
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::{Value, json};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Clone)]
struct MockPkg {
    name: String,
    version: String,
    desc: String,
    package_base: String,
    depends: Vec<String>,
    make_depends: Vec<String>,
    provides: Vec<String>,
}

fn pkg_json(p: &MockPkg) -> Value {
    json!({
        "Name": p.name,
        "Version": p.version,
        "Description": p.desc,
        "PackageBase": p.package_base,
        "Depends": p.depends,
        "MakeDepends": p.make_depends,
        "Provides": p.provides,
        "OutOfDate": null,
        "Popularity": 1.0,
    })
}

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(hi), Some(lo)) = (
                (b[i + 1] as char).to_digit(16),
                (b[i + 2] as char).to_digit(16),
            )
        {
            out.push((hi * 16 + lo) as u8);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

struct MockState {
    pkgs: Vec<MockPkg>,
    snapshot_dir: PathBuf,
}

struct MockAur {
    base: String,
    state: Arc<Mutex<MockState>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockAur {
    fn start(snapshot_dir: PathBuf) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let state = Arc::new(Mutex::new(MockState {
            pkgs: Vec::new(),
            snapshot_dir,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_state = Arc::clone(&state);
        let thread_stop = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !thread_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = handle_conn(stream, &thread_state);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        MockAur {
            base: format!("http://{}", addr),
            state,
            stop,
            handle: Some(handle),
        }
    }

    fn set_pkgs(&self, pkgs: Vec<MockPkg>) {
        self.state.lock().unwrap().pkgs = pkgs;
    }
}

impl Drop for MockAur {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_conn(mut stream: TcpStream, state: &Arc<Mutex<MockState>>) -> std::io::Result<()> {
    let _ = stream.set_nonblocking(false);
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let req = String::from_utf8_lossy(&buf);
    let line = req.lines().next().unwrap_or_default();
    let target = line.split_whitespace().nth(1).unwrap_or("/");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let (status, ctype, body): (&str, &str, Vec<u8>) = if path.starts_with("/rpc/v5/info") {
        let mut names = Vec::new();
        for part in query.split('&') {
            if let Some(v) = part
                .strip_prefix("arg%5B%5D=")
                .or_else(|| part.strip_prefix("arg[]="))
            {
                names.push(url_decode(v));
            }
        }
        let st = state.lock().unwrap();
        let results: Vec<Value> = st
            .pkgs
            .iter()
            .filter(|p| names.contains(&p.name))
            .map(pkg_json)
            .collect();
        let body = serde_json::to_vec(&json!({
            "resultcount": results.len(),
            "results": results,
            "type": "multiinfo",
            "version": 5
        }))
        .unwrap();
        ("200 OK", "application/json", body)
    } else if let Some(rest) = path.strip_prefix("/rpc/v5/search/") {
        let q = url_decode(rest).to_lowercase();
        let st = state.lock().unwrap();
        let results: Vec<Value> = st
            .pkgs
            .iter()
            .filter(|p| {
                p.name.to_lowercase().contains(&q)
                    || p.desc.to_lowercase().contains(&q)
                    || p.provides.iter().any(|x| x.to_lowercase().contains(&q))
            })
            .map(pkg_json)
            .collect();
        let body = serde_json::to_vec(&json!({
            "resultcount": results.len(),
            "results": results,
            "type": "search",
            "version": 5
        }))
        .unwrap();
        ("200 OK", "application/json", body)
    } else if let Some(rest) = path.strip_prefix("/cgit/aur.git/snapshot/") {
        let st = state.lock().unwrap();
        let file = st.snapshot_dir.join(rest);
        if file.is_file() {
            ("200 OK", "application/gzip", fs::read(file)?)
        } else {
            ("404 Not Found", "text/plain", b"missing".to_vec())
        }
    } else {
        ("404 Not Found", "text/plain", b"not found".to_vec())
    };
    write!(
        stream,
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        ctype,
        body.len()
    )?;
    stream.write_all(&body)?;
    stream.flush()
}

fn make_tar_gz(files: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    {
        let mut tar = tar::Builder::new(&mut gz);
        for (path, data, mode) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(*mode);
            header.set_cksum();
            tar.append_data(&mut header, path, *data).unwrap();
        }
    }
    gz.finish().unwrap()
}

fn make_tar_zst(files: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let mut tar = tar::Builder::new(Vec::new());
    for (path, data, mode) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(*mode);
        header.set_cksum();
        tar.append_data(&mut header, path, *data).unwrap();
    }
    let bytes = tar.into_inner().unwrap();
    zstd::encode_all(std::io::Cursor::new(bytes), 1).unwrap()
}

fn make_pkg_archive(name: &str, version: &str, files: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let pkginfo = format!(
        "pkgname = {}\npkgbase = {}\npkgver = {}\n",
        name, name, version
    );
    let mut all: Vec<(&str, &[u8], u32)> = vec![(".PKGINFO", pkginfo.as_bytes(), 0o644)];
    all.extend_from_slice(files);
    make_tar_zst(&all)
}

fn write_fake_makepkg(path: &Path) {
    let script = r#"#!/bin/bash
set -euo pipefail
source ./PKGBUILD
pkgdest=""
for arg in "$@"; do
  case "$arg" in
    PKGDEST=*) pkgdest="${arg#PKGDEST=}" ;;
  esac
done
pkgdest="${pkgdest:-$PWD}"
mkdir -p "$pkgdest"
echo "MAKEPKG-FAKE-NOISE" >&2
{
  printf 'PATH=%s\n' "$PATH"
  printf 'CPATH=%s\n' "${CPATH:-}"
  if command -v fakebuildtool >/dev/null 2>&1; then
    printf 'BUILDTOOL=%s\n' "$(command -v fakebuildtool)"
  else
    printf 'BUILDTOOL=missing\n'
  fi
} >> "$ION_TEST_AUR_LOG"
for name in "${pkgname[@]}"; do
  src="$ION_TEST_AUR_ARCHIVES/${name}-${pkgver}-${pkgrel}.pkg.tar.zst"
  test -f "$src"
  cp "$src" "$pkgdest/${name}-${pkgver}-${pkgrel}-x86_64.pkg.tar.zst"
done
"#;
    fs::write(path, script).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn write_snapshot(dir: &Path, ver_pkgver: &str, ver_pkgrel: &str) {
    let pkgbuild = format!(
        "pkgname=hello-aur\npkgver={}\npkgrel={}\narch=('x86_64')\ndepends=('libdep')\nmakedepends=('fakebuildtool')\n",
        ver_pkgver, ver_pkgrel
    );
    let data = make_tar_gz(&[("hello-aur/PKGBUILD", pkgbuild.as_bytes(), 0o644)]);
    fs::write(dir.join("hello-aur.tar.gz"), data).unwrap();
}

fn write_aur_archive(dir: &Path, fullver: &str, bin_output: &str) {
    let script = format!("#!/bin/sh\necho {}\n", bin_output);
    let archive = make_pkg_archive(
        "hello-aur",
        fullver,
        &[("usr/bin/hello-aur", script.as_bytes(), 0o755)],
    );
    fs::write(
        dir.join(format!("hello-aur-{}.pkg.tar.zst", fullver)),
        archive,
    )
    .unwrap();
}

fn run_with(env: &TestEnv, args: &[&str], extra: &[(String, String)]) -> Output {
    let mut cmd = env.command(args);
    for (k, v) in extra {
        cmd.env(k, v);
    }
    cmd.output().expect("running ion")
}

fn assert_ok(out: &Output, what: &str) {
    assert!(
        out.status.success(),
        "{} failed ({:?})\nstdout:\n{}\nstderr:\n{}",
        what,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn aur_search_install_update_and_cache_prune() {
    let mut env = TestEnv::new("aur");
    let libdep_archive = make_pkg_archive(
        "libdep",
        "1.0-1",
        &[("usr/lib/libdep.so", b"not an elf\n", 0o644)],
    );
    env.add_sync_pkg_archive(
        "testrepo",
        "libdep",
        "1.0-1",
        "fake runtime dependency",
        &[],
        &[],
        &libdep_archive,
    );
    let tool_archive = make_pkg_archive(
        "fakebuildtool",
        "1.0-1",
        &[(
            "usr/bin/fakebuildtool",
            b"#!/bin/sh\necho buildtool\n",
            0o755,
        )],
    );
    env.add_sync_pkg_archive(
        "testrepo",
        "fakebuildtool",
        "1.0-1",
        "fake build dependency",
        &[],
        &[],
        &tool_archive,
    );

    let snapshot_dir = env.base.join("snapshots");
    let archives_dir = env.base.join("aur-archives");
    fs::create_dir_all(&snapshot_dir).unwrap();
    fs::create_dir_all(&archives_dir).unwrap();
    write_snapshot(&snapshot_dir, "1.0", "1");
    write_aur_archive(&archives_dir, "1.0-1", "aur-ok-1.0");

    let makepkg = env.base.join("fake-makepkg");
    write_fake_makepkg(&makepkg);
    let server = MockAur::start(snapshot_dir.clone());
    server.set_pkgs(vec![MockPkg {
        name: "hello-aur".into(),
        version: "1.0-1".into(),
        desc: "AUR test app".into(),
        package_base: "hello-aur".into(),
        depends: vec!["libdep".into()],
        make_depends: vec!["fakebuildtool".into()],
        provides: vec![],
    }]);

    let log = env.base.join("makepkg.log");
    let extra = vec![
        ("ION_AUR_RPC".into(), format!("{}/rpc/v5", server.base)),
        (
            "ION_AUR_SNAPSHOT".into(),
            format!("{}/cgit/aur.git/snapshot/{{base}}.tar.gz", server.base),
        ),
        ("ION_MAKEPKG".into(), makepkg.display().to_string()),
        (
            "ION_TEST_AUR_ARCHIVES".into(),
            archives_dir.display().to_string(),
        ),
        ("ION_TEST_AUR_LOG".into(), log.display().to_string()),
    ];

    // Search sees the AUR result.
    let out = run_with(&env, &["search", "hello-aur"], &extra);
    assert_ok(&out, "ion search");
    let search_out = String::from_utf8_lossy(&out.stdout);
    assert!(search_out.contains("aur/hello-aur"), "{}", search_out);
    assert!(search_out.contains("1.0-1"), "{}", search_out);
    assert!(search_out.contains("AUR test app"), "{}", search_out);

    // Install builds the AUR package, pulls the repo dependency, stages the
    // build dependency for makepkg, and cleans the build-only store package.
    let out = run_with(&env, &["install", "hello-aur"], &extra);
    assert_ok(&out, "ion install hello-aur");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stdout.contains("AUR build"), "{}", stdout);
    assert!(!stdout.contains("MAKEPKG-FAKE-NOISE"), "{}", stdout);
    assert!(!stderr.contains("MAKEPKG-FAKE-NOISE"), "{}", stderr);
    assert!(stdout.contains("build"), "{}", stdout);

    let state = env.state();
    assert_eq!(state["installed"]["hello-aur"]["source"], "aur");
    assert_eq!(state["installed"]["hello-aur"]["version"], "1.0-1");
    let pkgs: Vec<String> = state["installed"]["hello-aur"]["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(pkgs.contains(&"hello-aur-1.0-1".to_string()), "{:?}", pkgs);
    assert!(pkgs.contains(&"libdep-1.0-1".to_string()), "{:?}", pkgs);
    assert!(
        !pkgs.contains(&"fakebuildtool-1.0-1".to_string()),
        "{:?}",
        pkgs
    );
    assert!(env.store_dir().join("hello-aur-1.0-1").is_dir());
    assert!(env.store_dir().join("libdep-1.0-1").is_dir());
    assert!(
        !env.store_dir().join("fakebuildtool-1.0-1").exists(),
        "build-only dependency should be removed from the store"
    );

    let log_text = fs::read_to_string(&log).unwrap();
    let expected_tool = env
        .store_dir()
        .join("fakebuildtool-1.0-1/usr/bin/fakebuildtool");
    assert!(
        log_text.contains(&format!("BUILDTOOL={}", expected_tool.display())),
        "build env did not expose the staged build dependency:\n{}",
        log_text
    );

    let wrapper = env.bin.join("hello-aur");
    assert!(wrapper.exists(), "wrapper missing");
    let run = Command::new(&wrapper).env_clear().output().unwrap();
    assert!(run.status.success());
    assert_eq!(String::from_utf8_lossy(&run.stdout), "aur-ok-1.0\n");

    // Update picks up a newer AUR version and rebuilds.
    write_snapshot(&snapshot_dir, "1.1", "1");
    write_aur_archive(&archives_dir, "1.1-1", "aur-ok-1.1");
    server.set_pkgs(vec![MockPkg {
        name: "hello-aur".into(),
        version: "1.1-1".into(),
        desc: "AUR test app".into(),
        package_base: "hello-aur".into(),
        depends: vec!["libdep".into()],
        make_depends: vec!["fakebuildtool".into()],
        provides: vec![],
    }]);
    let out = run_with(&env, &["update", "hello-aur"], &extra);
    assert_ok(&out, "ion update hello-aur");
    let state = env.state();
    assert_eq!(state["installed"]["hello-aur"]["version"], "1.1-1");
    let pkgs: Vec<String> = state["installed"]["hello-aur"]["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(pkgs.contains(&"hello-aur-1.1-1".to_string()), "{:?}", pkgs);
    assert!(!pkgs.contains(&"hello-aur-1.0-1".to_string()), "{:?}", pkgs);
    assert!(!env.store_dir().join("hello-aur-1.0-1").exists());
    let run = Command::new(&wrapper).env_clear().output().unwrap();
    assert!(run.status.success());
    assert_eq!(String::from_utf8_lossy(&run.stdout), "aur-ok-1.1\n");

    // --verbose streams makepkg output.
    let out = run_with(
        &env,
        &["install", "--verbose", "--reinstall", "hello-aur"],
        &extra,
    );
    assert_ok(&out, "ion install --verbose --reinstall hello-aur");
    let verbose_err = String::from_utf8_lossy(&out.stderr);
    assert!(
        verbose_err.contains("MAKEPKG-FAKE-NOISE"),
        "verbose output missing makepkg stderr:\n{}",
        verbose_err
    );

    // Cache prune removes AUR snapshots, sources, logs and build leftovers.
    assert!(env.cache.join("aur").is_dir());
    let out = run_with(&env, &["cache", "prune"], &extra);
    assert_ok(&out, "ion cache prune");
    assert!(!env.cache.join("aur").exists());
}

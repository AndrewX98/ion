mod common;

use common::{TestEnv, exists};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

fn add_demo_app(env: &TestEnv) {
    env.add_local_pkg(
        "fakeapp",
        "1.0-1",
        &["libfake"],
        &[],
        &["usr/bin/fakeapp", "usr/share/applications/fakeapp.desktop"],
    );
    env.add_local_pkg("libfake", "1.0-1", &[], &[], &["usr/lib/libfake.so"]);
    env.write_root_file("usr/bin/fakeapp", b"#!/bin/sh\necho hi\n", 0o755);
    env.write_root_file("usr/lib/libfake.so", b"not an elf", 0o644);
    env.write_root_file(
        "usr/share/applications/fakeapp.desktop",
        b"[Desktop Entry]\nName=Fake\nExec=/usr/bin/fakeapp\nIcon=fakeapp\nType=Application\n",
        0o644,
    );
}

#[test]
fn search_reads_fake_sync_and_local_dbs() {
    let mut env = TestEnv::new("search");
    env.add_sync_pkg("testrepo", "faketool", "1.2-1", "fake widget", &[], &[]);
    env.add_local_pkg("faketool", "1.2-1", &[], &[], &["usr/bin/faketool"]);
    let out = env.stdout(&["search", "faketool"]);
    assert!(out.contains("faketool"), "output:\n{}", out);
    assert!(out.contains("1.2-1"), "output:\n{}", out);
    assert!(out.contains("testrepo"), "output:\n{}", out);
}

#[test]
fn migrate_list_and_delete_with_fake_root() {
    let env = TestEnv::new("migrate");
    add_demo_app(&env);
    env.run_ok(&["migrate", "--no-remove", "fakeapp"]);

    let state = env.state();
    let pkgs: Vec<String> = state["installed"]["fakeapp"]["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(pkgs.contains(&"fakeapp-1.0-1".to_string()), "{:?}", pkgs);
    assert!(pkgs.contains(&"libfake-1.0-1".to_string()), "{:?}", pkgs);

    let wrapper = env.bin.join("fakeapp");
    assert!(wrapper.exists());
    let wtext = fs::read_to_string(&wrapper).unwrap();
    assert!(wtext.contains("ion-managed by ion: fakeapp"));
    let store_bin = env.store_dir().join("fakeapp-1.0-1/usr/bin/fakeapp");
    assert!(store_bin.exists());
    assert!(env.apps.join("fakeapp.desktop").exists());

    // The wrapper actually runs the fake script from the store.
    let run = Command::new(&wrapper).env_clear().output().unwrap();
    assert!(run.status.success());
    assert_eq!(String::from_utf8_lossy(&run.stdout), "hi\n");

    let list = env.stdout(&["list"]);
    assert!(list.contains("APPS"), "{}", list);
    assert!(list.contains("PACKAGES"), "{}", list);
    assert!(list.contains("STORE USED"), "{}", list);
    assert!(list.contains("CACHE"), "{}", list);
    assert!(list.contains("FREE DISK"), "{}", list);
    assert!(list.contains("fakeapp"), "{}", list);
    assert!(list.contains("1.0-1"), "{}", list);

    env.run_ok(&["delete", "fakeapp"]);
    assert!(!exists(&wrapper));
    assert!(!exists(&env.apps.join("fakeapp.desktop")));
    assert!(!exists(&env.store_dir().join("fakeapp-1.0-1")));
    assert!(!exists(&env.store_dir().join("libfake-1.0-1")));
}

#[test]
fn migrate_into_extends_existing_app_closure() {
    let env = TestEnv::new("into");
    env.add_local_pkg("widget", "1.0-1", &[], &[], &["usr/bin/widget"]);
    env.add_local_pkg(
        "widget-plugin",
        "2.0-1",
        &["widget"],
        &[],
        &["usr/lib/widget/plugin.so"],
    );
    env.write_root_file("usr/bin/widget", b"#!/bin/sh\necho widget\n", 0o755);
    env.write_root_file("usr/lib/widget/plugin.so", b"plugin", 0o644);

    env.run_ok(&["migrate", "--no-remove", "--force", "widget"]);
    env.run_ok(&[
        "migrate",
        "--no-remove",
        "--into",
        "widget",
        "widget-plugin",
    ]);

    let state = env.state();
    let pkgs: Vec<String> = state["installed"]["widget"]["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(pkgs.contains(&"widget-1.0-1".to_string()));
    assert!(pkgs.contains(&"widget-plugin-2.0-1".to_string()));
    assert!(
        env.store_dir()
            .join("widget-plugin-2.0-1/usr/lib/widget/plugin.so")
            .exists()
    );
    assert!(env.bin.join("widget").exists());
}

#[test]
fn check_reports_blockers_and_skips_unsafe_remove_hint() {
    let env = TestEnv::new("check-blocked");
    env.add_local_pkg("gadget", "1.0-1", &[], &[], &["usr/bin/gadget"]);
    env.add_local_pkg("gadget-extra", "1.0-1", &["gadget"], &[], &[]);
    env.add_local_pkg("gadget-user", "1.0-1", &["gadget-extra"], &[], &[]);
    env.write_root_file("usr/bin/gadget", b"#!/bin/sh\ntrue\n", 0o755);

    env.run_ok(&["migrate", "--no-remove", "--force", "gadget"]);
    let out = env.stdout(&["check"]);
    assert!(out.contains("duplicates: gadget"), "{}", out);
    assert!(out.contains("related: gadget-extra"), "{}", out);
    assert!(
        out.contains("blockers: gadget-user -> gadget-extra"),
        "{}",
        out
    );
    assert!(!out.contains("remove: sudo pacman -Rns"), "{}", out);
    assert!(out.contains("hint:"), "{}", out);
}

#[test]
fn check_suggests_pacman_remove_when_unblocked() {
    let env = TestEnv::new("check-clean");
    env.add_local_pkg("gadget", "1.0-1", &[], &[], &["usr/bin/gadget"]);
    env.add_local_pkg("gadget-extra", "1.0-1", &["gadget"], &[], &[]);
    env.write_root_file("usr/bin/gadget", b"#!/bin/sh\ntrue\n", 0o755);

    env.run_ok(&["migrate", "--no-remove", "--force", "gadget"]);
    let out = env.stdout(&["check"]);
    assert!(
        out.contains("remove: sudo pacman -Rns gadget gadget-extra"),
        "{}",
        out
    );
    assert!(!out.contains("blockers:"), "{}", out);
}

#[test]
fn repair_fixes_temps_orphans_loose_files_and_wrappers() {
    let env = TestEnv::new("repair");
    add_demo_app(&env);
    env.run_ok(&["migrate", "--no-remove", "fakeapp"]);
    let store_bin = env.store_dir().join("fakeapp-1.0-1/usr/bin/fakeapp");
    let ino_before = fs::metadata(&store_bin).unwrap().ino();
    assert!(fs::metadata(&store_bin).unwrap().nlink() >= 2);

    // break the hardlink to the object store
    fs::remove_file(&store_bin).unwrap();
    fs::write(&store_bin, b"#!/bin/sh\necho patched\n").unwrap();
    fs::set_permissions(&store_bin, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(fs::metadata(&store_bin).unwrap().nlink(), 1);

    // leftover temp entries + orphan store root
    fs::create_dir_all(env.store_dir().join(".tmp-junk")).unwrap();
    fs::write(env.store_dir().join(".tmp-junk/x"), b"junk").unwrap();
    fs::create_dir_all(env.store_dir().join("orphan-9.9-1/usr/bin")).unwrap();
    fs::write(env.store_dir().join("orphan-9.9-1/usr/bin/o"), b"o").unwrap();
    fs::create_dir_all(env.objects_dir()).unwrap();
    fs::write(env.objects_dir().join(".tmp-obj"), b"junk").unwrap();

    // delete the wrapper so repair must re-wire the app
    fs::remove_file(env.bin.join("fakeapp")).unwrap();

    let out = env.stdout(&["repair"]);
    assert!(out.contains("store repaired"), "{}", out);
    assert!(out.contains("app(s) re-wired"), "{}", out);

    assert!(!exists(&env.store_dir().join(".tmp-junk")));
    assert!(!exists(&env.store_dir().join("orphan-9.9-1")));
    assert!(!exists(&env.objects_dir().join(".tmp-obj")));
    assert!(env.bin.join("fakeapp").exists());
    let md = fs::metadata(&store_bin).unwrap();
    assert!(md.nlink() >= 2, "loose file was not relinked");
    assert_ne!(md.ino(), ino_before); // content changed, so a new object was adopted
    assert_eq!(fs::read(&store_bin).unwrap(), b"#!/bin/sh\necho patched\n");
}

#[test]
fn cache_prune_removes_archives_and_partials_keeps_metadata() {
    let env = TestEnv::new("cache");
    let cache = &env.cache;
    fs::write(cache.join("foo-1.0-1-x86_64.pkg.tar.zst"), b"archive").unwrap();
    fs::write(cache.join("bar-1.0-1-x86_64.pkg.tar.zst.part"), b"partial").unwrap();
    fs::write(cache.join("doctor-cache.json"), b"{}").unwrap();
    fs::write(cache.join("sync/testrepo.db"), b"db").unwrap();
    fs::write(cache.join("sync/testrepo.db.part"), b"partial").unwrap();
    fs::write(cache.join("sync/testrepo.etag.tmp"), b"tmp").unwrap();

    let out = env.stdout(&["cache", "prune"]);
    assert!(out.contains("pruned cache"), "{}", out);
    assert!(!exists(&cache.join("foo-1.0-1-x86_64.pkg.tar.zst")));
    assert!(!exists(&cache.join("bar-1.0-1-x86_64.pkg.tar.zst.part")));
    assert!(!exists(&cache.join("sync/testrepo.db.part")));
    assert!(!exists(&cache.join("sync/testrepo.etag.tmp")));
    assert!(exists(&cache.join("doctor-cache.json")));
    assert!(exists(&cache.join("sync/testrepo.db")));

    let again = env.stdout(&["cache", "prune"]);
    assert!(again.contains("already clean"), "{}", again);
}

#[test]
fn jdk_layout_exports_java_home_and_wraps_jvm_bins() {
    let env = TestEnv::new("jdk");
    env.add_local_pkg(
        "jdk17-openjdk",
        "17.0.1-1",
        &[],
        &["java-environment=17"],
        &[
            "usr/lib/jvm/java-17-openjdk/bin/java",
            "usr/lib/jvm/java-17-openjdk/bin/javac",
        ],
    );
    env.write_root_file(
        "usr/lib/jvm/java-17-openjdk/bin/java",
        b"#!/bin/sh\necho \"JAVA_HOME=$JAVA_HOME\"\necho \"PATH=$PATH\"\n",
        0o755,
    );
    env.write_root_file(
        "usr/lib/jvm/java-17-openjdk/bin/javac",
        b"#!/bin/sh\necho javac\n",
        0o755,
    );
    env.run_ok(&["migrate", "--no-remove", "jdk17-openjdk"]);

    let java = env.bin.join("java");
    let javac = env.bin.join("javac");
    assert!(java.exists(), "java wrapper missing");
    assert!(javac.exists(), "javac wrapper missing");
    let out = Command::new(&java).env_clear().output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    let expected_home = env
        .store_dir()
        .join("jdk17-openjdk-17.0.1-1/usr/lib/jvm/java-17-openjdk");
    assert!(
        text.contains(&format!("JAVA_HOME={}", expected_home.display())),
        "{}",
        text
    );
    assert!(
        text.contains(&format!("{}/bin", expected_home.display())),
        "{}",
        text
    );
}

#[test]
fn texlive_layout_merges_texmf_trees_and_exports_env() {
    let env = TestEnv::new("tex");
    env.add_local_pkg(
        "texlive-basic",
        "1.0-1",
        &[],
        &[],
        &[
            "usr/bin/fake-tex",
            "usr/share/texmf-dist/tex/a.txt",
            "etc/texmf/web2c/texmf.cnf",
            "var/lib/texmf/arch/installedpkgs/basic.fmts",
        ],
    );
    env.add_local_pkg(
        "texlive-extra",
        "1.0-1",
        &["texlive-basic"],
        &[],
        &["usr/share/texmf-dist/tex/b.txt", "usr/bin/extra-tex"],
    );
    env.write_root_file(
        "usr/bin/fake-tex",
        b"#!/bin/sh\necho \"DIST=$TEXMFDIST\"\ncat \"$TEXMFDIST/tex/a.txt\"\ncat \"$TEXMFDIST/tex/b.txt\"\n",
        0o755,
    );
    env.write_root_file("usr/bin/extra-tex", b"#!/bin/sh\necho extra\n", 0o755);
    env.write_root_file("usr/share/texmf-dist/tex/a.txt", b"A\n", 0o644);
    env.write_root_file("usr/share/texmf-dist/tex/b.txt", b"B\n", 0o644);
    env.write_root_file(
        "etc/texmf/web2c/texmf.cnf",
        b"TEXMFDIST = /usr/share/texmf-dist\n",
        0o644,
    );
    env.write_root_file(
        "var/lib/texmf/arch/installedpkgs/basic.fmts",
        b"pdftex pdftex language.dat -translate-file=cp227.tcx *pdfetex.ini\n",
        0o644,
    );

    env.run_ok(&["migrate", "--no-remove", "texlive-basic"]);
    env.run_ok(&[
        "migrate",
        "--no-remove",
        "--into",
        "texlive-basic",
        "texlive-extra",
    ]);

    let merged = env
        .ion_home
        .join("merged/texlive-basic-texmf/usr/share/texmf-dist");
    assert!(merged.join("tex/a.txt").exists());
    assert!(merged.join("tex/b.txt").exists());

    let wrapper = env.bin.join("fake-tex");
    assert!(wrapper.exists(), "fake-tex wrapper missing");
    assert!(
        env.bin.join("extra-tex").exists(),
        "extra-tex wrapper missing"
    );
    let out = Command::new(&wrapper).env_clear().output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains(&format!("DIST={}", merged.display())),
        "{}",
        text
    );
    assert!(text.contains('A') && text.contains('B'), "{}", text);
}

#[test]
fn mutating_command_fails_fast_while_store_lock_is_held() {
    use std::os::fd::AsRawFd;
    let env = TestEnv::new("lock");
    fs::create_dir_all(&env.ion_home).unwrap();
    let lock_path = env.ion_home.join(".lock");
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(rc, 0);
    let out = env.run(&["delete", "whatever"]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("another ion process is using the store"),
        "{}",
        err
    );
    drop(lock_file);
    env.run_ok(&["delete", "whatever"]);
}

#[test]
fn sync_command_reports_up_to_date_without_mirrors() {
    let env = TestEnv::new("sync");
    // No repositories configured: the explicit sync command should still
    // complete and report that nothing needed downloading.
    fs::write(env.path("pacman.conf"), "[options]\nArchitecture = auto\n").unwrap();
    let out = env.stdout(&["sync"]);
    assert!(out.contains("metadata up to date"), "{}", out);
    assert!(out.contains("nothing downloaded"), "{}", out);
    let short = env.stdout(&["y"]);
    assert!(short.contains("metadata up to date"), "{}", short);
}

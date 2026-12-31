# ion

A small user space app and library manager for Arch and CachyOS.

`pacman` owns the host base: kernel, drivers, Mesa, glibc, and system services.
`ion` owns everything else. It extracts packages from the pacman sync databases
or builds them from the AUR, stores everything in a content addressed store with
hardlink deduplication, resolves each app's dependency closure, audits ELF glibc
symbol versions and missing sonames against the host before installing, and
writes wrappers and desktop entries for the app.

## Commands

Every command has a full name and a single character alias.

```sh
ion search <query>                    # (s) search pacman repositories, the AUR, and the ion store
ion sync                              # (y) refresh repository metadata now
ion install <pkg>...                  # (i) install a pacman repository or AUR package and its closure
ion install aur/<pkg>...              # force the AUR path with an explicit aur/ prefix
ion install --verbose aur/<pkg>...    # stream makepkg output instead of hiding it
ion update <pkg>...                   # (u) update ion managed apps from repositories or the AUR
ion update all                        # (u all) update every app installed in the ion store
ion delete <pkg>...                   # (d) delete an ion app and unreferenced store packages
ion list                              # (l) show the dashboard and apps installed in the ion store
ion check                             # (c) check pacman packages overlapping ion apps
ion repair                            # (r) clean temporary and orphan store entries, relink files, rewire apps
ion cache prune                       # (k) delete downloaded archives, partials, and AUR build cache
ion migrate <pkg>...                  # (m) copy an installed pacman or AUR package into ion, then remove it from pacman
ion migrate --into <app> <pkg>...     # add packages to an existing app's closure
ion doctor                            # (h) audit installed packages and suggest migration classes
ion doctor pacman                     # health check for the host pacman install
ion doctor ion                        # health check for ion itself
ion apply safe                        # (a) migrate every installed package doctor rates safe to try
ion apply caution                     # or caution, toolchain, library, keep, or all
```

Alias map: `search`/`s`, `sync`/`y`, `install`/`i`, `update`/`u`,
`delete`/`d`, `list`/`l`, `check`/`c`, `repair`/`r`, `cache`/`k`,
`migrate`/`m`, `doctor`/`h`, `apply`/`a`.

`ion doctor pacman` and `ion doctor ion` are read only health checks for the two
halves of the system. `ion doctor` with no arguments or with package names runs
the migration audit. Both health checks print `ok`, `warn`, and `fail` lines
with the next command to run beside anything that needs attention.

Before migrating, run `ion doctor`. `ion migrate` and `ion apply` run the same
preflight and refuse packages that are base or system owned, have system
integration such as systemd system units, udev, D Bus system services, polkit,
or kernel modules, or are required by a base or non explicit package unless
`--force` is given. Migration copies the package and closure into ion, wires
the app, and then runs `sudo pacman -Rns` automatically. If pacman removal
fails, ion prints the failure and leaves the package in pacman:

```sh
ion doctor <pkg>                # inspect preflight classification first
ion migrate <pkg>               # copy and wire, then remove the pacman package
<run the wrapper or desktop app to verify it>
```

Static checks cannot see every hard coded `/usr/...` data path, so the
verification step matters. Prefer official upstream binaries or AppImages for
fast moving apps such as browsers, editors, and `opencode` where available.

## How it behaves

* **No re downloading**: `ion i` reuses a package already in the ion store from
  a previous migrate or install, local archives in `~/.cache/ion`, and archives
  in `/var/cache/pacman/pkg` before going to a mirror.
* **Low bandwidth metadata refresh**: `ion s` and `ion i` refresh pacman sync
  databases into `$ION_CACHE/sync` at most once per `ION_SYNC_TTL` seconds,
  default 6 hours. A newer `/var/lib/pacman/sync/*.db` already downloaded by
  pacman is adopted locally instead of fetched. Mirror requests use `ETag` and
  `Last-Modified`, so unchanged repos transfer headers only and only changed
  databases are downloaded. There are no `.files` databases, signatures, or
  package archives in the refresh. Failures keep the cached databases and back
  off for `ION_SYNC_RETRY` seconds, default 300. `ion sync` ignores the TTL and
  checks every repository immediately. `ion migrate`, `ion delete`,
  `ion doctor`, and `ion apply` never touch the network.
* **Fast resumable downloads**: package archives are fetched in process with
  `ureq`, keep alive connection pooling, and native TLS instead of spawning
  `curl` per package. Up to 4 packages download in parallel
  (`ION_DOWNLOAD_JOBS`, maximum 16), progress shows live transfer speed, and
  interrupted downloads stay as `*.part` files in `$ION_CACHE` and resume with
  HTTP Range requests. SHA 256 is verified before extraction.
* **AUR**: `ion search` also queries the AUR RPC v5 endpoint, and `ion install`
  falls back to the AUR when a name is not in the pacman sync databases. AUR
  packages are downloaded as snapshots, built with `makepkg --nodeps --nocheck`
  as the current user, and their archives are extracted into the same store and
  audited like repository packages. Runtime dependencies resolve to repository
  packages or recursively built AUR packages. Build dependencies already owned
  by pacman are used from the host; missing ones are resolved from repositories
  or the AUR, staged in the ion store, and exposed to makepkg through `PATH`,
  `LD_LIBRARY_PATH`, `CPATH`, `LIBRARY_PATH`, `PKG_CONFIG_PATH`, and related
  variables, then removed from the store once the install completes. AUR
  package checks are skipped by default and zstd package archives are forced.
  makepkg output is hidden behind a compact `build` line. On a terminal the
  current makepkg phase and elapsed time update in place while it runs, and the
  final duration is printed when it finishes. `--verbose` streams the full output
  live, and a failed build always prints the captured output and keeps logs
  under `$ION_CACHE/aur/logs`. Requirement: `makepkg`, normally from the pacman package, with `base-devel`
  and any host build tools installed. PKGBUILDs run as your user; review what
  you install. `ion update` compares AUR apps against the AUR RPC and rebuilds
  newer versions, `ion install aur/<pkg>` forces the AUR path when a repository
  has the same name, and built snapshots, sources, and logs stay under
  `$ION_CACHE/aur` until `ion cache prune`. AUR builds and lookups need network
  access; repository metadata refresh and AUR lookups are independent.
* **Updates**: after a metadata refresh, `ion update <app>` compares each ion
  managed app's version against the sync databases, or against the AUR for apps
  whose source is `aur`, and reinstalls only those with a newer version.
  `ion update all` updates every installed app. The updated root package is
  fetched or rebuilt at the exact new version while dependencies reuse stored
  copies. `ion i --reinstall <app>` forces a reinstall, and plain `ion i` keeps
  the reuse behavior.
* **glibc safe**: host glibc and a small base, GPU, and display whitelist stay
  owned by pacman. Before activating an install or copy, ion walks the ELFs
  reachable from the app's entry points, which are wrapped binaries, desktop
  targets, and the shared libraries they link. It checks the maximum `GLIBC_x.y`
  symbol version and that every `DT_NEEDED` soname exists in the closure or on
  the host. Optional plugins, helper binaries, and language bindings that are
  not linked from an entry point are skipped, so optional dependencies do not
  block a copy. If a required ELF needs a newer glibc than the host or has an
  unresolved soname, that package's install or copy is rolled back and
  `ion apply` continues with the remaining packages, reporting failures at the
  end.
* **Deduplicated store**: regular files are stored by content hash in
  `~/.local/share/ion/objects/<sha256>` and hardlinked into package roots under
  `~/.local/share/ion/store/<name>-<version>`. Migration from installed pacman
  packages hashes `/usr` files in place, reuses existing objects, and otherwise
  clones them with a copy on write reflink, falling back to a same device
  hardlink when permissions allow, then a plain copy. `ion d` removes package
  roots not used by any remaining app and garbage collects unreferenced objects.
* **One writer at a time**: commands that modify state, store, or cache,
  including `install`, `update`, `delete`, `migrate`, `apply`, `repair`, and
  `cache`, take an exclusive `flock` on `~/.local/share/ion/.lock` and fail
  fast with the holder's pid if another ion process is active.
* **Wrappers**: binaries from `usr/bin`, `opt/*/bin`, and desktop `Exec` targets
  are wrapped into `~/.local/bin` with `LD_LIBRARY_PATH`, `PATH`, and
  `XDG_DATA_DIRS` pointing at the closure. `.desktop` files are rewritten with
  absolute wrapper and icon paths and installed into
  `~/.local/share/applications`. Wrappers and desktop files created by ion
  carry an `ion-managed` marker and never overwrite user files.
* **Toolchain layouts**: JDK closures under `usr/lib/jvm/<name>` get `JAVA_HOME`
  exported in every wrapper, `$JAVA_HOME/bin` on `PATH`, and wrappers for all
  JVM tools. TeX Live closures get a hardlinked merged tree under
  `$ION_HOME/merged/<app>-texmf` that combines `texmf-dist`, `etc/texmf`, and
  `var/lib/texmf` plus generated formats and maps from the migration source,
  with `TEXMFCNF`, `TEXMFDIST`, `TEXMFSYSCONFIG`, and `TEXMFSYSVAR` exported and
  the TeX binaries wrapped. `.NET` closures get a merged `DOTNET_ROOT`. Closures
  with user systemd units or D Bus services get rewritten copies under the user
  config and data directories.
* **Check**: `ion check` matches pacman packages that overlap each ion app's
  closure, reports explicit packages as removal candidates, and computes
  reverse dependency blockers so it does not suggest a `sudo pacman -Rns`
  command that pacman will refuse. Blockers must be migrated or removed first.
* **Dashboard**: `ion list` prints cards for app count, unique package count,
  deduplicated store usage, cache size, and free disk space, followed by the per
  app table.

## Paths and environment

All paths can be overridden for testing.

* `ION_HOME`: default `~/.local/share/ion` for store, objects, and `state.json`
* `ION_CACHE`: default `~/.cache/ion`
* `ION_BIN`: default `~/.local/bin`
* `ION_APPS`: default `~/.local/share/applications`
* `ION_SYNC_TTL`: automatic sync metadata TTL in seconds, default `21600`; `0`
  checks every run; `ion sync` ignores the TTL
* `ION_SYNC_RETRY`: retry backoff after a failed refresh in seconds, default
  `300`
* `ION_DOWNLOAD_JOBS`: parallel package download workers, default `4`, maximum
  `16`
* `ION_PACMAN_LOCAL`: default `/var/lib/pacman/local`
* `ION_PACMAN_SYNC`: default `/var/lib/pacman/sync`
* `ION_PACMAN_CACHE`: default `/var/cache/pacman/pkg`
* `ION_PACMAN_CONF`: default `/etc/pacman.conf`
* `ION_ROOT`: default `/`, the filesystem root used when reading installed
  package files
* `ION_AUR_RPC`: default `https://aur.archlinux.org/rpc/v5`, the AUR RPC v5 base
* `ION_AUR_SNAPSHOT`: default
  `https://aur.archlinux.org/cgit/aur.git/snapshot/{base}.tar.gz`, the AUR
  snapshot URL template
* `ION_MAKEPKG`: default `makepkg`, the build command used for AUR packages

## Development

```sh
cargo test
cargo clippy --all-targets -- -D warnings
```

Integration tests live in `tests/` and use `tests/common/mod.rs` to create a
hermetic environment with a temporary `ION_HOME`, `ION_CACHE`, and `ION_BIN`,
fake pacman local and sync databases, and a fake `ION_ROOT`. No host state or
network is touched. CI runs the same checks on pushes and pull requests.

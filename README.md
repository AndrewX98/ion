# ion

A small user-space app/library manager for Arch/CachyOS.

`pacman` owns the host base (kernel, drivers/Mesa, glibc, desktop/system
services). `ion` owns everything else: it extracts packages from the pacman
sync databases into a content-addressed, hardlink-deduplicated store, resolves
each app's dependency closure, audits ELF glibc symbol versions and missing
sonames against the host before installing, and writes wrappers/desktop entries
for the app.

## Commands

Every command has a full name and a single-character alias.

```sh
ion search <query>     # (s) search pacman repositories + ion store
ion sync               # (y) refresh repository metadata now (conditional; 304 = no download)
ion install <pkg>...   # (i) install package + closure into ~/.local/share/ion/store
ion update <pkg>...    # (u) update ion-managed app(s) to the newest repo version
ion update all         # (u all) update every app installed in the ion store
ion delete <pkg>...    # (d) delete ion app and unreferenced store packages
ion list               # (l) dashboard + apps installed in the ion store (footprint, cache, disk)
ion check              # (c) check for pacman packages overlapping ion apps,
                       # including reverse-dependency blockers
ion repair             # (r) clean temp/orphan store entries, relink loose files,
                       # garbage-collect objects, re-wire wrappers/desktops/units
ion cache prune        # (k) delete downloaded archives and partial downloads
ion migrate <pkg>...   # (m) copy an installed pacman package + closure into the
                       # ion store, wire it up, then `sudo pacman -Rns` it
ion migrate --no-remove ...  # copy only, leave the pacman package installed
ion migrate --into <app> <pkg>...  # add packages/plugins to an existing app's closure
ion doctor [pkg...]    # (h) audit installed packages: safe-to-try / caution /
                       # toolchain / library / keep-pacman
ion doctor pacman      # health check for the host pacman install (lock, sync
                       # databases, mirrors, keyring, deps, cache, .pacnew)
ion doctor ion         # health check for ion itself (state, store, wrappers,
                       # desktop entries, orphans, dangling links, disk)
ion apply safe         # (a) migrate every installed package doctor rates safe-to-try
ion apply caution      # or caution / toolchain / library / keep / all
ion apply safe --no-remove  # copy without running pacman -Rns
```

Alias map: `search`/`s`, `sync`/`y`, `install`/`i`, `update`/`u`,
`delete`/`d`, `list`/`l`, `check`/`c`, `repair`/`r`, `cache`/`k`,
`migrate`/`m`, `doctor`/`h`, `apply`/`a`.

`ion doctor pacman` and `ion doctor ion` are read-only health checks for the
two halves of the system; `ion doctor` with no arguments (or with package
names) remains the migration audit. Both health checks print `ok`, `warn` and
`fail` lines with the command to run next to anything that needs attention.

Before migrating, run `ion doctor`. `ion migrate`/`ion m` runs the same preflight and refuses
packages that are base/system-owned, have system integration (systemd system
units, udev, D-Bus system services, polkit, kernel modules), or are required by
a base/non-explicit package unless `--force` is given. For anything marked
`SAFE-TO-TRY`, the safe migration order is:

```sh
ion migrate --no-remove <pkg>   # copy and wire, pacman package still present
<run the wrapper / desktop app and verify it works>
sudo pacman -Rns <pkg>    # remove the pacman package once verified
```

Static checks cannot see every hard-coded `/usr/...` data path, so the verify
step matters. Prefer official upstream binaries/AppImages for fast-moving apps
(browsers, editors, `opencode`) where available.

## How it behaves

- **No re-downloading**: `ion i` reuses a package already in the ion store (from
  a previous `ion migrate` or install), local archives in `~/.cache/ion`, and
  `/var/cache/pacman/pkg` before going to a mirror.
- **Low-bandwidth metadata refresh**: `ion s`/`ion i` auto-refresh pacman
  sync databases into `$ION_CACHE/sync` at most once per `ION_SYNC_TTL` seconds
  (default 6h). A newer `/var/lib/pacman/sync/*.db` already downloaded by
  pacman is adopted locally instead of fetched; mirror requests are conditional
  (`ETag`/`Last-Modified`), so unchanged repos transfer only headers and only
  changed `.db` files are downloaded (no `.files` databases, no signatures, no
  package archives). Failures keep the cached DBs and back off for
  `ION_SYNC_RETRY` seconds (default 300). `ion migrate`, `ion delete`, `ion doctor`, and
  `ion apply` never touch the network. Force a check with
  `ION_SYNC_TTL=0 ion s ...`.
- **Fast resumable downloads**: package archives are fetched in-process with
  `ureq` (keep-alive connection pooling, system TLS via native-tls) instead of
  spawning `curl` per package. Up to 4 packages download in parallel
  (`ION_DOWNLOAD_JOBS`, max 16), progress shows live transfer speed, and
  interrupted downloads stay as `*.part` files in `$ION_CACHE` and resume with
  HTTP Range requests on the next attempt/run. SHA-256 is always verified
  before extraction.
- **Updates**: after a metadata refresh, `ion update <app>` (or `ion u`) compares
  each ion-managed app's version against the sync databases and reinstalls only
  those with a newer repo version; `ion update all` / `ion u all` updates every
  installed app. The updated root package is fetched at the exact repo version
  while dependencies still reuse stored copies. `ion i --reinstall <app>`
  remains the forced-reinstall path, and plain `ion i` keeps the no-re-download
  reuse behavior.
- **glibc safe**: host glibc (and a small base/GPU/display whitelist) stays
  owned by pacman. Before activating an install/copy, ion walks the ELFs
  reachable from the app's entry points (wrapped binaries/desktop targets plus
  the shared libraries they link) and checks their maximum `GLIBC_x.y` symbol
  version and that every `DT_NEEDED` soname exists in the closure or on the
  host. Optional plugins, helper binaries and language bindings that are not
  linked from an entry point are skipped, so optional deps don't block a copy.
  If a required ELF needs a newer glibc than the host or has an unresolved
  soname, that package's install/copy is rolled back and `ion apply` continues
  with the remaining packages, reporting failures at the end.
- **Deduplicated store**: regular files are content-addressed in
  `~/.local/share/ion/objects/<sha256>` and hardlinked into per-package roots
  under `~/.local/share/ion/store/<name>-<version>`. Migration from installed
  pacman packages hashes `/usr` files in place, reuses existing objects, and
  otherwise clones them with a copy-on-write reflink (falling back to a
  same-device hardlink when permissions allow, then a plain copy), so it does
  not duplicate the package's bytes on disk. `ion d` removes package roots not
  used by any remaining app and garbage-collects unreferenced objects.
- **One writer at a time**: commands that modify state/store/cache (`install`,
  `update`, `delete`, `migrate`, `apply`, `repair`, `cache`) take an exclusive
  `flock` on `~/.local/share/ion/.lock` and fail fast with the holder's pid if
  another ion process is active.
- **Wrappers**: binaries from `usr/bin`, `opt/*/bin` (and desktop `Exec`
  targets) are wrapped into `~/.local/bin` with `LD_LIBRARY_PATH`, `PATH` and
  `XDG_DATA_DIRS` pointing at the closure. `.desktop` files are rewritten with
  absolute wrapper/icon paths and installed into
  `~/.local/share/applications`. Wrappers/desktop files created by ion carry an
  `ion-managed` marker and never overwrite user files.
- **Toolchain layouts**: JDK closures (`usr/lib/jvm/<name>`) get `JAVA_HOME`
  exported in every wrapper, `$JAVA_HOME/bin` on `PATH`, and wrappers for all
  JVM tools. TeX Live closures get a hardlinked merged tree under
  `$ION_HOME/merged/<app>-texmf` combining `texmf-dist`, `etc/texmf` and
  `var/lib/texmf` (plus generated formats/maps from the migration source),
  with `TEXMFCNF`, `TEXMFDIST`, `TEXMFSYSCONFIG` and `TEXMFSYSVAR` exported and
  the TeX binaries wrapped. `.NET` closures likewise get a merged
  `DOTNET_ROOT`; closures with user systemd units/D-Bus services get rewritten
  copies under the user config/data dirs.
- **Check**: `ion check` matches pacman packages overlapping each ion app's
  closure, reports explicit packages as removal candidates, and computes
  reverse-dependency blockers so it does not suggest a `sudo pacman -Rns`
  command that pacman will refuse; blockers must be migrated or removed first.

## Paths (overridable for testing)

- `ION_HOME` — default `~/.local/share/ion` (store, objects, `state.json`)
- `ION_CACHE` — default `~/.cache/ion`
- `ION_BIN` — default `~/.local/bin`
- `ION_APPS` — default `~/.local/share/applications`
- `ION_SYNC_TTL` — automatic sync metadata TTL in seconds (default `21600`, 6h; `0` = every run; `ion sync` ignores the TTL and checks immediately)
- `ION_SYNC_RETRY` — retry backoff after a failed refresh in seconds (default `300`)
- `ION_DOWNLOAD_JOBS` — parallel package download workers (default `4`, max `16`)
- `ION_PACMAN_LOCAL` — default `/var/lib/pacman/local` (local package DB)
- `ION_PACMAN_SYNC` — default `/var/lib/pacman/sync` (sync DB directory)
- `ION_PACMAN_CACHE` — default `/var/cache/pacman/pkg` (package archive cache)
- `ION_PACMAN_CONF` — default `/etc/pacman.conf` (repository config)
- `ION_ROOT` — default `/` (filesystem root used when reading installed package files)

## Development

```sh
cargo test          # unit tests + integration tests with a temp ION_HOME and fake pacman DBs
cargo clippy --all-targets -- -D warnings
```

Integration tests live in `tests/` and use `tests/common/mod.rs` to create a
hermetic environment (temp `ION_HOME`/`ION_CACHE`/`ION_BIN`, fake pacman
local/sync databases and a fake `ION_ROOT`) so no host state or network is
touched. CI runs the same checks on pushes and pull requests.

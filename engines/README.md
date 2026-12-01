# engines/ — GEN exact-egress trace engines

Two linux/amd64 binaries built from upstream source plus a small, reviewable
patch, so the router can say **which egress a connection actually used**
instead of inferring it.

- `gencore` = sing-box **v1.11.6** (`a530e424`) + `gen-trace` patch
- `glider-trace` = glider **v0.16.4** (`0d75bbda`) + `gen-trace` patch

Both are **GPL-3.0**; upstream licence texts ship in `licenses/`.

Nothing here changes your routing. The patch only adds an opaque per-connection
token and a local, bounded, sanitised provider label. Group selection, health
checking, round-robin, DNS and PPPoE behaviour are untouched.

---

## What is in this directory

| Path | Purpose |
|---|---|
| `bin/gencore-trace-linux-amd64.gz` | deterministic gzip of the patched sing-box (24.3 MB) |
| `bin/glider-trace-linux-amd64.gz` | deterministic gzip of the patched glider (6.7 MB) |
| `patches/sing-box-v1.11.6-gen-trace.patch` | 19 added lines over 4 files |
| `patches/glider-v0.16.4-gen-trace.patch` | 40 added lines over 3 files (one new file) |
| `licenses/` | upstream GPL texts, unmodified |
| `MANIFEST.json` | machine-readable versions, revisions, digests, build flags |
| `install.sh` | the **only** thing meant to run on a router |
| `build.sh` | developer rebuild from upstream + patches |
| `gen_trace.py` | startup compatibility gate used by `app.py` |
| `selftest.py` | offline test for `gen_trace.py` (31 assertions) |
| `SHA256SUMS` | digests of every committed artifact |
| `tests/run.sh` | full acceptance suite (integrity, module, installer, patches) |

Both bundles are well under GitHub's 100 MB per-file limit, so they can live
in the repo and arrive with the normal updater download. No LFS, no release
assets, no extra hosting.

---

## Install (on the router)

```sh
sh /opt/proxy-manager-v1/engines/install.sh            # install or confirm
sh /opt/proxy-manager-v1/engines/install.sh --check    # verify only
sh /opt/proxy-manager-v1/engines/install.sh --rollback # restore stock gencore
```

`--check` exits 3 when nothing is installed, 0 when both engines verify.
`install` exits 0 on success **and on a no-op**, non-zero otherwise.

### What it does, in order

1. Refuses to run on anything but `x86_64`; refuses if a required BusyBox
   applet is missing.
2. Verifies **both** bundle digests, then gunzips into a staging dir and
   verifies the **decompressed binary** digests and sizes. A corrupted
   download or a substituted payload dies here, before anything is written.
3. Backs up the live `/usr/bin/gencore` to
   `/opt/proxy-manager-v1/gen_backup/engines/<UTC-ts>/` as `gencore.orig.gz`
   plus a `.sha256`. Keeps the newest 3. **If the backup cannot be written, the
   install aborts** — it will not replace a binary it could not preserve.
4. Installs `engines/glider-trace` first, then `/usr/bin/gencore`.
   Each goes to a temp file in the *same* directory, is `chmod 0755`'d,
   `sync`ed, re-verified, and `rename(2)`d into place. A running gencore keeps
   its old inode; there is never a half-written binary on disk.
5. Writes `engines/state/installed.env` with the installed digests.

### What it deliberately does **not** do

**It never restarts anything.** No gencore restart, no glider restart, no
`/etc/init.d/*`, no `procd`. Replacing `/usr/bin/gencore` does not affect the
already-running process — it keeps executing the old inode until someone
restarts it. That decision belongs to the caller, so this script only reports:

```
[ENGINE] RESULT installed trace_ok=1 restart_required=1
```

Machine-readable states: `installed`, `up_to_date`, `rolled_back`,
`not_installed_or_outdated`.

### Paths

| Engine | Installed to | Effect |
|---|---|---|
| gencore | `/usr/bin/gencore` (replaces stock) | genrunner and `app.py` both hardcode this path, so both pick it up |
| glider-trace | `engines/glider-trace` | dedicated; **stock `/usr/bin/glider` is never touched** |

The stock glider stays exactly where it is because
`/etc/genrouter/core/run_glider.sh` (the per-PPPoE-session wrapper) calls
`glider` by name. Only the split-pool listener is switched to the trace build.
This keeps the blast radius to the pool.

### Two things `install.sh` intentionally does not know

- **Restarting.** The caller decides.
- **The 25 MB gencore download.** It does not fetch; the bundles arrive with
  the repo update.

---

## Startup integration for `app.py` (parent owns this)

`gen_trace.py` is import-safe and does no work until called. Wire it in
**once**, at startup, before the split pool starts and before any `gen_split`
outbound is created.

`gencore` resolves through `GEN_GENCORE_TRACE_PATH` if set, otherwise the fixed
production path `/usr/bin/gencore`. `install.sh` never sets that variable, so a
normal deployment always uses the real path; it exists for the test suite and
for staging a rollout.

```python
# near the other engine constants
from engines.gen_trace import (
    trace_status, trace_enabled, glider_bin, gencore_bin,
    trace_env, read_trace_records, install_hint,
)

TRACE = trace_status()          # one stat+sha256 pass; cached 60s afterwards
if not TRACE['enabled']:
    _wd_log('TRACE off: %s' % TRACE['reason'])
```

Then at the three call sites:

```python
# 1. gencore launch (~line 9161, gencore_start_detached)
cmd = _gencore_ulimit_prefix() + (
    '( %s run -c /etc/genrouter/gencore.json >>/tmp/gencore_run.log 2>&1 </dev/null & )'
    % gencore_bin())

# 2. split pool launch (~line 3248, pool_apply)
subprocess.Popen([glider_bin(), '-config', path],
                 env={**os.environ, **trace_env()},
                 stdout=log, stderr=log)

# 3. only build a gen_split outbound with the trace username when verified
#    (build_split_outbound, ~line 3382)
_ob = {'tag': SPLIT_TAG, 'type': 'socks', 'server': '127.0.0.1',
       'server_port': int(_pr['port']), 'version': '5'}
if trace_enabled():
    _ob['username'] = 'gen-trace-v1'   # password is the per-conn token
return _ob
```

Why the username matters: the sing-box patch activates trace **only** when the
outbound tag is `gen_split`, the username is exactly `gen-trace-v1`, and the
server address is loopback. Without the username the patched binary behaves
exactly like stock.

Call `reset_cache()` after a successful `install.sh` run, otherwise the cached
`False` lasts up to 60 s.

### Reading the traces

```python
for rec in read_trace_records('/tmp/gen_pool/trace.jsonl'):
    rec['token']      # 32 hex chars, one per connection
    rec['provider']   # 'interface:tun3' or 'proxy:1.2.3.4:1080'
```

A token that is absent is **unknown**, never "direct". Glider rotates the file
at 2 MiB and keeps one previous generation; history loss is normal, and the
reader caps itself at 5000 records / 3 MiB.

---

## Testing

```sh
sh engines/tests/run.sh                      # 4 suites, ~1 min
sh engines/tests/run.sh                      # add real network: drops SKIP_PATCH
```

`tests/run.sh` proves four things without touching a production path:

1. every committed artifact matches `SHA256SUMS`
2. `gen_trace.py` returns the right verdict in all 31 cases, including the
   positive one (`verified pair -> enabled`) and every rejection reason
3. a full installer cycle in a temp tree: install, idempotent re-install,
   `--check`, `--rollback`, rollback-without-backup, and a tampered bundle
   being refused with the target left byte-identical
4. both patches apply to a **pristine** `git clone` at the named revision

Sandbox "stock gencore" is a throwaway text file, so nothing real is
replaced. The exec-bit assertions self-skip on filesystems without a POSIX
permission model (Windows/NTFS); on the router they run and pass.

---

## Common failure modes

| Symptom | Cause | Fix |
|---|---|---|
| `RESULT not_installed_or_outdated` | engines never installed | run `install.sh` |
| `bundle integrity check failed` | truncated download / repo corruption | re-download the repo |
| `could not back up ... aborting` | `/opt` read-only or full | free space, retry |
| installed but `trace_ok=0` in the GUI | gencore not restarted yet | restart gencore (your call) |
| `size N != M` | different build shipped than the manifest claims | check `MANIFEST.json` vs `install.sh` |

---

## Why the rebuilt digest differs

`MANIFEST.json → reproducible_rebuild_reference` records what `build.sh`
produces: **6f16c99d…** for gencore, **6cd2f9dc…** for glider. The committed
bundles hash to **52c2e7ff…** and **6324a699…** instead.

Both are correct. The shipped binaries were compiled without `-trimpath` and
with VCS stamping, so the module path and `vcs.modified=true` are baked in.
`build.sh` builds with `-trimpath -buildvcs=false`, which strips that
provenance — the same source produces code-identical output with a different
digest. Rebuilding the shipped bytes exactly needs the original dirty-tree
layout, which is not worth reproducing.

What *is* verified: the rebuild is **byte-stable** across independent
`GOCACHE` directories (built twice, identical SHA-256), and the patch applies
cleanly to the pristine upstream tag with `git apply --check`.

**The shipped digests are the security anchor**, hardcoded in `install.sh`.
Build differences never silently authorise a different binary — they fail
verification. If you ship a rebuild, update `install.sh` **and**
`MANIFEST.json` together.

---

## Dependency on the existing updater

`app.py`'s GUI updater copies every file from the extracted package into
`/opt/proxy-manager-v1/`, which already carries `engines/` along with
`bin/*.gz`. **No updater change is required** — this was checked in
`update_repo_from_remote()`.

Consequence worth knowing: `engines/state/` and `engines/glider-trace` are
router-local runtime artifacts. They are in `engines/.gitignore`, but the
updater's copy is not git-aware — it replaces the directory wholesale. That is
harmless: it drops the binaries back to "not installed" until `install.sh` runs
again, and the startup gate then correctly reports trace off rather than
lying.

---

## Provenance at a glance

```
sing-box v1.11.6  a530e424e9efcf03cd29eca95b7a4d4acf258903  2025-03-18
  + patches/sing-box-v1.11.6-gen-trace.patch (19+ lines, 4 files)
  -> go1.24.2 linux/amd64, CGO off, tags: gvisor quic dhcp wireguard
     utls reality_server acme clash_api ech
  -> 49481061 bytes, sha256 52c2e7ff…

glider v0.16.4    0d75bbda7ec9a7480a5a92c85751b667fd7c6833  2024-08-14
  + patches/glider-v0.16.4-gen-trace.patch (40+ lines, 3 files)
  -> go1.24.2 linux/amd64, CGO off, no tags
  -> 13130454 bytes, sha256 6324a699…
```

Both patch files are plain `git diff` output and were verified to apply to a
**pristine** `git archive` of the named revision, not just to the tree they
came from.

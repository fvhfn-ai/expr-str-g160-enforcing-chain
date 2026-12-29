# expr_str heap-overflow chain — HONOR Magic7 Pro / 6.6.139-g160 (SELinux Enforcing throughout)

[中文](README.zh-CN.md)

Built on the research in [AOKAOKA/expr_str-hist-overflow](https://github.com/AOKAOKA/expr_str-hist-overflow)
(MIT), this is a complete port and extension for HONOR Magic7 Pro on
`6.6.139-g160`: starting from the shell domain (`uid 2000`, `u:r:shell:s0`,
Shizuku `rish`), with **SELinux `Enforcing=1` the whole time** (neither
`selinux_state` nor `/sys/fs/selinux/enforce` is ever written), it loads a
patched KernelSU (Nova 35207) late-load module from memory and brings up the
manager Nova with its `[ksu_driver]` fd 5.

- **Device**: HONOR Magic7 Pro (PTP-AN10), Android 17 (SDK 37), arm64, 4K pages, GKI
- **Kernel**: `6.6.139-android15-8-g160d27909d27-abogki586174352-4k`
- **Bug**: tracefs histogram `expr_str()` / `expr_field_str()` unbounded string overflow
  (no CVE; fixed by `935601a4276f`, released in **v6.6.163 / v7.3**; 6.6.139 is vulnerable)
- **Start**: clean boot, no root / no KSU / no `su`, Shizuku shell domain (uid 2000)
- **Result**: `init_module(patched manager.ko) == 0` → `ctx=u:r:ksu:s0` →
  `setresuid(0)` + async staged/labeled `/data/adb/ksud` (0755, `u:object_r:ksu_file:s0`) →
  Nova launched with `[ksu_driver]` fd 5
- **Cold-boot timing (2026-12-29)**:
  - End-to-end to verified Nova fd5: **270 ms** (from script T0)
  - Engine internal **129.2 ms** / wall **160 ms**
  - `module_loaded` (trace quiesce + `init_module`) **88.6 ms**
  - C launcher `f=10 s=1 p=57 ms` (Nova not running at start); engine breakdown:
    stage0 2.9 + perf_open 1.1 + r1_groom 6.3 + r1_six 3.3 + kopatch 10.3 +
    r1_cred_write 1.2 + r2_groom 8.9 + r2_six 3.9 + enf_avc 1.4 + module_loaded 88.6 ms

## Layout

| Path | Contents |
|---|---|
| `src/expr_opt.c` | Optimized exploit engine (single C file, no external deps) |
| `src/kfd_inject.c` | Fallback helper: inject/check `[ksu_driver]` fd in a running process (ptrace + SCM_RIGHTS) |
| `scripts/run_enf_cold.sh` | Cold-boot runner (shell domain; timing, launcher wait, verification, post-setup) |
| `scripts/patch_manager_fast.py` | Three binary patches for manager.ko (with byte assertions) |
| `scripts/sude` | `ksud debug su` wrapper for root checks (dmesg / kfd verification) |
| `logs/cold_run.log` | Successful cold-boot script log |
| `logs/cold_engine.log` | Engine log from the same run (phase marks, AVC flips, cleanup) |
| `logs/cold_20261230_engine.log` | Engine log of the 2026-12-30 AVC-threshold race-fix verification |
| `LICENSE` | MIT |

## Chain summary

1. **stage0/1**: open tracefs files; soft-enable `kmem:kmalloc` /
   `kmem:kmem_cache_alloc` through an `rss_stat/trigger` enable_event trigger;
   `prctl(PR_CAP_AMBIENT, CLEAR_ALL)` triggers `prepare_creds/commit_creds` and
   leaks the current `cred`, `tsec` (real shell SID) and KASLR slide from the
   kmalloc trace call-site.
2. **Round 1**: T1 registers a 278-byte histogram variable, T2 references it
   through `expr_str()`, overflowing into an adjacent `perf_buffer`
   (`nr_pages` 1→51) and borrowing the next kmalloc-256 object as
   `data_pages[2]`. A 136B `PERF_SAMPLE_REGS_USER` sample rewrites `cred`:
   `uid=2 / euid=2 / fsuid=0 / full caps`, with `security` still pointing at the
   real `tsec` (SELinux context remains shell).
3. **Preload**: read `manager.ko` into memory while the real shell SID can open
   files; run `kopatch` in parallel (rewrites symtab / NOENFORCE for this
   boot's slide).
4. **Round 2**: second T1/T2 pair + 24B writer; retarget via `synth_events` +
   `setxattr` (`vmemdup_user(200)` lands in kmalloc-256).
5. **Enforcing SELinux bypass**:
   - A tiny `init_module(64B)` returns `-EPERM`: the `(shell,shell,CAPABILITY)`
     node is missing and `avc_alloc_node` is leaked from the
     `kmem_cache_alloc(72)` trace (`CS_AVC_NEW=0xb6c90`, low 21 bits of the
     call-site). A 24B sample writes `node+12`, setting
     `flags=AVD_FLAGS_PERMISSIVE(1)`; the retry now fails with `-EACCES`
     (`SYSTEM:module_load` missing, leaked and flipped the same way); the third
     probe returns `-ENOEXEC` — both checks pass.
   - Nodes are always fresh: commoncap's `cap_vm_enough_memory` runs before
     SELinux and short-circuits when `cap_effective=0`, so the CAPABILITY node is
     not preheated; after Round 1's full caps, the first `capable()` is the tiny
     probe.
   - `enf_avc_ensure()` retries by errno state machine in case the AVC cache
     reclaims a flipped node.
6. **Module load**: `init_module(patched manager.ko, "allow_shell=1")` →
   KernelSU late-load `kernelsu_init`: policy applied, `escape_to_root_for_init`
   switches the task to the ksu domain/cred; returns `r=0`.
7. **Takeover**: `setresuid(0,0,0)`; a C launcher child (affinity widened)
   force-stops a stale Nova, starts the manager activity, verifies
   `[ksu_driver]` in `/proc/<pid>/fd` and writes `.launched`; a stager child
   asynchronously copies the 7 MB `ksud` to `/data/adb/ksud` and labels it
   `ksu_file`; a cleaner child removes T1/T2 triggers and validates cleanup.

## Optimizations over the upstream 6.6.118 PoC

| Change | Detail | Measured effect |
|---|---|---|
| Port to 6.6.139-g160 | New call-site constants, in-memory module image, KernelSU late-load + manager takeover | Core chain ~40 ms; ~130 ms incl. KSU load |
| manager_fast patches | Skip backup sepolicy dup in `apply_kernelsu_rules`; NOP `track_throne` call (and its `.rela.init.text` relocation → `R_AARCH64_NONE`); preset `ksu_manager_appid` to Nova uid (10248) | Saves backup dup + `track_throne` (~18 ms); removes per-byte `packages.list` scan |
| `trace_quiesce` | Before `init_module`, soft-disable kmalloc/kcache tracepoints via `rss_stat` `disable_event` triggers and set `tracing_on=0`; leave T1/T2 for the cleaner | `module_loaded` 210 → 89 ms (no tracing of tens of thousands of `policydb_read` allocations into the 1.4 MB trace ring) |
| C launcher fd verification | Pure C `/proc` scan, fork/exec `/system/bin/cmd`, C `readlink` for `[ksu_driver]`; script uses builtin `read` and skips sude `kfd_inject` | Removes shell/pidof/readlink forks and ~42–80 ms sude call; falls back to sude |
| Widen child CPU affinity | Engine pins itself to `g_cpu` for per-CPU perf trace; launcher / 7 MB ksud stager / cleaner inherited the single-core mask and serialized | End-to-end 350 → 270 ms (~70–80 ms saved) |
| Async ksud stager / cleaner | Engine exit path does not wait for the 7 MB copy; cleanup runs in the shell-cred child | ~13.6 ms off the critical path |
| Script/cleanup details | No `resolve-activity` (fixed alias), single `pidof`, native `cmd activity force-stop`, 5 ms polling; T2 removed with a short twin expression to avoid re-triggering the overflow; cleaner skips the already-done disable sequence | Stable and clean teardown |

## Build

```sh
# Engine (aarch64 Android; clang 21 tested, zero warnings)
clang -O2 -Wall -Wextra -o expr_opt src/expr_opt.c

# Optional fallback kfd helper
clang -O2 -o kfd_inject src/kfd_inject.c

# Patch manager.ko (input must be the 587968-byte KLDA/Nova 35207 build for 6.6.139-g160)
python3 scripts/patch_manager_fast.py manager.ko.orig manager.ko 10248
```

## Requirements and bundle

This repository does **not** redistribute third-party binaries (KernelSU
`manager.ko`, `ksud`, `kopatch`, `ksu-ko-patch`, `syms.txt`, `meta`). Supply
the matching build for your kernel. The run directory (default
`/data/local/tmp/exprmgr`, override with `EXPRMGR_TMP`) needs:

```
expr_opt                    # built from src/expr_opt.c
sude, kfd_inject            # scripts/sude and src/kfd_inject.c
bundle/manager.ko           # patched by patch_manager_fast.py (copied to ko.patched.ko by kopatch)
bundle/syms.txt             # filtered kernel symbols (261 entries)
bundle/kopatch              # runtime slide-aware symtab/NOENFORCE patcher (calls ksu-ko-patch)
bundle/ksu-ko-patch         # patcher binary
bundle/meta                 # RELEASE=6.6.139-android15-8-g160d27909d27-abogki586174352-4k
                            # FLAVOR=ksu / ID=ksu-g160
bundle/ksud                 # KernelSU ksud (7,319,008 bytes)
```

Edit `S` (asset source dir, default `/storage/emulated/0/cccodroid/exprmgr`,
override `EXPRMGR_DIR`) and `D` at the top of `scripts/run_enf_cold.sh`;
`PKG` / `FALLBACK_COMP` default to `com.sukisu.nova` and its launcher alias.
If Nova's uid is not 10248, rerun `patch_manager_fast.py` with the right uid.

Additional requirements:

- shell domain (uid 2000, `u:r:shell:s0`) able to write `rss_stat/trigger`
  (0666), read/write tracefs under `/sys/kernel/tracing`, and call
  `perf_event_open` (`perf_event_paranoid <= 1`);
- clean boot (no kernelsu module loaded yet);
- engine constants target `6.6.139-android15-8-g160d27909d27`; re-derive them
  for other kernels;
- `patch_manager_fast.py` asserts every expected byte and refuses mismatched
  `manager.ko` files (only the 587968-byte build is supported).

## Run

```sh
# Run from the shell domain (Shizuku rish example; no su wrapper)
RISH_APPLICATION_ID=cc.ccc.app ./rish -c 'sh /data/local/tmp/exprmgr/run_enf_cold.sh'
```

The script restores the bundle, times the engine, waits for `.launched` (the C
launcher already verified Nova's pid and `[ksu_driver]` fd), logs
`fd.out/fd.rc` (falling back to `sude kfd_inject` on failure), then runs
`ksud install` and feature settings in the background. Logs are written to
`$OUT/run.log` and `$OUT/engine.log`.

## Verified cold-boot result (2026-12-29)

- `enf flip #1 round=0 probe_errno=1` → `#2 round=1 probe_errno=13` →
  `probe PASS round=2 errno=8`
- `init_module r=0 errno=0 len=588449`, `post-load: ctx=u:r:ksu:s0 loaded=1`
- `kfd-verify (launcher) rc=0 : already has ksu fd 5 pid=28261`
- `takeover pid_up_wall=270ms kfd_verified_wall=270ms`
- `enforce=1` throughout, `/data/adb/ksud` 0755 `u:object_r:ksu_file:s0`
- Cleanup: `trigger=109B hist_left=0`, kmalloc/kcache/rss enable all 0,
  `tracing_on=0`, `kprobe_events` empty; dmesg has no `BUG:`/`WARNING:`/`Oops`/`avc: denied`

Note: with `track_throne` skipped, KernelSU no longer logs `Crowning manager`;
takeover is confirmed by Nova's `[ksu_driver]` fd 5. The original
`manager.ko.orig` can be restored at any time.

## 2026-12-30 update: AVC cache reclaim race fix & adaptive manager support

- **Race fix (cold-boot reliability)**: on a fresh boot SELinux's AVC cache sits
  near its 512-entry threshold. The flipped `(shell,shell,system:module_load)`
  node could be reclaimed by `avc_reclaim_node()` during the ~12 ms
  `trace_quiesce` window; the real `init_module` then allocated and cached a
  fresh denied node while kmem tracing was off, so the retry loop could not
  leak/flip it (errno=13 for 400 rounds). The engine now flips the selinuxfs
  permission node and raises `/sys/fs/selinux/avc/cache_threshold` to 4096
  before flipping the module-load nodes, then restores 512 after the load
  (engine + root post-step). Verified on a clean boot 2026-12-30 01:09 with
  manager launch disabled: engine **153.6 ms / wall 200 ms**, flips=2,
  `avcthresh 512 -> 4096` / `restore 512`, `init_module r=0`, `ctx=u:r:ksu:s0`,
  `cleanup hist_left=0`, `enforce=On` — see
  `logs/cold_20261230_engine.log`.
- **Adaptive KSU manager (optional flags)**: `--mgr-pkg`, `--mgr-comp`,
  `--mgr-uid`, `--no-launch`. The engine applies the three fast patches itself
  when the KO is the exact Nova 35207 587968-byte build (with the selected
  manager's uid); any other manager KO runs stock through kopatch +
  `track_throne`. `syms.txt` is a compact union table; if `syms.full.txt`
  exists and kopatch reports missing symbols the engine retries with the full
  table. The legacy `scripts/run_enf_cold.sh` remains compatible (defaults are
  the original Nova package/component and its pre-patched KO).
- `trace_quiesce` sub-step timings are logged (`rm_enable 3.8 ms`,
  `finish 6.3 ms`).

## Disclaimer & credits

- Based on the vulnerability disclosure and PoC at
  [AOKAOKA/expr_str-hist-overflow](https://github.com/AOKAOKA/expr_str-hist-overflow)
  (MIT); credit for the upstream fix belongs to Pengpeng Hou, Steven Rostedt
  and co-authors.
- For security research, education, and testing on devices you own or are
  authorized to test only. The bug is fixed in 6.6.163 / v7.3; do not use
  against systems you do not own.
- Unrelated to CVE-2026-97935; this chain never writes the enforcing state.

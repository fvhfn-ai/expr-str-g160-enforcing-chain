# Technical notes — expr_str chain on 6.6.139-g160 under SELinux Enforcing

This document complements the upstream writeup (`AOKAOKA/expr_str-hist-overflow`)
and focuses on the 6.6.139-g160 port, the enforcing-only SELinux path, the
KernelSU late-load integration, and the latency work.

## 1. Target and constants

- Device: HONOR Magic7 Pro (PTP-AN10), Android 17 (SDK 37), arm64, 4K pages.
- Kernel: `6.6.139-android15-8-g160d27909d27-abogki586174352-4k`
  (still vulnerable; upstream fix `935601a4276f` landed in v6.6.163 / v7.3).
- The engine uses only low 21-bit call-site constants from the kernel image
  (kmalloc/kmem_cache_alloc sites, `prepare_creds`, `avc_alloc_node`), so no
  `/proc/kallsyms` read is required. KASLR slide is recovered in stage1 from
  the `prepare_creds` kmalloc record (`CS_CRED` call-site low bits).
- Struct offsets used: `cred` (uid@8, euid@24, fsuid@32, caps@56..72,
  security@0x80), `avc_node` (72 B, `avd.flags` at +28; the 24B sample writes
  at node+12).

## 2. Primitives

### 2.1 Cred rewrite (Round 1)

- T1 registers a 278-byte histogram variable, T2 builds `3+$<NAME>` and
  overflows the kmalloc-256 `expr_str` buffer into an adjacent `perf_buffer`
  (`nr_pages` 1→51, `data_pages[2]` borrowed from the next kmalloc-256 object).
- A 136B `PERF_SAMPLE_REGS_USER` sample (`mask=0x7fff`) lands at
  `data_pages[2] + (off & 0xfff)`, i.e. `V + 0x68` with `V = cred - 0x68`;
  sample header + X regs overwrite `cred`:
  `uid=2, gid=0, euid=2, egid=0, fsuid=0, fsgid=0`, full caps
  (`0x1FFFFFFFFFF`), `security = tsec` (unchanged real shell SID).
- Why this shape: euid=2 uses an empty inotify ucount bucket; full caps pass
  commoncap; fsuid=0 can open root-owned tracefs/selinuxfs files; keeping the
  real shell `tsec` keeps the task in `u:r:shell:s0`, so SELinux checks are
  against the shell domain and we never need a fake SID. (A fake kernel SID was
  tried and rejected: `kernel_t` lacks `CAP_SYS_MODULE`, cannot open perf or
  read trace_pipe_raw, and a denied `PERF_EVENT_IOC_DISABLE` leaves an enabled
  perf event whose VMA pins it — subsequent page faults append samples into
  `cred+0x88` and crash `in_group_p`. The engine closes and unmaps the perf fd
  whenever DISABLE fails.)

### 2.2 AVC node flips (Round 2)

- A second T1/T2 pair provides a 24B writer. The target address is installed
  via `synth_events` free (`last_cmd` kmalloc-256 slot) followed by
  `setxattr()` `vmemdup_user(200)` copying an arbitrary 8-byte V into the same
  slot (no newline/NUL restrictions); kmalloc trace confirms the slot.
- With enforcing=1, `init_module(tiny 64B)` first fails `-EPERM`
  (`(shell,shell,CAPABILITY=5)` denied). The miss path calls
  `avc_alloc_node`, visible as a 72-byte `kmem_cache_alloc` whose call-site
  low bits equal `CS_AVC_NEW=0xb6c90`. Writing `node+12` with the 24B sample
  sets `allowed=9, auditallow=0x00180002, auditdeny=2, seqno=0,
  flags=AVD_FLAGS_PERMISSIVE(1), xp_node=0`; the next probe fails `-EACCES`
  (`(shell,shell,SYSTEM=4):module_load`), whose fresh node is flipped the same
  way; the third probe returns `-ENOEXEC` (both checks pass).
- Freshness argument: commoncap's `cap_vm_enough_memory` is `LSM_ORDER_FIRST`
  and `security_vm_enough_memory_mm` stops at the first hook returning <= 0, so
  with `cap_effective=0` SELinux's `selinux_vm_enough_memory` never runs and
  process startup / mmap does not preheat the CAPABILITY node. After Round 1
  grants full caps, the first `capable()` call is the tiny probe itself.
- `enf_avc_ensure()` loops by errno: on EPERM/EACCES it drains the kcache
  trace, flips any new `CS_AVC_NEW` node, and retries; if the cache reclaimed a
  node, a new one is allocated and flipped. Both flips succeed in round 0 and
  round 1 in practice (`waits=0`).

## 3. KernelSU late-load and takeover

- The module image (patched `manager.ko`, 587968 B → kopatched 588449 B) is
  preloaded into memory while the real shell SID can open it; `kopatch` runs
  in a child on another CPU to rewrite the symtab/NOENFORCE for this boot's
  KASLR slide (output is slide-dependent, so it cannot be done offline).
- `init_module(image, len, "allow_shell=1")` succeeds on the first attempt.
  KernelSU's `kernelsu_init` runs in late-load mode (`current->pid != 1`):
  - `apply_kernelsu_rules()` clones the ~3 MB SELinux policy, adds the `ksu`
    domain/file types and rules, swaps the policy pointer, and frees the old
    copy. The clone was the largest init cost.
  - `escape_to_root_for_init()` switches the current task to the ksu domain.
- `manager_fast.ko` patches (see `scripts/patch_manager_fast.py`):
  1. Skip the `backup_sepolicy` clone in `apply_kernelsu_rules` (selinux_hide
     feature is disabled, so the backup is never needed).
  2. NOP the `track_throne(false)` call in `kernelsu_init` and clear its
     `R_AARCH64_CALL26` relocation (`R_AARCH64_NONE`). `track_throne` reads
     `/data/system/packages.list` byte-by-byte and scans `/data/app`; instead
     `ksu_manager_appid` is preset to Nova's uid (10248), so the zygote setuid
     hook (`is_uid_manager`) still installs the ksu fd for Nova on launch.
  3. Preset `ksu_manager_appid` in `.data` to 10248.
  Because `track_throne` no longer runs, the kernel no longer logs
  `Crowning manager`; verification uses Nova's `[ksu_driver]` fd instead.
  If Nova's uid changes, rerun the patch script with the new uid; keep
  `manager.ko.orig` for rollback.
- Before `init_module`, `trace_quiesce()` disables the kmalloc/kcache
  tracepoints (soft mode via `rss_stat` `disable_event` triggers) and sets
  `tracing_on=0`. Without this, every allocation during `policydb_read` is
  formatted into the 1410 KB trace ring, adding 60–130 ms. T1/T2 histogram
  triggers are left for the cleaner so trigger removal is off the critical
  path; if `init_module` needs a retry (EPERM/EACCES) `trace_reenable()`
  restores the events first.
- After a successful load: `setresuid(0,0,0)`; a C launcher child (unpinned
  from the engine's single-core affinity) scans `/proc`, force-stops a stale
  Nova, starts `com.sukisu.nova/.ui.mskzfsgecnvActivityAliasDefault`, waits for
  the new pid, verifies `[ksu_driver]` in `/proc/<pid>/fd`, and writes
  `fd.out`, `fd.rc`, `.launched`, `.launch_comp`. A stager child copies the
  7 MB `ksud` to `/data/adb/ksud`, chmods 0755 and sets
  `security.selinux=u:object_r:ksu_file:s0`. A cleaner child (real shell cred)
  removes the T1/T2 triggers with a short twin expression (the real T2 string
  would re-parse the 278-byte name and overflow again), checks enable/tracing
  state, and restores `tracing_on`.

## 4. Cold-boot latency

Final cold boot on 2026-12-29 (clean boot, Shizuku shell, Enforcing=1), script
T0 to verified Nova fd5: **270 ms**.

| Phase | Time | Notes |
|---|---:|---|
| Script pre-engine | 40 ms | asset copy excluded; one `pidof`, no resolve-activity |
| Engine startup + stage0/1 | ~3 ms | tracefs fds, cred/tsec leak, slide |
| perf_open + Round 1 | ~10 ms | r1_groom 6.3 + r1_six 3.3 |
| kopatch wait | ~10 ms | runs in a child on another CPU; wait for finish |
| r1_cred_write | 1.2 ms | 136B sample at cred |
| Round 2 | 12.8 ms | r2_groom 8.9 + r2_six 3.9 |
| AVC flips | 1.4 ms | 2 flips + probe PASS |
| trace_quiesce + init_module | 88.6 ms | quiesce ~8 ms; init ~80 ms (loader ~5, policy dup/rules/destroy ~50–58, rest ~13) |
| Engine internal / wall | 129.2 / 160 ms | wall includes cleaner wait after marks |
| C launcher | 68 ms | f=10 (scan/force-stop) s=1 (start fork) p=57 (pid+fd) |
| End-to-end | **270 ms** | `.launched` + fd verified by launcher |

Attempts to shrink `init_module` further (skipping `allow ksu * * *`,
`tracing_on=0` without disabling events) were measured and rejected: the
allow-all expansion is cheap due to attribute-key coalescing, and leaving the
events enabled still adds ~17 ms even with tracing off, more than the ~8–15 ms
quiesce costs.

## 5. Pitfalls fixed during development

- Removing a failed `init_module` descriptor: if `PERF_EVENT_IOC_DISABLE` is
  denied, close+munmap both the fd and the ring VMA, otherwise the next user
  page fault appends a sample into `cred+0x88` and corrupts
  `cred->group_info` (crash in `in_group_p`).
- `trace_quiesce` must remove `enable_event` triggers before firing the
  `disable_event` trigger (trigger list runs newest-first); T1/T2 removal can
  wait for the cleaner because it does not affect the disable bit.
- Child processes inherit the engine's single-core affinity; leaving launcher,
  ksud stager (7 MB copy) and cleaner pinned to the same core serialized ~70 ms
  of takeover latency. `widen_affinity()` is called in all three children.
- The C launcher filename marker/size and script parsing: shell command strings
  can be truncated by fixed-size buffers; use a C launcher and builtin `read`
  in the script.
- Cleanup must delete T2 with the short twin expression
  `!hist:keys=common_pid:<var>=1+size`; rewriting the real T2 expression
  re-triggers the heap overflow in an uncontrolled neighbour (delayed panic).
- After cleanup, verify: `rss_stat/trigger` is 109 B with `hist_left=0`,
  kmalloc/kcache/rss enable are 0, `tracing_on=0`, `kprobe_events` empty.


## 2026-12-30 update: AVC cache reclaim race and adaptive manager support

On a fresh boot the SELinux AVC cache is nearly full (about 505/512 entries
at boot). `avc_alloc_node()` calls `avc_reclaim_node()` once
`active_nodes > cache_threshold`, which can evict the freshly flipped
`(shell, shell, system:module_load)` node during the ~12 ms `trace_quiesce`
window before the real `init_module`. The real call then misses the cache,
allocates and caches a new denied node while kmem tracepoints are disabled,
so the errno-state-machine retry cannot leak and flip it: the run fails with
`EACCES` (engine rc=64) after 400 wait rounds.

Fix: before flipping the module-load nodes, use the same 24-byte writer to
flip the `(shell, selinuxfs, file:write)` and `(shell, security,
SECURITY:setsecparam)` nodes, open `/sys/fs/selinux/avc/cache_threshold` and
write `4096` (best effort; about 1 ms). After `init_module` succeeds the
engine restores `512` (and the root post-step restores it again as a
fallback). Verified clean-boot run 2026-12-30 01:09: engine internal
153.6 ms, wall 200 ms, flips=2, `init_module r=0`, cleanup `hist_left=0`,
`enforce=1` throughout (`logs/cold_20261230_engine.log`).

The engine also accepts `--mgr-pkg`, `--mgr-comp`, `--mgr-uid` and
`--no-launch`: the Nova 35207 fast patch is applied in-engine only when the
587968-byte KO matches its byte assertions, other manager KOs load stock via
`track_throne`, a compact union `syms.txt` falls back to `syms.full.txt`
when symbols are missing, and the C launcher targets the requested
manager package/component. Defaults preserve `scripts/run_enf_cold.sh`.

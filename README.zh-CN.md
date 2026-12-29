# expr_str 堆溢出链 — HONOR Magic7 Pro / 6.6.139-g160（全程 SELinux Enforcing）

[English](README.md)

在 `AOKAOKA/expr_str-hist-overflow`（MIT）研究基础上，完成的 HONOR Magic7 Pro
`6.6.139-g160` 全链实现：从 shell 域（uid 2000，`u:r:shell:s0`，Shizuku 的 rish）起步，
**全程 `Enforcing=1`**（不写 `selinux_state`，不写 `/sys/fs/selinux/enforce`），
通过内存 `init_module` 加载修补后的 KernelSU（Nova 35207）late-load 模块，
最终让管理器 Nova 自动拿到 `[ksu_driver]` fd 5。

- **设备**：HONOR Magic7 Pro（PTP-AN10），Android 17（SDK 37），arm64，4K 页，GKI
- **内核**：`6.6.139-android15-8-g160d27909d27-abogki586174352-4k`
- **漏洞**：tracefs histogram `expr_str()` / `expr_field_str()` 无界字符串溢出
  （无 CVE；上游修复 `935601a4276f`，随 **v6.6.163 / v7.3** 发布；6.6.139 仍受影响）
- **起点**：干净启动、无 root / 无 KSU / 无 su，Shizuku shell 域（uid 2000）
- **SELinux**：全程 `Enforcing=1`
- **结果**：`init_module(patched manager.ko) == 0` → `ctx=u:r:ksu:s0` →
  `setresuid(0)` + 异步暂存/打标 `/data/adb/ksud`（0755，`u:object_r:ksu_file:s0`）→
  Nova 被拉起并自带 `[ksu_driver]` fd 5
- **冷启动耗时（2026-12-29 实测）**：
  - 端到端到 Nova fd5 验证：**270 ms**（脚本 T0 起算）
  - 引擎内部 **129.2 ms** / 墙钟 **160 ms**
  - `module_loaded`（quiesce + `init_module`）**88.6 ms**
  - C launcher：`f=10 s=1 p=57 ms`（Nova 原先未运行）；引擎自身耗时分解：
    stage0 2.9 + perf_open 1.1 + r1_groom 6.3 + r1_six 3.3 + kopatch 10.3 +
    r1_cred_write 1.2 + r2_groom 8.9 + r2_six 3.9 + enf_avc 1.4 + module_loaded 88.6 ms

## 目录

| 路径 | 内容 |
|---|---|
| `src/expr_opt.c` | 优化版利用引擎（单文件 C，无外部库） |
| `src/kfd_inject.c` | 兜底工具：给已有进程注入/检查 `[ksu_driver]` fd（ptrace + SCM_RIGHTS） |
| `scripts/run_enf_cold.sh` | 冷启动运行器（shell 域；计时、launcher 等待、验证、post-setup） |
| `scripts/patch_manager_fast.py` | 对 manager.ko 的 3 处二进制补丁（偏移断言） |
| `scripts/sude` | `ksud debug su` 包装器（root shell，供 dmesg/kfd 验证用） |
| `logs/cold_run.log` | 真冷启动成功运行日志（脚本侧） |
| `logs/cold_engine.log` | 同次运行的引擎完整日志（阶段计时、AVC 翻转、清理） |
| `logs/cold_20261230_engine.log` | 2026-12-30 AVC 阈值竞态修复验证的引擎完整日志 |
| `LICENSE` | MIT |

## 利用链概览

1. **stage0/1**：打开 tracefs 文件；经 `rss_stat/trigger` 软启用
   `kmem:kmalloc` / `kmem:kmem_cache_alloc`；`prctl(PR_CAP_AMBIENT, CLEAR_ALL)`
   触发 `prepare_creds/commit_creds`，从 trace 记录泄漏当前 `cred`、`tsec`（真实
   shell SID）与 KASLR slide（`prepare_creds` call-site 低 21 位常量）。
2. **Round 1**：T1 注册 278 字节长名直方图变量，T2 表达式引用它，`expr_str()`
   溢出相邻 `perf_buffer` 的 `nr_pages`（1→51）并借下一个 kmalloc-256 对象作
   `data_pages[2]`。136B `PERF_SAMPLE_REGS_USER` 样本写当前 `cred`：
   `uid=2 / euid=2 / fsuid=0 / 满 caps`，`security` 仍指向真实 `tsec`
   （SELinux 上下文保持 shell）。
3. **模块预加载**：在真实 shell SID 下预读 `manager.ko` 到内存；并行运行
   `kopatch`（按 slide 重写 symtab / NOENFORCE）。
4. **Round 2**：第二组 T1/T2 溢出 + 24B writer；通过 `synth_events` +
   `setxattr`（`vmemdup_user(200)` 占 kmalloc-256）重定位写入目标地址。
5. **全程 enforcing 的 SELinux 过关**：
   - tiny `init_module(64B)` 返回 `-EPERM`：`(shell,shell,CAPABILITY)` 节点缺失，
     `avc_alloc_node` 从 `kmem_cache_alloc(72)` 记录（call-site 低 21 位
     `CS_AVC_NEW=0xb6c90`）泄漏地址；24B 样本写 `node+12` 使
     `flags=AVD_FLAGS_PERMISSIVE(1)`；重试变成 `-EACCES`（`SYSTEM:module_load`
     缺失，再泄漏/翻转）；第三次 `-ENOEXEC` 两权限均过。
   - 节点总是新鲜的：commoncap 的 `cap_vm_enough_memory` 排在 SELinux 之前，
     `cap_effective=0` 时短路，不预热 CAPABILITY 节点；Round1 满 caps 后第一次
     `capable()` 就是 tiny 探测。
   - AVC 缓存可能回收被翻节点，`enf_avc_ensure()` 按 errno 状态机重试。
6. **内核加载**：`init_module(patched manager.ko, "allow_shell=1")` →
   KernelSU late-load `kernelsu_init`：应用 SELinux 规则、`escape_to_root_for_init`
   把当前任务切到 ksu 域/凭证；返回 `r=0`。
7. **接管**：`setresuid(0,0,0)`；C launcher 子进程（解除单核亲和）force-stop 旧 Nova、
   `cmd activity start-activity` 拉起、扫描 `/proc/<pid>/fd` 确认 `[ksu_driver]`
   并写 `fd.out/fd.rc/.launched`；ksud stager 子进程异步把 7 MB `ksud` 拷到
   `/data/adb/ksud` 并打 `ksu_file` 标签；cleaner 子进程删除 T1/T2 触发器并检查清理。

## 相比上游 6.6.118 PoC 的关键改动与优化

| 优化 | 说明 | 效果（实测） |
|---|---|---|
| 移植到 6.6.139-g160 | 引擎常量/调用点、内存模块镜像加载、KernelSU late-load + 管理器接管 | 引擎主路径 ~40 ms，含 KSU 加载 ~130 ms |
| manager_fast 补丁 | `apply_kernelsu_rules` 跳过 backup sepolicy dup；跳过 `track_throne` 调用（连 `.rela.init.text` 重定位置 NONE）；`ksu_manager_appid` 预置为 Nova uid（10248） | 省 backup dup + track_throne ~18 ms；不再需要 `packages.list` 逐字节扫 |
| `trace_quiesce` | `init_module` 前用 `rss_stat` 的 `disable_event` 触发器软关闭 kmalloc/kcache tracepoint 并 `tracing_on=0`；T1/T2 留给结尾 cleaner 删 | `module_loaded` 210 → 89 ms（`policydb_read` 大量分配不再逐条写 1.4 MB trace ring） |
| C launcher 自验 fd | 纯 C 扫 `/proc`、fork/exec `/system/bin/cmd`、C `readlink` 查 `[ksu_driver]`；脚本内建 `read` 判定后跳过 sude `kfd_inject` | 免 shell/pidof/readlink 多次 fork 与 ~42–80 ms sude 调用；失败回退 sude |
| 子进程解除单核亲和 | 引擎为 perf per-CPU trace 绑定单核 `g_cpu`；launcher / 7 MB ksud stager / cleaner 继承该亲和会串行 | 端到端 350 → 270 ms（省 ~70–80 ms） |
| 异步 ksud stager / cleaner | 引擎退出关键路径不等 7 MB 拷贝；清理在 shell 凭据子进程完成 | 引擎关键路径省 ~13.6 ms |
| 脚本/清理细节 | 免 `resolve-activity`、单次 `pidof`、native `cmd activity force-stop`、5 ms 轮询；T2 用短替身表达式删除避免二次溢出；cleaner 跳过已由 quiesce 完成的 disable 序列 | 稳定，清理后无残留 |

## 构建

```sh
# 引擎（aarch64 Android；clang 21 实测，零警告）
clang -O2 -Wall -Wextra -o expr_opt src/expr_opt.c

# 兜底 kfd 工具（可选；脚本可在 launcher 验证失败时回退使用）
clang -O2 -o kfd_inject src/kfd_inject.c

# 修补 manager.ko（输入必须是 587968 字节、匹配 6.6.139-g160 的 KLDA/Nova 35207 构建）
python3 scripts/patch_manager_fast.py manager.ko.orig manager.ko 10248
```

## 运行前提与资产

本仓库**不包含**第三方二进制（KernelSU `manager.ko`、`ksud`、`kopatch`、
`ksu-ko-patch`、`syms.txt`、`meta`），需自备匹配本机内核的构建。运行目录（默认
`/data/local/tmp/exprmgr`，可用 `EXPRMGR_TMP` 覆盖）需有：

```
expr_opt                    # 本仓库构建
sude, kfd_inject            # 见 scripts/ 与 src/
bundle/manager.ko           # patch_manager_fast.py 修补后的 manager.ko（kopatch 输入）
bundle/syms.txt             # 过滤后的内核符号表（261 条）
bundle/kopatch              # 运行时按 slide 重写 symtab/NOENFORCE 的脚本（调用 ksu-ko-patch）
bundle/ksu-ko-patch         # 补丁器
bundle/meta                 # RELEASE=6.6.139-android15-8-g160d27909d27-abogki586174352-4k
                            # FLAVOR=ksu / ID=ksu-g160
bundle/ksud                 # KernelSU ksud（7,319,008 字节）
```

`scripts/run_enf_cold.sh` 顶部 `S`（资产源目录，默认
`/storage/emulated/0/cccodroid/exprmgr`，可用 `EXPRMGR_DIR` 覆盖）与 `D` 需按设备修改；
`PKG` / `FALLBACK_COMP` 默认 `com.sukisu.nova` 与其 launcher alias；若 Nova 的 uid 不是
10248，请用正确 uid 重跑 `patch_manager_fast.py`。

要求：

- shell 域（uid 2000，`u:r:shell:s0`）可写 `rss_stat/trigger`（0666），可在
  `/sys/kernel/tracing` 读写 tracefs 文件，`perf_event_open` 允许
  （`perf_event_paranoid <= 1`），且能读 `/proc/self/attr/current`；
- 干净启动（尚未加载 kernelsu 模块）；
- 引擎常量针对 `6.6.139-android15-8-g160d27909d27`；其他内核需重新取常量/偏移；
- `patch_manager_fast.py` 只匹配 587968 字节的 manager.ko，任一断言失败即拒绝修改。

## 运行

```sh
# 以 shell 域运行（Shizuku rish 示例；不套 su）
RISH_APPLICATION_ID=cc.ccc.app ./rish -c 'sh /data/local/tmp/exprmgr/run_enf_cold.sh'
```

脚本会：加载并计时引擎 → 等 `.launched`（C launcher 已确认 Nova pid 带
`[ksu_driver]` fd）→ 读 `fd.out/fd.rc` 验证（失败回退 `sude kfd_inject`）→
后台做 `ksud install` 与 feature 设置。日志在 `$OUT/run.log`、`$OUT/engine.log`。

## 验证结果（2026-12-29 冷启动）

- `enf flip #1 round=0 probe_errno=1` → `#2 round=1 probe_errno=13` →
  `probe PASS round=2 errno=8`
- `init_module r=0 errno=0 len=588449`、`post-load: ctx=u:r:ksu:s0 loaded=1`
- `kfd-verify (launcher) rc=0 : already has ksu fd 5 pid=28261`
- `takeover pid_up_wall=270ms kfd_verified_wall=270ms`
- `enforce=1`（全程 Enforcing），`/data/adb/ksud` 0755 `u:object_r:ksu_file:s0`
- 清理：`trigger=109B hist_left=0`、kmalloc/kcache/rss enable 全 0、
  `tracing_on=0`、`kprobe_events` 空；dmesg 无 `BUG:`/`WARNING:`/`Oops`/`avc: denied`

说明：跳过 `track_throne` 后内核 KSU 不再打印 `Crowning manager`，管理器接管以
Nova 进程自带 `[ksu_driver]` fd 5 为准。原始备份 `manager.ko.orig` 可随时回退。

## 2026-12-30 更新：AVC 缓存回收竞态修复与自适应管理器

- **竞态修复（冷启动可靠性）**：新启动后 SELinux AVC 缓存接近 512 条阈值，翻转的
  `(shell,shell,system:module_load)` 节点可能在 ~12 ms 的 `trace_quiesce` 窗口内被
  `avc_reclaim_node()` 回收；随后真实 `init_module` 在 kmem trace 关闭时重新分配并缓存
  denied 节点，重试循环拿不到新节点地址（400 轮 errno=13）。引擎现在先翻转 selinuxfs
  权限节点，把 `/sys/fs/selinux/avc/cache_threshold` 临时抬到 4096 再翻转模块加载节点，
  加载完成后恢复 512（引擎 + root 后处理各一次）。2026-12-30 01:09 干净冷启动（关闭
  跳转管理器）验证：引擎 **153.6 ms / 墙钟 200 ms**、flips=2、`avcthresh 512 -> 4096`
  与 `restore 512`、`init_module r=0`、`ctx=u:r:ksu:s0`、`cleanup hist_left=0`、
  `enforce=On`，日志见 `logs/cold_20261230_engine.log`。
- **自适应 KSU 管理器（可选参数）**：`--mgr-pkg`、`--mgr-comp`、`--mgr-uid`、
  `--no-launch`。当 KO 精确匹配 Nova 35207 的 587968 字节构建时引擎内联三处 fast
  patch（uid 取所选管理器）；其他管理器 KO 走 stock + kopatch + `track_throne`。
  `syms.txt` 为精简并集表，若存在 `syms.full.txt` 且 kopatch 报缺失符号则自动用全量表
  重试。旧版 `scripts/run_enf_cold.sh` 保持兼容（默认仍是 Nova 包名/组件与预补丁 KO）。
- `trace_quiesce` 增加分段计时日志（`rm_enable 3.8 ms`、`finish 6.3 ms`）。

## 声明与致谢

- 本仓库研究基于 [AOKAOKA/expr_str-hist-overflow](https://github.com/AOKAOKA/expr_str-hist-overflow)
  （MIT）披露的漏洞与 PoC；上游修复功劳归原作者 Pengpeng Hou / Steven Rostedt 等。
- 仅供安全研究、教育与自有/获授权设备测试；漏洞已在 6.6.163 / v7.3 修复，请勿用于非自有系统。
- 与 CVE-2026-97935 等其它链无关；本链不需要写入 enforcing 状态。

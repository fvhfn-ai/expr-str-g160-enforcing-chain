#!/system/bin/sh
# expr_str hist 全链（全程 enforcing=1）冷启动运行器（极致优化版）。
# 以 shell 域（uid 2000）运行：
#   rish -c 'sh /storage/emulated/0/cccodroid/exprmgr/run_enf_cold.sh'
set -u
S=${EXPRMGR_DIR:-/storage/emulated/0/cccodroid/exprmgr}
D=${EXPRMGR_TMP:-/data/local/tmp/exprmgr}
mkdir -p "$D/bundle" "$D/out"
cp "$S/expr_opt" "$D/expr_opt" && chmod 755 "$D/expr_opt"
cp "$S/sude" "$D/sude" && chmod 755 "$D/sude"
cp "$S/kfd_inject" "$D/kfd_inject" && chmod 755 "$D/kfd_inject"
cp "$S/bundle/syms.txt" "$S/bundle/kopatch" "$S/bundle/ksu-ko-patch" "$S/bundle/meta" "$D/bundle/"
cp "$S/bundle/manager.ko" "$D/bundle/manager.ko"
if [ ! -f "$D/bundle/ksud" ]; then cp "$S/bundle/ksud" "$D/bundle/ksud"; fi
chmod 755 "$D/bundle/kopatch" "$D/bundle/ksu-ko-patch" "$D/bundle/ksud"
chmod 644 "$D/bundle/manager.ko" "$D/bundle/syms.txt" "$D/bundle/meta"

PKG=com.sukisu.nova
FALLBACK_COMP=com.sukisu.nova/.ui.mskzfsgecnvActivityAliasDefault
OUT=$D/out
LOG=$OUT/run.log
mkdir -p "$OUT"
: > "$LOG"
rm -f "$OUT/comp.txt" "$OUT/comp.tmp" "$OUT/.launched" "$OUT/.launch_comp" "$OUT/dmesg_ksu.log" "$OUT/fd.out" "$OUT/fd.rc"
log() { printf '[exprmgr] %s\n' "$*" >> "$LOG"; }
now_ms() { read _up _rest < /proc/uptime; _s=${_up%.*}; _c=${_up#*.}; _c=${_c#0}; [ -n "$_c" ] || _c=0; _NOW=$((_s * 1000 + _c * 10)); }

now_ms; _T0=$_NOW
log "T0_ms=$_T0"
# component is the known Nova alias; skip resolve-activity (saves forks/CPU)
_NPID=$(pidof "$PKG" 2>/dev/null)
# only if a stale Nova is already running (warm boot), stop it so the
# post-load launch spawns a fresh process that gets the ksu fd from zygote
if [ -n "$_NPID" ]; then
    log "nova running at start pid=$_NPID"
    ( now_ms; _f0=$_NOW; timeout 10 cmd activity force-stop "$PKG" >/dev/null 2>&1; now_ms; log "force-stop done in $((_NOW-_f0))ms at $((_NOW-_T0))ms" ) &
    _FSPID=$!
else
    _FSPID=""
    log "nova not running at script start"
fi

EXTRA=""; [ -n "${ENFTRACE:-}" ] && EXTRA="--inittrace"
now_ms; _PE=$_NOW
"$D/expr_opt" --enfroute $EXTRA --bundle "$D/bundle" --out "$OUT" --xko-params allow_shell=1 > "$OUT/engine.log" 2>&1
rc=$?
now_ms; t1=$_NOW
log "engine-timing pre=$((_PE-_T0))ms wall=$((t1-_PE))ms"
( timeout 8 "$D/sude" -c "dmesg | grep -E 'KernelSU|kernelsu|ksu|sepolicy|config: |hook_manager|avc_spoof|dispatcher|Crown|allowlist|feature:|extension:|manager' | tail -100" > "$OUT/dmesg_ksu.log" 2>&1 ) &
_DMPID=$!
log "engine rc=$rc wall=$((t1-_T0))ms internal=$(grep -oE 'total +[0-9.]+ ms' "$OUT/engine.log" | tail -1 | tr -s ' ') enforce=$(getenforce 2>/dev/null)"
if [ "$rc" -ne 0 ]; then
    tail -40 "$OUT/engine.log" >> "$LOG"
    cat "$LOG"
    exit "$rc"
fi
grep -E 'slide=|enf |init_module|post-load|launcher|stager|ksud|has_kernelsu|enforce=' "$OUT/engine.log" >> "$LOG"
COMP=$FALLBACK_COMP
log "comp=$COMP"

ENGINE_LAUNCH=0
if grep -q 'enf launcher pid=' "$OUT/engine.log" 2>/dev/null; then ENGINE_LAUNCH=1; fi

if [ "$ENGINE_LAUNCH" = "1" ]; then
    # engine already forked the launcher right after module load; wait for
    # the marker and the Nova pid (it waits for any force-stop itself)
    i=0
    while [ ! -f "$OUT/.launched" ] && [ $i -lt 200 ]; do sleep 0.005; i=$((i+1)); done
    now_ms; t_act=$_NOW
    FD_DONE=0
    _FDRC=""; read _FDRC < "$OUT/fd.rc" 2>/dev/null || _FDRC=""
    _FDLINE=""; read _FDLINE < "$OUT/fd.out" 2>/dev/null || _FDLINE=""
    _LJ=""; read _LJ < "$OUT/.launched" 2>/dev/null || _LJ=""
    if [ "$_FDRC" = "0" ] && [ -s "$OUT/fd.out" ]; then
        now_ms; t_pid=$_NOW; t2=$_NOW
        FD_DONE=1
        log "engine-launch: cmd_done_wall=$((t_act-_T0))ms pid_up_wall=$((t_pid-_T0))ms $_LJ"
        log "kfd-verify (launcher) wall=$((t2-_T0))ms rc=0 : $_FDLINE"
    else
        p=""
        i=0
        while [ -z "$p" ] && [ $i -lt 100 ]; do p=$(pidof "$PKG" 2>/dev/null); [ -n "$p" ] && break; sleep 0.005; i=$((i+1)); done
        now_ms; t_pid=$_NOW
        log "engine-launch: cmd_done_wall=$((t_act-_T0))ms pid=${p:-none} pid_up_wall=$((t_pid-_T0))ms $_LJ"
    fi
else
    if [ -n "$_FSPID" ]; then wait "$_FSPID" 2>/dev/null; fi
    now_ms; t_act0=$_NOW
    cmd activity start-activity -n "$COMP" >/dev/null 2>&1
    now_ms; t_act=$_NOW
    p=""
    i=0
    while [ -z "$p" ] && [ $i -lt 100 ]; do p=$(pidof "$PKG" 2>/dev/null); [ -n "$p" ] && break; sleep 0.005; i=$((i+1)); done
    now_ms; t_pid=$_NOW
    ACT_MS=$((t_act-$_T0))
    log "script-launch: cmd=$((t_act-t_act0))ms cmd_done_wall=$((t_act-_T0))ms pid=${p:-none} pid_up_wall=$((t_pid-_T0))ms"
fi

# verification of the kfd via root (background from the perspective of the
# timing above; this also injects the fd if zygote did not auto-add it)
if [ "${FD_DONE:-0}" != "1" ]; then
    ( timeout 14 "$D/sude" -c "$D/kfd_inject $PKG" > "$OUT/fd.out" 2>&1; echo $? > "$OUT/fd.rc" ) &
    _FPID=$!
    wait "$_FPID" 2>/dev/null
    now_ms; t2=$_NOW
    log "kfd-verify wall=$((t2-_T0))ms rc=$(cat "$OUT/fd.rc" 2>/dev/null) : $(tail -1 "$OUT/fd.out" 2>/dev/null)"
fi
log "takeover pid_up_wall=$((t_pid-_T0))ms kfd_verified_wall=$((t2-_T0))ms"

( timeout 15 "$D/sude" -c "/data/adb/ksud install >/dev/null 2>&1; for p in su_compat=1 kernel_umount=1 selinux_hide=0 adb_root=0; do /data/adb/ksud feature set \${p%%=*} \${p#*=} >/dev/null 2>&1; done" >/dev/null 2>&1 ) &
log "post-setup started bg pid=$!"
wait "$_DMPID" 2>/dev/null
cat "$LOG"

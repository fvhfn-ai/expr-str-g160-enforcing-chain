#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <ctype.h>
#include <dirent.h>
#include <signal.h>
#include <time.h>
#include <stddef.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/uio.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <elf.h>

#ifndef __NR_reboot
#define __NR_reboot 142
#endif
#ifndef __NR_close
#define __NR_close 57
#endif
#ifndef __NR_socket
#define __NR_socket 198
#endif
#ifndef __NR_connect
#define __NR_connect 203
#endif
#ifndef __NR_recvmsg
#define __NR_recvmsg 212
#endif
#ifndef __NR_munmap
#define __NR_munmap 215
#endif
#ifndef __NR_mmap
#define __NR_mmap 222
#endif

#define KSU_MAGIC1 0xdeadbeefUL
#define KSU_MAGIC2 0xcafebabeUL
#define KSU_FD_NAME "[ksu_driver]"

struct arm64_pt_regs {
    unsigned long regs[31];
    unsigned long sp;
    unsigned long pc;
    unsigned long pstate;
};

static int verbose = 0;
static int g_at_exit_stop = 0;

static int get_regs(pid_t pid, struct arm64_pt_regs *r) {
    struct iovec iov = { r, sizeof(*r) };
    return ptrace(PTRACE_GETREGSET, pid, (void *)NT_PRSTATUS, &iov);
}
static int set_regs(pid_t pid, struct arm64_pt_regs *r) {
    struct iovec iov = { r, sizeof(*r) };
    return ptrace(PTRACE_SETREGSET, pid, (void *)NT_PRSTATUS, &iov);
}

/* find the main pid of a package: cmdline == pkg (subprocesses are pkg:...) */
static pid_t find_pkg_pid(const char *pkg) {
    DIR *d = opendir("/proc");
    if (!d) return -1;
    struct dirent *de;
    pid_t exact = -1, sub = -1;
    size_t plen = strlen(pkg);
    while ((de = readdir(d))) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        pid_t pid = (pid_t)atoi(de->d_name);
        if (pid <= 1) continue;
        char p[64], buf[512];
        snprintf(p, sizeof(p), "/proc/%d/cmdline", pid);
        int fd = open(p, O_RDONLY);
        if (fd < 0) continue;
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = 0;
        size_t len = strlen(buf);
        if (len == plen && strcmp(buf, pkg) == 0) { exact = pid; break; }
        if (len > plen && strncmp(buf, pkg, plen) == 0 && buf[plen] == ':' && sub < 0) sub = pid;
    }
    closedir(d);
    return exact > 0 ? exact : sub;
}

/* find an executable mapping containing an svc #0 instruction */
static unsigned long find_svc(pid_t pid) {
    char path[64], line[512];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char mempath[64];
    snprintf(mempath, sizeof(mempath), "/proc/%d/mem", pid);
    int mfd = open(mempath, O_RDONLY);
    if (mfd < 0) { fclose(f); return 0; }
    unsigned long best = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long start, end;
        char perms[8];
        if (sscanf(line, "%lx-%lx %7s", &start, &end, perms) != 3) continue;
        if (perms[2] != 'x') continue;
        if (!strstr(line, "libc.so") && best) continue;
        size_t len = end - start;
        if (len > 8u*1024*1024) len = 8u*1024*1024;
        unsigned char *buf = malloc(len);
        if (!buf) continue;
        ssize_t n = pread(mfd, buf, len, (off_t)start);
        if (n > 4) {
            for (ssize_t i = 0; i + 4 <= n; i += 4) {
                if (buf[i] == 0x01 && buf[i+1] == 0x00 && buf[i+2] == 0x00 && buf[i+3] == 0xd4) {
                    unsigned long a = start + (unsigned long)i;
                    if (strstr(line, "libc.so")) { best = a; free(buf); goto done; }
                    if (!best) best = a;
                    break;
                }
            }
        }
        free(buf);
    }
done:
    close(mfd);
    fclose(f);
    return best;
}

/* scan /proc/<pid>/fd for anon_inode:[ksu_driver] (NOT [ksu_driver_su]) */
static int has_ksu_fd(pid_t pid, int *outfd) {
    char dir[64], p[300], target[256];
    snprintf(dir, sizeof(dir), "/proc/%d/fd", pid);
    DIR *d = opendir(dir);
    if (!d) return -1;
    struct dirent *de;
    int found = -1;
    while ((de = readdir(d))) {
        if (de->d_name[0] == '.') continue;
        snprintf(p, sizeof(p), "/proc/%d/fd/%s", pid, de->d_name);
        ssize_t n = readlink(p, target, sizeof(target)-1);
        if (n <= 0) continue;
        target[n] = 0;
        if (strstr(target, KSU_FD_NAME)) {
            found = atoi(de->d_name);
            if (outfd) *outfd = found;
            break;
        }
    }
    closedir(d);
    return found;
}

/* Obtain our own [ksu_driver] fd via the reboot supercall. Runs as root/ksu
 * (seccomp disabled), so the KSU reboot kprobe handles it and installs the
 * fd into this process on return to userspace. */
static int ensure_self_ksu_fd(void) {
    int fd = -1;
    if (has_ksu_fd(getpid(), &fd) >= 0)
        return fd;
    int out = -1;
    errno = 0;
    long rc = syscall(__NR_reboot, KSU_MAGIC1, KSU_MAGIC2, 0UL, &out);
    if (verbose)
        fprintf(stderr, "[self] reboot supercall rc=%ld errno=%d out=%d\n", rc, errno, out);
    for (int i = 0; i < 60; i++) {
        if (has_ksu_fd(getpid(), &fd) >= 0)
            return fd;
        usleep(10000);
    }
    return -1;
}

static int all_digits(const char *s) {
    if (!s || !*s) return 0;
    for (; *s; s++) if (!isdigit((unsigned char)*s)) return 0;
    return 1;
}

/* write bytes into tracee memory via PTRACE_POKEDATA (read-modify-write) */
static int poke_mem(pid_t pid, unsigned long addr, const void *buf, size_t len) {
    const unsigned char *src = buf;
    size_t off = 0;
    while (off < len) {
        unsigned long a = addr + off;
        unsigned long base = a & ~7UL;
        size_t boff = (size_t)(a - base);
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid, (void *)base, 0);
        if (word == -1 && errno) return -1;
        unsigned long uw = (unsigned long)word;
        unsigned char bytes[8];
        memcpy(bytes, &uw, 8);
        size_t n = 8 - boff;
        if (n > len - off) n = len - off;
        memcpy(bytes + boff, src + off, n);
        memcpy(&uw, bytes, 8);
        if (ptrace(PTRACE_POKEDATA, pid, (void *)base, (void *)uw) < 0) return -1;
        off += n;
    }
    return 0;
}

static int wait_stop(pid_t pid, int *sig) {
    int st = 0;
    pid_t w;
    do {
        w = waitpid(pid, &st, __WALL);
    } while (w < 0 && errno == EINTR);
    if (w != pid) return -1;
    if (!WIFSTOPPED(st)) { errno = ESRCH; return -2; }
    if (sig) *sig = WSTOPSIG(st);
    return 0;
}

/* Run one syscall inside the tracee at the svc instruction. Must be called
 * while the tracee is stopped (attach-stop or previous syscall-exit-stop).
 * On success leaves the tracee at syscall-exit-stop and returns x0. */
static long remote_syscall(pid_t pid, unsigned long svc,
                           const struct arm64_pt_regs *orig,
                           long nr, unsigned long a0, unsigned long a1,
                           unsigned long a2, unsigned long a3,
                           unsigned long a4, unsigned long a5,
                           int *out_sig) {
    g_at_exit_stop = 0;
    struct arm64_pt_regs r = *orig;
    r.regs[8] = (unsigned long)nr;
    r.regs[0] = a0; r.regs[1] = a1; r.regs[2] = a2;
    r.regs[3] = a3; r.regs[4] = a4; r.regs[5] = a5;
    r.pc = svc;
    if (set_regs(pid, &r) < 0) return -100000;
    if (ptrace(PTRACE_SYSCALL, pid, 0, 0) < 0) return -100001;
    int sig = 0;
    if (wait_stop(pid, &sig) < 0) return -100002;
    if (sig != SIGTRAP) {
        if (verbose) fprintf(stderr, "[inject] nr=%ld entry stop sig=%d\n", nr, sig);
        if (out_sig) *out_sig = sig;
        return -100003;
    }
    if (ptrace(PTRACE_SYSCALL, pid, 0, 0) < 0) return -100004;
    if (wait_stop(pid, &sig) < 0) return -100005;
    struct arm64_pt_regs after;
    if (get_regs(pid, &after) < 0) return -100006;
    if (out_sig) *out_sig = sig;
    if (sig != SIGTRAP) {
        /* seccomp TRAP (SIGSYS) or other signal-delivery-stop: syscall likely didn't run */
        if (verbose) fprintf(stderr, "[inject] nr=%ld exit stop sig=%d x0=%ld\n",
                             nr, sig, (long)after.regs[0]);
        return -100007;
    }
    g_at_exit_stop = 1;
    if (verbose) fprintf(stderr, "[inject] nr=%ld ret=%ld\n", nr, (long)after.regs[0]);
    return (long)after.regs[0];
}

static int make_listener(char *name, size_t namelen, struct sockaddr_un *addr, socklen_t *addrlen) {
    unsigned long rnd = (unsigned long)time(NULL) ^ ((unsigned long)getpid() << 16);
    snprintf(name, namelen, "ksufd.%d.%lx", (int)getpid(), rnd);
    memset(addr, 0, sizeof(*addr));
    addr->sun_family = AF_UNIX;
    memcpy(addr->sun_path + 1, name, strlen(name));
    *addrlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + strlen(name));
    int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;
    if (bind(s, (struct sockaddr *)addr, *addrlen) < 0 ||
        listen(s, 1) < 0) {
        close(s);
        return -1;
    }
    return s;
}

int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    setbuf(stderr, NULL);
    if (argc < 2) { fprintf(stderr, "usage: %s <pid|package>\n", argv[0]); return 2; }
    verbose = getenv("KFD_VERBOSE") != NULL;
    pid_t pid = -1;
    if (all_digits(argv[1])) {
        pid = (pid_t)atoi(argv[1]);
    } else {
        for (int i = 0; i < 1000 && pid <= 0; i++) {
            pid = find_pkg_pid(argv[1]);
            if (pid > 0) break;
            usleep(10000);
        }
        if (pid <= 0) {
            fprintf(stderr, "FAIL pid not found for %s\n", argv[1]);
            return 12;
        }
    }

    int fd = -1;
    if (has_ksu_fd(pid, &fd) >= 0) {
        printf("already has ksu fd %d pid=%d\n", fd, pid);
        return 0;
    }

    /* The manager is an untrusted app: Android seccomp traps the reboot
     * supercall (SIGSYS), so it can never reach the KSU kprobe. Create the
     * [ksu_driver] fd in this root process, then hand it over via SCM_RIGHTS
     * using allowed syscalls (socket/connect/recvmsg) injected with ptrace. */
    int self_fd = ensure_self_ksu_fd();
    if (self_fd < 0) {
        fprintf(stderr, "FAIL: cannot get own [ksu_driver] fd\n");
        return 13;
    }
    if (verbose) fprintf(stderr, "self ksu fd=%d\n", self_fd);

    char sockname[64];
    struct sockaddr_un addr;
    socklen_t addrlen = 0;
    int listener = make_listener(sockname, sizeof(sockname), &addr, &addrlen);
    if (listener < 0) {
        fprintf(stderr, "FAIL: helper socket failed: %s\n", strerror(errno));
        return 14;
    }

    if (ptrace(PTRACE_ATTACH, pid, 0, 0) < 0) {
        perror("PTRACE_ATTACH");
        return 3;
    }
    if (wait_stop(pid, NULL) < 0) { perror("waitpid"); return 3; }

    struct arm64_pt_regs orig;
    if (get_regs(pid, &orig) < 0) { perror("GETREGSET"); ptrace(PTRACE_DETACH, pid, 0, 0); return 4; }

    unsigned long svc = find_svc(pid);
    if (!svc) { fprintf(stderr, "svc #0 not found\n"); ptrace(PTRACE_DETACH, pid, 0, 0); return 5; }
    if (verbose) fprintf(stderr, "svc=%#lx sp=%#lx pc=%#lx\n", svc, orig.sp, orig.pc);

    char detail[160] = "no fd received";
    int injected_fd = -1;
    int server_fd = -1, client_fd = -1;
    unsigned long mem = 0;
    int attached = 1;
    int stop_sig = 0;

#define FAIL_STEP(msg, rc) do { \
        snprintf(detail, sizeof(detail), "%s rc=%ld", msg, (long)(rc)); \
        if (verbose) fprintf(stderr, "[inject] %s\n", detail); \
        goto cleanup; \
    } while (0)

    /* 1. mmap a scratch page in the manager process (allowed syscall). */
    long mret = remote_syscall(pid, svc, &orig, __NR_mmap,
                               0UL, 4096UL, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, (unsigned long)-1, 0UL, &stop_sig);
    if (stop_sig && stop_sig != SIGTRAP) FAIL_STEP("mmap blocked", stop_sig);
    if (mret <= 0 || mret > 0x7fffffffffL) FAIL_STEP("mmap failed", mret);
    mem = (unsigned long)mret;

    /* 2. Prepare sockaddr_un for abstract listener (offset 0). */
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path + 1, sockname, strlen(sockname));
    if (poke_mem(pid, mem, &addr, sizeof(addr)) < 0) FAIL_STEP("poke sockaddr", -1);

    /* 3. socket(AF_UNIX, SOCK_STREAM, 0) */
    long sret = remote_syscall(pid, svc, &orig, __NR_socket, AF_UNIX, SOCK_STREAM, 0UL, 0, 0, 0, &stop_sig);
    if (stop_sig && stop_sig != SIGTRAP) FAIL_STEP("socket blocked", stop_sig);
    if (sret < 0 || sret > 100000) FAIL_STEP("socket failed", sret);
    client_fd = (int)sret;

    /* 4. connect(client_fd, &addr, addrlen) */
    long cret = remote_syscall(pid, svc, &orig, __NR_connect,
                               (unsigned long)client_fd, mem, (unsigned long)addrlen, 0, 0, 0, &stop_sig);
    if (stop_sig && stop_sig != SIGTRAP) FAIL_STEP("connect blocked", stop_sig);
    if (cret != 0) FAIL_STEP("connect failed", cret);

    /* 5. Helper accepts and sends self_fd via SCM_RIGHTS. */
    server_fd = accept(listener, NULL, NULL);
    if (server_fd < 0) FAIL_STEP("accept failed", -errno);
    {
        char data = 'K';
        struct iovec iov = { .iov_base = &data, .iov_len = 1 };
        union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } ctrl;
        memset(&ctrl, 0, sizeof(ctrl));
        struct msghdr mh;
        memset(&mh, 0, sizeof(mh));
        mh.msg_iov = &iov;
        mh.msg_iovlen = 1;
        mh.msg_control = ctrl.buf;
        mh.msg_controllen = sizeof(ctrl.buf);
        struct cmsghdr *c = CMSG_FIRSTHDR(&mh);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(c), &self_fd, sizeof(int));
        ssize_t sn = sendmsg(server_fd, &mh, 0);
        if (sn != 1) FAIL_STEP("sendmsg failed", -errno);
    }

    /* 6. Prepare iovec + msghdr + control buffer in manager memory. */
    {
        unsigned long iov_addr = mem + 256;
        unsigned long mh_addr = mem + 320;
        unsigned long ctrl_addr = mem + 512;
        unsigned long data_addr = mem + 1024;
        unsigned char zeros[128];
        memset(zeros, 0, sizeof(zeros));
        if (poke_mem(pid, ctrl_addr, zeros, 64) < 0) FAIL_STEP("poke ctrl", -1);
        struct { unsigned long base; unsigned long len; } iov = { data_addr, 64 };
        if (poke_mem(pid, iov_addr, &iov, sizeof(iov)) < 0) FAIL_STEP("poke iov", -1);
        /* struct msghdr on 64-bit: name, namelen(4)+pad, iov, iovlen, control, controllen, flags(4)+pad */
        unsigned char mh[56];
        memset(mh, 0, sizeof(mh));
        unsigned long p;
        p = 0; memcpy(mh + 0, &p, 8);             /* msg_name */
        p = 0; memcpy(mh + 8, &p, 8);             /* msg_namelen + pad */
        p = iov_addr; memcpy(mh + 16, &p, 8);     /* msg_iov */
        p = 1; memcpy(mh + 24, &p, 8);            /* msg_iovlen */
        p = ctrl_addr; memcpy(mh + 32, &p, 8);    /* msg_control */
        p = 64; memcpy(mh + 40, &p, 8);           /* msg_controllen */
        p = 0; memcpy(mh + 48, &p, 8);            /* msg_flags + pad */
        if (poke_mem(pid, mh_addr, mh, sizeof(mh)) < 0) FAIL_STEP("poke msghdr", -1);

        /* 7. recvmsg(client_fd, &mh, 0) -> kernel installs [ksu_driver] fd */
        long rret = remote_syscall(pid, svc, &orig, __NR_recvmsg,
                                   (unsigned long)client_fd, mh_addr, 0UL, 0, 0, 0, &stop_sig);
        if (stop_sig && stop_sig != SIGTRAP) FAIL_STEP("recvmsg blocked", stop_sig);
        if (rret <= 0) FAIL_STEP("recvmsg failed", rret);
        injected_fd = 1;
    }

cleanup:
    if (attached) {
        /* best-effort close client fd and unmap scratch page */
        if (g_at_exit_stop && client_fd >= 0) {
            int ss = 0;
            remote_syscall(pid, svc, &orig, __NR_close, (unsigned long)client_fd, 0, 0, 0, 0, 0, &ss);
        }
        if (g_at_exit_stop && mem) {
            int ss = 0;
            remote_syscall(pid, svc, &orig, __NR_munmap, mem, 4096UL, 0, 0, 0, 0, &ss);
        }
        set_regs(pid, &orig);
        if (ptrace(PTRACE_DETACH, pid, 0, 0) < 0) perror("DETACH");
    }
    if (server_fd >= 0) close(server_fd);
    close(listener);

    if (injected_fd < 0) {
        fprintf(stderr, "FAIL: no [ksu_driver] fd in pid %d after injection (%s)\n", pid, detail);
        return 11;
    }

    for (int i = 0; i < 80; i++) {
        usleep(25000);
        int f2 = -1;
        if (has_ksu_fd(pid, &f2) >= 0) {
            printf("OK pid=%d ksu_fd=%d\n", pid, f2);
            return 0;
        }
    }
    fprintf(stderr, "FAIL: no [ksu_driver] fd in pid %d after injection (recvmsg ok but fd not found)\n", pid);
    return 11;
}

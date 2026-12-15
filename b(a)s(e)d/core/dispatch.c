#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <linux/seccomp.h>
#include <linux/filter.h>
#include <linux/audit.h>
#include "bsed.h"

/* ---- rawsys: the only code allowed to issue real syscalls once the filter is on.
 * Page-aligned and < 4096 bytes so the filter can allow it with one range check.
 * sigrestorer lives here too so rt_sigreturn is allowed. ---- */
__asm__(
    ".section .text.rawsys,\"ax\"\n"
    ".balign 4096\n"
    ".global rawsys_start\n"
    "rawsys_start:\n"
    ".global rawsys\n"
    "rawsys:\n"
    "  mov x8, x0\n  mov x0, x1\n  mov x1, x2\n  mov x2, x3\n"
    "  mov x3, x4\n  mov x4, x5\n  mov x5, x6\n  svc #0\n  ret\n"
    ".global sigrestorer\n"
    "sigrestorer:\n"
    "  mov x8, #139\n  svc #0\n"
    ".balign 4096\n"
    ".global rawsys_end\n"
    "rawsys_end:\n"
    ".text\n");
extern char rawsys_start[], rawsys_end[], sigrestorer[];

#define L_WRITE 64
#define L_EXIT_GROUP 94
#define L_RT_SIGACTION 134

/* ---- syscall table ---- */
static struct sysent bsd_tab[BSD_MAX];
static struct task *g_task;
static sys_fn mach_tab[MACH_MAX];

void mach_register(int trap, sys_fn fn) { if (trap > 0 && trap < MACH_MAX) mach_tab[trap] = fn; }

void bsd_register(int nr, const struct sysent *e) {
    if (nr > 0 && nr < BSD_MAX) bsd_tab[nr] = *e;
}

/* Linux errno -> Darwin errno. Values checked against xnu-8019.61.5 bsd/sys/errno.h. */
static int lin2darwin(int e) {
    switch (e) {
    case 11: return 35;    /* EAGAIN */
    case 35: return 11;    /* EDEADLK */
    case 36: return 63;    /* ENAMETOOLONG */
    case 38: return DARWIN_ENOSYS;
    case 39: return 66;    /* ENOTEMPTY */
    case 40: return 62;    /* ELOOP */
    case 75: return 84;    /* EOVERFLOW */
    case 88: return 38;    /* ENOTSOCK */
    case 89: return 39;    /* EDESTADDRREQ */
    case 90: return 40;    /* EMSGSIZE */
    case 92: return 42;    /* ENOPROTOOPT */
    case 93: return 43;    /* EPROTONOSUPPORT */
    case 95: return 45;    /* EOPNOTSUPP -> ENOTSUP */
    case 97: return 47;    /* EAFNOSUPPORT */
    case 98: return 48;    /* EADDRINUSE */
    case 99: return 49;    /* EADDRNOTAVAIL */
    case 101: return 51;   /* ENETUNREACH */
    case 103: return 53;   /* ECONNABORTED */
    case 104: return 54;   /* ECONNRESET */
    case 105: return 55;   /* ENOBUFS */
    case 106: return 56;   /* EISCONN */
    case 107: return 57;   /* ENOTCONN */
    case 110: return 60;   /* ETIMEDOUT */
    case 111: return 61;   /* ECONNREFUSED */
    case 113: return 65;   /* EHOSTUNREACH */
    case 115: return 36;   /* EINPROGRESS */
    default:
        if (e >= 1 && e <= 34) return e;   /* EPERM..ERANGE are identical */
        return 5;                          /* EIO: unknown, extend when it shows up */
    }
}

int64_t lin_ret(int64_t r) { return (r < 0 && r >= -4095) ? -lin2darwin((int)-r) : r; }

void bsed_log(const char *fmt, ...) {
    char buf[512]; va_list ap; va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n > 0) rawsys(L_WRITE, 2, (uint64_t)buf, (uint64_t)(n < (int)sizeof buf ? n : (int)sizeof buf - 1), 0, 0, 0);
}

static void logv(const char *fmt, ...) {
    char buf[200]; va_list ap; va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n > 0) rawsys(L_WRITE, 2, (uint64_t)buf, (uint64_t)(n < (int)sizeof buf ? n : (int)sizeof buf - 1), 0, 0, 0);
}

static void logf_(const char *fmt, long a, long b, long c) {
    char buf[160];
    int n = snprintf(buf, sizeof buf, fmt, a, b, c);   /* no syscalls, no malloc */
    if (n > 0) rawsys(L_WRITE, 2, (uint64_t)buf, (uint64_t)n, 0, 0, 0);
}

/* No libc: safe to call from anywhere, including a nested/crashing handler. */
static void emit(const char *m, uint64_t v) {
    char b[112]; size_t n = 0;
    while (*m && n < 64) b[n++] = *m++;
    b[n++] = '0'; b[n++] = 'x';
    int started = 0;
    for (int i = 60; i >= 0; i -= 4) {
        unsigned d = (v >> i) & 15;
        if (d || started || i == 0) { started = 1; b[n++] = "0123456789abcdef"[d]; }
    }
    b[n++] = '\n';
    rawsys(L_WRITE, 2, (uint64_t)b, n, 0, 0, 0);
}

static int64_t do_bsd(int nr, const uint64_t a[6]) {
    const struct sysent *e = &bsd_tab[nr];
    int64_t r;
    if (e->fn) r = e->fn(g_task, a);
    else if (e->linux_nr > 0) {
        r = rawsys(e->linux_nr, a[0], a[1], a[2], a[3], a[4], a[5]);
        if (r < 0 && r >= -4095) r = -lin2darwin((int)-r);
    } else {
        if (g_task->trace || g_task->strict) logf_("[bsed] UNIMPLEMENTED bsd %ld\n", nr, 0, 0);
        if (g_task->strict) rawsys(L_EXIT_GROUP, 98, 0, 0, 0, 0, 0);
        return -DARWIN_ENOSYS;
    }
    if (g_task->trace)
        logf_("[bsed] bsd %ld -> %ld\n", nr, (long)r, 0);
    return r;
}

static void handle_trap(mcontext_t *m) {

    /* Patched 'mrs xN, tpidrro_el0' (see macho.c): svc #(TLS_SVC_BASE+N). pc is already past the svc. */
    uint32_t insn = *(uint32_t *)(m->pc - 4);
    uint32_t imm = (insn >> 5) & 0xFFFF;
    if ((insn & 0xFFE0001Fu) == 0xD4000001u && imm >= TLS_SVC_BASE && imm < TLS_SVC_BASE + 31) {
        m->regs[imm - TLS_SVC_BASE] = g_task->tls;
        if (g_task->trace > 1) logf_("[bsed] tls read -> x%ld = 0x%lx\n", (long)(imm - TLS_SVC_BASE), (long)g_task->tls, 0);
        return;
    }

    uint32_t raw16 = (uint32_t)m->regs[16];
    int64_t num = (int32_t)raw16;          /* the kernel treats the trap number as an int */
    uint64_t a[6];
    for (int i = 0; i < 6; i++) a[i] = m->regs[i];
    if (g_task->trace)
        logv("[bsed] > x16=%ld x0=0x%lx x1=0x%lx x2=0x%lx x3=0x%lx x4=0x%lx x5=0x%lx pc=0x%lx\n", (long)(raw16 == 0x80000000u ? 0x80000000L : num),
             (long)a[0], (long)a[1], (long)a[2], (long)m->regs[3], (long)m->regs[4], (long)m->regs[5], (long)m->pc);

    if (raw16 == 0x80000000u) {
        /* arm64 "platform"/machdep trap, call number in x3. Verified against xnu-8019.61.5
         * osfmk/arm64/machine_routines.c platform_syscall(): 2 = set cthread (x0), 3 = get cthread
         * (returned in x0). 0/1 (cache flushes) were removed and anything unknown is silently
         * ignored by the kernel, with x0 left untouched. We do the same, but log it. */
        uint64_t code = m->regs[3];
        if (code == 2) g_task->tls = a[0];
        else if (code == 3) m->regs[0] = g_task->tls;
        else if (g_task->trace) logv("[bsed] ignored machdep call x3=%ld (kernel ignores it too)\n", (long)code);
        m->pstate &= ~(1ULL << 29);
        return;
    }

    if (num < 0) {   /* Mach trap: result is a raw kern_return_t / port name in x0, no carry flag */
        int tn = (int)-num;
        if (tn < MACH_MAX && mach_tab[tn]) {
            int64_t mr = mach_tab[tn](g_task, a);
            if (g_task->trace) logf_("[bsed] mach %ld -> 0x%lx\n", num, (long)mr, 0);
            m->regs[0] = (uint64_t)mr; m->pstate &= ~(1ULL << 29);
            return;
        }
        if (g_task->trace || g_task->strict) logf_("[bsed] UNIMPLEMENTED mach trap %ld\n", num, 0, 0);
        if (g_task->strict) rawsys(L_EXIT_GROUP, 98, 0, 0, 0, 0, 0);
        m->regs[0] = 5 /* KERN_FAILURE */; m->pstate &= ~(1ULL << 29);
        return;
    }


    int64_t r;
    if (num == BSED_TRAP_SET_TSD) { g_task->tls = a[0]; r = 0; }
    else if (num > 0 && num < BSD_MAX) r = do_bsd((int)num, a);
    else {
        if (g_task->trace || g_task->strict) logf_("[bsed] unimplemented trap x16=%ld\n", num, 0, 0);
        if (g_task->strict) rawsys(L_EXIT_GROUP, 98, 0, 0, 0, 0, 0);
        r = -DARWIN_ENOSYS;
    }
    /* Darwin arm64 convention: error => x0 = errno and carry flag set. */
    if (r < 0) { m->regs[0] = (uint64_t)-r; m->pstate |= (1ULL << 29); }
    else       { m->regs[0] = (uint64_t)r;  m->pstate &= ~(1ULL << 29); }
}

static int depth;
static void on_sigsys(int sig, siginfo_t *si, void *uc_) {
    (void)sig; (void)si;
    mcontext_t *m = &((ucontext_t *)uc_)->uc_mcontext;
    if (depth) {   /* a real syscall escaped from inside the handler */
        emit("[bsed] NESTED SIGSYS inside handler, pc=", m->pc);
        emit("  x8=", m->regs[8]);
        emit("  handler_at=", (uint64_t)on_sigsys);
        rawsys(L_EXIT_GROUP, 99, 0, 0, 0, 0, 0);
    }
    depth++;
    handle_trap(m);
    depth--;
}

/* libc-free: label, then n 32-bit words in hex (for disassembling the crash site offline). */
static void dump_words(const char *label, uint64_t addr, int n) {
    char b[200]; size_t o = 0;
    while (*label && o < 60) b[o++] = *label++;
    for (int i = 0; i < n && o < 180; i++) {
        uint32_t w = *(const uint32_t *)(addr + (uint64_t)i * 4);
        b[o++] = ' ';
        for (int sh = 28; sh >= 0; sh -= 4) b[o++] = "0123456789abcdef"[(w >> sh) & 15];
    }
    b[o++] = '\n';
    rawsys(L_WRITE, 2, (uint64_t)b, o, 0, 0, 0);
}

static void on_fault(int sig, siginfo_t *si, void *uc_) {
    mcontext_t *m = &((ucontext_t *)uc_)->uc_mcontext;
    emit("[bsed] CRASH signal=", (uint64_t)sig);
    emit("  pc=", m->pc);
    emit("  fault_addr=", (uint64_t)si->si_addr);
    emit("  sp=", m->sp);
    for (int i = 0; i < 31; i++) {
        char lab[8] = { ' ', ' ', 'x', 0, 0, 0, 0, 0 };
        int o = 3;
        if (i >= 10) lab[o++] = (char)('0' + i / 10);
        lab[o++] = (char)('0' + i % 10);
        lab[o++] = '=';
        emit(lab, m->regs[i]);
    }
    /* 0x80 bytes before pc through 0x40 after it, in four lines of 12 words (48 bytes each); same around lr.
     * Lines that would cross a page boundary are skipped, since the next page might not be mapped. */
    uint64_t pc = m->pc, lr = m->regs[30];
    for (int k = 0; k < 4; k++) {
        uint64_t st = pc - 0x80 + (uint64_t)k * 48;
        if ((st & 0xfff) + 48 <= 0x1000) { emit("  code_from=", st); dump_words("  code:", st, 12); }
    }
    if ((lr & 0xfff) >= 32 && (lr & 0xfff) <= 0xfe0) { emit("  lr_code_from=", lr - 32); dump_words("  lrcode:", lr - 32, 12); }
    /* Temporary: dump process mappings when a guest fault occurs. */
    static const char maps_path[] = "/proc/self/maps";
    char maps_buf[2048];

    long fd = rawsys(56, (uint64_t)-100,
                     (uint64_t)maps_path, 0, 0, 0, 0); // openat

    if (fd >= 0) {
        for (;;) {
            long n = rawsys(63, fd, (uint64_t)maps_buf,
                            sizeof maps_buf, 0, 0, 0); // read
            if (n <= 0) break;
            rawsys(L_WRITE, 2, (uint64_t)maps_buf, n, 0, 0, 0);
        }
        rawsys(57, fd, 0, 0, 0, 0, 0); // close
    }

    rawsys(L_EXIT_GROUP, 128 + sig, 0, 0, 0, 0, 0);
}

int install_trap(struct task *t) {
    g_task = t;
    static char altstack[64 * 1024];
    stack_t ss = { .ss_sp = altstack, .ss_size = sizeof altstack };
    if (sigaltstack(&ss, NULL)) return -1;

    /* Raw rt_sigaction so we can supply our own restorer inside the allowed range. */
    struct { void *h; unsigned long flags; void *restorer; uint64_t mask; } ka = {
        (void *)on_sigsys,
        4 /*SA_SIGINFO*/ | 0x08000000 /*SA_ONSTACK*/ | 0x04000000 /*SA_RESTORER*/ | 0x40000000 /*SA_NODEFER*/,
        (void *)sigrestorer, 0 };
    if (rawsys(L_RT_SIGACTION, SIGSYS, (uint64_t)&ka, 0, 8, 0, 0)) return -1;

    static const int faults[] = { 4, 5, 7, 11 };   /* SIGILL SIGTRAP SIGBUS SIGSEGV */
    for (unsigned i = 0; i < sizeof faults / sizeof faults[0]; i++) {
        struct { void *h; unsigned long flags; void *restorer; uint64_t mask; } kf = {
            (void *)on_fault, 4 | 0x08000000 | 0x04000000, (void *)sigrestorer, 0 };
        rawsys(L_RT_SIGACTION, faults[i], (uint64_t)&kf, 0, 8, 0, 0);
    }

    uint64_t lo = (uint64_t)rawsys_start, hi = lo >> 32;
    uint32_t lo_start = (uint32_t)lo, lo_end = (uint32_t)(lo + 4096);
    /* If rawsys_start lands in the last 4K of a 4GB window lo_end wraps; relink if that happens. */
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 12),                          /* ip high */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)hi, 0, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 8),                           /* ip low */
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo_start, 0, 2),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, lo_end, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
    };
    struct sock_fprog prog = { sizeof f / sizeof f[0], f };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) return -1;
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)) return -1;
    return 0;
}

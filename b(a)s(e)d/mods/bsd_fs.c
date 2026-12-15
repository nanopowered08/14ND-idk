#define _GNU_SOURCE
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include "bsed.h"

/* Files, stat, fcntl and a few process/identity calls dyld makes early.
 * Numbers: xnu-8019.61.5 bsd/kern/syscalls.master. Struct/flag layouts: bsd/sys/stat.h, bsd/sys/fcntl.h.
 * All real syscalls go through rawsys(); no libc calls that issue syscalls (we run inside the SIGSYS handler). */
extern int64_t rawsys(int64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);

#define L_FCNTL 25
#define L_READLINKAT 78
#define L_OPENAT 56
#define L_FACCESSAT 48
#define L_FSTAT 80
#define L_NEWFSTATAT 79
#define L_GETRANDOM 278
#define L_EXIT_GROUP 94
#define L_AT_FDCWD ((uint64_t)-100)
#define L_AT_SYMLINK_NOFOLLOW 0x100
#define D_AT_FDCWD (-2)

/* Guest absolute paths live under the rootfs, except /dev which stays on the host. */
static int build_path(struct task *t, uint64_t gp, char *out, size_t cap) {
    const char *g = (const char *)gp;
    if (!g) return -1;
    int pre = t->root[0] && g[0] == '/' &&
              !(g[1] == 'd' && g[2] == 'e' && g[3] == 'v' && (g[4] == '/' || g[4] == 0));
    size_t o = 0;
    if (pre) for (size_t i = 0; t->root[i]; i++) { if (o + 1 >= cap) return -1; out[o++] = t->root[i]; }
    while (*g) { if (o + 1 >= cap) return -1; out[o++] = *g++; }
    out[o] = 0;
    return 0;
}
#define PATH_OR_FAIL(t, gp, buf) do { if (build_path(t, gp, buf, sizeof buf)) return -63 /* ENAMETOOLONG */; } while (0)

static int d2l_open_flags(uint32_t f) {
    int l = (int)(f & 3);   /* O_RDONLY/WRONLY/RDWR have the same values */
    if (f & 0x00000004) l |= O_NONBLOCK;
    if (f & 0x00000008) l |= O_APPEND;
    if (f & 0x00000100) l |= O_NOFOLLOW;
    if (f & 0x00000200) l |= O_CREAT;
    if (f & 0x00000400) l |= O_TRUNC;
    if (f & 0x00000800) l |= O_EXCL;
    if (f & 0x00020000) l |= O_NOCTTY;
    if (f & 0x00100000) l |= O_DIRECTORY;
    if (f & 0x00200000) l |= O_NOFOLLOW;     /* O_SYMLINK, approximately */
    if (f & 0x01000000) l |= O_CLOEXEC;
    return l;
}

static int64_t sys_open(struct task *t, const uint64_t a[6]) {
    char p[1024]; PATH_OR_FAIL(t, a[0], p);
    return lin_ret(rawsys(L_OPENAT, L_AT_FDCWD, (uint64_t)p, (uint64_t)d2l_open_flags((uint32_t)a[1]), a[2], 0, 0));
}
static int64_t sys_openat(struct task *t, const uint64_t a[6]) {
    char p[1024]; PATH_OR_FAIL(t, a[1], p);
    uint64_t dfd = (int)a[0] == D_AT_FDCWD ? L_AT_FDCWD : a[0];
    return lin_ret(rawsys(L_OPENAT, dfd, (uint64_t)p, (uint64_t)d2l_open_flags((uint32_t)a[2]), a[3], 0, 0));
}

/* Darwin struct stat (the 64-bit-inode "stat64" form), 144 bytes. */
struct dstat {
    int32_t st_dev; uint16_t st_mode; uint16_t st_nlink; uint64_t st_ino;
    uint32_t st_uid; uint32_t st_gid; int32_t st_rdev; int32_t _pad;
    int64_t at_s, at_ns, mt_s, mt_ns, ct_s, ct_ns, bt_s, bt_ns;
    int64_t st_size; int64_t st_blocks; int32_t st_blksize;
    uint32_t st_flags, st_gen, st_lspare; int64_t st_qspare[2];
};
_Static_assert(sizeof(struct dstat) == 144, "Darwin stat64 layout");

static void to_dstat(const struct stat *s, struct dstat *d) {
    memset(d, 0, sizeof *d);
    d->st_dev = (int32_t)s->st_dev; d->st_mode = (uint16_t)s->st_mode; d->st_nlink = (uint16_t)s->st_nlink;
    d->st_ino = s->st_ino; d->st_uid = s->st_uid; d->st_gid = s->st_gid; d->st_rdev = (int32_t)s->st_rdev;
    d->at_s = s->st_atim.tv_sec; d->at_ns = s->st_atim.tv_nsec;
    d->mt_s = s->st_mtim.tv_sec; d->mt_ns = s->st_mtim.tv_nsec;
    d->ct_s = s->st_ctim.tv_sec; d->ct_ns = s->st_ctim.tv_nsec;
    d->bt_s = s->st_ctim.tv_sec; d->bt_ns = s->st_ctim.tv_nsec;   /* Linux has no birth time */
    d->st_size = s->st_size; d->st_blocks = s->st_blocks; d->st_blksize = (int32_t)s->st_blksize;
}

static int64_t sys_fstat64(struct task *t, const uint64_t a[6]) {
    (void)t; struct stat s;
    int64_t r = rawsys(L_FSTAT, a[0], (uint64_t)&s, 0, 0, 0, 0);
    if (r < 0) return lin_ret(r);
    to_dstat(&s, (struct dstat *)a[1]);
    return 0;
}
static int64_t stat_common(struct task *t, const uint64_t a[6], int flags) {
    char p[1024]; PATH_OR_FAIL(t, a[0], p);
    struct stat s;
    int64_t r = rawsys(L_NEWFSTATAT, L_AT_FDCWD, (uint64_t)p, (uint64_t)&s, (uint64_t)flags, 0, 0);
    if (r < 0) return lin_ret(r);
    to_dstat(&s, (struct dstat *)a[1]);
    return 0;
}
static int64_t sys_stat64(struct task *t, const uint64_t a[6])  { return stat_common(t, a, 0); }
static int64_t sys_lstat64(struct task *t, const uint64_t a[6]) { return stat_common(t, a, L_AT_SYMLINK_NOFOLLOW); }

static int64_t sys_access(struct task *t, const uint64_t a[6]) {
    char p[1024]; PATH_OR_FAIL(t, a[0], p);
    return lin_ret(rawsys(L_FACCESSAT, L_AT_FDCWD, (uint64_t)p, a[1], 0, 0, 0));   /* F/R/W/X_OK are the same */
}
static int64_t sys_readlink(struct task *t, const uint64_t a[6]) {
    char p[1024]; PATH_OR_FAIL(t, a[0], p);
    return lin_ret(rawsys(L_READLINKAT, L_AT_FDCWD, (uint64_t)p, a[1], a[2], 0, 0));
}

/* fcntl: only the commands seen so far. Anything else is reported, not guessed. */
static int64_t sys_fcntl(struct task *t, const uint64_t a[6]) {
    int cmd = (int)a[1];
    switch (cmd) {
    case 0: case 1: case 2: case 3:           /* F_DUPFD, F_GETFD, F_SETFD, F_GETFL: same numbers */
        return lin_ret(rawsys(L_FCNTL, a[0], (uint64_t)cmd, a[2], 0, 0, 0));
    case 4:                                   /* F_SETFL: translate the two flags that can change */
        return lin_ret(rawsys(L_FCNTL, a[0], 4, (uint64_t)(((a[2] & 4) ? O_NONBLOCK : 0) | ((a[2] & 8) ? O_APPEND : 0)), 0, 0, 0));
    case 67:                                  /* F_DUPFD_CLOEXEC */
        return lin_ret(rawsys(L_FCNTL, a[0], 1030, a[2], 0, 0, 0));
    case 45: case 48:                         /* F_RDAHEAD, F_NOCACHE: hints, ignored */
        return 0;
    case 97: {                                /* F_ADDFILESIGS_RETURN: pretend the whole file is signed */
        struct stat st;
        int64_t r = rawsys(L_FSTAT, a[0], (uint64_t)&st, 0, 0, 0, 0);
        if (r < 0) return lin_ret(r);
        *(int64_t *)a[2] = st.st_size;        /* fsignatures.fs_file_start = end of the covered range */
        return 0;
    }
    case 98:                                  /* F_CHECK_LV: library validation always passes */
        return 0;
    case 50: {                                /* F_GETPATH: fd -> path, relative to the rootfs */
        char link[40] = "/proc/self/fd/"; size_t n = 14; char dig[12]; int dn = 0;
        uint64_t fd = a[0];
        do { dig[dn++] = (char)('0' + fd % 10); fd /= 10; } while (fd);
        while (dn) link[n++] = dig[--dn];
        link[n] = 0;
        char *out = (char *)a[2];
        int64_t r = rawsys(L_READLINKAT, L_AT_FDCWD, (uint64_t)link, (uint64_t)out, 1023, 0, 0);
        if (r < 0) return lin_ret(r);
        out[r] = 0;
        size_t rl = strlen(t->root);
        if (rl && !strncmp(out, t->root, rl) && out[rl] == '/') memmove(out, out + rl, (size_t)r - rl + 1);
        return 0;
    }
    default:
        bsed_log("[bsed] UNIMPLEMENTED fcntl cmd=%ld fd=%ld arg=0x%lx\n", (long)cmd, (long)a[0], (long)a[2]);
        if (t->strict) rawsys(L_EXIT_GROUP, 98, 0, 0, 0, 0, 0);
        return -22;                           /* EINVAL */
    }
}

static int64_t sys_getentropy(struct task *t, const uint64_t a[6]) {
    (void)t;
    int64_t r = rawsys(L_GETRANDOM, a[0], a[1], 0, 0, 0, 0);
    return r == (int64_t)a[1] ? 0 : (r < 0 ? lin_ret(r) : -5);
}
/* __mac_syscall(policy, call, arg): sandbox/MAC queries. No policies here, so everything is allowed. */
static int64_t sys_mac_syscall(struct task *t, const uint64_t a[6]) {
    if (t->trace) bsed_log("[bsed] mac_syscall policy=\"%s\" call=%ld -> 0\n", a[0] ? (const char *)a[0] : "?", (long)a[1]);
    return 0;
}
static int64_t sys_issetugid(struct task *t, const uint64_t a[6]) { (void)t; (void)a; return 0; }

/* The guest's signal mask is virtual: touching the real one could block our SIGSYS. */
static int64_t sys_sigprocmask(struct task *t, const uint64_t a[6]) {
    if (a[2]) *(uint32_t *)a[2] = t->sigmask;
    if (a[1]) {
        uint32_t m = *(uint32_t *)a[1];
        switch ((int)a[0]) {
        case 1: t->sigmask |= m; break;       /* SIG_BLOCK */
        case 2: t->sigmask &= ~m; break;      /* SIG_UNBLOCK */
        case 3: t->sigmask = m; break;        /* SIG_SETMASK */
        default: return -22;
        }
    }
    return 0;
}

/* abort_with_payload / terminate_with_payload: show what the guest says, then die like SIGABRT. */
static void guest_abort(struct task *t, uint64_t ns, uint64_t code, uint64_t str) {
    (void)t;
    char msg[256]; size_t n = 0;
    if (str) while (n + 1 < sizeof msg && ((const char *)str)[n]) { msg[n] = ((const char *)str)[n]; n++; }
    msg[n] = 0;
    bsed_log("[bsed] guest abort: namespace=%ld code=%ld reason=\"%s\"\n", (long)ns, (long)code, msg);
    rawsys(L_EXIT_GROUP, 134, 0, 0, 0, 0, 0);
}
static int64_t sys_abort_with_payload(struct task *t, const uint64_t a[6])     { guest_abort(t, a[0], a[1], a[4]); return 0; }
static int64_t sys_terminate_with_payload(struct task *t, const uint64_t a[6]) { guest_abort(t, a[1], a[2], a[5]); return 0; }

static const struct { int nr; struct sysent e; } tab[] = {
    {   5, { "open",                  0, sys_open } },
    { 398, { "open_nocancel",         0, sys_open } },
    { 463, { "openat",                0, sys_openat } },
    { 464, { "openat_nocancel",       0, sys_openat } },
    { 338, { "stat64",                0, sys_stat64 } },
    { 339, { "fstat64",               0, sys_fstat64 } },
    { 340, { "lstat64",               0, sys_lstat64 } },
    {  33, { "access",                0, sys_access } },
    {  58, { "readlink",              0, sys_readlink } },
    {  92, { "fcntl",                 0, sys_fcntl } },
    { 406, { "fcntl_nocancel",        0, sys_fcntl } },
    { 500, { "getentropy",            0, sys_getentropy } },
    { 327, { "issetugid",             0, sys_issetugid } },
    { 381, { "__mac_syscall",          0, sys_mac_syscall } },
    {  48, { "sigprocmask",           0, sys_sigprocmask } },
    { 520, { "terminate_with_payload",0, sys_terminate_with_payload } },
    { 521, { "abort_with_payload",    0, sys_abort_with_payload } },
    /* plain passthroughs (same arguments, same semantics) */
    { 396, { "read_nocancel",  63,  0 } },
    { 397, { "write_nocancel", 64,  0 } },
    { 399, { "close_nocancel", 57,  0 } },
    { 153, { "pread",          67,  0 } },
    { 414, { "pread_nocancel", 67,  0 } },
    { 154, { "pwrite",         68,  0 } },
    { 199, { "lseek",          62,  0 } },
    {  74, { "mprotect",       226, 0 } },
    {  24, { "getuid",         174, 0 } },
    {  25, { "geteuid",        175, 0 } },
    {  47, { "getgid",         176, 0 } },
    {  43, { "getegid",        177, 0 } },
};

void bsd_init_fs(void) {
    for (unsigned i = 0; i < sizeof tab / sizeof tab[0]; i++) bsd_register(tab[i].nr, &tab[i].e);
}

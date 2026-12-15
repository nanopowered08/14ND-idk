#define _GNU_SOURCE
#include <sys/mman.h>
#include "bsed.h"

extern int64_t rawsys(int64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);

/* Darwin mmap: same arg order as Linux, but MAP_ANON differs (0x1000 vs 0x20). */
static int64_t sys_mmap(struct task *t, const uint64_t a[6]) {
    (void)t;
    uint64_t fl = a[3] & (0x1 | 0x2 | 0x10);          /* SHARED, PRIVATE, FIXED match */
    if (a[3] & 0x1000) fl |= 0x20;                    /* MAP_ANON */
    int64_t r = rawsys(222, a[0], a[1], a[2], fl, a[4], a[5]);
    if (r < 0 && r >= -4095) return -(int)(-r);       /* errno overlap is fine for now */
    return r;
}

static const struct { int nr; struct sysent e; } basic[] = {
    {   1, { "exit",   94,  0 } },        /* -> exit_group */
    {   3, { "read",   63,  0 } },
    {   4, { "write",  64,  0 } },
    {   6, { "close",  57,  0 } },
    {  20, { "getpid", 172, 0 } },
    {  73, { "munmap", 215, 0 } },
    { 372, { "thread_selfid", 178, 0 } },   /* -> gettid */
    { 197, { "mmap",   0,   sys_mmap } },
};

void bsd_init_basic(void) {
    for (unsigned i = 0; i < sizeof basic / sizeof basic[0]; i++)
        bsd_register(basic[i].nr, &basic[i].e);
}

#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include "bsed.h"

/* Darwin arm64 "comm page": a read-only page the kernel maps at 0xFFFFFC000 in every process.
 * dyld/libSystem read CPU info, page shifts, kdebug status, time base etc. directly from it.
 * Offsets below are from xnu osfmk/arm/cpu_capabilities.h (versions around iOS 13-15). Fields not
 * listed stay zero; add them when something faults on them. */
#define COMMPAGE_BASE 0x0000000FFFFFC000ULL
#define COMMPAGE_SIZE 0x4000

int commpage_init(void) {
    void *r = mmap((void *)COMMPAGE_BASE, COMMPAGE_SIZE, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (r != (void *)COMMPAGE_BASE) { perror("commpage mmap"); return -1; }
    uint8_t *p = r;
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    uint64_t mem = (uint64_t)sysconf(_SC_PHYS_PAGES) * (uint64_t)sysconf(_SC_PAGESIZE);

    memcpy(p + 0x000, "commpage 64-bit", 16);          /* signature, 0x10 bytes */
    *(uint16_t *)(p + 0x01E) = 3;                      /* _COMM_PAGE_THIS_VERSION */
    *(uint32_t *)(p + 0x020) = 0;                      /* cpu capabilities bits: TODO */
    p[0x022] = (uint8_t)ncpu;                          /* configured CPUs */
    p[0x024] = 14; p[0x025] = 14;                      /* user page shift 32/64: 16K, as on iOS */
    *(uint16_t *)(p + 0x026) = 64;                     /* cache line size */
    p[0x034] = p[0x035] = p[0x036] = (uint8_t)ncpu;    /* active / physical / logical CPUs */
    p[0x037] = 14;                                     /* kernel page shift */
    *(uint64_t *)(p + 0x038) = mem;                    /* memory size */
    *(uint32_t *)(p + 0x080) = 0x92fb37c8u;            /* cpufamily: Twister (A9), what the SE's iOS expects */
    /* 0x100 = kdebug enable bits (the first thing dyld faulted on): stays 0 = tracing off */

    mprotect(r, COMMPAGE_SIZE, PROT_READ);
    return 0;
}

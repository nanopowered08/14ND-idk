#define _GNU_SOURCE
#include "bsed.h"

/* Trap numbers and argument order: xnu osfmk/mach/syscall_sw.h (x16 = -N, args in x0..).
 * Mach traps return a raw kern_return_t / port name in x0 (no carry-flag errno convention).
 * Everything here uses rawsys(): a libc syscall inside the handler would be a nested trap. */
extern int64_t rawsys(int64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);

#define KERN_SUCCESS 0
#define KERN_INVALID_ADDRESS 1
#define KERN_NO_SPACE 3
#define KERN_INVALID_ARGUMENT 4
#define VM_FLAGS_ANYWHERE 1
#define L_MMAP 222
#define L_MUNMAP 215
#define L_MPROTECT 226
#define LX_PRIVATE_ANON 0x22          /* MAP_PRIVATE | MAP_ANONYMOUS */
#define LX_FIXED_NOREPLACE 0x100000
#define PAGE16K 0x4000ULL

/* Port names are fake for now: just distinct, stable, non-zero values. */
#define PORT_TASK   0x103
#define PORT_THREAD 0x203
#define PORT_HOST   0x303
static uint64_t next_port = 0x407;

static int64_t m_task_self(struct task *t, const uint64_t a[6])   { (void)t; (void)a; return PORT_TASK; }
static int64_t m_thread_self(struct task *t, const uint64_t a[6]) { (void)t; (void)a; return PORT_THREAD; }
static int64_t m_host_self(struct task *t, const uint64_t a[6])   { (void)t; (void)a; return PORT_HOST; }
static int64_t m_reply_port(struct task *t, const uint64_t a[6])  { (void)t; (void)a; uint64_t n = next_port; next_port += 0x100; return n; }

/* mach_port_allocate_trap(target, right, *name) */
static int64_t m_port_allocate(struct task *t, const uint64_t a[6]) {
    (void)t; *(uint32_t *)a[2] = (uint32_t)next_port; next_port += 0x100; return KERN_SUCCESS;
}
static int64_t m_port_ok(struct task *t, const uint64_t a[6]) { (void)t; (void)a; return KERN_SUCCESS; }

#define VM_FLAGS_OVERWRITE 0x4000
#define LX_MAP_FIXED 0x10

/* Shared by vm_allocate and vm_map: anonymous memory, 16K-aligned (or more), anywhere or at *addrp. */
static int64_t vm_alloc(uint64_t *addrp, uint64_t size, uint64_t align, int flags, int prot) {
    size = (size + PAGE16K - 1) & ~(PAGE16K - 1);
    if (!size) return KERN_INVALID_ARGUMENT;
    if (align < PAGE16K) align = PAGE16K;
    if (align & (align - 1)) return KERN_INVALID_ARGUMENT;
    if (!(flags & VM_FLAGS_ANYWHERE)) {
        uint64_t mf = LX_PRIVATE_ANON | LX_MAP_FIXED | ((flags & VM_FLAGS_OVERWRITE) ? 0 : LX_FIXED_NOREPLACE);
        int64_t r = rawsys(L_MMAP, *addrp, size, (uint64_t)prot, mf, (uint64_t)-1, 0);
        return (r < 0 && r >= -4095) ? KERN_NO_SPACE : KERN_SUCCESS;
    }
    uint64_t span = size + align;
    int64_t r = rawsys(L_MMAP, 0, span, (uint64_t)prot, LX_PRIVATE_ANON, (uint64_t)-1, 0);
    if (r < 0 && r >= -4095) return KERN_NO_SPACE;
    uint64_t base = (uint64_t)r, al = (base + align - 1) & ~(align - 1);
    if (al > base) rawsys(L_MUNMAP, base, al - base, 0, 0, 0, 0);
    uint64_t end = al + size, top = base + span;
    if (top > end) rawsys(L_MUNMAP, end, top - end, 0, 0, 0, 0);
    *addrp = al;
    return KERN_SUCCESS;
}

/* _kernelrpc_mach_vm_allocate_trap(target, *addr, size, flags) */
static int64_t m_vm_allocate(struct task *t, const uint64_t a[6]) {
    (void)t;
    return vm_alloc((uint64_t *)a[1], a[2], PAGE16K, (int)a[3], 3);
}

/* _kernelrpc_mach_vm_map_trap(target, *addr, size, mask, flags, cur_protection): only the anonymous
 * form (no memory object) exists as a trap, so this is vm_allocate with alignment and protection. */
static int64_t m_vm_map(struct task *t, const uint64_t a[6]) {
    (void)t;
    uint64_t align = a[3] ? a[3] + 1 : PAGE16K;
    return vm_alloc((uint64_t *)a[1], a[2], align, (int)a[4], (int)(a[5] & 7));
}

/* _kernelrpc_mach_vm_deallocate_trap(target, addr, size) */
static int64_t m_vm_deallocate(struct task *t, const uint64_t a[6]) {
    (void)t;
    return rawsys(L_MUNMAP, a[1], a[2], 0, 0, 0, 0) ? KERN_INVALID_ADDRESS : KERN_SUCCESS;
}

/* _kernelrpc_mach_vm_protect_trap(target, addr, size, set_maximum, new_prot): VM_PROT_* == PROT_* bits */
static int64_t m_vm_protect(struct task *t, const uint64_t a[6]) {
    (void)t;
    if (a[3]) return KERN_SUCCESS;   /* max-protection changes are ignored */
    return rawsys(L_MPROTECT, a[1], a[2], a[4] & 7, 0, 0, 0) ? KERN_INVALID_ADDRESS : KERN_SUCCESS;
}

/* mach_absolute_time (-3), mach_continuous_time (-4), mach_timebase_info_trap (-89).
 * We report nanoseconds, so the timebase is 1/1. */
#define L_CLOCK_GETTIME 113
static int64_t ns_of(int clk) {
    struct { int64_t s, n; } ts;
    if (rawsys(L_CLOCK_GETTIME, (uint64_t)clk, (uint64_t)&ts, 0, 0, 0, 0)) return 0;
    return ts.s * 1000000000LL + ts.n;
}
static int64_t m_abstime(struct task *t, const uint64_t a[6])  { (void)t; (void)a; return ns_of(1); }   /* CLOCK_MONOTONIC */
static int64_t m_conttime(struct task *t, const uint64_t a[6]) { (void)t; (void)a; return ns_of(7); }   /* CLOCK_BOOTTIME */
static int64_t m_timebase(struct task *t, const uint64_t a[6]) {
    (void)t; uint32_t *p = (uint32_t *)a[0]; p[0] = 1; p[1] = 1; return KERN_SUCCESS;
}

void mach_init_basic(void) {
    mach_register(3, m_abstime);
    mach_register(4, m_conttime);
    mach_register(89, m_timebase);
    mach_register(28, m_task_self);
    mach_register(27, m_thread_self);
    mach_register(29, m_host_self);
    mach_register(26, m_reply_port);
    mach_register(16, m_port_allocate);
    mach_register(18, m_port_ok);      /* port_deallocate */
    mach_register(19, m_port_ok);      /* port_mod_refs */
    mach_register(21, m_port_ok);      /* port_insert_right */
    mach_register(10, m_vm_allocate);
    mach_register(15, m_vm_map);
    mach_register(12, m_vm_deallocate);
    mach_register(14, m_vm_protect);
}

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <stdint.h>
#include <sys/mman.h>
#include "bsed.h"
#include <unistd.h>
#include <sys/syscall.h>

#define DYLD_SLIDE 0x40000000ULL

/* Kernel-style initial stack: [mach_header*][argc][argv..][0][envp..][0][apple..][0] */
static uint64_t build_stack(
    uint64_t mh,
    int argc,
    char **argv,
    const char *execpath,
    uint64_t *stack_base,
    uint64_t *stack_size,
    uint64_t *ptr_munge_out
) {
    size_t ss = 1 << 20;

    char *stk = mmap(
        NULL, ss,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1, 0
    );

    if (stk == MAP_FAILED) {
        perror("stack");
        exit(1);
    }

    *stack_base = (uint64_t)stk;
    *stack_size = ss;

    char *p = stk + ss - 64;

    int n = argc > 32 ? 32 : argc;
    uint64_t av[33];

    for (int i = 0; i < n; i++) {
        size_t l = strlen(argv[i]) + 1;
        p -= l;
        memcpy(p, argv[i], l);
        av[i] = (uint64_t)p;
    }

    uint64_t ptr_munge;
    if (syscall(SYS_getrandom, &ptr_munge,
           sizeof(ptr_munge), 0) != sizeof(ptr_munge)) {
        perror("getrandom");
        exit(1);
    }

    *ptr_munge_out = ptr_munge;

    char apple[8][128];
    uint64_t apple_ptrs[8];
    int apple_count = 0;

#define ADD_APPLE(...) do { \
    int len = snprintf(apple[apple_count], \
        sizeof(apple[apple_count]), __VA_ARGS__); \
    if (len < 0 || len >= sizeof(apple[apple_count])) { \
        fprintf(stderr, "apple string overflow\n"); \
        exit(1); \
    } \
    size_t sz = (size_t)len + 1; \
    p -= sz; \
    memcpy(p, apple[apple_count], sz); \
    apple_ptrs[apple_count++] = (uint64_t)p; \
} while (0)

    ADD_APPLE("executable_path=%s", execpath);
    ADD_APPLE("ptr_munge=0x%llx",
        (unsigned long long)ptr_munge);
    ADD_APPLE("main_stack=0x%llx,0x%llx,0x%llx,0x%llx",
        (unsigned long long)(uintptr_t)(stk + ss),
        (unsigned long long)ss,
        (unsigned long long)(uintptr_t)stk,
        (unsigned long long)ss);

#undef ADD_APPLE

    p = (char *)((uintptr_t)p & ~15ULL);

    uint64_t *sp = (uint64_t *)p - (apple_count + n + 8);
    sp = (uint64_t *)((uintptr_t)sp & ~15ULL);

    uint64_t *q = sp;

    *q++ = mh;
    *q++ = n;

    for (int i = 0; i < n; i++)
        *q++ = av[i];

    *q++ = 0;  // argv terminator
    *q++ = 0;  // envp terminator

    for (int i = 0; i < apple_count; i++)
        *q++ = apple_ptrs[i];

    *q++ = 0;  // apple terminator

    return (uint64_t)sp;
}


int main(int argc, char **argv) {
    int i = 1, trace = 0, info = 0, strict = 0;
    for (; i < argc && argv[i][0] == '-'; i++) {
        if (!strcmp(argv[i], "-t")) trace = 1;
        else if (!strcmp(argv[i], "-tt")) trace = 2;
        else if (!strcmp(argv[i], "-s")) strict = 1;
        else if (!strcmp(argv[i], "--info")) info = 1;
        else break;
    }
    if (i >= argc) {
        fprintf(stderr, "usage: bsed [-t] [--info] <arm64 mach-o> [args]\n"
                        "  -t: trace traps (-tt: also TLS reads)   -s: stop at first unimplemented trap/syscall   --info: dump load commands\n"
                        "  BSED_DYLD=<host path to iOS dyld> or BSED_ROOT=<rootfs dir>\n");
        return 2;
    }
    if (info) return macho_info(argv[i]) ? 1 : 0;

    static struct task t;
    memset(t.tsd, 0, sizeof(t.tsd));
    t.tls = (uint64_t)(uintptr_t)t.tsd;
    t.tsd[0] = (uint64_t)&t;  // temporary thread-self value
    t.trace = trace ? trace : (getenv("BSED_TRACE") != NULL);
    if (t.trace) setenv("BSED_TRACE", "1", 1);
    t.strict = strict;
    bsd_init_basic();
    bsd_init_fs();
    bsd_init_shared_region();
    mach_init_basic();

    const char *root = getenv("BSED_ROOT");
    if (root) {
        size_t n = strlen(root);
        if (n >= sizeof t.root) { fprintf(stderr, "BSED_ROOT too long\n"); return 1; }
        memcpy(t.root, root, n + 1);
        while (n > 1 && t.root[n - 1] == '/') t.root[--n] = 0;
    }
    if (commpage_init()) return 1;

    struct image exe;
    if (macho_load(argv[i], 0, &exe)) return 1;
    uint64_t entry = exe.entry;

    if (exe.has_main || exe.dylinker[0]) {
        char path[1024];
        const char *d = getenv("BSED_DYLD"), *root = getenv("BSED_ROOT");
        if (!d && root) { snprintf(path, sizeof path, "%s/usr/lib/dyld", root); d = path; }
        if (!d) { fprintf(stderr, "needs dyld (%s): set BSED_DYLD or BSED_ROOT\n", exe.dylinker); return 1; }
        struct image dy;
        if (macho_load(d, DYLD_SLIDE, &dy)) return 1;
        entry = dy.entry;
    }

    /* The guest must see paths relative to the rootfs, not host paths. */
    char absx[1024];
    const char *gexe = realpath(argv[i], absx) ? absx : argv[i];
    size_t rl = strlen(t.root);
    if (rl && !strncmp(gexe, t.root, rl) && gexe[rl] == '/') gexe += rl;
    char *gargv[33];
    int gn = argc - i > 32 ? 32 : argc - i;
    gargv[0] = (char *)gexe;
    for (int k = 1; k < gn; k++) gargv[k] = argv[i + k];
    uint64_t stack_base, stack_size, ptr_munge;

    uint64_t sp = build_stack(
        exe.base, gn, gargv, gexe,
        &stack_base, &stack_size, &ptr_munge
    );

    t.tsd[7] = ptr_munge;

    uint64_t entry_x18;
    __asm__ volatile("mov %0, x18" : "=r"(entry_x18));

    fprintf(stderr, "[bsed] guest entry x18 = 0x%llx\n",
        (unsigned long long)entry_x18);

    if (t.trace) fprintf(stderr, "[bsed] jumping: entry=0x%llx sp=0x%llx mach_header=0x%llx\n", (unsigned long long)entry, (unsigned long long)sp, (unsigned long long)exe.base);
    if (install_trap(&t)) { perror("install_trap"); return 1; }

    register uint64_t e  __asm__("x9")  = entry;
    register uint64_t sv __asm__("x10") = sp;
    __asm__ volatile("mov sp, x10\n mov x0, #0\n mov x29, #0\n mov x30, #0\n br x9"
                     :: "r"(e), "r"(sv) : "memory");
    __builtin_unreachable();
}

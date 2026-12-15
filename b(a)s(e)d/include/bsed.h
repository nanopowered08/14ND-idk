#pragma once
#include <stdint.h>
#include <stddef.h>

/* Per-task emulator state. Modules hang their own state off mods[]. */
struct task { void *mods[16]; int trace; int strict; uint64_t tls; uint32_t sigmask; char root[512]; uint64_t tsd[16];};

/* Handler: return >= 0 on success, or -DARWIN_ERRNO on failure. */
typedef int64_t (*sys_fn)(struct task *t, const uint64_t a[6]);

/* An entry is either a pure passthrough (linux_nr > 0, fn == NULL) or a handler. */
struct sysent { const char *name; int linux_nr; sys_fn fn; };

#define BSD_MAX 560
#define DARWIN_ENOSYS 78
#define BSED_TRAP_SET_TSD 0x1000   /* private trap: x0 = value for tpidrro_el0 */
#define TLS_SVC_BASE 0x7f00        /* patched 'mrs xN, tpidrro_el0' becomes 'svc #(base+N)' */

void    bsd_register(int nr, const struct sysent *e);   /* modules call this at init */
#define MACH_MAX 128
void    mach_register(int trap, sys_fn fn);              /* trap = positive number, i.e. -x16 */
void    mach_init_basic(void);                           /* mods/mach_basic.c */
void    bsd_init_basic(void);                           /* mods/bsd_basic.c */
void    bsd_init_shared_region(void);                    /* mods/shared_region.c: dyld shared cache mapping */
void    bsd_init_fs(void);                              /* mods/bsd_fs.c: files, stat, fcntl, misc process calls */
int64_t lin_ret(int64_t r);                             /* raw Linux result -> handler result (-darwin_errno on error) */
void    bsed_log(const char *fmt, ...);                 /* safe inside the trap handler */
struct image {
    uint64_t base;        /* in-memory address of the mach_header (what dyld wants on the stack) */
    uint64_t entry;       /* entry pc, slide applied */
    uint32_t filetype;
    int      has_main;    /* LC_MAIN => needs dyld */
    char     dylinker[256];
};
int     macho_load(const char *path, uint64_t slide, struct image *img);  /* core/macho.c */
int     commpage_init(void);                                               /* core/commpage.c */
int     macho_info(const char *path);                                      /* prints load commands */
int     install_trap(struct task *t);                   /* core/dispatch.c */
int64_t rawsys(int64_t nr, uint64_t a0, uint64_t a1, uint64_t a2,
               uint64_t a3, uint64_t a4, uint64_t a5);  /* the ONLY svc the filter allows */

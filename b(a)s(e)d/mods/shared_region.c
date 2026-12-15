#define _GNU_SOURCE
#include <string.h>
#include "bsed.h"

/* The dyld shared cache. Normally the kernel maps it into a "shared region"; here the syscalls map the
 * cache file ourselves at the addresses dyld asks for. Numbers/semantics: xnu-8019.61.5
 * bsd/vm/vm_unix.c and osfmk/vm/vm_shared_region.c; struct layouts: osfmk/mach/shared_region.h.
 *   294 shared_region_check_np(uint64_t *start)
 *   438 shared_region_map_and_slide_np(fd, count, mappings, slide, slide_info, slide_info_size)   old API: dyld picks the slide
 *   536 shared_region_map_and_slide_2_np(files_count, files, mappings_count, mappings)            new API: kernel picks the slide
 * With the new API we choose slide 0, so no pointer rebasing is needed. With the old API dyld has already
 * chosen a slide and we apply slide info v2 ourselves (v3 is arm64e-only and is reported, not handled). */
extern int64_t rawsys(int64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);

#define L_MMAP 222
#define L_MPROTECT 226
#define LX_MAP_FIXED_PRIVATE 0x12        /* MAP_PRIVATE | MAP_FIXED */
#define LX_MAP_FIXED_PRIVATE_ANON 0x32   /* + MAP_ANONYMOUS */
#define VM_PROT_ZF    0x10
#define VM_PROT_SLIDE 0x20

static uint64_t cache_base;   /* address of the first mapping once a cache is mapped; 0 = none */

struct sfm   { uint64_t addr, size, off; uint32_t max_prot, init_prot; };                       /* shared_file_mapping_np */
struct sms   { uint64_t addr, size, off, slide_size, slide_start; uint32_t max_prot, init_prot; }; /* ..._slide_np */
struct sfile { int32_t fd; uint32_t count, slide; };                                              /* shared_file_np */

static int64_t map_one(int fd, uint64_t addr, uint64_t size, uint64_t off, uint32_t max_prot, uint32_t init_prot, int writable) {
    int prot = (int)(init_prot & 7) | (writable ? 2 : 0);
    int64_t r;
    if (max_prot & VM_PROT_ZF) r = rawsys(L_MMAP, addr, size, (uint64_t)prot, LX_MAP_FIXED_PRIVATE_ANON, (uint64_t)-1, 0);
    else                       r = rawsys(L_MMAP, addr, size, (uint64_t)prot, LX_MAP_FIXED_PRIVATE, (uint64_t)fd, off);
    return (r < 0 && r >= -4095) ? r : 0;
}

struct slide2 { uint32_t version, page_size, page_starts_offset, page_starts_count, page_extras_offset, page_extras_count;
                uint64_t delta_mask, value_add; };

/* Same algorithm as the kernel's rebase_chain_64 / vm_shared_region_slide_page_v2. */
static int slide_v2(uint64_t map_addr, uint64_t map_size, const uint8_t *blob, uint32_t slide) {
    const struct slide2 *si = (const struct slide2 *)blob;
    if (si->version != 2) { bsed_log("[bsed] shared cache slide info version %ld not supported\n", (long)si->version); return -1; }
    const uint16_t *starts = (const uint16_t *)(blob + si->page_starts_offset);
    const uint16_t *extras = (const uint16_t *)(blob + si->page_extras_offset);
    uint64_t dm = si->delta_mask, vm = ~dm, va = si->value_add;
    unsigned dshift = (unsigned)__builtin_ctzll(dm) - 2;
    uint32_t psz = si->page_size;
    for (uint32_t pg = 0; pg < si->page_starts_count && (uint64_t)(pg + 1) * psz <= map_size; pg++) {
        uint16_t e = starts[pg];
        if (e == 0x4000) continue;                          /* DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE */
        uint8_t *page = (uint8_t *)(map_addr + (uint64_t)pg * psz);
        uint32_t ci = e & 0x3FF; int more = 1; int extra = (e & 0x8000) != 0;
        while (more) {
            uint16_t info = extra ? extras[ci] : e;
            uint32_t off = (uint32_t)((info & 0x3FF) << 2);
            uint32_t delta = 1;
            while (delta && off <= psz - 8) {
                uint64_t v; memcpy(&v, page + off, 8);
                delta = (uint32_t)((v & dm) >> dshift);
                v &= vm;
                if (v) v += va + slide;
                memcpy(page + off, &v, 8);
                off += delta;
            }
            if (extra) { more = !(info & 0x8000); ci++; } else more = 0;
        }
    }
    return 0;
}

static int64_t sys_check_np(struct task *t, const uint64_t a[6]) {
    (void)t;
    if (!a[0]) { cache_base = 0; return 0; }            /* NULL: dyld says it unmapped the region */
    if (!cache_base) return -22;                        /* EINVAL: no shared region populated */
    *(uint64_t *)a[0] = cache_base;
    return 0;
}

static int64_t sys_map_and_slide(struct task *t, const uint64_t a[6]) {
    (void)t;
    int fd = (int)a[0]; uint32_t n = (uint32_t)a[1]; const struct sfm *m = (const struct sfm *)a[2];
    uint32_t slide = (uint32_t)a[3]; const uint8_t *blob = (const uint8_t *)a[4]; uint64_t blob_size = a[5];
    int slide_idx = -1;
    if (slide && blob && blob_size) {
        for (uint32_t i = 0; i < n; i++) if (m[i].max_prot & VM_PROT_SLIDE) slide_idx = (int)i;
        if (slide_idx < 0) { bsed_log("[bsed] map_and_slide: slide requested but no mapping is flagged VM_PROT_SLIDE\n"); return -22; }
    }
    for (uint32_t i = 0; i < n; i++) {
        int64_t r = map_one(fd, m[i].addr, m[i].size, m[i].off, m[i].max_prot, m[i].init_prot, (int)i == slide_idx);
        if (r) return lin_ret(r);
    }
    if (slide_idx >= 0) {
        if (slide_v2(m[slide_idx].addr, m[slide_idx].size, blob, slide)) return -22;
        rawsys(L_MPROTECT, m[slide_idx].addr, m[slide_idx].size, m[slide_idx].init_prot & 7, 0, 0, 0);
    }
    cache_base = m[0].addr;
    return 0;
}

static int64_t sys_map_and_slide_2(struct task *t, const uint64_t a[6]) {
    (void)t;
    uint32_t nf = (uint32_t)a[0]; const struct sfile *f = (const struct sfile *)a[1];
    uint32_t n = (uint32_t)a[2]; const struct sms *m = (const struct sms *)a[3];
    /* iOS 15 caches are split into a main file plus sub-caches (".1", ".2", ...). Each file owns the next
     * sf_mappings_count entries of the one shared mappings array. */
    uint32_t next = 0;
    for (uint32_t fi = 0; fi < nf; fi++) {
        for (uint32_t k = 0; k < f[fi].count; k++, next++) {
            if (next >= n) { bsed_log("[bsed] map_and_slide_2: file mapping counts exceed %ld mappings\n", (long)n); return -22; }
            int64_t r = map_one(f[fi].fd, m[next].addr, m[next].size, m[next].off, m[next].max_prot, m[next].init_prot, 0);
            if (r) { bsed_log("[bsed] map_and_slide_2: mapping %ld of file %ld at 0x%lx failed (%ld)\n", (long)next, (long)fi, (long)m[next].addr, (long)r); return lin_ret(r); }
        }
    }
    if (next != n) bsed_log("[bsed] map_and_slide_2: warning, %ld of %ld mappings were assigned to files\n", (long)next, (long)n);
    cache_base = m[0].addr;     /* slide 0: the kernel would pick a random slide; dyld asks check_np for it afterwards */
    return 0;
}

static const struct { int nr; struct sysent e; } tab[] = {
    { 294, { "shared_region_check_np",           0, sys_check_np } },
    { 438, { "shared_region_map_and_slide_np",   0, sys_map_and_slide } },
    { 536, { "shared_region_map_and_slide_2_np", 0, sys_map_and_slide_2 } },
};

void bsd_init_shared_region(void) {
    for (unsigned i = 0; i < sizeof tab / sizeof tab[0]; i++) bsd_register(tab[i].nr, &tab[i].e);
}

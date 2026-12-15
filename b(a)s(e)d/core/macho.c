#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include "bsed.h"

struct mh64  { uint32_t magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved; };
struct lcmd  { uint32_t cmd, cmdsize; };
struct seg64 { uint32_t cmd, cmdsize; char segname[16]; uint64_t vmaddr, vmsize, fileoff, filesize;
               uint32_t maxprot, initprot, nsects, flags; };

#define MH_MAGIC_64   0xfeedfacfu
#define FAT_MAGIC_BE  0xbebafecau   /* 0xcafebabe read as little-endian */
#define CPU_ARM64     0x0100000cu
#define LC_SEGMENT_64 0x19u
#define LC_UNIXTHREAD 0x5u
#define LC_LOAD_DYLINKER 0xeu
#define LC_LOAD_DYLIB 0xcu
#define LC_LOAD_WEAK_DYLIB 0x80000018u
#define LC_REEXPORT_DYLIB 0x8000001fu
#define LC_MAIN 0x80000028u
#define PG 0xfffULL   /* Linux page granularity; Mach-O 16K alignment is a superset of this */

static uint32_t be32(const void *p) { const uint8_t *b = p; return b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]; }

/* Read a file; if it is a fat binary, return the arm64 slice (prefer subtype 0 over arm64e). */
static char *read_macho(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) { perror(path); return NULL; }
    struct stat st; fstat(fd, &st);
    char *buf = malloc(st.st_size);
    if (!buf || read(fd, buf, st.st_size) != st.st_size) { fprintf(stderr, "read failed: %s\n", path); close(fd); return NULL; }
    close(fd);
    if (*(uint32_t *)buf == FAT_MAGIC_BE) {
        uint32_t n = be32(buf + 4); char *best = NULL;
        for (uint32_t i = 0; i < n; i++) {
            char *fa = buf + 8 + i * 20;
            if (be32(fa) != CPU_ARM64) continue;
            if (!best || (be32(fa + 4) & 0xffffff) == 0) best = buf + be32(fa + 8);
        }
        if (!best) { fprintf(stderr, "fat binary without arm64 slice\n"); return NULL; }
        buf = best;
    }
    struct mh64 *mh = (struct mh64 *)buf;
    if (mh->magic != MH_MAGIC_64 || mh->cputype != CPU_ARM64) { fprintf(stderr, "not an arm64 Mach-O: %s\n", path); return NULL; }
    return buf;
}

int macho_info(const char *path) {
    char *buf = read_macho(path);
    if (!buf) return -1;
    struct mh64 *mh = (struct mh64 *)buf;
    printf("filetype=%u subtype=0x%x flags=0x%x ncmds=%u\n", mh->filetype, mh->cpusubtype, mh->flags, mh->ncmds);
    char *p = buf + sizeof *mh;
    for (uint32_t i = 0; i < mh->ncmds; i++, p += ((struct lcmd *)p)->cmdsize) {
        struct lcmd *lc = (struct lcmd *)p;
        if (lc->cmd == LC_SEGMENT_64) {
            struct seg64 *s = (struct seg64 *)p;
            printf("  SEG %-16.16s vm=0x%llx+0x%llx file=0x%llx+0x%llx prot=%u/%u\n", s->segname,
                   (unsigned long long)s->vmaddr, (unsigned long long)s->vmsize,
                   (unsigned long long)s->fileoff, (unsigned long long)s->filesize, s->initprot, s->maxprot);
        } else if (lc->cmd == LC_UNIXTHREAD) {
            printf("  UNIXTHREAD pc=0x%llx\n", (unsigned long long)*(uint64_t *)(p + 16 + 256));
        } else if (lc->cmd == LC_MAIN) {
            printf("  MAIN entryoff=0x%llx\n", (unsigned long long)*(uint64_t *)(p + 8));
        } else if (lc->cmd == LC_LOAD_DYLINKER) {
            printf("  DYLINKER %s\n", p + *(uint32_t *)(p + 8));
        } else if (lc->cmd == LC_LOAD_DYLIB || lc->cmd == LC_LOAD_WEAK_DYLIB || lc->cmd == LC_REEXPORT_DYLIB) {
            printf("  DYLIB %s\n", p + *(uint32_t *)(p + 8));
        } else printf("  cmd 0x%x size %u\n", lc->cmd, lc->cmdsize);
    }
    return 0;
}

int macho_load(const char *path, uint64_t slide, struct image *img) {
    char *buf = read_macho(path);
    if (!buf) return -1;
    struct mh64 *mh = (struct mh64 *)buf;
    memset(img, 0, sizeof *img);
    img->filetype = mh->filetype;
    uint64_t pc = 0, entryoff = 0;
    unsigned long patched = 0;
    char *p = buf + sizeof *mh;
    for (uint32_t i = 0; i < mh->ncmds; i++, p += ((struct lcmd *)p)->cmdsize) {
        struct lcmd *lc = (struct lcmd *)p;
        if (lc->cmd == LC_SEGMENT_64) {
            struct seg64 *s = (struct seg64 *)p;
            if (!strncmp(s->segname, "__TEXT", 16)) img->base = s->vmaddr + slide;
            if (!s->vmsize || !strncmp(s->segname, "__PAGEZERO", 16)) continue;
            uint64_t va = s->vmaddr + slide;
            uint64_t a = va & ~PG, e = (va + s->vmsize + PG) & ~PG;
            void *r = mmap((void *)a, e - a, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
            if (r != (void *)a) { fprintf(stderr, "cannot map %.16s of %s at 0x%llx\n", s->segname, path, (unsigned long long)a); return -1; }
            memcpy((void *)va, buf + s->fileoff, s->filesize);
            if (s->initprot & 4) {
                /* tpidrro_el0 is read-only for EL0 on Linux: rewrite every 'mrs xN, tpidrro_el0'
                 * (0xD53BD060|N) in memory into 'svc #(TLS_SVC_BASE+N)'. Disk is untouched. */
                uint32_t *w = (uint32_t *)va;
                for (uint64_t k = 0; k < s->filesize / 4; k++)
                    if ((w[k] & 0xFFFFFFE0u) == 0xD53BD060u) {
                        unsigned rt = w[k] & 31;
                        w[k] = rt == 31 ? 0xD503201Fu : (0xD4000001u | ((TLS_SVC_BASE + rt) << 5));
                        patched++;
                    }
            }
            mprotect((void *)a, e - a, (int)s->initprot);   /* VM_PROT_* bits == PROT_* bits */
            if (s->initprot & 4) __builtin___clear_cache((char *)a, (char *)e);
        } else if (lc->cmd == LC_UNIXTHREAD) {
            pc = *(uint64_t *)(p + 16 + 256) + slide;   /* hdr(8) + flavor/count(8) + x0..x28,fp,lr,sp -> pc */
        } else if (lc->cmd == LC_MAIN) {
            entryoff = *(uint64_t *)(p + 8); img->has_main = 1;
        } else if (lc->cmd == LC_LOAD_DYLINKER) {
            strncpy(img->dylinker, p + *(uint32_t *)(p + 8), sizeof img->dylinker - 1);
        }
    }
    if (img->has_main) pc = img->base + entryoff;
    if (!pc) { fprintf(stderr, "no entry point in %s\n", path); return -1; }
    img->entry = pc;
    if (getenv("BSED_TRACE"))
        fprintf(stderr, "[bsed] loaded %s base=0x%llx entry=0x%llx patched %lu tpidrro_el0 reads\n", path,
                (unsigned long long)img->base, (unsigned long long)pc, patched);
    return 0;
}

/* dscfind: which dyld shared cache image contains an address?
 *   ./out/dscfind <main cache file> <addr> [addr...]
 * Reads dyld_cache_header / dyld_cache_image_info from the main (first) cache file and prints
 * "<path> + 0x<offset>" for the image whose start address is closest below each address.
 * Layout: dyld-852.2 dyld3/shared-cache/dyld_cache_format.h. The image table moved to
 * 0x1c0/0x1c4 in newer headers; both locations are tried and the one that looks sane is used. */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

struct img { uint64_t address, modTime, inode; uint32_t pathFileOffset, pad; };

static int sane(const uint8_t *f, size_t n, uint32_t off, uint32_t cnt) {
    if (!cnt || cnt > 100000 || (uint64_t)off + (uint64_t)cnt * sizeof(struct img) > n) return 0;
    const struct img *im = (const struct img *)(f + off);
    return (im[0].address >> 28) == 0x1 && im[0].pathFileOffset < n;
}

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: dscfind <main cache file> <addr>...\n"); return 2; }
    FILE *fp = fopen(argv[1], "rb");
    if (!fp) { perror(argv[1]); return 1; }
    fseek(fp, 0, SEEK_END); long n = ftell(fp); fseek(fp, 0, SEEK_SET);
    uint8_t *f = malloc(n);
    if (!f || fread(f, 1, n, fp) != (size_t)n) { fprintf(stderr, "read failed\n"); return 1; }
    uint32_t mappingOffset = *(uint32_t *)(f + 0x10);
    uint32_t off = 0, cnt = 0;
    if (mappingOffset >= 0x1c8 && sane(f, n, *(uint32_t *)(f + 0x1c0), *(uint32_t *)(f + 0x1c4))) {
        off = *(uint32_t *)(f + 0x1c0); cnt = *(uint32_t *)(f + 0x1c4);
    } else if (sane(f, n, *(uint32_t *)(f + 0x18), *(uint32_t *)(f + 0x1c))) {
        off = *(uint32_t *)(f + 0x18); cnt = *(uint32_t *)(f + 0x1c);
    } else { fprintf(stderr, "could not find a sane image table (magic %.16s, mappingOffset 0x%x)\n", f, mappingOffset); return 1; }
    const struct img *im = (const struct img *)(f + off);
    fprintf(stderr, "%u images, magic %.16s\n", cnt, f);
    for (int a = 2; a < argc; a++) {
        uint64_t addr = strtoull(argv[a], NULL, 0);
        const struct img *best = NULL;
        for (uint32_t i = 0; i < cnt; i++)
            if (im[i].address <= addr && (!best || im[i].address > best->address)) best = &im[i];
        if (!best) printf("0x%llx: no image\n", (unsigned long long)addr);
        else printf("0x%llx: %s + 0x%llx\n", (unsigned long long)addr, (char *)(f + best->pathFileOffset),
                    (unsigned long long)(addr - best->address));
    }
    return 0;
}

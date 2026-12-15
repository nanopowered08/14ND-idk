/* Emits a minimal static arm64 Mach-O: write(1,"hello from bsed\n",16); exit(0) via svc #0x80 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
int main(int argc, char **argv) {
    uint8_t f[440] = {0};
    uint32_t *w = (uint32_t *)f;
    /* mach_header_64 */
    w[0] = 0xfeedfacf; w[1] = 0x0100000c; w[2] = 0; w[3] = 2; w[4] = 2; w[5] = 72 + 288; w[6] = 0; w[7] = 0;
    /* LC_SEGMENT_64 __TEXT */
    uint8_t *p = f + 32;
    uint32_t *c = (uint32_t *)p; c[0] = 0x19; c[1] = 72;
    memcpy(p + 8, "__TEXT", 6);
    uint64_t *q = (uint64_t *)(p + 24);
    q[0] = 0x100000000ULL; q[1] = 0x4000; q[2] = 0; q[3] = sizeof f;
    uint32_t *r = (uint32_t *)(p + 56); r[0] = 5; r[1] = 5; r[2] = 0; r[3] = 0;
    /* LC_UNIXTHREAD */
    p += 72;
    c = (uint32_t *)p; c[0] = 5; c[1] = 288; c[2] = 6; c[3] = 68;
    *(uint64_t *)(p + 16 + 256) = 0x100000000ULL + 392;   /* pc */
    /* code at 392 */
    uint32_t code[8] = { 0xD2800020, 0x100000E1, 0xD2800202, 0xD2800090,
                         0xD4001001, 0xD2800000, 0xD2800030, 0xD4001001 };
    memcpy(f + 392, code, sizeof code);
    memcpy(f + 424, "hello from bsed\n", 16);
    FILE *o = fopen(argc > 1 ? argv[1] : "hello.macho", "wb");
    fwrite(f, 1, sizeof f, o); fclose(o);
    return 0;
}

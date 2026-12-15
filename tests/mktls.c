/* Static arm64 Mach-O: set TSD via private trap, read it back with mrs tpidrro_el0, exit(0) iff equal. */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
int main(int argc, char **argv) {
    uint8_t f[440] = {0};
    uint32_t *w = (uint32_t *)f;
    w[0] = 0xfeedfacf; w[1] = 0x0100000c; w[2] = 0; w[3] = 2; w[4] = 2; w[5] = 72 + 288;
    uint8_t *p = f + 32;
    uint32_t *c = (uint32_t *)p; c[0] = 0x19; c[1] = 72;
    memcpy(p + 8, "__TEXT", 6);
    uint64_t *q = (uint64_t *)(p + 24);
    q[0] = 0x100000000ULL; q[1] = 0x4000; q[2] = 0; q[3] = sizeof f;
    uint32_t *r = (uint32_t *)(p + 56); r[0] = 5; r[1] = 5;
    p += 72;
    c = (uint32_t *)p; c[0] = 5; c[1] = 288; c[2] = 6; c[3] = 68;
    *(uint64_t *)(p + 16 + 256) = 0x100000000ULL + 392;
    uint32_t code[] = {
        0xD2B7DDE3,  /* movz x3, #0xBEEF, lsl #16      */
        0xAA0303E0,  /* mov  x0, x3                    */
        0xD2820010,  /* movz x16, #0x1000 (SET_TSD)    */
        0xD4001001,  /* svc  #0x80                     */
        0xD53BD061,  /* mrs  x1, tpidrro_el0  <-- patched at load */
        0xEB03003F,  /* cmp  x1, x3 (subs xzr,x1,x3)   */
        0x9A9F07E0,  /* cset x0, ne                    */
        0xD2800030,  /* movz x16, #1 (exit)            */
        0xD4001001,  /* svc  #0x80                     */
    };
    memcpy(f + 392, code, sizeof code);
    FILE *o = fopen(argc > 1 ? argv[1] : "tls.macho", "wb");
    fwrite(f, 1, sizeof f, o); fclose(o);
    return 0;
}

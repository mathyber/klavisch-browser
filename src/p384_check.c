/* PC check of src/p384.c against BearSSL (tests/test_browser_p384.py).
   Prints one line per failure and "ok N" at the end. */
#include <stdio.h>
#include <string.h>
#include "bearssl.h"

extern const br_ec_impl browser_ec;

static unsigned long long state = 0x9e3779b97f4a7c15ull;
static unsigned rnd(void) { state ^= state << 13; state ^= state >> 7; state ^= state << 17; return (unsigned)state; }
static void fill(unsigned char *b, size_t n) { for (size_t i = 0; i < n; i++) b[i] = (unsigned char)rnd(); }

/* a scalar below the order: random bytes with the top byte cleared */
static void scalar(unsigned char *s, size_t n) { fill(s, n); s[0] &= 0x7f; if (!s[n-1]) s[n-1] = 1; }

int main(void) {
    const br_ec_impl *ref = &br_ec_prime_i31;
    int failures = 0, cases = 0;
    size_t glen;
    const unsigned char *g = ref->generator(BR_EC_secp384r1, &glen);
    for (int round = 0; round < 300; round++) {
        unsigned char k[48], x[48], y[48], A[97], B[97], mine[97], theirs[97];
        size_t xlen = round % 7 == 0 ? 1 + rnd() % 48 : 48, ylen = round % 11 == 0 ? 1 + rnd() % 48 : 48;
        scalar(k, 48); scalar(x, xlen); scalar(y, ylen);
        memcpy(A, g, 97);
        ref->mul(A, 97, k, 48, BR_EC_secp384r1);            /* a random point */
        int with_b = round % 3 == 0;
        if (with_b) { scalar(k, 48); memcpy(B, g, 97); ref->mul(B, 97, k, 48, BR_EC_secp384r1); }
        if (round == 5) memcpy(A, g, 97);                    /* A = G: x*G + y*G */
        memcpy(mine, A, 97); memcpy(theirs, A, 97);
        unsigned r1 = browser_ec.muladd(mine, with_b ? B : NULL, 97, x, xlen, y, ylen, BR_EC_secp384r1);
        unsigned r2 = ref->muladd(theirs, with_b ? B : NULL, 97, x, xlen, y, ylen, BR_EC_secp384r1);
        cases++;
        if (r1 != r2 || (r1 && memcmp(mine, theirs, 97))) { printf("muladd differs in round %d (%u %u)\n", round, r1, r2); failures++; }
    }
    /* A point off the curve is refused. */
    {
        unsigned char A[97], x[48] = {1}, y[48] = {1};
        memcpy(A, g, 97); A[96] ^= 1;
        cases++;
        if (browser_ec.muladd(A, NULL, 97, x, 48, y, 48, BR_EC_secp384r1)) { printf("off-curve point accepted\n"); failures++; }
    }
    /* x*A + y*G = infinity: A = G, x = n - y */
    {
        size_t olen;
        const unsigned char *order = ref->order(BR_EC_secp384r1, &olen);
        unsigned char A[97], x[48], y[48] = {0};
        y[47] = 5;
        memcpy(x, order, 48); x[47] -= 5;
        memcpy(A, g, 97);
        cases++;
        if (browser_ec.muladd(A, NULL, 97, x, 48, y, 48, BR_EC_secp384r1)) { printf("infinity not reported\n"); failures++; }
    }
    /* ECDSA: signatures made by BearSSL verify, damaged ones do not. */
    for (int round = 0; round < 40; round++) {
        unsigned char secret[48], pub[97], hash[48], sig[128];
        scalar(secret, 48); fill(hash, 48);
        br_ec_private_key sk = {BR_EC_secp384r1, secret, 48};
        size_t publen = br_ec_compute_pub(ref, NULL, pub, &sk);
        br_ec_public_key pk = {BR_EC_secp384r1, pub, publen};
        size_t siglen = br_ecdsa_i31_sign_asn1(ref, &br_sha384_vtable, hash, &sk, sig);
        cases++;
        if (!br_ecdsa_i31_vrfy_asn1(&browser_ec, hash, 48, &pk, sig, siglen)) { printf("good signature refused %d\n", round); failures++; }
        sig[siglen - 3] ^= 0x10;
        cases++;
        if (br_ecdsa_i31_vrfy_asn1(&browser_ec, hash, 48, &pk, sig, siglen)) { printf("bad signature accepted %d\n", round); failures++; }
    }
    /* Other curves still go to BearSSL. */
    {
        size_t len;
        const unsigned char *g256 = ref->generator(BR_EC_secp256r1, &len);
        unsigned char A[65], x[32] = {0}, y[32] = {0};
        memcpy(A, g256, 65); x[31] = 2; y[31] = 3;
        cases++;
        if (!browser_ec.muladd(A, NULL, 65, x, 32, y, 32, BR_EC_secp256r1)) { printf("P-256 muladd failed\n"); failures++; }
    }
    printf(failures ? "FAILED %d of %d\n" : "ok %d\n", failures ? failures : cases, cases);
    return failures != 0;
}

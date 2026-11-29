/* ECDSA P-384 for BROWSER.GO1, faster than BearSSL's generic ec_prime_i31.

   On the phone (~5 M instructions/s) BearSSL's P-384 verify takes about 12 s,
   and a server waits 10-15 s for the whole handshake. Only muladd (x*A + y*G,
   nearly all of an ECDSA verify) is done here; everything else, and every
   other curve, stays with br_ec_all_m31 (browser_ec below).

   Field: 12 little-endian 32-bit words, always fully reduced. A product is
   folded with 2^384 = 2^128 + 2^96 - 2^32 + 1 (mod p). Points: Jacobian
   (X, Y, Z), a = -3. muladd walks both scalars together in 4-bit windows:
   4 doublings, then one addition from 1A..15A (made per call) and one from
   1G..15G (constants below, affine). Public data only (signature checks), so
   nothing here needs to be constant-time. Compiled in ARM state with BearSSL
   (UMULL). tests/test_browser_p384.py checks it against BearSSL and Python. */
#include "bearssl.h"

typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t s64;
typedef u32 fe[12];

static const fe P = {0xffffffff, 0, 0, 0xffffffff, 0xfffffffe, 0xffffffff, 0xffffffff, 0xffffffff,
                     0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff};
static const fe B = {0xd3ec2aef, 0x2a85c8ed, 0x8a2ed19d, 0xc656398d, 0x5013875a, 0x0314088f,
                     0xfe814112, 0x181d9c6e, 0xe3f82d19, 0x988e056b, 0xe23ee7e4, 0xb3312fa7};

/* kG for k = 1..15, affine. */
static const struct { fe x, y; } G_TABLE[15] = {
    {{0x72760ab7, 0x3a545e38, 0xbf55296c, 0x5502f25d, 0x82542a38, 0x59f741e0, 0x8ba79b98, 0x6e1d3b62, 0xf320ad74, 0x8eb1c71e, 0xbe8b0537, 0xaa87ca22},
     {0x90ea0e5f, 0x7a431d7c, 0x1d7e819d, 0x0a60b1ce, 0xb5f0b8c0, 0xe9da3113, 0x289a147c, 0xf8f41dbd, 0x9292dc29, 0x5d9e98bf, 0x96262c6f, 0x3617de4a}},
    {{0x5295df61, 0x5b96a9c7, 0xbe0e64f8, 0x4fe0e86e, 0x9fb96e9e, 0x51d207d1, 0xa6f434d6, 0x89025959, 0xc55b97f0, 0x69260045, 0x7ba3d2d9, 0x08d99905},
     {0x0a940e80, 0x61501e70, 0x4d39e22d, 0x5ffd43e9, 0x256ab425, 0x904e505f, 0xbc6cc43e, 0xb275d875, 0xfd6dba74, 0xb7bfe8df, 0x5b1b3ced, 0x8e80f1fa}},
    {{0x0500c831, 0x02d7e5c7, 0x5026580d, 0xb408bbae, 0xd3566da6, 0xbea4f240, 0x202dcd06, 0xcb9d3910, 0x5fdc7d98, 0x64793c7e, 0x606ffa14, 0x077a41d4},
     {0x0a2f1df1, 0xb65f2860, 0xe4b5d298, 0xc24abd6b, 0xdc111eac, 0xf7684c0e, 0x85115aa5, 0x8520b41c, 0x02a9fc99, 0x7d0bbe96, 0x0b0c4283, 0xc995f7ca}},
    {{0xc63e1835, 0xe1efd631, 0x7e3a5120, 0x1589a159, 0x51dcfc9d, 0xa55dc8ad, 0x0b4ca0ac, 0x97e709bd, 0x77321deb, 0xc1c8aad9, 0x52ac9298, 0x138251cd},
     {0xb270ed67, 0x549f1c02, 0x37bba569, 0xed7387be, 0x792aa4dc, 0xab0e63cf, 0x8abc09f3, 0x6dc45d91, 0x81ab5661, 0x31e8a281, 0x69a62e16, 0xcacae298}},
    {{0x836d84bc, 0x0abcdbc3, 0x1ca297e6, 0x37882f4a, 0xe56583b0, 0x4f6661cb, 0xbff98fc5, 0xf208e51d, 0xa025e467, 0x573cac5e, 0xc251c777, 0x11de24a2},
     {0xe6c1713a, 0x184414ab, 0x0ae8fb33, 0x3177686d, 0xb6901aeb, 0x8c986533, 0x54d5dee8, 0x284b4477, 0x0a00e7c5, 0x0f5837e9, 0x7440f92d, 0x8fa696c7}},
    {{0x4e35c5df, 0x0937f085, 0x02ff30e5, 0x21317d72, 0x62573830, 0x1cbd41f2, 0x7f0f5da5, 0xc33ebcbb, 0x6f2d15d3, 0x226fe0d2, 0xd064d2b2, 0x627be1ac},
     {0xd3f0f934, 0x1733a408, 0x84e16531, 0x04c45b8d, 0x37154416, 0x99864f61, 0x644f774c, 0xb2c95352, 0xc14f1575, 0x1be6dda6, 0xb3f8b1c2, 0x09766a4c}},
    {{0x8fb6d0e1, 0x040f05b4, 0x55b9ebb2, 0x8b05526f, 0xfa7b1c50, 0x2d58cc9d, 0xfbea5ffa, 0xad6fe997, 0x234edffe, 0xf29f8ebf, 0x65ce4788, 0x283c1d73},
     {0xc512ef8c, 0x64664cda, 0x32a78f9e, 0x30d84ede, 0x1dbd2256, 0xd9c92cd0, 0xed799729, 0x1a61d867, 0x8c169047, 0xba52efdb, 0x61e41b88, 0x9475c990}},
    {{0xd822c87d, 0xe6e9b269, 0xf403d5ec, 0x5a3258d6, 0x256f11fb, 0x900c3c73, 0xbe58190a, 0x45bf227f, 0xa6fa3834, 0x75114297, 0xa596e0be, 0x1692778e},
     {0x022b0ad2, 0x6f6abfa4, 0xcdd1708d, 0x6bade1e9, 0xec0eec19, 0xbd1c30c2, 0x6d521cd4, 0x22554adc, 0x3db8fd0e, 0x835388ba, 0x00d4106a, 0xdcd23657}},
    {{0x1079118b, 0x5c55e446, 0xfee2b953, 0xc388528b, 0x85fb6e21, 0xc6cb1ee2, 0x1e6fd3ba, 0x2216f729, 0xb025b78f, 0xf1bf29b8, 0x049bcb3e, 0x8f0a39a4},
     {0xac664af8, 0x262da4f9, 0xdfd51b68, 0x9e743efe, 0xaed9b302, 0xb7678854, 0xa3c400c6, 0x9a9b3d7c, 0x22c3a979, 0x452c4a53, 0x38b601d6, 0x62c77e14}},
    {{0x186658fb, 0xa9cb2d13, 0x507bf91a, 0xed8e85ab, 0x291238cc, 0x931d5c29, 0xb79b9e88, 0x4f372d90, 0xef4fde86, 0x678d29d6, 0x3bd67eec, 0xa669c556},
     {0xb73a21dd, 0x97784f6a, 0x248288d9, 0x296d8195, 0xc3b705a8, 0xc502df78, 0x0c183c31, 0xf7011955, 0xb5f0ecdd, 0x22d9083d, 0xe7c1279f, 0xa988b72a}},
    {{0x55b4ddd8, 0x26356f3b, 0x3afb81d6, 0x4749b66e, 0x892d3f8c, 0x56c9fd14, 0x5837c374, 0x7fe935ed, 0x904816c5, 0xda1eeec2, 0x7da7b998, 0x099056e2},
     {0x38c5e0bb, 0x7d5dba81, 0x63aaff35, 0x5466d512, 0x1b52a325, 0x43ff93f4, 0xdfc363fd, 0x6fc4eed8, 0x4ac5e039, 0x68850554, 0x4e30ab96, 0x2e4c0c23}},
    {{0x7d2a7022, 0x66da2ea7, 0xda817cb4, 0xda4a5e22, 0x1a481406, 0x648af269, 0x1f6d0e21, 0x8c2ed5e4, 0xdcf683d0, 0xab3ac421, 0x9bd49289, 0x952a7a34},
     {0xe21bd16e, 0x9ef6bacc, 0x89743e22, 0x031aa645, 0x6196b50d, 0xb9028b09, 0xce18a0eb, 0x09fb8036, 0xe6f66f2e, 0x63052dea, 0x84b5bc05, 0xa0320faf}},
    {{0x3b5cbce7, 0xaaf1ca1e, 0xabd99f1b, 0x9ee5f441, 0xf0f11c13, 0x6267bcd1, 0xf01f873f, 0x9632bff9, 0x2ffcc6ab, 0xafdaf500, 0xb67aea5b, 0xa567ba97},
     {0x36f429cc, 0x6423a127, 0x72218a7d, 0x776bcb82, 0x57857d66, 0x86329be0, 0x46932ec0, 0x51855950, 0xaf164ecc, 0x644e4147, 0x989f3318, 0xde1b38b3}},
    {{0xf0f59ea0, 0x37209acc, 0xbc02de66, 0x41aba24d, 0x651cca2c, 0x5de541eb, 0xd23e7dc9, 0x877b1dff, 0x1b89d2b0, 0x6bbeac48, 0x44fbc239, 0xe8c8f94d},
     {0x1b67b888, 0xd7ee5c9e, 0x5509de22, 0xfc468ba0, 0xa09d0f48, 0xc8319413, 0xe7728d79, 0x33b86191, 0xde52c8a9, 0x932bcbf6, 0x56fc8ae0, 0x891ae443}},
    {{0x9606860b, 0x4b88701a, 0x10b6383b, 0xa849557a, 0xda7c4e9c, 0x5b21f9f7, 0xfff01c20, 0x22a94156, 0xd8135255, 0x8cc15c11, 0xb32b0105, 0xb3d13fc8},
     {0x33f7bd62, 0x985d588d, 0xb284af50, 0x838d24f8, 0x73dfbfd9, 0x84d11143, 0x1d749af4, 0xeebac4a1, 0x36164b1b, 0x1b049b25, 0xdf9162a6, 0x152919e7}},
};

static void fe_copy(fe r, const fe a) { for (int i = 0; i < 12; i++) r[i] = a[i]; }
static void fe_one(fe r) { for (int i = 0; i < 12; i++) r[i] = 0; r[0] = 1; }
static int fe_is_zero(const fe a) { u32 t = 0; for (int i = 0; i < 12; i++) t |= a[i]; return !t; }
static int fe_equal(const fe a, const fe b) { u32 t = 0; for (int i = 0; i < 12; i++) t |= a[i] ^ b[i]; return !t; }

/* a >= p */
static int fe_ge_p(const fe a) {
    for (int i = 11; i >= 0; i--) if (a[i] != P[i]) return a[i] > P[i];
    return 1;
}

static u32 sub_raw(fe r, const fe a, const fe b) {
    u32 borrow = 0;
    for (int i = 0; i < 12; i++) {
        u64 d = (u64)a[i] - b[i] - borrow;
        r[i] = (u32)d;
        borrow = (u32)(d >> 32) & 1;
    }
    return borrow;
}

static u32 add_raw(fe r, const fe a, const fe b) {
    u64 carry = 0;
    for (int i = 0; i < 12; i++) {
        carry += (u64)a[i] + b[i];
        r[i] = (u32)carry;
        carry >>= 32;
    }
    return (u32)carry;
}

static void fe_add(fe r, const fe a, const fe b) {
    if (add_raw(r, a, b) || fe_ge_p(r)) sub_raw(r, r, P);
}

static void fe_sub(fe r, const fe a, const fe b) {
    if (sub_raw(r, a, b)) add_raw(r, r, P);
}

/* r = t mod p, t of 24 words. The NIST fast reduction for P-384 (FIPS 186-4
   D.2.4): t + 2s1 + s2 + s3 + s4 + s5 + s6 - d1 - d2 - d3, word by word;
   then the few bits above 2^384 are folded with 2^384 = 2^128 + 2^96 - 2^32 + 1. */
static void fe_reduce(fe r, const u32 *t) {
    s64 s[17];
    s64 c12 = t[12], c13 = t[13], c14 = t[14], c15 = t[15], c16 = t[16], c17 = t[17],
        c18 = t[18], c19 = t[19], c20 = t[20], c21 = t[21], c22 = t[22], c23 = t[23];
    s[0]  = (s64)t[0]  + c12 + c21 + c20 - c23;
    s[1]  = (s64)t[1]  + c13 + c22 + c23 - c12 - c20;
    s[2]  = (s64)t[2]  + c14 + c23 - c13 - c21;
    s[3]  = (s64)t[3]  + c15 + c12 + c20 + c21 - c14 - c22 - c23;
    s[4]  = (s64)t[4]  + 2*c21 + c16 + c13 + c12 + c20 + c22 - c15 - 2*c23;
    s[5]  = (s64)t[5]  + 2*c22 + c17 + c14 + c13 + c21 + c23 - c16;
    s[6]  = (s64)t[6]  + 2*c23 + c18 + c15 + c14 + c22 - c17;
    s[7]  = (s64)t[7]  + c19 + c16 + c15 + c23 - c18;
    s[8]  = (s64)t[8]  + c20 + c17 + c16 - c19;
    s[9]  = (s64)t[9]  + c21 + c18 + c17 - c20;
    s[10] = (s64)t[10] + c22 + c19 + c18 - c21;
    s[11] = (s64)t[11] + c23 + c20 + c19 - c22;
    for (int i = 12; i < 17; i++) s[i] = 0;
    for (;;) {
        s64 carry = 0;
        for (int i = 0; i < 16; i++) {
            s[i] += carry;
            carry = s[i] >> 32;  /* arithmetic: a word may be negative */
            s[i] &= 0xffffffff;
        }
        s[16] += carry;
        int high = 0;
        for (int j = 16; j >= 12; j--) {
            s64 h = s[j];
            if (!h) continue;
            high = 1;
            s[j] = 0;
            s[j - 12] += h; s[j - 11] -= h; s[j - 9] += h; s[j - 8] += h;
        }
        if (!high) break;
    }
    for (int i = 0; i < 12; i++) r[i] = (u32)s[i];
    if (fe_ge_p(r)) sub_raw(r, r, P);
}

static void fe_mul(fe r, const fe a, const fe b) {
    u32 t[24];
    u64 acc = 0;
    u32 top = 0;
    for (int k = 0; k < 23; k++) {
        int i = k < 12 ? 0 : k - 11, end = k < 12 ? k : 11;
        for (; i <= end; i++) {
            u64 product = (u64)a[i] * b[k - i];
            acc += product;
            top += acc < product;
        }
        t[k] = (u32)acc;
        acc = (acc >> 32) | ((u64)top << 32);
        top = 0;
    }
    t[23] = (u32)acc;
    fe_reduce(r, t);
}

static void fe_sqr(fe r, const fe a) {
    u32 t[24];
    u64 acc = 0;
    u32 top = 0;
    for (int k = 0; k < 23; k++) {
        int i = k < 12 ? 0 : k - 11, j = k - i;
        u64 lo = 0;
        u32 hi = 0;  /* the cross products a[i]*a[j], i < j, counted twice */
        for (; i < j; i++, j--) {
            u64 product = (u64)a[i] * a[j];
            lo += product;
            hi += lo < product;
        }
        hi = hi << 1 | (u32)(lo >> 63);
        lo <<= 1;
        if (i == j) {
            u64 product = (u64)a[i] * a[i];
            lo += product;
            hi += lo < product;
        }
        acc += lo;
        top += hi + (acc < lo);
        t[k] = (u32)acc;
        acc = (acc >> 32) | ((u64)top << 32);
        top = 0;
    }
    t[23] = (u32)acc;
    fe_reduce(r, t);
}

/* r = a^(p-2) = 1/a */
static void fe_inv(fe r, const fe a) {
    fe x;
    fe_copy(x, a);
    int started = 0;
    for (int word = 11; word >= 0; word--) {
        u32 e = word == 0 ? P[0] - 2 : P[word];
        for (int bit = 31; bit >= 0; bit--) {
            int set = (e >> bit) & 1;
            if (!started) { started = set; continue; }  /* x = a stands for the leading 1 */
            fe_sqr(x, x);
            if (set) fe_mul(x, x, a);
        }
    }
    fe_copy(r, x);
}

typedef struct { fe x, y, z; } point;  /* z = 0: the point at infinity */

static void point_double(point *q) {
    if (fe_is_zero(q->z)) return;
    fe delta, gamma, beta, alpha, t, u;
    fe_sqr(delta, q->z);
    fe_sqr(gamma, q->y);
    fe_mul(beta, q->x, gamma);
    fe_sub(t, q->x, delta);
    fe_add(u, q->x, delta);
    fe_mul(alpha, t, u);
    fe_add(t, alpha, alpha);
    fe_add(alpha, alpha, t);                        /* alpha = 3(x - delta)(x + delta) */
    fe_add(t, q->y, q->z);
    fe_sqr(t, t);
    fe_sub(t, t, gamma);
    fe_sub(q->z, t, delta);                         /* z = (y + z)^2 - gamma - delta */
    fe_add(beta, beta, beta);
    fe_add(beta, beta, beta);                       /* 4 beta */
    fe_sqr(q->x, alpha);
    fe_add(t, beta, beta);
    fe_sub(q->x, q->x, t);                          /* x = alpha^2 - 8 beta */
    fe_sub(t, beta, q->x);
    fe_mul(t, alpha, t);
    fe_sqr(gamma, gamma);
    fe_add(gamma, gamma, gamma);
    fe_add(gamma, gamma, gamma);
    fe_add(gamma, gamma, gamma);
    fe_sub(q->y, t, gamma);                         /* y = alpha(4 beta - x) - 8 gamma^2 */
}

/* p += q; with affine set, q->z is taken as 1 and not read. */
static void point_add(point *p, const point *q, int affine) {
    if (!affine && fe_is_zero(q->z)) return;
    if (fe_is_zero(p->z)) {
        fe_copy(p->x, q->x);
        fe_copy(p->y, q->y);
        if (affine) fe_one(p->z); else fe_copy(p->z, q->z);
        return;
    }
    fe z1z1, z2z2, u1, u2, s1, s2, h, r, i, j, v, t;
    fe_sqr(z1z1, p->z);
    if (affine) {
        fe_copy(u1, p->x);
        fe_copy(s1, p->y);
    } else {
        fe_sqr(z2z2, q->z);
        fe_mul(u1, p->x, z2z2);
        fe_mul(s1, p->y, q->z);
        fe_mul(s1, s1, z2z2);
    }
    /* u1, s1 belong to p, u2, s2 to q */
    fe_mul(u2, q->x, z1z1);
    fe_mul(s2, q->y, p->z);
    fe_mul(s2, s2, z1z1);
    fe_sub(h, u2, u1);
    fe_sub(r, s2, s1);
    if (fe_is_zero(h)) {
        if (fe_is_zero(r)) {  /* p == q */
            point same;
            fe_copy(same.x, q->x);
            fe_copy(same.y, q->y);
            if (affine) fe_one(same.z); else fe_copy(same.z, q->z);
            point_double(&same);
            *p = same;
        } else {
            for (int k = 0; k < 12; k++) p->z[k] = 0;  /* p == -q */
        }
        return;
    }
    fe_add(i, h, h);
    fe_sqr(i, i);                                    /* I = (2H)^2 */
    fe_mul(j, h, i);                                 /* J = H*I */
    fe_add(r, r, r);                                 /* r = 2(S2 - S1) */
    fe_mul(v, u1, i);                                /* V = U1*I */
    fe_sqr(t, r);
    fe_sub(t, t, j);
    fe_sub(t, t, v);
    fe_sub(t, t, v);                                 /* X3 = r^2 - J - 2V */
    fe_sub(v, v, t);
    fe_mul(v, r, v);
    fe_mul(s1, s1, j);
    fe_add(s1, s1, s1);
    fe_sub(p->y, v, s1);                             /* Y3 = r(V - X3) - 2 S1 J */
    fe_copy(p->x, t);
    if (affine) {
        fe_add(t, p->z, h);
        fe_sqr(t, t);
        fe_sub(t, t, z1z1);
        fe_sqr(u1, h);
        fe_sub(p->z, t, u1);                         /* Z3 = (Z1 + H)^2 - Z1Z1 - H^2 */
    } else {
        fe_add(t, p->z, q->z);
        fe_sqr(t, t);
        fe_sub(t, t, z1z1);
        fe_sub(t, t, z2z2);
        fe_mul(p->z, t, h);                          /* Z3 = ((Z1 + Z2)^2 - Z1Z1 - Z2Z2) H */
    }
}

static void fe_decode(fe r, const unsigned char *b) {
    for (int i = 0; i < 12; i++) {
        const unsigned char *w = b + 44 - 4 * i;
        r[i] = (u32)w[0] << 24 | (u32)w[1] << 16 | (u32)w[2] << 8 | w[3];
    }
}

static void fe_encode(unsigned char *b, const fe a) {
    for (int i = 0; i < 12; i++) {
        unsigned char *w = b + 44 - 4 * i;
        w[0] = (unsigned char)(a[i] >> 24);
        w[1] = (unsigned char)(a[i] >> 16);
        w[2] = (unsigned char)(a[i] >> 8);
        w[3] = (unsigned char)a[i];
    }
}

/* An uncompressed point on the curve y^2 = x^3 - 3x + b, z = 1. */
static int decode_point(point *q, const unsigned char *b, size_t len) {
    if (len != 97 || b[0] != 4) return 0;
    fe_decode(q->x, b + 1);
    fe_decode(q->y, b + 49);
    if (fe_ge_p(q->x) || fe_ge_p(q->y)) return 0;
    fe l, r;
    fe_sqr(l, q->y);
    fe_sqr(r, q->x);
    fe_mul(r, r, q->x);
    fe_sub(r, r, q->x);
    fe_sub(r, r, q->x);
    fe_sub(r, r, q->x);
    fe_add(r, r, B);
    fe_one(q->z);
    return fe_equal(l, r);
}

/* 4-bit digit `index` (0 = lowest) of a big-endian scalar */
static unsigned nibble(const unsigned char *s, size_t len, size_t index) {
    size_t byte = index / 2;
    if (byte >= len) return 0;
    unsigned v = s[len - 1 - byte];
    return index & 1 ? v >> 4 : v & 15;
}

/* Multiples 1..15 of an affine point. */
static void make_table(point *table, const point *a) {
    table[0] = *a;
    table[1] = *a;
    point_double(&table[1]);
    for (int k = 2; k < 15; k++) {
        table[k] = table[k - 1];
        point_add(&table[k], a, 1);
    }
}

/* A = x*A + y*B (B = 0: the generator), A and B 97-byte uncompressed points;
   0 for a point not on the curve or a result at infinity. */
static uint32_t p384_muladd(unsigned char *A, const unsigned char *Bp, size_t len,
                            const unsigned char *x, size_t xlen, const unsigned char *y, size_t ylen) {
    /* Only the GO1 main task calls this. Initialised: GO1 programs take .bss
       from the main source only (tools/native_app.py), not libraries. */
    static point table[15] = {{{1}}}, other[15] = {{{1}}};
    point a, b, acc;
    if (!decode_point(&a, A, len)) return 0;
    if (Bp && !decode_point(&b, Bp, len)) return 0;
    make_table(table, &a);
    if (Bp) make_table(other, &b);
    for (int i = 0; i < 12; i++) acc.z[i] = 0;
    size_t nibbles = 2 * (xlen > ylen ? xlen : ylen);
    for (size_t n = nibbles; n-- > 0;) {
        for (int d = 0; d < 4; d++) point_double(&acc);
        unsigned u = nibble(x, xlen, n), v = nibble(y, ylen, n);
        if (u) point_add(&acc, &table[u - 1], 0);
        if (v) {
            if (Bp) point_add(&acc, &other[v - 1], 0);
            else {
                point g;
                fe_copy(g.x, G_TABLE[v - 1].x);
                fe_copy(g.y, G_TABLE[v - 1].y);
                point_add(&acc, &g, 1);
            }
        }
    }
    if (fe_is_zero(acc.z)) return 0;
    fe zi, zi2;
    fe_inv(zi, acc.z);
    fe_sqr(zi2, zi);
    fe_mul(acc.x, acc.x, zi2);
    fe_mul(zi2, zi2, zi);
    fe_mul(acc.y, acc.y, zi2);
    A[0] = 4;
    fe_encode(A + 1, acc.x);
    fe_encode(A + 49, acc.y);
    return 1;
}

static uint32_t browser_muladd(unsigned char *A, const unsigned char *Bp, size_t len,
                               const unsigned char *x, size_t xlen, const unsigned char *y, size_t ylen, int curve) {
    if (curve == BR_EC_secp384r1) return p384_muladd(A, Bp, len, x, xlen, y, ylen);
    return br_ec_all_m31.muladd(A, Bp, len, x, xlen, y, ylen, curve);
}

static const unsigned char *browser_generator(int curve, size_t *len) { return br_ec_all_m31.generator(curve, len); }
static const unsigned char *browser_order(int curve, size_t *len) { return br_ec_all_m31.order(curve, len); }
static size_t browser_xoff(int curve, size_t *len) { return br_ec_all_m31.xoff(curve, len); }
static uint32_t browser_mul(unsigned char *G, size_t Glen, const unsigned char *x, size_t xlen, int curve) {
    return br_ec_all_m31.mul(G, Glen, x, xlen, curve);
}
static size_t browser_mulgen(unsigned char *R, const unsigned char *x, size_t xlen, int curve) {
    return br_ec_all_m31.mulgen(R, x, xlen, curve);
}

/* br_ec_all_m31 with the P-384 muladd above. */
const br_ec_impl browser_ec = {
    (uint32_t)0x23800000,  /* the curves of br_ec_all_m31 */
    &browser_generator, &browser_order, &browser_xoff, &browser_mul, &browser_mulgen, &browser_muladd
};

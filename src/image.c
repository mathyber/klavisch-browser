/* Image decoding for the browser: JPEG (baseline, and the first DC scan of a
   progressive one), PNG (not interlaced) and GIF (the first frame), scaled
   down with a box filter to fit, as RGB565. Also the inflate that compressed
   pages use. Compiled in ARM state (tools/build_browser.py): Thumb on ARMv4T
   has 8 low registers and spills these loops to the stack.

   Cost on the phone (about 5 million instructions a second) decides the
   approach. A large JPEG is decoded at 1/8 scale: each 8x8 block becomes one
   pixel, its DC coefficient, with no inverse DCT; only images under 8 x 85
   pixels wide get the full inverse DCT. A progressive JPEG gives the same
   1/8 image from its first scan; the rest of the file is not read. */
#include <stddef.h>
#include "image.h"

void *memcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);

typedef unsigned u32;
typedef int i32;
typedef unsigned short u16;
typedef short i16;
typedef unsigned char u8;

static u32 rd16be(const u8 *p) { return (u32)p[0] << 8 | p[1]; }
static u32 rd32be(const u8 *p) { return rd16be(p) << 16 | rd16be(p+2); }
static u32 rd16le(const u8 *p) { return (u32)p[1] << 8 | p[0]; }
static u32 clamp8(i32 v) { return v < 0 ? 0 : v > 255 ? 255 : (u32)v; }

/* ---------- inflate ---------- */

typedef struct { u16 count[16], symbol[320]; } Huffman;
typedef struct {
    const u8 *in;
    u32 length, pos, buffer, count, error;
    u8 *window;
    u32 out, flushed, stopped;
    InflateSink sink;
    void *context;
} Inflate;

static u32 z_bits(Inflate *z, u32 need) {
    while (z->count < need) {
        if (z->pos >= z->length) { z->error = 1; return 0; }
        z->buffer |= (u32)z->in[z->pos++] << z->count;
        z->count += 8;
    }
    u32 v = z->buffer & ((1u << need)-1);
    z->buffer >>= need;
    z->count -= need;
    return v;
}

/* Hands the output not yet delivered to the sink (it is still in the window). */
static void z_flush(Inflate *z) {
    while (z->flushed < z->out && !z->stopped) {
        u32 at = z->flushed & 32767, n = z->out-z->flushed;
        if (n > 32768-at) n = 32768-at;
        if (z->sink(z->window+at, n, z->context)) z->stopped = 1;
        z->flushed += n;
    }
}

static void z_put(Inflate *z, u32 b) {
    z->window[z->out++ & 32767] = (u8)b;
    if (z->out-z->flushed >= 16384) z_flush(z);
}

static int z_huffman(Huffman *h, const u8 *lengths, u32 n) {
    u16 offs[16];
    for (u32 i = 0; i < 16; i++) h->count[i] = 0;
    for (u32 i = 0; i < n; i++) h->count[lengths[i]]++;
    if (h->count[0] == n) return 0;
    int left = 1;
    for (u32 i = 1; i < 16; i++) { left <<= 1; left -= h->count[i]; if (left < 0) return -1; }
    offs[1] = 0;
    for (u32 i = 1; i < 15; i++) offs[i+1] = (u16)(offs[i]+h->count[i]);
    for (u32 i = 0; i < n; i++) if (lengths[i]) h->symbol[offs[lengths[i]]++] = (u16)i;
    return left;
}

static int z_decode(Inflate *z, const Huffman *h) {
    int code = 0, first = 0, index = 0;
    for (u32 len = 1; len < 16; len++) {
        code |= (int)z_bits(z, 1);
        int count = h->count[len];
        if (code-count < first) return h->symbol[index+(code-first)];
        index += count; first += count;
        first <<= 1; code <<= 1;
        if (z->error) return -1;
    }
    return -1;
}

static const u16 length_base[29] = {3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
static const u8 length_extra[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
static const u16 dist_base[30] = {1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073,
                                  4097, 6145, 8193, 12289, 16385, 24577};
static const u8 dist_extra[30] = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};

static int z_codes(Inflate *z, const Huffman *lengths, const Huffman *distances) {
    for (;;) {
        int symbol = z_decode(z, lengths);
        if (symbol < 0 || z->error) return -1;
        if (symbol < 256) { z_put(z, (u32)symbol); if (z->stopped) return 0; continue; }
        if (symbol == 256) return 0;
        symbol -= 257;
        if (symbol >= 29) return -1;
        u32 len = length_base[symbol]+z_bits(z, length_extra[symbol]);
        int d = z_decode(z, distances);
        if (d < 0 || d >= 30) return -1;
        u32 dist = dist_base[d]+z_bits(z, dist_extra[d]);
        if (z->error || dist > z->out || dist > 32768) return -1;
        while (len--) z_put(z, z->window[(z->out-dist) & 32767]);
        if (z->stopped) return 0;
    }
}

static Huffman fixed_lengths, fixed_distances, dyn_lengths, dyn_distances;

static int z_blocks(Inflate *z) {
    static int fixed_ready;
    if (!fixed_ready) {
        u8 l[288];
        u32 i = 0;
        for (; i < 144; i++) l[i] = 8;
        for (; i < 256; i++) l[i] = 9;
        for (; i < 280; i++) l[i] = 7;
        for (; i < 288; i++) l[i] = 8;
        z_huffman(&fixed_lengths, l, 288);
        for (i = 0; i < 30; i++) l[i] = 5;
        z_huffman(&fixed_distances, l, 30);
        fixed_ready = 1;
    }
    u32 last;
    do {
        last = z_bits(z, 1);
        u32 type = z_bits(z, 2);
        if (z->error) return -1;
        if (type == 0) {
            z->buffer = 0; z->count = 0;
            if (z->pos+4 > z->length) return -1;
            u32 len = z->in[z->pos] | (u32)z->in[z->pos+1] << 8;
            z->pos += 4;
            if (z->pos+len > z->length) return -1;
            while (len--) { z_put(z, z->in[z->pos++]); if (z->stopped) return 0; }
        } else if (type == 1) {
            if (z_codes(z, &fixed_lengths, &fixed_distances)) return -1;
        } else if (type == 2) {
            static const u8 order[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
            u8 l[320];
            u32 nlen = z_bits(z, 5)+257, ndist = z_bits(z, 5)+1, ncode = z_bits(z, 4)+4;
            if (nlen > 286 || ndist > 30) return -1;
            for (u32 i = 0; i < 19; i++) l[order[i]] = (u8)(i < ncode ? z_bits(z, 3) : 0);
            if (z_huffman(&dyn_lengths, l, 19) != 0) return -1;
            for (u32 i = 0; i < nlen+ndist;) {
                int symbol = z_decode(z, &dyn_lengths);
                if (symbol < 0) return -1;
                if (symbol < 16) { l[i++] = (u8)symbol; continue; }
                u32 len = 0, repeat;
                if (symbol == 16) { if (!i) return -1; len = l[i-1]; repeat = 3+z_bits(z, 2); }
                else if (symbol == 17) repeat = 3+z_bits(z, 3);
                else repeat = 11+z_bits(z, 7);
                if (i+repeat > nlen+ndist) return -1;
                while (repeat--) l[i++] = (u8)len;
            }
            if (!l[256]) return -1;
            if (z_huffman(&dyn_lengths, l, nlen) < 0 || z_huffman(&dyn_distances, l+nlen, ndist) < 0) return -1;
            if (z_codes(z, &dyn_lengths, &dyn_distances)) return -1;
        } else return -1;
        if (z->stopped) return 0;
    } while (!last);
    return 0;
}

int inflate_stream(const unsigned char *in, unsigned length, unsigned char *window, InflateSink sink, void *context) {
    Inflate z;
    memset(&z, 0, sizeof(z));
    z.in = in; z.length = length; z.window = window; z.sink = sink; z.context = context;
    int result = z_blocks(&z);
    z_flush(&z);
    return z.stopped ? 1 : result;
}

/* ---------- scaling: RGB rows in, an RGB565 picture out (box filter) ---------- */

typedef struct {
    const ImageMemory *memory;
    u32 in_w, in_h, out_w, out_h, row_in, row_out, rows, done;
    u32 *sum;            /* out_w*3: the output row being summed */
    u16 *span;           /* input columns per output column */
    u32 recip[64], recip_rows;  /* 65536/(span*rows) for spans under 64 */
    Picture *picture;
} Scaler;

static int scaler_start(Scaler *s, u32 in_w, u32 in_h, u32 max_w, u32 max_h, const ImageMemory *memory, Picture *picture) {
    memset(s, 0, sizeof(*s));
    if (!in_w || !in_h) return IMAGE_BROKEN;
    u32 w = in_w < max_w ? in_w : max_w;
    u32 h = (u32)((unsigned long long)in_h*w/in_w);
    if (!h) h = 1;
    if (h > max_h) { h = max_h; w = (u32)((unsigned long long)in_w*h/in_h); if (!w) w = 1; }
    s->memory = memory; s->picture = picture;
    s->in_w = in_w; s->in_h = in_h; s->out_w = w; s->out_h = h;
    picture->pixels = memory->alloc(w*h*2);
    s->sum = memory->alloc(w*3*4);
    s->span = memory->alloc(w*2);
    if (!picture->pixels || !s->sum || !s->span) return IMAGE_MEMORY;
    picture->width = w; picture->height = 0;
    memset(picture->pixels, 0xff, w*h*2);  /* white until decoded */
    memset(s->sum, 0, w*3*4);
    memset(s->span, 0, w*2);
    for (u32 x = 0, ox = 0, acc = 0; x < in_w; x++) {
        s->span[ox]++;
        acc += w;
        while (acc >= in_w && ox+1 < w) { acc -= in_w; ox++; }
        if (acc >= in_w) acc -= in_w;
    }
    return IMAGE_OK;
}

static void scaler_emit(Scaler *s) {
    if (!s->rows || s->row_out >= s->out_h) return;
    if (s->recip_rows != s->rows) {
        for (u32 k = 1; k < 64; k++) s->recip[k] = (65536+k*s->rows/2)/(k*s->rows);
        s->recip_rows = s->rows;
    }
    u16 *out = s->picture->pixels+s->row_out*s->out_w;
    const u32 *sum = s->sum;
    for (u32 x = 0; x < s->out_w; x++, sum += 3) {
        u32 span = s->span[x], r, g, b;
        if (span < 64) {
            u32 k = s->recip[span];
            r = (sum[0]*k+32768) >> 16; g = (sum[1]*k+32768) >> 16; b = (sum[2]*k+32768) >> 16;
        } else {
            u32 n = span*s->rows;
            r = sum[0]/n; g = sum[1]/n; b = sum[2]/n;
        }
        if (r > 255) r = 255;
        if (g > 255) g = 255;
        if (b > 255) b = 255;
        out[x] = (u16)((r >> 3) << 11 | (g >> 2) << 5 | b >> 3);
    }
    s->picture->height = s->row_out+1;
    memset(s->sum, 0, s->out_w*3*4);
    s->rows = 0;
}

/* One input row, in_w pixels as R, G, B bytes. */
static void scaler_row(Scaler *s, const u8 *rgb) {
    if (s->row_in >= s->in_h) return;
    u32 oy = (u32)((unsigned long long)s->row_in*s->out_h/s->in_h);
    s->row_in++;
    if (oy != s->row_out) { scaler_emit(s); s->row_out = oy; }
    u32 *sum = s->sum;
    u32 acc = 0, ox = 0;
    for (u32 x = 0; x < s->in_w; x++, rgb += 3) {
        sum[0] += rgb[0]; sum[1] += rgb[1]; sum[2] += rgb[2];
        acc += s->out_w;
        if (acc >= s->in_w && ox+1 < s->out_w) { acc -= s->in_w; ox++; sum += 3; }
        else if (acc >= s->in_w) acc -= s->in_w;
    }
    s->rows++;
    if (s->row_in == s->in_h) scaler_emit(s);
}

static void scaler_free(Scaler *s) {
    if (s->sum) s->memory->free(s->sum);
    if (s->span) s->memory->free(s->span);
    s->sum = 0; s->span = 0;
}

/* The decoders' common end: the picture, or nothing. */
static int finish(Scaler *s, int result, Picture *out) {
    scaler_free(s);
    if (result == IMAGE_OK && !out->height) result = IMAGE_BROKEN;
    if (result != IMAGE_OK && out->pixels) { s->memory->free(out->pixels); out->pixels = 0; }
    return result;
}

/* ---------- JPEG ---------- */

typedef struct {
    u8 look_len[256], look_value[256];  /* codes of up to 8 bits, by their first 8 bits */
    i32 maxcode[18], valptr[17], mincode[17];
    u8 values[256];
    u32 ready;
} JHuffman;

typedef struct {
    const u8 *p, *end;
    u32 buffer, overrun;
    int count, marker;
} JBits;

typedef struct {
    u32 id, h, v, tq, td, ta, sx, sy;
    i32 pred;
    u8 *plane;
    u32 plane_w;
} JComponent;

static const u8 natural[64] = {0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20,
                               13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59,
                               52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63};

static int j_build(JHuffman *t, const u8 *counts, const u8 *values, u32 total) {
    memset(t, 0, sizeof(*t));
    memcpy(t->values, values, total);
    i32 code = 0, k = 0;
    for (u32 l = 1; l <= 16; l++) {
        u32 n = counts[l-1];
        t->valptr[l] = k; t->mincode[l] = code;
        for (u32 i = 0; i < n; i++, code++, k++)
            if (l <= 8) {
                u32 first = (u32)code << (8-l), many = 1u << (8-l);
                if (first+many > 256) return 0;
                for (u32 j = 0; j < many; j++) { t->look_len[first+j] = (u8)l; t->look_value[first+j] = values[k]; }
            }
        t->maxcode[l] = n ? code-1 : -1;
        code <<= 1;
    }
    t->maxcode[17] = 0x7fffffff;
    t->ready = 1;
    return 1;
}

static void j_fill(JBits *b) {
    while (b->count <= 24) {
        u32 c = 0;
        if (!b->marker && b->p < b->end) {
            c = *b->p++;
            if (c == 0xff) {
                u32 next = b->p < b->end ? *b->p : 0;
                if (next == 0) b->p++;
                else { b->marker = 1; b->p--; c = 0; }
            }
        } else if (!b->marker) b->overrun++;
        b->buffer |= c << (24-b->count);
        b->count += 8;
    }
}

static int j_decode(JBits *b, const JHuffman *t) {
    j_fill(b);
    u32 look = b->buffer >> 24, l = t->look_len[look];
    if (l) { b->buffer <<= l; b->count -= (int)l; return t->look_value[look]; }
    for (l = 9; l <= 16; l++) {
        i32 code = (i32)(b->buffer >> (32-l));
        if (code <= t->maxcode[l]) {
            b->buffer <<= l; b->count -= (int)l;
            return t->values[(t->valptr[l]+code-t->mincode[l]) & 255];
        }
    }
    return -1;
}

static i32 j_receive(JBits *b, u32 s) {
    if (!s) return 0;
    j_fill(b);
    i32 v = (i32)(b->buffer >> (32-s));
    b->buffer <<= s; b->count -= (int)s;
    if (v < (1 << (s-1))) v += (i32)(~0u << s)+1;
    return v;
}

#define F_IDCT(s0, s1, s2, s3, s4, s5, s6, s7) \
    i32 t0, t1, t2, t3, p1, p2, p3, p4, p5, x0, x1, x2, x3; \
    p2 = s2; p3 = s6; \
    p1 = (p2+p3)*2217; t2 = p1+p3*-7567; t3 = p1+p2*3135; \
    p2 = s0; p3 = s4; \
    t0 = (p2+p3)*4096; t1 = (p2-p3)*4096; \
    x0 = t0+t3; x3 = t0-t3; x1 = t1+t2; x2 = t1-t2; \
    t0 = s7; t1 = s5; t2 = s3; t3 = s1; \
    p3 = t0+t2; p4 = t1+t3; p1 = t0+t3; p2 = t1+t2; \
    p5 = (p3+p4)*4816; \
    t0 = t0*1223; t1 = t1*8410; t2 = t2*12586; t3 = t3*6149; \
    p1 = p5+p1*-3685; p2 = p5+p2*-10497; p3 = p3*-8034; p4 = p4*-1597; \
    t3 += p1+p4; t2 += p2+p3; t1 += p2+p4; t0 += p1+p3;

/* Inverse DCT of dequantised coefficients (natural order) into 8x8 pixels. */
static void j_idct(u8 *out, u32 stride, const i32 *d) {
    i32 v[64];
    for (u32 i = 0; i < 8; i++) {
        const i32 *c = d+i;
        if (!c[8] && !c[16] && !c[24] && !c[32] && !c[40] && !c[48] && !c[56]) {
            i32 dc = c[0]*4;
            v[i] = v[i+8] = v[i+16] = v[i+24] = v[i+32] = v[i+40] = v[i+48] = v[i+56] = dc;
            continue;
        }
        F_IDCT(c[0], c[8], c[16], c[24], c[32], c[40], c[48], c[56])
        x0 += 512; x1 += 512; x2 += 512; x3 += 512;
        v[i] = (x0+t3) >> 10; v[i+56] = (x0-t3) >> 10;
        v[i+8] = (x1+t2) >> 10; v[i+48] = (x1-t2) >> 10;
        v[i+16] = (x2+t1) >> 10; v[i+40] = (x2-t1) >> 10;
        v[i+24] = (x3+t0) >> 10; v[i+32] = (x3-t0) >> 10;
    }
    for (u32 i = 0; i < 8; i++, out += stride) {
        const i32 *r = v+i*8;
        F_IDCT(r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7])
        x0 += 65536+(128 << 17); x1 += 65536+(128 << 17); x2 += 65536+(128 << 17); x3 += 65536+(128 << 17);
        out[0] = (u8)clamp8((x0+t3) >> 17); out[7] = (u8)clamp8((x0-t3) >> 17);
        out[1] = (u8)clamp8((x1+t2) >> 17); out[6] = (u8)clamp8((x1-t2) >> 17);
        out[2] = (u8)clamp8((x2+t1) >> 17); out[5] = (u8)clamp8((x2-t1) >> 17);
        out[3] = (u8)clamp8((x3+t0) >> 17); out[4] = (u8)clamp8((x3-t0) >> 17);
    }
}

typedef struct {
    JHuffman dc[4], ac[4];
    u16 q[4][64];  /* zigzag order */
    JComponent c[3];
    u32 width, height, ncomp, progressive, restart, hmax, vmax, frame;
    u32 mcus_x, mcus_y;
} Jpeg;

static int j_getbit(JBits *b) {
    j_fill(b);
    u32 v = b->buffer >> 31;
    b->buffer <<= 1; b->count--;
    return (int)v;
}

static u32 j_getbits(JBits *b, u32 n) {
    if (!n) return 0;
    j_fill(b);
    u32 v = b->buffer >> (32-n);
    b->buffer <<= n; b->count -= (int)n;
    return v;
}

/* RSTn: realign on the byte after the marker. */
static void j_restart(JBits *b) {
    const u8 *q = b->p;
    while (q+1 < b->end && !(q[0] == 0xff && q[1] >= 0xd0 && q[1] <= 0xd7)) q++;
    b->p = q+1 < b->end ? q+2 : b->end;
    b->buffer = 0; b->count = 0; b->marker = 0;
}

/* The scale (pixels per 8 in each direction) a picture is decoded at. 1 (the DC
   alone, no inverse DCT) when that is at least 3/4 of the width it is shown at;
   else the smallest of 2, 4, 8 that gives that width. */
static u32 j_scale(u32 width, u32 max_w) {
    u32 want = width < max_w ? width : max_w;
    if ((width+7)/8 >= want*3/4) return 1;
    for (u32 s = 2; s < 8; s <<= 1) if ((width*s+7)/8 >= want) return s;
    return 8;
}

/* A block's dequantised coefficients (natural order) into scale x scale pixels of a plane. */
static void j_block(u8 *out, u32 stride, const i32 *coef, u32 scale) {
    if (scale == 8) { j_idct(out, stride, coef); return; }
    if (scale == 1) { *out = (u8)clamp8(128+((coef[0]+4) >> 3)); return; }
    u8 pixels[64];
    j_idct(pixels, 8, coef);
    u32 g = 8/scale, shift = scale == 4 ? 2 : 4;
    for (u32 y = 0; y < scale; y++, out += stride)
        for (u32 x = 0; x < scale; x++) {
            u32 sum = 0;
            for (u32 dy = 0; dy < g; dy++)
                for (u32 dx = 0; dx < g; dx++) sum += pixels[(y*g+dy)*8+x*g+dx];
            out[x] = (u8)((sum+(1u << (shift-1))) >> shift);
        }
}

/* Planes for one MCU row at `scale`, and the RGB row for the scaler. */
static int j_planes(Jpeg *j, u32 scale, u32 width, const ImageMemory *m, u8 **rgb) {
    *rgb = m->alloc(width*3);
    if (!*rgb) return IMAGE_MEMORY;
    for (u32 k = 0; k < j->ncomp; k++) {
        JComponent *c = &j->c[k];
        c->plane_w = j->mcus_x*c->h*scale;
        c->plane = m->alloc(c->plane_w*c->v*scale);
        if (!c->plane) return IMAGE_MEMORY;
    }
    return IMAGE_OK;
}

static void j_free_planes(Jpeg *j, u8 *rgb, const ImageMemory *m) {
    for (u32 k = 0; k < j->ncomp; k++) if (j->c[k].plane) { m->free(j->c[k].plane); j->c[k].plane = 0; }
    if (rgb) m->free(rgb);
}

/* The decoded MCU row `my`, colour converted, to the scaler. */
static void j_rows(Jpeg *j, Scaler *s, u8 *rgb, u32 my, u32 scale, u32 width, u32 height) {
    u32 rows = j->vmax*scale, top = my*rows;
    for (u32 py = 0; py < rows && top+py < height; py++) {
        const JComponent *c0 = &j->c[0];
        const u8 *ys = c0->plane+(py >> c0->sy)*c0->plane_w;
        u8 *o = rgb;
        if (j->ncomp == 1) {
            for (u32 px = 0; px < width; px++, o += 3) o[0] = o[1] = o[2] = ys[px];
        } else {
            const JComponent *c1 = &j->c[1], *c2 = &j->c[2];
            const u8 *cbs = c1->plane+(py >> c1->sy)*c1->plane_w, *crs = c2->plane+(py >> c2->sy)*c2->plane_w;
            for (u32 px = 0; px < width; px++, o += 3) {
                i32 y = ys[px >> c0->sx] << 16, cb = (i32)cbs[px >> c1->sx]-128, cr = (i32)crs[px >> c2->sx]-128;
                o[0] = (u8)clamp8((y+91881*cr+32768) >> 16);
                o[1] = (u8)clamp8((y-22553*cb-46802*cr+32768) >> 16);
                o[2] = (u8)clamp8((y+116130*cb+32768) >> 16);
            }
        }
        scaler_row(s, rgb);
    }
}

/* A baseline scan, decoded as it is read: at `scale` 2, 4 or 8 with the inverse
   DCT, at 1 from the DC alone (the AC coefficients are read past). Also the
   first scan of a progressive file (DC only, shifted by `al`) at scale 1. */
static int j_scan(Jpeg *j, const u8 *p, const u8 *end, u32 scale, u32 al, u32 dc_only_scan,
                  u32 max_w, u32 max_h, const ImageMemory *m, Picture *out) {
    Scaler s;
    u32 width = (j->width*scale+7)/8, height = (j->height*scale+7)/8;
    u8 *rgb = 0;
    int result = scaler_start(&s, width, height, max_w, max_h, m, out);
    if (result == IMAGE_OK) result = j_planes(j, scale, width, m, &rgb);
    for (u32 k = 0; k < j->ncomp && result == IMAGE_OK; k++) {
        JComponent *c = &j->c[k];
        c->pred = 0;
        if (!j->dc[c->td & 3].ready || (!dc_only_scan && !j->ac[c->ta & 3].ready)) result = IMAGE_BROKEN;
    }
    JBits b;
    memset(&b, 0, sizeof(b));
    b.p = p; b.end = end;
    i32 coef[64];
    u32 count = 0;
    for (u32 my = 0; my < j->mcus_y && result == IMAGE_OK; my++) {
        for (u32 mx = 0; mx < j->mcus_x; mx++) {
            if (j->restart && count && count % j->restart == 0) {
                j_restart(&b);
                for (u32 k = 0; k < j->ncomp; k++) j->c[k].pred = 0;
            }
            count++;
            for (u32 k = 0; k < j->ncomp; k++) {
                JComponent *c = &j->c[k];
                const u16 *q = j->q[c->tq & 3];
                for (u32 by = 0; by < c->v; by++)
                    for (u32 bx = 0; bx < c->h; bx++) {
                        int t = j_decode(&b, &j->dc[c->td & 3]);
                        if (t < 0 || t > 15) { result = IMAGE_BROKEN; goto stop; }
                        c->pred += j_receive(&b, (u32)t);
                        memset(coef, 0, scale == 1 ? sizeof(coef[0]) : sizeof(coef));
                        coef[0] = c->pred*(1 << al)*q[0];
                        for (u32 i = 1; i < 64 && !dc_only_scan;) {
                            int rs = j_decode(&b, &j->ac[c->ta & 3]);
                            if (rs < 0) { result = IMAGE_BROKEN; goto stop; }
                            u32 r = (u32)rs >> 4, sz = (u32)rs & 15;
                            if (sz) {
                                i += r;
                                if (i > 63) break;
                                i32 v = j_receive(&b, sz);
                                if (scale != 1) coef[natural[i]] = v*q[i];
                                i++;
                            } else if (r == 15) i += 16;
                            else break;
                        }
                        j_block(c->plane+by*scale*c->plane_w+(mx*c->h+bx)*scale, c->plane_w, coef, scale);
                    }
            }
            if (b.overrun > 8) goto stop;  /* the file ends here: what came before is shown */
        }
        j_rows(j, &s, rgb, my, scale, width, height);
    }
stop:
    if (result == IMAGE_BROKEN && out->height) result = IMAGE_OK;  /* a broken tail: the top is shown */
    j_free_planes(j, rgb, m);
    return finish(&s, result, out);
}

/* ---------- progressive JPEG: all scans into a coefficient store ----------
   Only the coefficients the chosen scale needs are kept (`keep`, in zigzag
   order); a bit per coefficient says which are non-zero, which the refinement
   scans need for all 64. */

typedef struct {
    i16 *coef;
    u32 *nonzero;  /* 2 words per block */
    u32 keep, eobrun;
    u32 bw[3], base[3];  /* blocks per row of each component (MCU padded), its first block */
} JStore;

static u32 j_keep(u32 scale) { return scale == 8 ? 64 : scale == 4 ? 28 : 10; }

static void s_set(JStore *g, u32 block, u32 k, i32 v) {
    g->nonzero[block*2+(k >> 5)] |= 1u << (k & 31);
    if (k < g->keep) g->coef[block*g->keep+k] = (i16)v;
}

static int s_nonzero(const JStore *g, u32 block, u32 k) { return (int)(g->nonzero[block*2+(k >> 5)] >> (k & 31) & 1); }

static void s_refine(JStore *g, u32 block, u32 k, i32 p1) {  /* a correction bit of 1 for a non-zero coefficient */
    if (k >= g->keep) return;
    i16 *c = &g->coef[block*g->keep+k];
    if (!(*c & p1)) *c = (i16)(*c >= 0 ? *c+p1 : *c-p1);
}

static int s_block(Jpeg *j, JStore *g, JBits *b, JComponent *c, u32 block, u32 ss, u32 se, u32 ah, u32 al) {
    if (ss == 0) {  /* DC */
        if (!ah) {
            int t = j_decode(b, &j->dc[c->td & 3]);
            if (t < 0 || t > 15) return 0;
            c->pred += j_receive(b, (u32)t);
            s_set(g, block, 0, c->pred*(1 << al));
        } else if (j_getbit(b)) g->coef[block*g->keep] = (i16)(g->coef[block*g->keep] | (1 << al));
        return 1;
    }
    const JHuffman *t = &j->ac[c->ta & 3];
    if (!ah) {  /* AC, first pass */
        if (g->eobrun) { g->eobrun--; return 1; }
        for (u32 k = ss; k <= se;) {
            int rs = j_decode(b, t);
            if (rs < 0) return 0;
            u32 r = (u32)rs >> 4, s = (u32)rs & 15;
            if (s) {
                k += r;
                if (k > 63) return 0;
                s_set(g, block, k, j_receive(b, s)*(1 << al));
                k++;
            } else if (r < 15) {
                g->eobrun = (1u << r)-1;
                if (r) g->eobrun += j_getbits(b, r);
                break;
            } else k += 16;
        }
        return 1;
    }
    /* AC, refinement (as libjpeg's decode_mcu_AC_refine) */
    i32 p1 = 1 << al;
    u32 k = ss;
    if (!g->eobrun) {
        for (; k <= se; k++) {
            int rs = j_decode(b, t);
            if (rs < 0) return 0;
            i32 r = rs >> 4, s = rs & 15;
            if (s) {
                if (s != 1) return 0;
                s = j_getbit(b) ? p1 : -p1;
            } else if (r != 15) {
                g->eobrun = 1u << r;
                if (r) g->eobrun += j_getbits(b, (u32)r);
                break;
            }
            do {
                if (s_nonzero(g, block, k)) { if (j_getbit(b)) s_refine(g, block, k, p1); }
                else if (--r < 0) break;
                k++;
            } while (k <= se);
            if (s && k <= 63) s_set(g, block, k, s);
        }
    }
    if (g->eobrun) {
        for (; k <= se; k++) if (s_nonzero(g, block, k) && j_getbit(b)) s_refine(g, block, k, p1);
        g->eobrun--;
    }
    return 1;
}

/* One progressive scan into the store; returns where its data ends (the next
   marker), or `end` when the file is cut short there. */
static const u8 *s_scan(Jpeg *j, JStore *g, const u8 *seg, const u8 *data, const u8 *end) {
    u32 ns = seg[0];
    u32 ss = seg[1+2*ns], se = seg[2+2*ns], ah = seg[3+2*ns] >> 4, al = seg[3+2*ns] & 15;
    JComponent *scan[3];
    for (u32 k = 0; k < ns; k++) {
        scan[k] = 0;
        for (u32 n = 0; n < j->ncomp; n++) if (j->c[n].id == seg[1+2*k]) scan[k] = &j->c[n];
        if (!scan[k]) return 0;
        if (ss == 0 && !ah) scan[k]->td = seg[2+2*k] >> 4;
        if (ss) scan[k]->ta = seg[2+2*k] & 15;
        scan[k]->pred = 0;
    }
    if (se > 63 || ss > se || (ss == 0 && se != 0) || (ss && ns != 1)) return 0;
    JBits b;
    memset(&b, 0, sizeof(b));
    b.p = data; b.end = end;
    g->eobrun = 0;
    u32 count = 0;
    if (ns == 1) {  /* one component: its own blocks, in rows */
        JComponent *c = scan[0];
        u32 n = (u32)(c-j->c);
        u32 cols = ((j->width*c->h+j->hmax-1)/j->hmax+7)/8, rows = ((j->height*c->v+j->vmax-1)/j->vmax+7)/8;
        for (u32 by = 0; by < rows; by++)
            for (u32 bx = 0; bx < cols; bx++) {
                if (j->restart && count && count % j->restart == 0) { j_restart(&b); c->pred = 0; g->eobrun = 0; }
                count++;
                if (!s_block(j, g, &b, c, g->base[n]+by*g->bw[n]+bx, ss, se, ah, al) || b.overrun > 8) return end;
            }
    } else {
        for (u32 my = 0; my < j->mcus_y; my++)
            for (u32 mx = 0; mx < j->mcus_x; mx++) {
                if (j->restart && count && count % j->restart == 0) {
                    j_restart(&b);
                    for (u32 k = 0; k < ns; k++) scan[k]->pred = 0;
                }
                count++;
                for (u32 k = 0; k < ns; k++) {
                    JComponent *c = scan[k];
                    u32 n = (u32)(c-j->c);
                    for (u32 by = 0; by < c->v; by++)
                        for (u32 bx = 0; bx < c->h; bx++)
                            if (!s_block(j, g, &b, c, g->base[n]+(my*c->v+by)*g->bw[n]+mx*c->h+bx, ss, se, ah, al)) return end;
                }
                if (b.overrun > 8) return end;
            }
    }
    /* the next marker (not a restart one) */
    const u8 *q = b.p;
    while (q+1 < end && !(q[0] == 0xff && q[1] != 0 && !(q[1] >= 0xd0 && q[1] <= 0xd7))) q++;
    return q+1 < end ? q : end;
}

static int s_render(Jpeg *j, JStore *g, u32 scale, u32 max_w, u32 max_h, const ImageMemory *m, Picture *out) {
    Scaler s;
    u32 width = (j->width*scale+7)/8, height = (j->height*scale+7)/8;
    u8 *rgb = 0;
    int result = scaler_start(&s, width, height, max_w, max_h, m, out);
    if (result == IMAGE_OK) result = j_planes(j, scale, width, m, &rgb);
    i32 coef[64];
    for (u32 my = 0; my < j->mcus_y && result == IMAGE_OK; my++) {
        for (u32 k = 0; k < j->ncomp; k++) {
            JComponent *c = &j->c[k];
            const u16 *q = j->q[c->tq & 3];
            for (u32 by = 0; by < c->v; by++)
                for (u32 bx = 0; bx < j->mcus_x*c->h; bx++) {
                    const i16 *v = g->coef+(g->base[k]+(my*c->v+by)*g->bw[k]+bx)*g->keep;
                    memset(coef, 0, sizeof(coef));
                    for (u32 i = 0; i < g->keep; i++) if (v[i]) coef[natural[i]] = v[i]*q[i];
                    j_block(c->plane+by*scale*c->plane_w+bx*scale, c->plane_w, coef, scale);
                }
        }
        j_rows(j, &s, rgb, my, scale, width, height);
    }
    j_free_planes(j, rgb, m);
    return finish(&s, result, out);
}



static int jpeg_decode(u8 *data, u32 size, u32 max_w, u32 max_h, const ImageMemory *m, Picture *out) {
    Jpeg *j = m->alloc(sizeof(Jpeg));
    if (!j) return IMAGE_MEMORY;
    memset(j, 0, sizeof(*j));
    JStore store;
    memset(&store, 0, sizeof(store));
    u32 scale = 1, scans = 0;
    const u8 *p = data+2, *end = data+size;
    int result = IMAGE_BROKEN;
    while (p+4 <= end) {
        if (p[0] != 0xff) { p++; continue; }
        u32 marker = p[1];
        if (marker == 0xff) { p++; continue; }
        if (marker == 0xd8 || marker == 0x01 || (marker >= 0xd0 && marker <= 0xd7)) { p += 2; continue; }
        if (marker == 0xd9) break;
        u32 len = rd16be(p+2);
        const u8 *seg = p+4, *seg_end = p+2+len;
        if (len < 2 || seg_end > end) break;
        if (marker == 0xc0 || marker == 0xc1 || marker == 0xc2) {
            if (len < 8 || seg[0] != 8) { result = IMAGE_FORMAT; break; }
            j->height = rd16be(seg+1); j->width = rd16be(seg+3); j->ncomp = seg[5];
            j->progressive = marker == 0xc2;
            if ((j->ncomp != 1 && j->ncomp != 3) || len < 8+3*j->ncomp || !j->width || !j->height) { result = IMAGE_FORMAT; break; }
            j->hmax = j->vmax = 1;
            for (u32 k = 0; k < j->ncomp; k++) {
                JComponent *c = &j->c[k];
                c->id = seg[6+3*k]; c->h = seg[7+3*k] >> 4; c->v = seg[7+3*k] & 15; c->tq = seg[8+3*k] & 3;
                if (j->ncomp == 1) c->h = c->v = 1;  /* one component: one block per MCU */
                if (c->h > j->hmax) j->hmax = c->h;
                if (c->v > j->vmax) j->vmax = c->v;
            }
            int ok = 1;
            for (u32 k = 0; k < j->ncomp; k++) {
                JComponent *c = &j->c[k];
                if ((c->h != j->hmax && c->h*2 != j->hmax) || (c->v != j->vmax && c->v*2 != j->vmax) || !c->h || !c->v) ok = 0;
                c->sx = c->h == j->hmax ? 0 : 1;
                c->sy = c->v == j->vmax ? 0 : 1;
            }
            if (!ok) { result = IMAGE_FORMAT; break; }
            j->mcus_x = (j->width+j->hmax*8-1)/(j->hmax*8);
            j->mcus_y = (j->height+j->vmax*8-1)/(j->vmax*8);
            scale = j_scale(j->width, max_w);
            if (j->progressive && scale > 1) {
                /* the store, at a smaller scale when it would be too large */
                u32 blocks = 0;
                for (u32 k = 0; k < j->ncomp; k++) {
                    store.bw[k] = j->mcus_x*j->c[k].h;
                    store.base[k] = blocks;
                    blocks += store.bw[k]*j->mcus_y*j->c[k].v;
                }
                while (scale > 1 && blocks*(j_keep(scale)*2+8) > m->budget) scale >>= 1;  /* memory->budget */
                if (scale > 1) {
                    store.keep = j_keep(scale);
                    store.coef = m->alloc(blocks*store.keep*2);
                    store.nonzero = m->alloc(blocks*8);
                    if (!store.coef || !store.nonzero) { result = IMAGE_MEMORY; break; }
                    memset(store.coef, 0, blocks*store.keep*2);
                    memset(store.nonzero, 0, blocks*8);
                }
            }
            j->frame = 1;
        } else if ((marker >= 0xc3 && marker <= 0xcf) && marker != 0xc4 && marker != 0xc8 && marker != 0xcc) {
            result = IMAGE_FORMAT;  /* lossless, hierarchical, arithmetic coding */
            break;
        } else if (marker == 0xc4) {
            for (const u8 *t = seg; t+17 <= seg_end;) {
                u32 total = 0;
                for (u32 i = 1; i <= 16; i++) total += t[i];
                if (total > 256 || t+17+total > seg_end) break;
                JHuffman *table = (t[0] >> 4 ? j->ac : j->dc)+(t[0] & 3);
                if (!j_build(table, t+1, t+17, total)) break;
                t += 17+total;
            }
        } else if (marker == 0xdb) {
            for (const u8 *t = seg; t < seg_end;) {
                u32 precision = t[0] >> 4, id = t[0] & 3;
                if (t+1+64*(precision+1) > seg_end) break;
                for (u32 i = 0; i < 64; i++) j->q[id][i] = (u16)(precision ? rd16be(t+1+2*i) : t[1+i]);
                t += 1+64*(precision+1);
            }
        } else if (marker == 0xdd) {
            if (len >= 4) j->restart = rd16be(seg);
        } else if (marker == 0xda) {
            if (!j->frame) break;
            u32 ns = seg[0];
            if (!ns || ns > 3 || len < 6+2*ns) break;
            if (store.coef) {  /* progressive at scale 2, 4 or 8: every scan into the store */
                const u8 *next = s_scan(j, &store, seg, seg_end, end);
                if (!next) { result = IMAGE_FORMAT; break; }
                scans++;
                p = next;
                continue;
            }
            u32 ss = seg[1+2*ns], se = seg[2+2*ns], ah = seg[3+2*ns] >> 4, al = seg[3+2*ns] & 15;
            if (ns != j->ncomp) { result = IMAGE_FORMAT; break; }  /* components in separate scans */
            for (u32 k = 0; k < ns; k++) {
                JComponent *c = 0;
                for (u32 n = 0; n < j->ncomp; n++) if (j->c[n].id == seg[1+2*k]) c = &j->c[n];
                if (!c) c = &j->c[k];
                c->td = seg[2+2*k] >> 4; c->ta = seg[2+2*k] & 15;
            }
            if (j->progressive) {  /* scale 1: the first scan is enough */
                if (ss != 0 || se != 0 || ah != 0) { result = IMAGE_FORMAT; break; }
                result = j_scan(j, seg_end, end, 1, al, 1, max_w, max_h, m, out);
            } else result = j_scan(j, seg_end, end, scale, 0, 0, max_w, max_h, m, out);
            break;
        }
        p = seg_end;
    }
    if (store.coef) {
        if (scans) result = s_render(j, &store, scale, max_w, max_h, m, out);
        m->free(store.coef);
    }
    if (store.nonzero) m->free(store.nonzero);
    m->free(j);
    return result;
}

/* ---------- PNG ---------- */

/* PNG and GIF cost grows with every pixel (no way to decode them smaller): over
   this many, decoding would take tens of seconds on the phone. JPEG has no such
   limit: a large one is decoded at a smaller scale. */
#define PIXELS_MAX (640u*480u)

typedef struct {
    Scaler scaler;
    u8 *rows[2], *rgb, palette[256*3], alpha[256];
    u32 width, height, depth, type, channels, row_bytes, bpp, filled, row, current;
} Png;

static int memcmp_type(const u8 *type, const char *want) {
    return type[0] != (u8)want[0] || type[1] != (u8)want[1] || type[2] != (u8)want[2] || type[3] != (u8)want[3];
}

static u32 paeth(u32 a, u32 b, u32 c) {
    i32 p = (i32)a+(i32)b-(i32)c, pa = p-(i32)a, pb = p-(i32)b, pc = p-(i32)c;
    if (pa < 0) pa = -pa;
    if (pb < 0) pb = -pb;
    if (pc < 0) pc = -pc;
    return pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
}

static u32 over_white(u32 c, u32 a) { u32 x = c*a+255*(255-a); return (x+1+(x >> 8)) >> 8; }

static void png_row(Png *g) {
    u8 *row = g->rows[g->current]+1, *prior = g->rows[g->current ^ 1]+1;
    u32 filter = row[-1], n = g->row_bytes, bpp = g->bpp;
    for (u32 i = 0; i < n; i++) {
        u32 a = i >= bpp ? row[i-bpp] : 0, b = prior[i], c = i >= bpp ? prior[i-bpp] : 0, x = row[i];
        if (filter == 1) x += a;
        else if (filter == 2) x += b;
        else if (filter == 3) x += (a+b) >> 1;
        else if (filter == 4) x += paeth(a, b, c);
        row[i] = (u8)x;
    }
    u8 *o = g->rgb;
    u32 step = g->depth == 16 ? 2 : 1;  /* 16-bit samples: the high byte */
    for (u32 x = 0; x < g->width; x++, o += 3) {
        u32 r, gr, bl, a = 255;
        if (g->depth < 8) {
            u32 bit = x*g->depth, v = (row[bit >> 3] >> (8-g->depth-(bit & 7))) & ((1u << g->depth)-1);
            if (g->type == 3) { r = g->palette[v*3]; gr = g->palette[v*3+1]; bl = g->palette[v*3+2]; a = g->alpha[v]; }
            else r = gr = bl = v*(255/((1u << g->depth)-1));
        } else {
            const u8 *s = row+x*g->channels*step;
            if (g->type == 3) { r = g->palette[s[0]*3]; gr = g->palette[s[0]*3+1]; bl = g->palette[s[0]*3+2]; a = g->alpha[s[0]]; }
            else if (g->type == 0) r = gr = bl = s[0];
            else if (g->type == 4) { r = gr = bl = s[0]; a = s[step]; }
            else { r = s[0]; gr = s[step]; bl = s[2*step]; if (g->type == 6) a = s[3*step]; }
        }
        if (a != 255) { r = over_white(r, a); gr = over_white(gr, a); bl = over_white(bl, a); }
        o[0] = (u8)r; o[1] = (u8)gr; o[2] = (u8)bl;
    }
    scaler_row(&g->scaler, g->rgb);
    g->current ^= 1;
    g->row++;
}

static int png_sink(const unsigned char *data, unsigned n, void *context) {
    Png *g = context;
    while (n) {
        u32 need = g->row_bytes+1-g->filled, take = n < need ? n : need;
        memcpy(g->rows[g->current]+g->filled, data, take);
        g->filled += take; data += take; n -= take;
        if (g->filled == g->row_bytes+1) {
            png_row(g);
            g->filled = 0;
            if (g->row == g->height) return 1;
        }
    }
    return 0;
}

static int png_decode(u8 *data, u32 size, u32 max_w, u32 max_h, const ImageMemory *m, Picture *out) {
    if (!m->window) return IMAGE_FORMAT;
    Png *g = m->alloc(sizeof(Png));
    if (!g) return IMAGE_MEMORY;
    memset(g, 0, sizeof(*g));
    memset(g->alpha, 255, sizeof(g->alpha));
    u32 pos = 8, compressed = 0, seen_header = 0;
    int result = IMAGE_OK;
    while (pos+8 <= size) {
        u32 len = rd32be(data+pos);
        const u8 *type = data+pos+4;
        u8 *chunk = data+pos+8;
        u32 have = pos+8+len <= size ? len : size-pos-8;
        if (!memcmp_type(type, "IHDR")) {
            if (have < 13) { result = IMAGE_BROKEN; break; }
            g->width = rd32be(chunk); g->height = rd32be(chunk+4); g->depth = chunk[8]; g->type = chunk[9];
            if (chunk[12] || chunk[10] || chunk[11]) { result = IMAGE_FORMAT; break; }  /* interlaced (Adam7) */
            g->channels = g->type == 2 ? 3 : g->type == 4 ? 2 : g->type == 6 ? 4 : 1;
            if (g->type == 1 || g->type == 5 || g->type > 6 || (g->depth != 1 && g->depth != 2 && g->depth != 4 &&
                g->depth != 8 && g->depth != 16) || (g->depth < 8 && g->type != 0 && g->type != 3) ||
                (g->type == 3 && g->depth == 16) || !g->width || !g->height || g->width > 16384) { result = IMAGE_FORMAT; break; }
            if (g->width*g->height > PIXELS_MAX) { result = IMAGE_LARGE; break; }
            g->row_bytes = (g->width*g->channels*g->depth+7)/8;
            g->bpp = g->channels*g->depth/8 ? g->channels*g->depth/8 : 1;
            seen_header = 1;
        } else if (!memcmp_type(type, "PLTE")) {
            memcpy(g->palette, chunk, have < sizeof(g->palette) ? have : sizeof(g->palette));
        } else if (!memcmp_type(type, "tRNS")) {
            if (g->type == 3) memcpy(g->alpha, chunk, have < 256 ? have : 256);
        } else if (!memcmp_type(type, "IDAT")) {
            memmove(data+compressed, chunk, have);  /* the IDAT parts, joined at the start of the buffer */
            compressed += have;
        } else if (!memcmp_type(type, "IEND")) break;
        if (have < len) break;
        pos += 12+len;
    }
    if (result == IMAGE_OK && (!seen_header || compressed < 3)) result = IMAGE_BROKEN;
    if (result == IMAGE_OK) result = scaler_start(&g->scaler, g->width, g->height, max_w, max_h, m, out);
    if (result == IMAGE_OK) {
        g->rows[0] = m->alloc(g->row_bytes+1);
        g->rows[1] = m->alloc(g->row_bytes+1);
        g->rgb = m->alloc(g->width*3);
        if (!g->rows[0] || !g->rows[1] || !g->rgb) result = IMAGE_MEMORY;
    }
    if (result == IMAGE_OK) {
        memset(g->rows[1], 0, g->row_bytes+1);
        inflate_stream(data+2, compressed-2, m->window, png_sink, g);  /* after the zlib header */
    }
    if (g->rows[0]) m->free(g->rows[0]);
    if (g->rows[1]) m->free(g->rows[1]);
    if (g->rgb) m->free(g->rgb);
    result = finish(&g->scaler, result, out);
    m->free(g);
    return result;
}

/* ---------- GIF ---------- */

static int gif_decode(u8 *data, u32 size, u32 max_w, u32 max_h, const ImageMemory *m, Picture *out) {
    if (size < 13) return IMAGE_BROKEN;
    u32 flags = data[10], pos = 13, transparent = 256;
    const u8 *global = 0, *table;
    if (flags & 0x80) { global = data+13; pos += 3u << ((flags & 7)+1); }
    while (pos < size && data[pos] == 0x21) {  /* extensions; the graphic control one gives the transparent colour */
        if (pos+1 < size && data[pos+1] == 0xf9 && pos+7 < size && (data[pos+3] & 1)) transparent = data[pos+6];
        pos += 2;
        while (pos < size && data[pos]) pos += data[pos]+1u;
        pos++;
    }
    if (pos+10 > size || data[pos] != 0x2c) return IMAGE_BROKEN;
    u32 width = rd16le(data+pos+5), height = rd16le(data+pos+7), image_flags = data[pos+9];
    pos += 10;
    table = global;
    if (image_flags & 0x80) { table = data+pos; pos += 3u << ((image_flags & 7)+1); }
    if (!table || pos >= size || !width || !height) return IMAGE_BROKEN;
    if ((unsigned long long)width*height > PIXELS_MAX) return IMAGE_LARGE;
    u32 min_size = data[pos++];
    if (min_size < 2 || min_size > 11) return IMAGE_BROKEN;
    /* the data sub-blocks, joined in place */
    u32 length = 0;
    u8 *lzw = data+pos;
    while (pos < size && data[pos]) {
        u32 n = data[pos++];
        if (pos+n > size) n = size-pos;
        memmove(lzw+length, data+pos, n);
        length += n; pos += n;
    }
    u32 interlaced = image_flags & 0x40;
    Scaler s;
    int result = scaler_start(&s, width, height, max_w, max_h, m, out);
    u16 *prefix = m->alloc(4096*2);
    u8 *suffix = m->alloc(4096), *stack = m->alloc(4100), *rgb = m->alloc(width*3);
    u8 *frame = interlaced ? m->alloc(width*height) : 0;
    if (result == IMAGE_OK && (!prefix || !suffix || !stack || !rgb || (interlaced && !frame))) result = IMAGE_MEMORY;
    if (result == IMAGE_OK) {
        u32 clear = 1u << min_size, code_size = min_size+1, next = clear+2, buffer = 0, bits = 0, at = 0;
        i32 old = -1;
        u32 first = 0, x = 0, y = 0, pass = 0, row_step = interlaced ? 8 : 1;
        for (u32 i = 0; i < clear; i++) { prefix[i] = 0; suffix[i] = (u8)i; }
        u8 *o = rgb;
        while (y < height) {
            while (bits < code_size && at < length) { buffer |= (u32)lzw[at++] << bits; bits += 8; }
            if (bits < code_size) break;
            u32 code = buffer & ((1u << code_size)-1);
            buffer >>= code_size; bits -= code_size;
            if (code == clear) { code_size = min_size+1; next = clear+2; old = -1; continue; }
            if (code == clear+1) break;
            u32 depth = 0, in = code;
            if (old < 0) {
                if (code >= clear) break;
                stack[depth++] = (u8)code; first = code;
            } else {
                if (code > next || code == clear+1) break;
                if (code == next) { stack[depth++] = (u8)first; code = (u32)old; }
                while (code >= clear && depth < 4096) { stack[depth++] = suffix[code]; code = prefix[code]; }
                first = code;
                stack[depth++] = (u8)code;
                if (next < 4096) {
                    prefix[next] = (u16)old; suffix[next] = (u8)first; next++;
                    if (next == (1u << code_size) && code_size < 12) code_size++;
                }
            }
            old = (i32)in;
            while (depth && y < height) {
                u32 index = stack[--depth];
                if (interlaced) frame[y*width+x] = (u8)index;
                else {
                    if (index == transparent) o[0] = o[1] = o[2] = 255;
                    else { o[0] = table[index*3]; o[1] = table[index*3+1]; o[2] = table[index*3+2]; }
                    o += 3;
                }
                if (++x == width) {
                    x = 0;
                    if (!interlaced) { scaler_row(&s, rgb); o = rgb; y++; }
                    else {
                        y += row_step;
                        while (y >= height && pass < 3) {
                            pass++;
                            static const u8 starts[4] = {0, 4, 2, 1}, steps[4] = {8, 8, 4, 2};
                            y = starts[pass]; row_step = steps[pass];
                        }
                    }
                }
            }
        }
        if (interlaced)
            for (u32 r = 0; r < height; r++) {
                u8 *q = rgb;
                for (u32 c = 0; c < width; c++, q += 3) {
                    u32 index = frame[r*width+c];
                    if (index == transparent) q[0] = q[1] = q[2] = 255;
                    else { q[0] = table[index*3]; q[1] = table[index*3+1]; q[2] = table[index*3+2]; }
                }
                scaler_row(&s, rgb);
            }
    }
    if (prefix) m->free(prefix);
    if (suffix) m->free(suffix);
    if (stack) m->free(stack);
    if (rgb) m->free(rgb);
    if (frame) m->free(frame);
    return finish(&s, result, out);
}

/* ---------- which format ---------- */

int image_decode(unsigned char *data, unsigned size, unsigned max_width, unsigned max_height,
                 const ImageMemory *memory, Picture *out) {
    out->pixels = 0; out->width = out->height = 0;
    if (size >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff)
        return jpeg_decode(data, size, max_width, max_height, memory, out);
    if (size >= 8 && data[0] == 0x89 && data[1] == 'P' && data[2] == 'N' && data[3] == 'G')
        return png_decode(data, size, max_width, max_height, memory, out);
    if (size >= 6 && data[0] == 'G' && data[1] == 'I' && data[2] == 'F' && data[3] == '8')
        return gif_decode(data, size, max_width, max_height, memory, out);
    return IMAGE_FORMAT;
}

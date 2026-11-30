/* Image decoding for the browser (src/image.c): JPEG, PNG and GIF, scaled down
   to fit, as RGB565; and the inflate that compressed pages use too. */
#ifndef IMAGE_H
#define IMAGE_H

/* Raw deflate from `in` (32 KB `window`). The output reaches `sink` in pieces; a
   non-zero answer stops the stream. Returns 0 at its end, 1 when stopped, -1 on
   an error (what was decoded before it has been delivered). */
typedef int (*InflateSink)(const unsigned char *data, unsigned n, void *context);
int inflate_stream(const unsigned char *in, unsigned length, unsigned char *window, InflateSink sink, void *context);

typedef struct { unsigned short *pixels; unsigned width, height; } Picture;  /* RGB565, from memory->alloc */
typedef struct {
    void *(*alloc)(unsigned size);
    void (*free)(void *block);
    unsigned char *window;  /* 32 KB for PNG; 0: no PNG */
    unsigned budget;        /* bytes a progressive JPEG's coefficients may take; less: a smaller scale */
} ImageMemory;

enum { IMAGE_OK, IMAGE_FORMAT, IMAGE_BROKEN, IMAGE_MEMORY, IMAGE_LARGE };  /* IMAGE_LARGE: too slow to decode on the phone */

/* Decodes the image file in `data` (changed in place; maybe cut short: then its
   top part) to at most max_width x max_height pixels, keeping proportions. */
int image_decode(unsigned char *data, unsigned size, unsigned max_width, unsigned max_height,
                 const ImageMemory *memory, Picture *out);

#endif

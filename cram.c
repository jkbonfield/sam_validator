/*
 * CRAM 3.0 / 3.1: grammar/cram.grammar parts 1-3.
 *
 * Containers are read whole, their blocks parsed (L0), payloads
 * decompressed where a codec is available (L1), and the header container,
 * compression header and slice headers parsed (L2).  Records (L3) are not
 * yet decoded.
 */
#include <stdlib.h>
#include <string.h>
#include <zlib.h>
#ifdef HAVE_BZIP2
#include <bzlib.h>
#endif
#ifdef HAVE_LZMA
#include <lzma.h>
#endif
#ifdef HAVE_HTSCODECS
#include "htscodecs/htscodecs.h"
#include "htscodecs/rANS_static.h"
#include "htscodecs/rANS_static4x16.h"
#include "htscodecs/arith_dynamic.h"
#include "htscodecs/fqzcomp_qual.h"
#include "htscodecs/tokenise_name3.h"
#endif
#include "sv.h"

#define SYN(code, at, ...)  sv_diag(c, SV_SYNTAX, code, at, __VA_ARGS__)
#define DOM(code, at, ...)  sv_diag(c, SV_DOMAIN, code, at, __VA_ARGS__)
#define SEM(code, at, ...)  sv_diag(c, SV_SEMANTIC, code, at, __VA_ARGS__)
#define LINT(code, at, ...) sv_diag(c, SV_LINT, code, at, __VA_ARGS__)

static const uint8_t cram_eof[38] = {
    0x0f, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x0f, 0xe0, 0x45, 0x4f,
    0x46, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x05, 0xbd, 0xd9, 0x4f, 0x00,
    0x01, 0x00, 0x06, 0x06, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0xee, 0x63,
    0x01, 0x4b
};

static const char *const method_name[9] = {
    "raw", "gzip", "bzip2", "xz", "rANS4x8", "rANS4x16", "arith",
    "fqzcomp", "tok3"
};

static inline uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
           (uint32_t)p[3] << 24;
}

/* ------------------------------------------------------------------------
 * ITF8 / LTF8
 * ---------------------------------------------------------------------- */

static int itf8_len(unsigned b0)
{
    return b0 < 0x80 ? 1 : b0 < 0xC0 ? 2 : b0 < 0xE0 ? 3 : b0 < 0xF0 ? 4 : 5;
}

static int ltf8_len(unsigned b0)
{
    int n = 1;
    while (n < 9 && (b0 & (0x80u >> (n - 1)))) n++;
    return n;
}

/* Decode; returns length or 0 if truncated.  flags: 1 junk bits in the
 * 5th ITF8 byte, 2 overlong (more bytes than the value needs). */
static int itf8_dec(const uint8_t *p, const uint8_t *end, int32_t *v,
                    int *flags)
{
    if (p >= end) return 0;
    unsigned b0 = p[0];
    int n = itf8_len(b0);
    uint32_t u;
    if (end - p < n) return 0;
    switch (n) {
    case 1:  u = b0; break;
    case 2:  u = (b0 & 0x3fu) << 8 | p[1]; break;
    case 3:  u = (b0 & 0x1fu) << 16 | (uint32_t)p[1] << 8 | p[2]; break;
    case 4:  u = (b0 & 0x0fu) << 24 | (uint32_t)p[1] << 16 |
                 (uint32_t)p[2] << 8 | p[3]; break;
    default: u = (b0 & 0x0fu) << 28 | (uint32_t)p[1] << 20 |
                 (uint32_t)p[2] << 12 | (uint32_t)p[3] << 4 | (p[4] & 0x0fu);
    }
    int min = u < 1u << 7 ? 1 : u < 1u << 14 ? 2 : u < 1u << 21 ? 3 :
              u < 1u << 28 ? 4 : 5;
    *flags = (n == 5 && (p[4] & 0xf0)) | (n > min) << 1;
    *v = (int32_t)u;
    return n;
}

static int ltf8_dec(const uint8_t *p, const uint8_t *end, int64_t *v,
                    int *flags)
{
    if (p >= end) return 0;
    int n = ltf8_len(p[0]);
    if (end - p < n) return 0;
    uint64_t u = n >= 8 ? 0 : (p[0] & (0xffu >> n));
    for (int i = 1; i < n; i++)
        u = u << 8 | p[i];
    int min = 1;
    while (min < 9 && (min == 8 ? 56 : 7 * min) < 64 &&
           u >> (min == 8 ? 56 : 7 * min))
        min++;
    *flags = (n > min) << 1;
    *v = (int64_t)u;
    return n;
}

/* ------------------------------------------------------------------------
 * Memory cursor with diagnostics
 * ---------------------------------------------------------------------- */

typedef struct {
    const uint8_t *p, *end, *base;
    size_t boff;            /* offset of base within the current location */
} cur_t;

#define OFF(k) ((k)->boff + (size_t)((k)->p - (k)->base))
#define LEFT(k) ((size_t)((k)->end - (k)->p))

static void var_lints(sv_ctx *c, size_t off, const char *what, int fl,
                      int ltf)
{
    if (fl & 1)
        LINT("itf8.junk", off, "%s: unused high bits set in 5th ITF8 byte",
             what);
    if (fl & 2)
        LINT(ltf ? "ltf8.overlong" : "itf8.overlong", off,
             "%s: value encoded in more bytes than needed", what);
}

static int get_itf8(sv_ctx *c, cur_t *k, const char *what, int32_t *v)
{
    int fl, n = itf8_dec(k->p, k->end, v, &fl);
    if (!n) {
        SYN("cram.truncated", OFF(k), "%s: truncated ITF8 value", what);
        return 0;
    }
    var_lints(c, OFF(k), what, fl, 0);
    k->p += n;
    return 1;
}

static int get_ltf8(sv_ctx *c, cur_t *k, const char *what, int64_t *v)
{
    int fl, n = ltf8_dec(k->p, k->end, v, &fl);
    if (!n) {
        SYN("cram.truncated", OFF(k), "%s: truncated LTF8 value", what);
        return 0;
    }
    var_lints(c, OFF(k), what, fl, 1);
    k->p += n;
    return 1;
}

static int get_bytes(sv_ctx *c, cur_t *k, const char *what, size_t n,
                     const uint8_t **out)
{
    if (LEFT(k) < n) {
        SYN("cram.truncated", OFF(k), "%s: needs %zu bytes, %zu left", what,
            n, LEFT(k));
        return 0;
    }
    *out = k->p;
    k->p += n;
    return 1;
}

/* ------------------------------------------------------------------------
 * Blocks (L0) and payloads (L1)
 * ---------------------------------------------------------------------- */

typedef struct {
    int method, ctype;
    int32_t id, csize, rsize;
    size_t off;             /* offset of the block within container body */
    size_t len;             /* total block length including CRC */
    const uint8_t *data;    /* compressed data */
    const uint8_t *pl;      /* decoded payload, valid if decoded == 1 */
    size_t pllen;
    sv_buf buf;
    int decoded;            /* 1 ok, 0 failed, -1 codec not available */
} cblock;

static int grow(sv_buf *b, size_t need)
{
    if (b->m >= need) return 0;
    size_t m = b->m ? b->m : 65536;
    while (m < need) m *= 2;
    char *t = realloc(b->s, m);
    if (!t) return -1;
    b->s = t;
    b->m = m;
    return 0;
}

#define OUT_CHUNK 65536

/* Common post-decompression checks.  ended: stream end marker seen. */
static int finish_decomp(sv_ctx *c, cblock *b, int ended, size_t trailing,
                         const char *name)
{
    if (!ended && b->buf.l > (size_t)b->rsize) {
        SYN("cram.block.rsize", SV_NOOFF, "%s data decompresses to more "
            "than raw size %d", name, b->rsize);
        return 0;
    }
    if (!ended) {
        SYN("cram.block.codec", SV_NOOFF, "%s stream is truncated", name);
        return 0;
    }
    if (b->buf.l != (size_t)b->rsize) {
        SYN("cram.block.rsize", SV_NOOFF, "%s data decompresses to %zu "
            "bytes, raw size says %d", name, b->buf.l, b->rsize);
        return 0;
    }
    if (trailing)
        SYN("cram.block.codec", SV_NOOFF, "%zu bytes after end of %s "
            "stream", trailing, name);
    b->pl = (const uint8_t *)b->buf.s;
    b->pllen = b->buf.l;
    return 1;
}

static int dec_gzip(sv_ctx *c, cblock *b)
{
    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    if (inflateInit2(&zs, 16 + MAX_WBITS) != Z_OK)
        return -1;
    zs.next_in = (Bytef *)b->data;
    zs.avail_in = (uInt)b->csize;
    size_t lim = (size_t)b->rsize + 1;
    int ret = Z_OK, ended = 0;
    while (b->buf.l < lim) {
        size_t want = b->buf.l + OUT_CHUNK < lim ? b->buf.l + OUT_CHUNK : lim;
        if (grow(&b->buf, want) < 0) { inflateEnd(&zs); return -1; }
        zs.next_out = (Bytef *)b->buf.s + b->buf.l;
        zs.avail_out = (uInt)(want - b->buf.l);
        ret = inflate(&zs, Z_NO_FLUSH);
        b->buf.l = want - zs.avail_out;
        if (ret == Z_STREAM_END) { ended = 1; break; }
        if (ret == Z_BUF_ERROR && zs.avail_in == 0) break;   /* truncated */
        if (ret != Z_OK) {
            SYN("cram.block.codec", SV_NOOFF, "gzip data invalid: %s",
                zs.msg ? zs.msg : "error");
            inflateEnd(&zs);
            return 0;
        }
    }
    size_t trailing = zs.avail_in;
    inflateEnd(&zs);
    return finish_decomp(c, b, ended, trailing, "gzip");
}

#ifdef HAVE_BZIP2
static int dec_bzip2(sv_ctx *c, cblock *b)
{
    bz_stream bs;
    memset(&bs, 0, sizeof(bs));
    if (BZ2_bzDecompressInit(&bs, 0, 0) != BZ_OK)
        return -1;
    bs.next_in = (char *)b->data;
    bs.avail_in = (unsigned)b->csize;
    size_t lim = (size_t)b->rsize + 1;
    int ended = 0;
    while (b->buf.l < lim) {
        size_t want = b->buf.l + OUT_CHUNK < lim ? b->buf.l + OUT_CHUNK : lim;
        if (grow(&b->buf, want) < 0) { BZ2_bzDecompressEnd(&bs); return -1; }
        bs.next_out = b->buf.s + b->buf.l;
        bs.avail_out = (unsigned)(want - b->buf.l);
        unsigned before_in = bs.avail_in, before_out = bs.avail_out;
        int ret = BZ2_bzDecompress(&bs);
        b->buf.l = want - bs.avail_out;
        if (ret == BZ_STREAM_END) { ended = 1; break; }
        if (ret != BZ_OK) {
            SYN("cram.block.codec", SV_NOOFF, "bzip2 data invalid (error "
                "%d)", ret);
            BZ2_bzDecompressEnd(&bs);
            return 0;
        }
        if (bs.avail_in == before_in && bs.avail_out == before_out)
            break;                                          /* truncated */
    }
    size_t trailing = bs.avail_in;
    BZ2_bzDecompressEnd(&bs);
    return finish_decomp(c, b, ended, trailing, "bzip2");
}
#endif

#ifdef HAVE_LZMA
static int dec_xz(sv_ctx *c, cblock *b)
{
    lzma_stream ls = LZMA_STREAM_INIT;
    if (lzma_stream_decoder(&ls, UINT64_MAX, 0) != LZMA_OK)
        return -1;
    ls.next_in = b->data;
    ls.avail_in = (size_t)b->csize;
    size_t lim = (size_t)b->rsize + 1;
    int ended = 0;
    while (b->buf.l < lim) {
        size_t want = b->buf.l + OUT_CHUNK < lim ? b->buf.l + OUT_CHUNK : lim;
        if (grow(&b->buf, want) < 0) { lzma_end(&ls); return -1; }
        ls.next_out = (uint8_t *)b->buf.s + b->buf.l;
        ls.avail_out = want - b->buf.l;
        lzma_ret ret = lzma_code(&ls, LZMA_FINISH);
        b->buf.l = want - ls.avail_out;
        if (ret == LZMA_STREAM_END) { ended = 1; break; }
        if (ret == LZMA_BUF_ERROR) break;                   /* truncated */
        if (ret != LZMA_OK) {
            SYN("cram.block.codec", SV_NOOFF, "xz data invalid (error %d)",
                (int)ret);
            lzma_end(&ls);
            return 0;
        }
    }
    size_t trailing = ls.avail_in;
    lzma_end(&ls);
    return finish_decomp(c, b, ended, trailing, "xz");
}
#endif

#ifdef HAVE_HTSCODECS
/* CRAM 3.0/3.1 codecs via htscodecs.  The decoders allocate their output
 * with malloc, which b->buf then owns.  They report only success or
 * failure, so a malformed stream is a single diagnostic. */
static int dec_htscodecs(sv_ctx *c, cblock *b)
{
    unsigned char *in = (unsigned char *)b->data;   /* older APIs: no const */
    unsigned int in_size = (unsigned int)b->csize, usz = 0;
    unsigned char *out = NULL;

    switch (b->method) {
    case 4:
        out = rans_uncompress(in, in_size, &usz);
        break;
    case 5:
        out = rans_uncompress_4x16(in, in_size, &usz);
        break;
    case 6:
        out = arith_uncompress(in, in_size, &usz);
        break;
    case 7: {
        size_t fsz = 0;
        out = (unsigned char *)fqz_decompress((char *)in, b->csize, &fsz,
                                              NULL, 0);
        usz = (unsigned int)fsz;
        if (out && fsz > UINT32_MAX) usz = UINT32_MAX;
        break;
    }
    case 8: {
        uint32_t tsz = 0;
        out = tok3_decode_names(in, in_size, &tsz);
        usz = tsz;
        break;
    }
    default:
        return -1;
    }
    if (!out) {
        SYN("cram.block.codec", SV_NOOFF, "%s data invalid (decoder "
            "failed)", method_name[b->method]);
        return 0;
    }
    b->buf.s = (char *)out;
    b->buf.l = b->buf.m = usz;
    if (usz != (unsigned int)b->rsize) {
        SYN("cram.block.rsize", SV_NOOFF, "%s data decompresses to %u "
            "bytes, raw size says %d", method_name[b->method], usz,
            b->rsize);
        return 0;
    }
    b->pl = out;
    b->pllen = usz;
    return 1;
}
#endif

/* Codecs compiled in, for the usage message. */
const char *sv_cram_codecs(void)
{
    static char buf[160];
    snprintf(buf, sizeof(buf), "raw gzip%s%s%s%s",
#ifdef HAVE_BZIP2
             " bzip2",
#else
             "",
#endif
#ifdef HAVE_LZMA
             " xz",
#else
             "",
#endif
#ifdef HAVE_HTSCODECS
             " rans4x8 rans4x16 arith fqzcomp tok3 (htscodecs ",
             htscodecs_version()
#else
             "", ""
#endif
             );
#ifdef HAVE_HTSCODECS
    strncat(buf, ")", sizeof(buf) - strlen(buf) - 1);
#endif
    return buf;
}

/* Parse one block header at k (L0).  Returns 1, or 0 if the container
 * cannot be parsed further. */
static int parse_block(sv_ctx *c, cur_t *k, cblock *b, int minor)
{
    const uint8_t *start = k->p, *d;
    size_t boff = OFF(k);
    cur_t bk = { k->p, k->end, k->p, 0 };     /* offsets within block */

    memset(b, 0, sizeof(*b));
    b->off = boff;
    if (!get_bytes(c, &bk, "block header", 2, &d)) return 0;
    b->method = d[0];
    b->ctype = d[1];
    if (!get_itf8(c, &bk, "block content id", &b->id) ||
        !get_itf8(c, &bk, "block size", &b->csize) ||
        !get_itf8(c, &bk, "block raw size", &b->rsize))
        return 0;

    if (b->csize < 0 || b->rsize < 0) {
        DOM("cram.block.size", 2, "negative block size (%d, raw %d)",
            b->csize, b->rsize);
        return 0;
    }
    if (LEFT(&bk) < (size_t)b->csize + 4) {
        SYN("cram.block.overrun", 2, "block data (%d bytes) and CRC overrun "
            "the container (%zu bytes left)", b->csize, LEFT(&bk));
        return 0;
    }
    b->data = bk.p;
    bk.p += b->csize;
    uint32_t crc = le32(bk.p);
    uint32_t calc = (uint32_t)crc32(0L, start, (uInt)(bk.p - start));
    if (crc != calc)
        SYN("cram.block.crc", OFF(&bk), "block CRC32 %08x, computed %08x",
            crc, calc);
    bk.p += 4;
    b->len = (size_t)(bk.p - start);
    k->p = bk.p;

    if (b->method > 8)
        DOM("cram.block.method", 0, "unknown compression method %d",
            b->method);
    if (b->ctype == 3 || b->ctype > 5)
        DOM("cram.block.type", 1, "invalid block content type %d", b->ctype);
    if (b->ctype == 4 && b->id < 1)
        DOM("cram.block.id", 2, "external block content id %d < 1", b->id);
    else if (b->ctype != 4 && b->id != 0)
        LINT("cram.block.id", 2, "content id %d on a non-external block "
             "(should be 0)", b->id);
    if (b->method >= 5 && b->method <= 8 && minor < 1)
        SEM("cram.method-version", 0, "%s compression requires CRAM 3.1, "
            "file is 3.%d", method_name[b->method], minor);

    /* L1: payload */
    if (b->rsize == 0) {                    /* empty, method ignored */
        b->decoded = 1;
        b->pl = b->data;
        b->pllen = 0;
        return 1;
    }
    switch (b->method) {
    case 0:
        if (b->csize != b->rsize)
            SEM("cram.block.rawsize", 2, "raw block with size %d but raw "
                "size %d", b->csize, b->rsize);
        b->decoded = 1;
        b->pl = b->data;
        b->pllen = (size_t)b->csize;
        break;
    case 1: b->decoded = dec_gzip(c, b); break;
#ifdef HAVE_BZIP2
    case 2: b->decoded = dec_bzip2(c, b); break;
#endif
#ifdef HAVE_LZMA
    case 3: b->decoded = dec_xz(c, b); break;
#endif
#ifdef HAVE_HTSCODECS
    case 4: case 5: case 6: case 7: case 8:
        b->decoded = dec_htscodecs(c, b);
        break;
#endif
    default:
        b->decoded = -1;
        if (b->method >= 0 && b->method <= 8)
            c->undecoded[b->method]++;
        break;
    }
    return 1;
}

/* ------------------------------------------------------------------------
 * Encodings (L2).  Parsed encodings are kept for record decoding (L3).
 * ---------------------------------------------------------------------- */

enum { T_INT, T_BYTE, T_BARRAY, T_ANY };
static const char *const type_name[4] = { "int", "byte", "byte[]", "any" };

static const char *const codec_name[10] = {
    "NULL", "EXTERNAL", "GOLOMB", "HUFFMAN", "BYTE_ARRAY_LEN",
    "BYTE_ARRAY_STOP", "BETA", "SUBEXP", "GOLOMB_RICE", "GAMMA"
};

static int codec_ok(int type, int32_t codec)
{
    switch (type) {
    case T_INT:    return codec == 0 || codec == 1 || codec == 2 ||
                          codec == 3 || (codec >= 6 && codec <= 9);
    case T_BYTE:   return codec == 0 || codec == 1 || codec == 3;
    case T_BARRAY: return codec == 0 || codec == 4 || codec == 5;
    default:       return 1;          /* unknown or legacy data series */
    }
}

/* A parsed encoding.  Parameter use by codec:
 *   EXTERNAL p1 = block id        BYTE_ARRAY_STOP stop, p2 = block id
 *   GOLOMB   p1 = offset, p2 = M  GOLOMB_RICE     p1 = offset, p2 = log2m
 *   BETA     p1 = offset, p2 = nbits
 *   SUBEXP   p1 = offset, p2 = k  GAMMA           p1 = offset
 *   HUFFMAN  canonical tables     BYTE_ARRAY_LEN  sub[0] lengths, sub[1]
 * ok is cleared by any SYNTAX or DOMAIN problem: such an encoding is not
 * used for decoding. */
typedef struct cenc {
    int codec, type, ok;
    int32_t p1, p2;
    uint8_t stop;
    int32_t nsym, maxlen;
    int32_t *sym;               /* sorted by (code length, value) */
    uint32_t fc[33];            /* first code of each length       */
    int32_t st[33], cnt[33];    /* index into sym, count per length */
    struct cenc *sub[2];
} cenc_t;

static void enc_free(cenc_t *e)
{
    if (!e) return;
    free(e->sym);
    enc_free(e->sub[0]);
    enc_free(e->sub[1]);
    free(e);
}

typedef struct { int32_t sym, len; } hpair;

static int hcmp_len(const void *a, const void *b)
{
    const hpair *x = a, *y = b;
    if (x->len != y->len) return x->len < y->len ? -1 : 1;
    return (x->sym > y->sym) - (x->sym < y->sym);
}

static int hcmp_sym(const void *a, const void *b)
{
    const hpair *x = a, *y = b;
    return (x->sym > y->sym) - (x->sym < y->sym);
}

/* Canonical code assignment (section 13.3.1) */
static void huff_build(sv_ctx *c, cenc_t *e, hpair *hp, int32_t n,
                       size_t at, const char *what)
{
    hpair *t = malloc((size_t)n * sizeof(*t));
    if (!t) { e->ok = 0; return; }
    memcpy(t, hp, (size_t)n * sizeof(*t));
    qsort(t, (size_t)n, sizeof(*t), hcmp_sym);
    for (int32_t i = 1; i < n; i++)
        if (t[i].sym == t[i - 1].sym) {
            DOM("cram.enc.huffman", at, "%s: HUFFMAN symbol %d appears "
                "twice", what, t[i].sym);
            e->ok = 0;
            break;
        }
    free(t);
    if (e->type == T_BYTE)
        for (int32_t i = 0; i < n; i++)
            if (hp[i].sym < 0 || hp[i].sym > 255) {
                DOM("cram.enc.huffman", at, "%s: HUFFMAN symbol %d is not "
                    "a byte", what, hp[i].sym);
                e->ok = 0;
                break;
            }
    if (!e->ok) return;

    qsort(hp, (size_t)n, sizeof(*hp), hcmp_len);
    e->sym = malloc((size_t)n * sizeof(*e->sym));
    if (!e->sym) { e->ok = 0; return; }
    uint32_t code = 0;
    int32_t prev = hp[0].len;
    for (int32_t i = 0; i < n; i++) {
        int32_t L = hp[i].len;
        if (i) code = (code + 1) << (L - prev);
        prev = L;
        if (!e->cnt[L]) {
            e->fc[L] = code;
            e->st[L] = i;
        }
        e->cnt[L]++;
        e->sym[i] = hp[i].sym;
    }
    e->nsym = n;
    e->maxlen = prev;
}

static int parse_enc(sv_ctx *c, cur_t *k, int type, const char *what,
                     int depth, cenc_t **out)
{
    int32_t codec, plen, a, b;
    size_t at = OFF(k);
    cenc_t *e = calloc(1, sizeof(*e));

    *out = e;
    if (!e) return 0;
    e->type = type;
    e->codec = -1;
    if (!get_itf8(c, k, what, &codec) || !get_itf8(c, k, what, &plen))
        return 0;
    e->codec = codec;
    if (plen < 0 || (size_t)plen > LEFT(k)) {
        SYN("cram.enc.len", at, "%s: encoding parameter length %d invalid "
            "(%zu bytes left)", what, plen, LEFT(k));
        return 0;
    }
    cur_t pk = *k;
    pk.end = k->p + plen;
    k->p += plen;
    e->ok = 1;

    if (codec < 0 || codec > 9) {
        SYN("cram.enc.codec", at, "%s: unknown codec id %d", what, codec);
        e->ok = 0;
        return 1;
    }
    if (!codec_ok(type, codec)) {
        SYN("cram.enc.type", at, "%s: %s cannot encode %s data", what,
            codec_name[codec], type_name[type]);
        e->ok = 0;
    }
    if (codec == 2 || codec == 8)
        LINT("cram.enc.deprecated", at, "%s: deprecated codec %s", what,
             codec_name[codec]);

#define GET(v) do { if (!get_itf8(c, &pk, what, &(v))) { e->ok = 0; \
                    goto params; } } while (0)
    switch (codec) {
    case 0:
        break;
    case 1:
        GET(a);
        e->p1 = a;
        if (a < 1) {
            DOM("cram.enc.id", at, "%s: EXTERNAL block id %d < 1", what, a);
            e->ok = 0;
        }
        break;
    case 2:
        GET(a); GET(b);
        e->p1 = a; e->p2 = b;
        if (b < 1) {
            DOM("cram.enc.param", at, "%s: GOLOMB M=%d < 1", what, b);
            e->ok = 0;
        }
        break;
    case 3: {
        int32_t n1, n2;
        GET(n1);
        if (n1 < 0 || (size_t)n1 > LEFT(&pk)) {
            SYN("cram.enc.huffman", at, "%s: HUFFMAN alphabet size %d "
                "invalid", what, n1);
            e->ok = 0;
            break;
        }
        hpair *hp = calloc((size_t)n1 + 1, sizeof(*hp));
        if (!hp) { e->ok = 0; break; }
        for (int32_t i = 0; i < n1 && e->ok; i++) {
            if (!get_itf8(c, &pk, what, &a)) e->ok = 0;
            hp[i].sym = a;
        }
        if (e->ok && !get_itf8(c, &pk, what, &n2)) e->ok = 0;
        if (e->ok && n2 != n1) {
            SYN("cram.enc.huffman", at, "%s: HUFFMAN has %d symbols but %d "
                "code lengths", what, n1, n2);
            e->ok = 0;
        }
        uint64_t kraft = 0;
        int zero = 0;
        for (int32_t i = 0; i < n1 && e->ok; i++) {
            if (!get_itf8(c, &pk, what, &a)) { e->ok = 0; break; }
            if (a < 0 || a > 31) {
                DOM("cram.enc.huffman", at, "%s: HUFFMAN code length %d "
                    "outside [0, 31]", what, a);
                e->ok = 0;
                break;
            }
            hp[i].len = a;
            if (a == 0) zero++;
            else kraft += 1ull << (31 - a);
        }
        if (e->ok && n1 > 1 && zero) {
            DOM("cram.enc.huffman", at, "%s: HUFFMAN zero-length code with "
                "%d symbols", what, n1);
            e->ok = 0;
        } else if (e->ok && kraft > 1ull << 31) {
            DOM("cram.enc.huffman", at, "%s: HUFFMAN code lengths are not "
                "a valid prefix code", what);
            e->ok = 0;
        }
        if (e->ok && n1 > 0)
            huff_build(c, e, hp, n1, at, what);
        free(hp);
        break;
    }
    case 4:
        if (depth > 4) {
            SYN("cram.enc.nest", at, "%s: encodings nested too deeply",
                what);
            e->ok = 0;
            pk.p = pk.end;
            break;
        }
        if (parse_enc(c, &pk, T_INT, what, depth + 1, &e->sub[0]))
            parse_enc(c, &pk, T_BYTE, what, depth + 1, &e->sub[1]);
        if (!e->sub[0] || !e->sub[0]->ok || !e->sub[1] || !e->sub[1]->ok)
            e->ok = 0;
        break;
    case 5: {
        const uint8_t *stop;
        if (!get_bytes(c, &pk, what, 1, &stop)) { e->ok = 0; break; }
        e->stop = stop[0];
        GET(a);
        e->p2 = a;
        if (a < 1) {
            DOM("cram.enc.id", at, "%s: BYTE_ARRAY_STOP block id %d < 1",
                what, a);
            e->ok = 0;
        }
        break;
    }
    case 6:
        GET(a); GET(b);
        e->p1 = a; e->p2 = b;
        if (b < 0 || b > 32) {
            DOM("cram.enc.param", at, "%s: BETA bit count %d outside "
                "[0, 32]", what, b);
            e->ok = 0;
        }
        break;
    case 7:
        GET(a); GET(b);
        e->p1 = a; e->p2 = b;
        if (b < 0 || b > 31) {
            DOM("cram.enc.param", at, "%s: SUBEXP k=%d outside [0, 31]",
                what, b);
            e->ok = 0;
        }
        break;
    case 8:
        GET(a); GET(b);
        e->p1 = a; e->p2 = b;
        if (b < 0 || b > 31) {
            DOM("cram.enc.param", at, "%s: GOLOMB_RICE log2m=%d outside "
                "[0, 31]", what, b);
            e->ok = 0;
        }
        break;
    case 9:
        GET(a);
        e->p1 = a;
        break;
    }
params:
#undef GET
    if (pk.p < pk.end) {
        SYN("cram.enc.params", at, "%s: %s parameters leave %zu of %d bytes "
            "unused", what, codec_name[codec], LEFT(&pk), plen);
        e->ok = 0;
    }
    return 1;
}

/* ------------------------------------------------------------------------
 * Compression header (L2)
 * ---------------------------------------------------------------------- */

#define N_DS 28
static const char ds_keys[] =
    "BFCFRIRLAPRGRNMFNSNPTSNFTLFNFCFPDLBBQQBSINRSPDHCSCMQBAQS";
enum {
    DS_BF, DS_CF, DS_RI, DS_RL, DS_AP, DS_RG, DS_RN, DS_MF, DS_NS, DS_NP,
    DS_TS, DS_NF, DS_TL, DS_FN, DS_FC, DS_FP, DS_DL, DS_BB, DS_QQ, DS_BS,
    DS_IN, DS_RS, DS_PD, DS_HC, DS_SC, DS_MQ, DS_BA, DS_QS
};
static const signed char ds_types[N_DS] = {
    T_INT, T_INT, T_INT, T_INT, T_INT, T_INT, T_BARRAY, T_INT, T_INT,
    T_INT, T_INT, T_INT, T_INT, T_INT, T_BYTE, T_INT, T_INT, T_BARRAY,
    T_BARRAY, T_BYTE, T_BARRAY, T_INT, T_INT, T_INT, T_BARRAY, T_INT,
    T_BYTE, T_BYTE
};

/* Index into ds_keys, -2 for the legacy TC/TN, -1 if unknown */
static int ds_index(const uint8_t *key)
{
    for (int i = 0; i < N_DS; i++)
        if (ds_keys[2 * i] == key[0] && ds_keys[2 * i + 1] == key[1])
            return i;
    if (key[0] == 'T' && (key[1] == 'C' || key[1] == 'N'))
        return -2;
    return -1;
}

typedef struct { int n; uint32_t *k; } tdlist;

typedef struct {
    uint32_t *td;               /* distinct (tag<<8|type) keys used in TD */
    size_t ntd, mtd;
    uint32_t *tm;               /* tag encoding map keys...               */
    cenc_t **tenc;              /* ...and their encodings                 */
    size_t ntm, mtm;
    int have_sm, have_td;
    int rn, ap, rr;             /* preservation flags (default true)      */
    tdlist *tdl;                /* TD lists, indexed by TL                */
    int ntdl, mtdl;
    cenc_t *ds[N_DS];
    int usable;                 /* parsed without SYNTAX errors           */
} chdr_t;

static void chdr_free(chdr_t *ch)
{
    free(ch->td);
    for (size_t i = 0; i < ch->ntm; i++)
        enc_free(ch->tenc[i]);
    free(ch->tm);
    free(ch->tenc);
    for (int i = 0; i < ch->ntdl; i++)
        free(ch->tdl[i].k);
    free(ch->tdl);
    for (int i = 0; i < N_DS; i++)
        enc_free(ch->ds[i]);
    memset(ch, 0, sizeof(*ch));
}

static void key_add(uint32_t **a, size_t *n, size_t *m, uint32_t k)
{
    for (size_t i = 0; i < *n; i++)
        if ((*a)[i] == k) return;
    if (*n == *m) {
        size_t nm = *m ? *m * 2 : 16;
        uint32_t *t = realloc(*a, nm * sizeof(*t));
        if (!t) return;
        *a = t;
        *m = nm;
    }
    (*a)[(*n)++] = k;
}

static int key_has(const uint32_t *a, size_t n, uint32_t k)
{
    for (size_t i = 0; i < n; i++)
        if (a[i] == k) return 1;
    return 0;
}

static int is_bam_type(int t) { return t && strchr("AcCsSiIfZHB", t); }

static void parse_td(sv_ctx *c, chdr_t *ch, const uint8_t *d, size_t n,
                     size_t off)
{
    size_t i = 0;
    while (i < n) {
        const uint8_t *z = memchr(d + i, 0, n - i);
        size_t end = z ? (size_t)(z - d) : n;
        if (!z)
            SYN("cram.td", off + n, "TD: final tag list not NUL-terminated");
        if ((end - i) % 3)
            SYN("cram.td", off + i, "TD: tag list length %zu is not a "
                "multiple of 3", end - i);
        if (ch->ntdl == ch->mtdl) {
            int nm = ch->mtdl ? ch->mtdl * 2 : 8;
            tdlist *t = realloc(ch->tdl, (size_t)nm * sizeof(*t));
            if (!t) return;
            ch->tdl = t;
            ch->mtdl = nm;
        }
        tdlist *L = &ch->tdl[ch->ntdl++];
        L->n = 0;
        L->k = malloc(((end - i) / 3 + 1) * sizeof(*L->k));
        for (size_t j = i; j + 3 <= end; j += 3) {
            if (!sv_is_tag((const char *)d + j))
                SYN("cram.td", off + j, "TD: invalid tag %s%s",
                    SV_CH(d[j]), SV_CH(d[j + 1]));
            if (!is_bam_type(d[j + 2]))
                SYN("cram.td", off + j + 2, "TD: invalid tag type %s",
                    SV_CH(d[j + 2]));
            for (size_t q = i; q < j; q += 3)
                if (d[q] == d[j] && d[q + 1] == d[j + 1]) {
                    SEM("cram.td.dup", off + j, "TD: tag %c%c repeated in "
                        "one list", d[j], d[j + 1]);
                    break;
                }
            uint32_t key = (uint32_t)d[j] << 16 | (uint32_t)d[j + 1] << 8 |
                           d[j + 2];
            key_add(&ch->td, &ch->ntd, &ch->mtd, key);
            if (L->k) L->k[L->n++] = key;
        }
        i = end + 1;
    }
}

/* map header: size, n.  Sets *mend to the end of the map. */
static int map_begin(sv_ctx *c, cur_t *k, const char *what, int32_t *n,
                     const uint8_t **mend)
{
    int32_t size;
    size_t at = OFF(k);
    if (!get_itf8(c, k, what, &size)) return 0;
    if (size < 0 || (size_t)size > LEFT(k)) {
        SYN("cram.map.size", at, "%s: size %d invalid (%zu bytes left)",
            what, size, LEFT(k));
        return 0;
    }
    *mend = k->p + size;
    cur_t mk = *k;
    mk.end = *mend;
    if (!get_itf8(c, &mk, what, n)) return 0;
    if (*n < 0) {
        SYN("cram.map.size", at, "%s: negative entry count %d", what, *n);
        return 0;
    }
    k->p = mk.p;
    return 1;
}

static void map_end(sv_ctx *c, cur_t *k, const char *what,
                    const uint8_t *mend, int complete)
{
    if (complete && k->p != mend)
        SYN("cram.map.size", OFF(k), "%s: entries %s the declared map size "
            "by %td bytes", what, k->p < mend ? "fall short of" : "overrun",
            k->p < mend ? mend - k->p : k->p - mend);
    k->p = mend;    /* resynchronise on the declared size */
}

static void comp_header(sv_ctx *c, const uint8_t *pl, size_t len,
                        chdr_t *ch)
{
    cur_t k = { pl, pl + len, pl, 0 };
    const uint8_t *mend, *d;
    int32_t n, v;
    char what[32];
    unsigned long syn0 = c->count[SV_SYNTAX];

    memset(ch, 0, sizeof(*ch));
    ch->rn = ch->ap = ch->rr = 1;

    /* ---- preservation map ---- */
    if (!map_begin(c, &k, "preservation map", &n, &mend)) goto out;
    {
        cur_t mk = k;
        mk.end = mend;
        int complete = 1;
        unsigned seen = 0;
        for (int32_t i = 0; i < n && complete; i++) {
            size_t at = OFF(&mk);
            if (!get_bytes(c, &mk, "preservation key", 2, &d)) {
                complete = 0;
                break;
            }
            static const char keys[] = "RNAPRRSMTD";
            const char *kp = NULL;
            for (const char *q = keys; *q; q += 2)
                if (q[0] == d[0] && q[1] == d[1]) kp = q;
            if (!kp) {
                LINT("cram.pmap.key", at, "preservation map: unknown key "
                     "%s%s; rest of map skipped", SV_CH(d[0]), SV_CH(d[1]));
                complete = 0;
                break;
            }
            unsigned bit = 1u << ((kp - keys) / 2);
            if (seen & bit)
                SEM("cram.map.dup", at, "preservation map: duplicate key "
                    "%c%c", d[0], d[1]);
            seen |= bit;
            const uint8_t *vb;
            switch (kp - keys) {
            case 0: case 2: case 4:        /* RN AP RR */
                if (!get_bytes(c, &mk, "bool", 1, &vb)) { complete = 0; break; }
                if (vb[0] > 1)
                    DOM("cram.bool", at + 2, "%c%c: bool value %u", d[0],
                        d[1], vb[0]);
                *(kp == keys ? &ch->rn : kp == keys + 2 ? &ch->ap : &ch->rr)
                    = vb[0] != 0;
                break;
            case 6:                        /* SM */
                if (!get_bytes(c, &mk, "SM", 5, &vb)) { complete = 0; break; }
                ch->have_sm = 1;
                for (int r = 0; r < 5; r++) {
                    unsigned m = 0;
                    for (int s = 6; s >= 0; s -= 2)
                        m |= 1u << ((vb[r] >> s) & 3);
                    if (m != 0xf)
                        DOM("cram.sm", at + 2 + (size_t)r, "SM: row %c does "
                            "not assign 4 distinct codes", "ACGTN"[r]);
                }
                break;
            case 8: {                      /* TD */
                if (!get_itf8(c, &mk, "TD length", &v)) { complete = 0; break; }
                if (v < 0) {
                    SYN("cram.td", at + 2, "TD: negative length %d", v);
                    complete = 0;
                    break;
                }
                size_t toff = OFF(&mk);
                if (!get_bytes(c, &mk, "TD", (size_t)v, &vb)) {
                    complete = 0;
                    break;
                }
                ch->have_td = 1;
                parse_td(c, ch, vb, (size_t)v, toff);
                break;
            }
            }
        }
        k.p = mk.p;
        map_end(c, &k, "preservation map", mend, complete);
        if (!ch->have_sm)
            SEM("cram.pmap.sm", SV_NOOFF, "preservation map has no SM "
                "(substitution matrix)");
        if (!ch->have_td)
            SEM("cram.pmap.td", SV_NOOFF, "preservation map has no TD "
                "(tag dictionary)");
    }

    /* ---- data series encoding map ---- */
    if (!map_begin(c, &k, "data series map", &n, &mend)) goto out;
    {
        cur_t mk = k;
        mk.end = mend;
        int complete = 1, legacy_seen = 0;
        uint8_t unk[64][2];
        int nunk = 0;
        for (int32_t i = 0; i < n; i++) {
            size_t at = OFF(&mk);
            if (!get_bytes(c, &mk, "data series key", 2, &d)) {
                complete = 0;
                break;
            }
            int x = ds_index(d);
            snprintf(what, sizeof(what), "data series %c%c",
                     d[0] > 0x20 && d[0] < 0x7f ? d[0] : '?',
                     d[1] > 0x20 && d[1] < 0x7f ? d[1] : '?');
            int dup = x >= 0 && ch->ds[x];
            if (x < 0) {
                for (int j = 0; j < nunk; j++)
                    dup |= unk[j][0] == d[0] && unk[j][1] == d[1];
                if (!dup && nunk < 64) {
                    unk[nunk][0] = d[0];
                    unk[nunk][1] = d[1];
                    nunk++;
                }
            }
            if (dup)
                SEM("cram.map.dup", at, "data series map: duplicate key "
                    "%c%c", d[0], d[1]);
            if (x == -1)
                LINT("cram.ds.key", at, "unknown data series key %s%s",
                     SV_CH(d[0]), SV_CH(d[1]));
            else if (x == -2 && !legacy_seen++)
                LINT("cram.ds.legacy", at, "legacy data series %c%c should "
                     "not be present", d[0], d[1]);
            cenc_t *e;
            int r = parse_enc(c, &mk, x < 0 ? T_ANY : ds_types[x], what, 0,
                              &e);
            if (x >= 0 && !dup) ch->ds[x] = e;
            else enc_free(e);
            if (!r) { complete = 0; break; }
        }
        k.p = mk.p;
        map_end(c, &k, "data series map", mend, complete);
    }

    /* ---- tag encoding map ---- */
    if (!map_begin(c, &k, "tag encoding map", &n, &mend)) goto out;
    {
        cur_t mk = k;
        mk.end = mend;
        int complete = 1;
        for (int32_t i = 0; i < n; i++) {
            size_t at = OFF(&mk);
            if (!get_itf8(c, &mk, "tag key", &v)) { complete = 0; break; }
            uint32_t key = (uint32_t)v;
            char tg[2] = { (char)(key >> 16), (char)(key >> 8) };
            int ty = (int)(key & 0xff);
            if (key >> 24)
                SYN("cram.tag.key", at, "tag key 0x%x exceeds 24 bits", key);
            else if (!sv_is_tag(tg) || !is_bam_type(ty))
                SYN("cram.tag.key", at, "tag key %s%s%s is not tag+type",
                    SV_CH(tg[0]), SV_CH(tg[1]), SV_CH(ty));
            snprintf(what, sizeof(what), "tag %c%c:%c",
                     tg[0] > 0x20 && tg[0] < 0x7f ? tg[0] : '?',
                     tg[1] > 0x20 && tg[1] < 0x7f ? tg[1] : '?',
                     ty > 0x20 && ty < 0x7f ? ty : '?');
            cenc_t *e;
            int r = parse_enc(c, &mk, T_BARRAY, what, 0, &e);
            if (key_has(ch->tm, ch->ntm, key)) {
                SEM("cram.map.dup", at, "tag encoding map: duplicate key "
                    "%c%c%c", tg[0], tg[1], ty);
                enc_free(e);
            } else {
                if (ch->ntm == ch->mtm) {
                    size_t nm = ch->mtm ? ch->mtm * 2 : 16;
                    uint32_t *t1 = realloc(ch->tm, nm * sizeof(*t1));
                    if (t1) ch->tm = t1;
                    cenc_t **t2 = realloc(ch->tenc, nm * sizeof(*t2));
                    if (t2) ch->tenc = t2;
                    if (!t1 || !t2) { enc_free(e); complete = 0; break; }
                    ch->mtm = nm;
                }
                ch->tm[ch->ntm] = key;
                ch->tenc[ch->ntm++] = e;
            }
            if (!r) { complete = 0; break; }
        }
        k.p = mk.p;
        map_end(c, &k, "tag encoding map", mend, complete);
    }
    if (k.p != k.end)
        SYN("cram.chdr.trailing", OFF(&k), "%zu bytes after the tag encoding "
            "map", LEFT(&k));

    for (size_t i = 0; i < ch->ntd; i++)
        if (!key_has(ch->tm, ch->ntm, ch->td[i]))
            SEM("cram.tag.missing", SV_NOOFF, "TD uses %c%c:%c but the tag "
                "encoding map has no entry for it", ch->td[i] >> 16,
                (ch->td[i] >> 8) & 0xff, ch->td[i] & 0xff);
    if (ch->have_td)
        for (size_t i = 0; i < ch->ntm; i++)
            if (!key_has(ch->td, ch->ntd, ch->tm[i]))
                LINT("cram.tag.unused", SV_NOOFF, "tag encoding for "
                     "%c%c:%c is not used by any TD list", ch->tm[i] >> 16,
                     (ch->tm[i] >> 8) & 0xff, ch->tm[i] & 0xff);
    ch->usable = c->count[SV_SYNTAX] == syn0;
    return;
out:
    ch->usable = 0;
}

/* ------------------------------------------------------------------------
 * Slice header (L2)
 * ---------------------------------------------------------------------- */

typedef struct {
    int ok;
    int32_t ref, start, span, n_records, n_blocks, n_ids, embedded;
    int64_t counter;
    int32_t *ids;
    const uint8_t *md5;
} shdr_t;

static void slice_header(sv_ctx *c, const uint8_t *pl, size_t len,
                         shdr_t *sh)
{
    cur_t k = { pl, pl + len, pl, 0 };
    size_t at;

    memset(sh, 0, sizeof(*sh));
    at = OFF(&k);
    if (!get_itf8(c, &k, "slice ref id", &sh->ref)) return;
    if (sh->ref < -2)
        DOM("cram.slice.ref", at, "reference id %d < -2", sh->ref);
    if (!get_itf8(c, &k, "slice start", &sh->start) ||
        !get_itf8(c, &k, "slice span", &sh->span))
        return;
    at = OFF(&k);
    if (!get_itf8(c, &k, "slice record count", &sh->n_records)) return;
    if (sh->n_records < 0)
        DOM("cram.slice.nrec", at, "record count %d < 0", sh->n_records);
    at = OFF(&k);
    if (!get_ltf8(c, &k, "slice record counter", &sh->counter)) return;
    if (sh->counter < 0)
        DOM("cram.slice.counter", at, "record counter %lld < 0",
            (long long)sh->counter);
    at = OFF(&k);
    if (!get_itf8(c, &k, "slice block count", &sh->n_blocks)) return;
    if (sh->n_blocks < 0) {
        DOM("cram.slice.nblocks", at, "block count %d < 0", sh->n_blocks);
        return;
    }
    at = OFF(&k);
    if (!get_itf8(c, &k, "content id count", &sh->n_ids)) return;
    if (sh->n_ids < 0 || (size_t)sh->n_ids > LEFT(&k)) {
        SYN("cram.slice.ids", at, "content id count %d invalid", sh->n_ids);
        return;
    }
    sh->ids = calloc((size_t)sh->n_ids + 1, sizeof(*sh->ids));
    if (!sh->ids) return;
    for (int32_t i = 0; i < sh->n_ids; i++)
        if (!get_itf8(c, &k, "content id", &sh->ids[i])) return;
    at = OFF(&k);
    if (!get_itf8(c, &k, "embedded ref id", &sh->embedded)) return;
    if (sh->embedded < -1)
        DOM("cram.slice.embedded", at, "embedded reference id %d < -1",
            sh->embedded);
    if (!get_bytes(c, &k, "reference MD5", 16, &sh->md5)) return;
    sv_bin_aux(c, pl, k.p, k.end, 0);
    sh->ok = 1;
}

/* ------------------------------------------------------------------------
 * Records (L3): grammar/cram.grammar part 4.
 *
 * Each slice's records are decoded following the DecodeRecord pseudocode
 * of section 10.  Decoding stops at the first SYNTAX failure (the stream
 * position is then unknown).  A slice needing a block that cannot be
 * decompressed here, or exceeding the decoder's size limits, is counted as
 * not decoded rather than reported.
 * ---------------------------------------------------------------------- */

#define L3_MAXLEN   (1 << 28)   /* longest read or byte array decoded */
#define L3_MAXRECS  (1 << 24)   /* most records per slice decoded     */

typedef struct {
    int32_t nref, nrg;          /* from the SAM header; -1 if unknown */
} hdrinfo_t;

typedef struct {
    int32_t id;
    int ctype, avail;
    int failed;                 /* decompression failed (already reported) */
    const uint8_t *p;
    size_t len, pos;
} xblk_t;

typedef struct {
    sv_ctx *c;
    chdr_t *ch;
    const shdr_t *sh;
    const uint8_t *core;
    size_t core_len, bitpos;
    int core_avail, core_failed;
    xblk_t *x;
    int nx, last_x;
    int stop;                   /* 1 decode error, 2 cannot decode here */
    sv_buf tmp;
} dctx_t;

typedef struct { int32_t cf; int64_t mate; } rinfo_t;

static const char *ds_name(int i)
{
    static char names[N_DS][3];
    if (!names[i][0]) {
        names[i][0] = ds_keys[2 * i];
        names[i][1] = ds_keys[2 * i + 1];
    }
    return names[i];
}

static int dfail(dctx_t *d, int why)
{
    if (!d->stop) d->stop = why;
    return 0;
}

static int getbits(dctx_t *d, int n, uint32_t *v)
{
    sv_ctx *c = d->c;
    if (!d->core_avail) return dfail(d, d->core_failed ? 1 : 2);
    if (d->core_len * 8 - d->bitpos < (size_t)n) {
        SYN("cram.rec.core", SV_NOOFF, "core block exhausted");
        return dfail(d, 1);
    }
    uint32_t x = 0;
    for (int i = 0; i < n; i++, d->bitpos++)
        x = x << 1 | ((d->core[d->bitpos >> 3] >> (7 - (d->bitpos & 7))) & 1);
    *v = x;
    return 1;
}

/* Count leading bits equal to 'bit' and consume the terminating one. */
static int unary(dctx_t *d, uint32_t bit, int max, int *n)
{
    uint32_t b;
    for (*n = 0;; (*n)++) {
        if (!getbits(d, 1, &b)) return 0;
        if (b != bit) return 1;
        if (*n >= max) {
            sv_ctx *c = d->c;
            SYN("cram.rec.code", SV_NOOFF, "unary prefix longer than %d "
                "bits", max);
            return dfail(d, 1);
        }
    }
}

static xblk_t *ext(dctx_t *d, int32_t id, const char *what)
{
    sv_ctx *c = d->c;
    int i = d->last_x;
    if (!(i < d->nx && d->x[i].id == id && d->x[i].ctype == 4))
        for (i = 0; i < d->nx; i++)
            if (d->x[i].id == id && d->x[i].ctype == 4) break;
    if (i < d->nx) {
        d->last_x = i;
        if (!d->x[i].avail) return dfail(d, d->x[i].failed ? 1 : 2), NULL;
        return &d->x[i];
    }
    SYN("cram.rec.noblock", SV_NOOFF, "%s: external block %d is not in "
        "this slice", what, id);
    return dfail(d, 1), NULL;
}

static int usable(dctx_t *d, const cenc_t *e, const char *what)
{
    sv_ctx *c = d->c;
    if (!e) {
        SYN("cram.rec.noenc", SV_NOOFF, "data series %s is needed but has "
            "no encoding", what);
        return dfail(d, 1);
    }
    if (!e->ok)                 /* problem already reported in the header */
        return dfail(d, 2);
    return 1;
}

static int huff_dec(dctx_t *d, const cenc_t *e, const char *what,
                    int32_t *v)
{
    sv_ctx *c = d->c;
    if (e->nsym == 0) {
        SYN("cram.rec.huffman", SV_NOOFF, "%s: HUFFMAN with an empty "
            "alphabet", what);
        return dfail(d, 1);
    }
    if (e->maxlen == 0) {
        *v = e->sym[0];
        return 1;
    }
    uint32_t code = 0, b;
    for (int L = 1; L <= e->maxlen; L++) {
        if (!getbits(d, 1, &b)) return 0;
        code = code << 1 | b;
        if (e->cnt[L] && code >= e->fc[L] &&
            code - e->fc[L] < (uint32_t)e->cnt[L]) {
            *v = e->sym[e->st[L] + (int32_t)(code - e->fc[L])];
            return 1;
        }
    }
    SYN("cram.rec.huffman", SV_NOOFF, "%s: bits do not form a HUFFMAN "
        "code word", what);
    return dfail(d, 1);
}

static int rd_int_enc(dctx_t *d, const cenc_t *e, const char *what,
                      int32_t *v)
{
    sv_ctx *c = d->c;
    uint32_t x;
    int n;
    int64_t r;

    if (!usable(d, e, what)) return 0;
    switch (e->codec) {
    case 0:
        *v = 0;
        return 1;
    case 1: {
        xblk_t *b = ext(d, e->p1, what);
        int fl;
        if (!b) return 0;
        int k = itf8_dec(b->p + b->pos, b->p + b->len, v, &fl);
        if (!k) {
            SYN("cram.rec.ext", SV_NOOFF, "%s: external block %d exhausted",
                what, e->p1);
            return dfail(d, 1);
        }
        b->pos += (size_t)k;
        return 1;
    }
    case 2: {                                       /* GOLOMB */
        uint32_t M = (uint32_t)e->p2, bb = 0;
        while ((1u << bb) < M && bb < 31) bb++;     /* ceil(log2 M) */
        if (!unary(d, 1, 1 << 30, &n)) return 0;
        uint32_t rr = 0, cut = (uint32_t)((1ull << bb) - M);
        if (bb && !getbits(d, (int)bb - 1, &rr)) return 0;
        if (rr >= cut) {
            if (!getbits(d, 1, &x)) return 0;
            rr = rr * 2 + x - cut;
        }
        r = (int64_t)n * M + rr - e->p1;
        break;
    }
    case 3:
        return huff_dec(d, e, what, v);
    case 6:                                         /* BETA */
        if (!getbits(d, e->p2, &x)) return 0;
        r = (int64_t)x - e->p1;
        break;
    case 7: {                                       /* SUBEXP */
        if (!unary(d, 1, 32, &n)) return 0;
        int nb = n ? n + e->p2 - 1 : e->p2;
        if (nb > 31) {
            SYN("cram.rec.code", SV_NOOFF, "%s: SUBEXP value overflows",
                what);
            return dfail(d, 1);
        }
        if (!getbits(d, nb, &x)) return 0;
        r = (n ? (int64_t)1 << nb : 0) + x - e->p1;
        break;
    }
    case 8:                                         /* GOLOMB_RICE */
        if (!unary(d, 1, 1 << 30, &n)) return 0;
        if (!getbits(d, e->p2, &x)) return 0;
        r = ((int64_t)n << e->p2 | x) - e->p1;
        break;
    case 9:                                         /* GAMMA */
        if (!unary(d, 0, 31, &n)) return 0;
        if (!getbits(d, n, &x)) return 0;
        r = ((int64_t)1 << n | x) - e->p1;
        break;
    default:
        return dfail(d, 2);
    }
    if (r < INT32_MIN || r > INT32_MAX) {
        SYN("cram.rec.code", SV_NOOFF, "%s: decoded value %lld is not a "
            "32-bit integer", what, (long long)r);
        return dfail(d, 1);
    }
    *v = (int32_t)r;
    return 1;
}

static int rd_int(dctx_t *d, int ds, int32_t *v)
{
    return rd_int_enc(d, d->ch->ds[ds], ds_name(ds), v);
}

static int rd_byte_enc(dctx_t *d, const cenc_t *e, const char *what,
                       uint8_t *v)
{
    sv_ctx *c = d->c;
    int32_t s;
    if (!usable(d, e, what)) return 0;
    switch (e->codec) {
    case 0:
        *v = 0;
        return 1;
    case 1: {
        xblk_t *b = ext(d, e->p1, what);
        if (!b) return 0;
        if (b->pos >= b->len) {
            SYN("cram.rec.ext", SV_NOOFF, "%s: external block %d exhausted",
                what, e->p1);
            return dfail(d, 1);
        }
        *v = b->p[b->pos++];
        return 1;
    }
    case 3:
        if (!huff_dec(d, e, what, &s)) return 0;
        *v = (uint8_t)s;
        return 1;
    default:
        return dfail(d, 2);
    }
}

static int rd_byte(dctx_t *d, int ds, uint8_t *v)
{
    return rd_byte_enc(d, d->ch->ds[ds], ds_name(ds), v);
}

/* Byte array into d->tmp */
static int rd_barray_enc(dctx_t *d, const cenc_t *e, const char *what)
{
    sv_ctx *c = d->c;
    d->tmp.l = 0;
    if (!usable(d, e, what)) return 0;
    switch (e->codec) {
    case 0:
        return 1;
    case 4: {
        int32_t n;
        const cenc_t *le = e->sub[0], *ve = e->sub[1];
        if (!rd_int_enc(d, le, what, &n)) return 0;
        if (n < 0) {
            SYN("cram.rec.len", SV_NOOFF, "%s: negative array length %d",
                what, n);
            return dfail(d, 1);
        }
        if (n > L3_MAXLEN) return dfail(d, 2);
        if (ve->codec == 1) {
            xblk_t *b = ext(d, ve->p1, what);
            if (!b) return 0;
            if (b->len - b->pos < (size_t)n) {
                SYN("cram.rec.ext", SV_NOOFF, "%s: external block %d "
                    "exhausted", what, ve->p1);
                return dfail(d, 1);
            }
            if (sv_buf_append(&d->tmp, b->p + b->pos, (size_t)n) < 0)
                return dfail(d, 2);
            b->pos += (size_t)n;
            return 1;
        }
        for (int32_t i = 0; i < n; i++) {
            uint8_t v;
            if (!rd_byte_enc(d, ve, what, &v)) return 0;
            if (sv_buf_append(&d->tmp, &v, 1) < 0) return dfail(d, 2);
        }
        return 1;
    }
    case 5: {
        xblk_t *b = ext(d, e->p2, what);
        if (!b) return 0;
        const uint8_t *z = memchr(b->p + b->pos, e->stop, b->len - b->pos);
        if (!z) {
            SYN("cram.rec.ext", SV_NOOFF, "%s: no stop byte 0x%02x before "
                "end of external block %d", what, e->stop, e->p2);
            return dfail(d, 1);
        }
        size_t n = (size_t)(z - (b->p + b->pos));
        if (sv_buf_append(&d->tmp, b->p + b->pos, n) < 0) return dfail(d, 2);
        b->pos += n + 1;
        return 1;
    }
    default:
        return dfail(d, 2);
    }
}

static int rd_barray(dctx_t *d, int ds)
{
    return rd_barray_enc(d, d->ch->ds[ds], ds_name(ds));
}

/* ---- value checks ---- */

static void chk_bases(dctx_t *d, const char *what, const uint8_t *p,
                      size_t n)
{
    sv_ctx *c = d->c;
    int lower = 0;
    for (size_t i = 0; i < n; i++) {
        int b = p[i];
        if ((b >= 'A' && b <= 'Z') || b == '=') continue;
        if (b >= 'a' && b <= 'z') { lower = 1; continue; }
        DOM("cram.rec.base", SV_NOOFF, "%s: %s is not a base", what,
            SV_CH(b));
        return;
    }
    if (lower)
        LINT("cram.rec.lowercase", SV_NOOFF, "%s: bases should be upper "
             "case", what);
}

static void chk_quals(dctx_t *d, const char *what, const uint8_t *p,
                      size_t n)
{
    sv_ctx *c = d->c;
    for (size_t i = 0; i < n; i++)
        if (p[i] > 93 && p[i] != 0xFF) {
            DOM("cram.rec.qual", SV_NOOFF, "%s: quality %u exceeds 93",
                what, p[i]);
            return;
        }
}

static void chk_name(dctx_t *d, const uint8_t *p, size_t n)
{
    sv_ctx *c = d->c;
    if (n == 0) {
        SYN("qname.empty", SV_NOOFF, "read name is empty");
        return;
    }
    for (size_t i = 0; i < n; i++)
        if (p[i] < 0x21 || p[i] > 0x7E || p[i] == '@') {
            SYN("qname.char", SV_NOOFF, "read name: %s not allowed",
                SV_CH(p[i]));
            return;
        }
    if (n > 254)
        DOM("qname.length", SV_NOOFF, "read name length %zu exceeds 254", n);
}

/* A decoded tag value is the BAM encoding minus tag and type. */
static void chk_tag(dctx_t *d, uint32_t key, const uint8_t *v, size_t n)
{
    sv_ctx *c = d->c;
    char tag[2] = { (char)(key >> 16), (char)(key >> 8) };
    int t = (int)(key & 0xff);
    size_t want = 0;
    int ok;

    switch (t) {
    case 'A': case 'c': case 'C': want = 1; ok = n == 1; break;
    case 's': case 'S':           want = 2; ok = n == 2; break;
    case 'i': case 'I': case 'f': want = 4; ok = n == 4; break;
    case 'Z': case 'H':
        ok = n >= 1 && v[n - 1] == 0 && !memchr(v, 0, n - 1);
        break;
    case 'B': {
        size_t sz = 0;
        if (n >= 5)
            sz = v[0] == 'c' || v[0] == 'C' ? 1 : v[0] == 's' || v[0] == 'S'
               ? 2 : v[0] == 'i' || v[0] == 'I' || v[0] == 'f' ? 4 : 0;
        want = 5 + (n >= 5 ? (size_t)le32(v + 1) * sz : 0);
        ok = n >= 5 && sz && want == n;
        break;
    }
    default:
        return;                 /* bad type already reported in TD */
    }
    if (!ok) {
        if (t == 'Z' || t == 'H')
            SYN("cram.rec.tag", SV_NOOFF, "%c%c:%c value is not a single "
                "NUL-terminated string (%zu bytes)", tag[0], tag[1], t, n);
        else
            SYN("cram.rec.tag", SV_NOOFF, "%c%c:%c value is %zu bytes, "
                "expected %zu", tag[0], tag[1], t, n, want);
        return;
    }
    uint8_t small[64], *buf = n + 3 <= sizeof(small) ? small : malloc(n + 3);
    if (!buf) return;
    buf[0] = (uint8_t)tag[0];
    buf[1] = (uint8_t)tag[1];
    buf[2] = (uint8_t)t;
    memcpy(buf + 3, v, n);
    sv_bin_aux(c, buf, buf, buf + n + 3, 0);
    if (buf != small) free(buf);
}

/* ---- one record ---- */

#define RI(ds, v)  do { if (!rd_int(d, ds, v)) return 0; } while (0)
#define RB(ds, v)  do { if (!rd_byte(d, ds, v)) return 0; } while (0)
#define RA(ds)     do { if (!rd_barray(d, ds)) return 0; } while (0)

static int decode_record(dctx_t *d, int32_t idx, int64_t *last_ap,
                         const hdrinfo_t *hi, rinfo_t *ri, int64_t *bases)
{
    sv_ctx *c = d->c;
    chdr_t *ch = d->ch;
    const shdr_t *sh = d->sh;
    int32_t bf, cf, ref, rl, v, fn;
    int64_t ap;
    uint8_t b;

    RI(DS_BF, &bf);
    RI(DS_CF, &cf);
    if (bf < 0 || bf > 0xFFFF)
        DOM("cram.rec.bf", SV_NOOFF, "BAM flags %d outside [0, 65535]", bf);
    if (cf < 0 || cf > 0xF)
        DOM("cram.rec.cf", SV_NOOFF, "CRAM flags 0x%x use undefined bits",
            (unsigned)cf);
    ri->cf = cf;
    ri->mate = -1;

    /* positions */
    if (sh->ref == -2) {
        RI(DS_RI, &ref);
        if (ref < -1 || (hi->nref >= 0 && ref >= hi->nref))
            SEM("cram.rec.ri", SV_NOOFF, "reference id %d not in the "
                "header", ref);
    } else {
        ref = sh->ref;
    }
    RI(DS_RL, &rl);
    if (rl < 0) {
        DOM("cram.rec.rl", SV_NOOFF, "read length %d < 0", rl);
        return dfail(d, 1);
    }
    if (rl > L3_MAXLEN) return dfail(d, 2);
    RI(DS_AP, &v);
    if (ch->ap) {
        ap = v + (idx == 0 ? (int64_t)sh->start : *last_ap);
        *last_ap = ap;
    } else {
        ap = v;
    }
    RI(DS_RG, &v);
    if (v < -1 || (hi->nrg >= 0 && v >= hi->nrg))
        SEM("cram.rec.rg", SV_NOOFF, "read group %d not in the header "
            "(%d @RG lines)", v, hi->nrg);

    /* names */
    if (ch->rn) {
        RA(DS_RN);
        chk_name(d, (const uint8_t *)d->tmp.s, d->tmp.l);
    }

    /* mate data */
    if (cf & 2) {
        RI(DS_MF, &v);
        if (v < 0 || v > 3)
            DOM("cram.rec.mf", SV_NOOFF, "mate flags 0x%x use undefined "
                "bits", (unsigned)v);
        if (!ch->rn) {
            RA(DS_RN);
            chk_name(d, (const uint8_t *)d->tmp.s, d->tmp.l);
        }
        RI(DS_NS, &v);
        if (v < -1 || (hi->nref >= 0 && v >= hi->nref))
            SEM("cram.rec.ns", SV_NOOFF, "mate reference id %d not in the "
                "header", v);
        RI(DS_NP, &v);
        RI(DS_TS, &v);
    } else if (cf & 4) {
        RI(DS_NF, &v);
        if (v < 0)
            DOM("cram.rec.nf", SV_NOOFF, "next fragment distance %d < 0", v);
        else
            ri->mate = (int64_t)idx + v + 1;
    }

    /* tags */
    RI(DS_TL, &v);
    if (v < 0 || v >= ch->ntdl) {
        SEM("cram.rec.tl", SV_NOOFF, "tag line %d not in TD (%d lists)", v,
            ch->ntdl);
        return dfail(d, 1);
    }
    const tdlist *L = &ch->tdl[v];
    for (int j = 0; j < L->n; j++) {
        cenc_t *te = NULL;
        for (size_t q = 0; q < ch->ntm; q++)
            if (ch->tm[q] == L->k[j]) te = ch->tenc[q];
        if (!te)                    /* already reported: cram.tag.missing */
            return dfail(d, 2);
        char what[8];
        snprintf(what, sizeof(what), "%c%c:%c", (char)(L->k[j] >> 16),
                 (char)(L->k[j] >> 8), (char)L->k[j]);
        if (!rd_barray_enc(d, te, what)) return 0;
        chk_tag(d, L->k[j], (const uint8_t *)d->tmp.s, d->tmp.l);
    }

    if (!(bf & 4)) {
        /* mapped read */
        if (sh->ref == -1)
            SEM("cram.rec.unmapped-slice", SV_NOOFF, "mapped read in a "
                "slice for unmapped reads");
        RI(DS_FN, &fn);
        if (fn < 0) {
            DOM("cram.rec.fn", SV_NOOFF, "feature count %d < 0", fn);
            return dfail(d, 1);
        }
        if ((int64_t)fn > 4 * (int64_t)rl + 16) {
            SEM("cram.rec.fn", SV_NOOFF, "%d read features for a read of "
                "length %d", fn, rl);
            return dfail(d, 1);
        }
        int64_t pos = 0, ins = 0, sc = 0, del = 0;
        for (int32_t j = 0; j < fn; j++) {
            uint8_t fc;
            int32_t fp;
            int64_t end;
            RB(DS_FC, &fc);
            RI(DS_FP, &fp);
            if (fp < 0)
                DOM("cram.rec.fp", SV_NOOFF, "feature position delta %d < 0",
                    fp);
            pos += fp;
            switch (fc) {
            case 'B':
                RB(DS_BA, &b); chk_bases(d, "BA", &b, 1);
                RB(DS_QS, &b); chk_quals(d, "QS", &b, 1);
                end = pos;
                break;
            case 'X':
                RB(DS_BS, &b);
                if (b > 3)
                    DOM("cram.rec.bs", SV_NOOFF, "substitution code %u > 3",
                        b);
                end = pos;
                break;
            case 'I':
                RA(DS_IN);
                chk_bases(d, "IN", (const uint8_t *)d->tmp.s, d->tmp.l);
                ins += (int64_t)d->tmp.l;
                end = pos + (int64_t)d->tmp.l - 1;
                break;
            case 'i':
                RB(DS_BA, &b); chk_bases(d, "BA", &b, 1);
                ins++;
                end = pos;
                break;
            case 'S':
                RA(DS_SC);
                chk_bases(d, "SC", (const uint8_t *)d->tmp.s, d->tmp.l);
                sc += (int64_t)d->tmp.l;
                end = pos + (int64_t)d->tmp.l - 1;
                break;
            case 'b':
                RA(DS_BB);
                chk_bases(d, "BB", (const uint8_t *)d->tmp.s, d->tmp.l);
                end = pos + (int64_t)d->tmp.l - 1;
                break;
            case 'q':
                RA(DS_QQ);
                chk_quals(d, "QQ", (const uint8_t *)d->tmp.s, d->tmp.l);
                end = pos + (int64_t)d->tmp.l - 1;
                break;
            case 'Q':
                RB(DS_QS, &b); chk_quals(d, "QS", &b, 1);
                end = pos;
                break;
            case 'D': case 'N': case 'P': case 'H': {
                int ds = fc == 'D' ? DS_DL : fc == 'N' ? DS_RS
                       : fc == 'P' ? DS_PD : DS_HC;
                RI(ds, &v);
                if (v < 1)
                    DOM("cram.rec.featlen", SV_NOOFF, "feature %c length %d "
                        "< 1", fc, v);
                if (fc == 'D' || fc == 'N') del += v;
                end = pos - 1;      /* lies between bases */
                break;
            }
            default:
                SYN("cram.rec.fc", SV_NOOFF, "invalid read feature code %s",
                    SV_CH(fc));
                return dfail(d, 1);
            }
            if (pos < 1 || end > rl)
                SEM("cram.rec.feature", SV_NOOFF, "feature %c at read "
                    "position %lld extends outside the read (length %d)",
                    fc, (long long)pos, rl);
        }
        RI(DS_MQ, &v);
        if (v < 0 || v > 255)
            DOM("cram.rec.mq", SV_NOOFF, "mapping quality %d outside "
                "[0, 255]", v);
        if (cf & 1)
            for (int32_t j = 0; j < rl; j++) {
                RB(DS_QS, &b);
                chk_quals(d, "QS", &b, 1);
            }
        if (sh->ref >= 0) {
            int64_t rlen = rl - ins - sc + del;
            int64_t send = (int64_t)sh->start + sh->span - 1;
            if (ap < sh->start || (rlen > 0 && ap + rlen - 1 > send))
                SEM("cram.rec.range", SV_NOOFF, "alignment %lld..%lld lies "
                    "outside the slice range %d..%lld", (long long)ap,
                    (long long)(ap + (rlen > 0 ? rlen : 1) - 1), sh->start,
                    (long long)send);
        }
    } else {
        /* unmapped read */
        for (int32_t j = 0; j < rl; j++) {
            RB(DS_BA, &b);
            chk_bases(d, "BA", &b, 1);
        }
        if (cf & 1)
            for (int32_t j = 0; j < rl; j++) {
                RB(DS_QS, &b);
                chk_quals(d, "QS", &b, 1);
            }
    }
    (void)ref;
    *bases += rl;
    return 1;
}

#undef RI
#undef RB
#undef RA

/* Decode all records of one slice.  blk[first..first+take) are its data
 * blocks, of which exactly one is the core block. */
static void decode_slice(sv_ctx *c, chdr_t *ch, const shdr_t *sh,
                         cblock *blk, int first, int take,
                         const hdrinfo_t *hi, int64_t *bases)
{
    dctx_t d;
    memset(&d, 0, sizeof(d));
    d.c = c;
    d.ch = ch;
    d.sh = sh;

    if (sh->n_records > L3_MAXRECS) {
        c->l3[1]++;
        return;
    }
    d.x = calloc((size_t)take + 1, sizeof(*d.x));
    rinfo_t *ri = calloc((size_t)sh->n_records + 1, sizeof(*ri));
    if (!d.x || !ri) {
        free(d.x);
        free(ri);
        c->l3[1]++;
        return;
    }
    for (int j = first; j < first + take; j++) {
        xblk_t *x = &d.x[d.nx++];
        x->id = blk[j].id;
        x->ctype = blk[j].ctype;
        x->avail = blk[j].decoded == 1;
        x->failed = blk[j].decoded == 0;
        x->p = blk[j].pl;
        x->len = x->avail ? blk[j].pllen : 0;
        if (blk[j].ctype == 5) {
            d.core = x->p;
            d.core_len = x->len;
            d.core_avail = x->avail;
            d.core_failed = x->failed;
        }
    }

    int64_t last_ap = sh->start, sbases = 0;
    int32_t i;
    for (i = 0; i < sh->n_records; i++) {
        c->loc.rec = sh->counter + i;
        if (!decode_record(&d, i, &last_ap, hi, &ri[i], &sbases))
            break;
    }
    c->loc.rec = -1;

    if (d.stop == 2) {
        c->l3[1]++;
    } else if (d.stop == 1) {
        c->l3[2]++;
    } else {
        c->l3[0]++;
        *bases += sbases;
        for (i = 0; i < sh->n_records; i++) {
            if (ri[i].mate < 0) continue;
            c->loc.rec = sh->counter + i;
            if (ri[i].mate >= sh->n_records)
                SEM("cram.rec.nf", SV_NOOFF, "next fragment is record %lld, "
                    "beyond the end of the slice",
                    (long long)(sh->counter + ri[i].mate));
            else if (ri[ri[i].mate].cf & 2)
                SEM("cram.rec.mate", SV_NOOFF, "next fragment (record %lld) "
                    "is marked detached",
                    (long long)(sh->counter + ri[i].mate));
        }
        c->loc.rec = -1;
        size_t used = (d.bitpos + 7) / 8;
        if (d.core_avail && used < d.core_len)
            SEM("cram.slice.unconsumed", SV_NOOFF, "core block has %zu "
                "bytes left after the last record", d.core_len - used);
        for (int j = 0; j < d.nx; j++)
            if (d.x[j].ctype == 4 && d.x[j].avail &&
                d.x[j].pos < d.x[j].len && d.x[j].id != sh->embedded)
                SEM("cram.slice.unconsumed", SV_NOOFF, "external block %d "
                    "has %zu bytes left after the last record", d.x[j].id,
                    d.x[j].len - d.x[j].pos);
    }
    free(d.tmp.s);
    free(d.x);
    free(ri);
}

/* ------------------------------------------------------------------------
 * Containers
 * ---------------------------------------------------------------------- */

typedef struct {
    int32_t length, ref, start, span, n_records, n_blocks, n_land;
    int64_t counter, bases;
    int32_t *land;
} chead_t;

/* Read one ITF8/LTF8 from the stream, appending its bytes to h. */
static int st_var(sv_stream *s, sv_buf *h, int ltf, int64_t *v)
{
    uint8_t buf[9];
    if (sv_read(s, buf, 1) != 1) return 0;
    int n = ltf ? ltf8_len(buf[0]) : itf8_len(buf[0]);
    if (n > 1 && sv_read(s, buf + 1, (size_t)n - 1) != (size_t)n - 1)
        return 0;
    if (sv_buf_append(h, buf, (size_t)n) < 0) return 0;
    int fl;
    if (ltf) {
        ltf8_dec(buf, buf + n, v, &fl);
    } else {
        int32_t x;
        itf8_dec(buf, buf + n, &x, &fl);
        *v = x;
    }
    return 1;
}

/* Read a container header.  1 ok, 0 clean EOF, -1 error (reported). */
static int read_chead(sv_ctx *c, sv_stream *s, sv_buf *h, chead_t *ch)
{
    uint8_t b4[4];
    int64_t v[8];

    h->l = 0;
    size_t n = sv_read(s, b4, 4);
    if (n == 0) return 0;
    if (n < 4 || sv_buf_append(h, b4, 4) < 0) goto trunc;
    for (int i = 0; i < 8; i++)
        if (!st_var(s, h, i == 4 || i == 5, &v[i])) goto trunc;
    /* Each landmark names a block start, and a block is >= 9 bytes */
    int32_t clen = (int32_t)le32((const uint8_t *)h->s);
    if (v[7] < 0 || (clen >= 0 && v[7] > clen / 9 + 1)) {
        DOM("cram.landmarks", SV_NOOFF, "landmark count %lld cannot fit in "
            "a container of %d bytes; cannot parse container",
            (long long)v[7], clen);
        return -1;
    }
    for (int64_t i = 0; i < v[7]; i++) {
        int64_t x;
        if (!st_var(s, h, 0, &x)) goto trunc;
    }
    if (sv_read(s, b4, 4) != 4 || sv_buf_append(h, b4, 4) < 0) goto trunc;

    /* Second pass over the bytes for values, lints and domains */
    const uint8_t *hp = (const uint8_t *)h->s;
    cur_t k = { hp + 4, hp + h->l - 4, hp, 0 };
    ch->length = (int32_t)le32(hp);
    int32_t t;
    size_t at = OFF(&k);
    get_itf8(c, &k, "container ref id", &ch->ref);
    if (ch->ref < -2)
        DOM("cram.container.ref", at, "reference id %d < -2", ch->ref);
    get_itf8(c, &k, "container start", &ch->start);
    get_itf8(c, &k, "container span", &ch->span);
    at = OFF(&k);
    get_itf8(c, &k, "container record count", &ch->n_records);
    if (ch->n_records < 0)
        DOM("cram.container.nrec", at, "record count %d < 0",
            ch->n_records);
    at = OFF(&k);
    get_ltf8(c, &k, "container record counter", &ch->counter);
    if (ch->counter < 0)
        DOM("cram.container.counter", at, "record counter %lld < 0",
            (long long)ch->counter);
    at = OFF(&k);
    get_ltf8(c, &k, "container bases", &ch->bases);
    if (ch->bases < 0)
        DOM("cram.container.bases", at, "base count %lld < 0",
            (long long)ch->bases);
    get_itf8(c, &k, "container block count", &ch->n_blocks);
    get_itf8(c, &k, "landmark count", &ch->n_land);
    ch->land = calloc((size_t)ch->n_land + 1, sizeof(*ch->land));
    if (!ch->land) return -1;
    for (int32_t i = 0; i < ch->n_land; i++) {
        get_itf8(c, &k, "landmark", &t);
        ch->land[i] = t;
    }
    uint32_t crc = le32(hp + h->l - 4);
    uint32_t calc = (uint32_t)crc32(0L, hp, (uInt)(h->l - 4));
    if (crc != calc)
        SYN("cram.container.crc", h->l - 4, "container header CRC32 %08x, "
            "computed %08x", crc, calc);
    if (ch->length < 0) {
        DOM("cram.container.length", 0, "container length %d < 0",
            ch->length);
        return -1;
    }
    return 1;

trunc:
    SYN("cram.truncated", SV_NOOFF, "file ends inside a container header");
    return -1;
}

static void header_info(const uint8_t *t, size_t n, hdrinfo_t *hi)
{
    hi->nref = hi->nrg = 0;
    for (size_t i = 0; i < n;) {
        const uint8_t *nl = memchr(t + i, '\n', n - i);
        size_t e = nl ? (size_t)(nl - t) : n;
        if (e - i >= 4 && !memcmp(t + i, "@SQ\t", 4)) hi->nref++;
        if (e - i >= 4 && !memcmp(t + i, "@RG\t", 4)) hi->nrg++;
        i = e + 1;
    }
}

static void header_container(sv_ctx *c, cblock *blk, int nb,
                             const chead_t *ch, size_t used, size_t length,
                             const uint8_t *body, hdrinfo_t *hi)
{
    if (nb == 0) {
        SYN("cram.hdr.missing", SV_NOOFF, "header container has no blocks");
        return;
    }
    cblock *b = &blk[0];
    c->loc.blk = 0;
    if (b->ctype != 0)
        SYN("cram.hdr.type", 1, "first block of the header container has "
            "content type %d, expected 0 (FILE_HEADER)", b->ctype);
    if (b->method != 0 && b->method != 1)
        SYN("cram.hdr.method", 0, "SAM header block may only be raw or "
            "gzip, not %s", b->method <= 8 ? method_name[b->method] : "?");
    if (b->decoded == 1) {
        c->loc.payload = 1;
        if (b->pllen < 4) {
            SYN("cram.hdr.ltext", 0, "SAM header block too short for "
                "l_text");
        } else {
            uint32_t lt = le32(b->pl);
            if (lt == 0 || lt > 0x80000000u)
                DOM("cram.hdr.ltext", 0, "l_text %u outside [1, 2^31]", lt);
            if (lt > b->pllen - 4) {
                SYN("cram.hdr.ltext", 0, "l_text %u exceeds block data "
                    "(%zu bytes)", lt, b->pllen - 4);
            } else {
                for (size_t i = 4 + lt; i < b->pllen; i++)
                    if (b->pl[i]) {
                        LINT("cram.hdr.padding", i, "non-NUL byte after "
                             "header text");
                        break;
                    }
                sv_loc saved = c->loc;
                sv_hdr_text(c, (const char *)b->pl + 4, lt);
                c->loc = saved;
                header_info(b->pl + 4, lt, hi);
            }
        }
        c->loc.payload = 0;
    }
    for (int i = 1; i < nb; i++) {
        c->loc.blk = i;
        if (blk[i].method != 0 && blk[i].rsize != 0)
            SYN("cram.hdr.expansion", 0, "expansion block must be raw");
        else if (blk[i].decoded == 1)
            for (size_t j = 0; j < blk[i].pllen; j++)
                if (blk[i].pl[j]) {
                    LINT("cram.hdr.padding", j, "expansion block has "
                         "non-NUL content");
                    break;
                }
    }
    c->loc.blk = -1;
    for (size_t i = used; i < length; i++)
        if (body[i]) {
            LINT("cram.hdr.padding", SV_NOOFF, "non-NUL padding after the "
                 "header blocks");
            break;
        }
    for (int32_t i = 0; i < ch->n_land; i++) {
        int hit = 0;
        for (int j = 0; j < nb; j++)
            hit |= blk[j].off == (size_t)ch->land[i];
        if (!hit)
            SEM("cram.landmark", SV_NOOFF, "header container landmark %d "
                "(%d) is not a block offset", i, ch->land[i]);
    }
}

static void data_container(sv_ctx *c, cblock *blk, int nb,
                           const chead_t *ch, int64_t expect_counter,
                           const hdrinfo_t *hi)
{
    chdr_t cmp;
    memset(&cmp, 0, sizeof(cmp));
    if (ch->counter != expect_counter)
        SEM("cram.container.counter", SV_NOOFF, "record counter %lld, "
            "expected %lld from preceding containers",
            (long long)ch->counter, (long long)expect_counter);
    if (nb == 0 || blk[0].ctype != 1) {
        c->loc.blk = 0;
        SYN("cram.chdr.missing", SV_NOOFF, "data container does not start "
            "with a compression header block");
        c->loc.blk = -1;
        return;
    }
    c->loc.blk = 0;
    if (blk[0].decoded == 1) {
        c->loc.payload = 1;
        comp_header(c, blk[0].pl, blk[0].pllen, &cmp);
        c->loc.payload = 0;
    }

    int nslices = 0, all_decoded = 1;
    int64_t nrec = 0, counter = ch->counter, bases = 0;
    for (int i = 1; i < nb;) {
        c->loc.blk = i;
        if (blk[i].ctype != 2) {
            SYN("cram.slice.expected", 1, "expected a slice header block, "
                "found content type %d", blk[i].ctype);
            i++;
            continue;
        }
        if (nslices < ch->n_land && ch->land[nslices] != (int32_t)blk[i].off)
            SEM("cram.landmark", SV_NOOFF, "landmark %d is %d but slice %d "
                "starts at %zu", nslices, ch->land[nslices], nslices,
                blk[i].off);
        nslices++;
        if (blk[i].method != 0)
            SYN("cram.slice.method", 0, "slice header block must be raw");
        shdr_t sh = { 0 };
        if (blk[i].decoded == 1) {
            c->loc.payload = 1;
            slice_header(c, blk[i].pl, blk[i].pllen, &sh);
            c->loc.payload = 0;
        }
        if (!sh.ok) {               /* cannot locate the slice's blocks */
            free(sh.ids);
            all_decoded = 0;
            i++;
            continue;
        }
        if (sh.ref != ch->ref)
            SEM("cram.slice.ref", SV_NOOFF, "slice reference id %d differs "
                "from container %d", sh.ref, ch->ref);
        if (sh.counter != counter)
            SEM("cram.slice.counter", SV_NOOFF, "slice record counter %lld, "
                "expected %lld", (long long)sh.counter, (long long)counter);
        if (sh.ref >= 0 && (sh.start < ch->start ||
            (int64_t)sh.start + sh.span > (int64_t)ch->start + ch->span))
            SEM("cram.slice.range", SV_NOOFF, "slice %d..%lld lies outside "
                "container range %d..%lld", sh.start,
                (long long)sh.start + sh.span - 1, ch->start,
                (long long)ch->start + ch->span - 1);
        if (sh.ref < 0) {
            static const uint8_t zero[16];
            if (memcmp(sh.md5, zero, 16))
                LINT("cram.slice.md5", SV_NOOFF, "reference MD5 should be "
                     "zero for reference id %d", sh.ref);
        }
        nrec += sh.n_records > 0 ? sh.n_records : 0;
        counter += sh.n_records > 0 ? sh.n_records : 0;

        int first = i + 1, avail = nb - first, take = sh.n_blocks;
        if (take > avail) {
            SYN("cram.slice.blocks", SV_NOOFF, "slice has %d blocks but "
                "only %d remain in the container", take, avail);
            take = avail;
        }
        int ncore = 0;
        for (int j = first; j < first + take; j++) {
            c->loc.blk = j;
            if (blk[j].ctype == 5) ncore++;
            else if (blk[j].ctype != 4)
                SEM("cram.slice.blocktype", 1, "slice data block has content "
                    "type %d, expected 4 or 5", blk[j].ctype);
            for (int q = first; q < j; q++)
                if (blk[q].id == blk[j].id && blk[q].ctype == blk[j].ctype) {
                    SEM("cram.slice.dup-id", 2, "block content id %d "
                        "repeated in slice", blk[j].id);
                    break;
                }
            int listed = blk[j].ctype == 5;    /* core id may be omitted */
            for (int32_t q = 0; q < sh.n_ids; q++)
                listed |= sh.ids[q] == blk[j].id;
            if (!listed)
                SEM("cram.slice.ids", 2, "block content id %d is not listed "
                    "in the slice header", blk[j].id);
        }
        c->loc.blk = i;
        for (int32_t q = 0; q < sh.n_ids; q++) {
            int found = 0;
            for (int j = first; j < first + take; j++)
                found |= blk[j].id == sh.ids[q];
            if (!found)
                SEM("cram.slice.ids", SV_NOOFF, "content id %d listed in the "
                    "slice header has no block", sh.ids[q]);
        }
        if (ncore != 1)
            SEM("cram.slice.core", SV_NOOFF, "slice has %d core data blocks, "
                "expected 1", ncore);
        if (sh.embedded >= 0) {
            int found = 0;
            for (int j = first; j < first + take; j++)
                found |= blk[j].id == sh.embedded && blk[j].ctype == 4;
            if (!found)
                SEM("cram.slice.embedded", SV_NOOFF, "embedded reference "
                    "block %d not present in slice", sh.embedded);
        }
        /* L3 */
        c->loc.blk = i;
        if (cmp.usable && ncore == 1 && take == sh.n_blocks) {
            unsigned long ok0 = c->l3[0];
            decode_slice(c, &cmp, &sh, blk, first, take, hi, &bases);
            all_decoded &= c->l3[0] > ok0;
        } else {
            c->l3[blk[0].decoded != 1 ? 1 : 2]++;
            all_decoded = 0;
        }
        free(sh.ids);
        i = first + take;
    }
    c->loc.blk = -1;
    if (nslices != ch->n_land)
        SEM("cram.landmark", SV_NOOFF, "%d landmarks for %d slices",
            ch->n_land, nslices);
    if (nslices == 0)
        LINT("cram.container.empty", SV_NOOFF, "data container has no "
             "slices");
    if (nrec != ch->n_records)
        SEM("cram.container.nrec", SV_NOOFF, "container has %d records but "
            "its slices total %lld", ch->n_records, (long long)nrec);
    if (all_decoded && nslices && bases != ch->bases)
        SEM("cram.container.bases", SV_NOOFF, "container records %lld bases "
            "but its records' read lengths total %lld",
            (long long)ch->bases, (long long)bases);
    chdr_free(&cmp);
}

/* ------------------------------------------------------------------------
 * File driver
 * ---------------------------------------------------------------------- */

int sv_validate_cram(sv_ctx *c, sv_stream *s)
{
    uint8_t def[26];
    sv_buf h = { 0 }, body = { 0 };
    cblock *blk = NULL;
    int nblk_alloc = 0, ret = 0, eof_last = 0, minor;
    int64_t expect_counter = 0;
    hdrinfo_t hi = { -1, -1 };

    c->loc.kind = SV_LOC_FILE;
    c->loc.blk = -1;
    if (sv_read(s, def, 26) != 26) {
        SYN("cram.truncated", SV_NOOFF, "file shorter than the 26-byte file "
            "definition");
        return 0;
    }
    c->cram_major = def[4];
    if (def[4] == 1 || def[4] == 2 || def[4] == 4)
        return -2;                  /* real but unsupported versions */
    if (def[4] != 3) {
        DOM("cram.version", SV_NOOFF, "invalid CRAM major version %d",
            def[4]);
        return 0;
    }
    minor = def[5];
    if (minor > 1)
        DOM("cram.version", 5, "unknown CRAM version 3.%d; checking as 3.1",
            minor);

    for (uint64_t cno = 0;; cno++) {
        uint64_t at = sv_uoffset(s);
        c->loc.kind = SV_LOC_CRAM;
        c->loc.line = cno;
        c->loc.pos = at;
        c->loc.blk = -1;
        c->loc.payload = 0;
        c->loc.rec = -1;

        chead_t ch = { 0 };
        int r = read_chead(c, s, &h, &ch);
        if (r == 0) {
            if (cno == 0)
                SYN("cram.hdr.missing", SV_NOOFF, "no header container");
            if (!eof_last) {
                c->loc.kind = SV_LOC_FILE;
                SYN("cram.no-eof", SV_NOOFF, "no CRAM EOF container; file "
                    "is truncated");
            }
            break;
        }
        if (r < 0) { free(ch.land); goto done; }

        size_t got = sv_read_n(s, &body, (uint64_t)ch.length);
        if (got == (size_t)-1) { free(ch.land); ret = -1; goto done; }
        if (got < (size_t)ch.length) {
            SYN("cram.truncated", SV_NOOFF, "container length %d but only "
                "%zu bytes remain", ch.length, got);
            free(ch.land);
            goto done;
        }

        static const uint8_t empty[1];
        const uint8_t *bp = body.l ? (const uint8_t *)body.s : empty;

        /* Exact EOF container */
        if (h.l + body.l == sizeof(cram_eof) &&
            !memcmp(h.s, cram_eof, h.l) &&
            !memcmp(bp, cram_eof + h.l, body.l)) {
            if (cno == 0)
                SYN("cram.hdr.missing", SV_NOOFF, "EOF container where the "
                    "header container should be");
            eof_last = 1;
            free(ch.land);
            continue;
        }
        if (eof_last) {
            c->loc.line = cno - 1;
            LINT("cram.eof-mid", SV_NOOFF, "EOF container before end of "
                 "file");
            c->loc.line = cno;
            eof_last = 0;
        }
        if (cno > 0 && c->max_recs && c->nrecs >= c->max_recs) {
            c->limit_hit = 1;
            free(ch.land);
            goto done;
        }

        /* L0: blocks.  Data container blocks are self-delimiting and must
         * fill the container exactly, so they are read up to its length
         * and the header's block count is then checked against them.  The
         * header container is read by count, since padding may follow its
         * blocks. */
        cur_t k = { bp, bp + body.l, bp, 0 };
        int32_t nb = ch.n_blocks;
        if (cno == 0 && (nb < 0 || (size_t)nb > body.l / 9 + 1)) {
            DOM("cram.container.nblocks", SV_NOOFF, "%d blocks cannot fit in "
                "%zu bytes", nb, body.l);
            free(ch.land);
            goto done;
        }
        int parsed = 0, failed = 0;
        for (;;) {
            if (cno == 0 ? parsed == nb : k.p == k.end)
                break;
            if (cno > 0) {
                size_t z = 0, left = LEFT(&k);
                while (z < left && !k.p[z]) z++;
                if (z == left) {
                    c->loc.blk = -1;
                    SYN("cram.container.padding", SV_NOOFF, "%zu NUL bytes "
                        "after the last block of a data container", left);
                    break;
                }
            }
            if (parsed == nblk_alloc) {
                int na = nblk_alloc ? nblk_alloc * 2 : 64;
                cblock *t = realloc(blk, (size_t)na * sizeof(*t));
                if (!t) { free(ch.land); ret = -1; goto done; }
                blk = t;
                nblk_alloc = na;
            }
            c->loc.blk = parsed;
            size_t boff = OFF(&k);
            if (!parse_block(c, &k, &blk[parsed], minor)) {
                free(blk[parsed].buf.s);
                c->loc.blk = -1;
                if (cno == 0)
                    SYN("cram.container.blocks", SV_NOOFF, "only %d of %d "
                        "blocks could be parsed", parsed, nb);
                else
                    SYN("cram.container.blocks", SV_NOOFF, "%zu bytes at "
                        "container offset %zu do not form a block; %d "
                        "blocks parsed", body.l - boff, boff, parsed);
                failed = 1;
                break;
            }
            parsed++;
        }
        c->loc.blk = -1;
        size_t used = (size_t)(k.p - bp);
        if (cno > 0 && !failed && parsed != nb) {
            int nc = 0, ns = 0;
            for (int i = 0; i < parsed; i++) {
                nc += blk[i].ctype == 1;
                ns += blk[i].ctype == 2;
            }
            SEM("cram.container.nblocks", SV_NOOFF, "container header says "
                "%d blocks; it holds %d (%d compression header, %d slice "
                "header%s, %d slice data blocks)", nb, parsed, nc, ns,
                ns == 1 ? "" : "s", parsed - nc - ns);
        }

        /* L2 */
        if (!failed) {
            if (cno == 0)
                header_container(c, blk, parsed, &ch, used, body.l, bp, &hi);
            else
                data_container(c, blk, parsed, &ch, expect_counter, &hi);
        }
        if (cno > 0) {
            int64_t n = ch.n_records > 0 ? ch.n_records : 0;
            expect_counter = ch.counter + n;
            c->nrecs += (uint64_t)n;
        }
        for (int i = 0; i < parsed; i++)
            free(blk[i].buf.s);
        free(ch.land);
        if (failed)
            goto done;          /* resynchronising inside blocks is unsafe */
    }

done:
    free(h.s);
    free(body.s);
    free(blk);
    return s->fatal ? -1 : ret;
}

/*
 * Grammar layer L0: plain bytes, or a BGZF container (bam.grammar).
 */
#include <stdlib.h>
#include <string.h>
#include <zlib.h>
#include "sv.h"

static const uint8_t bgzf_eof[28] = {
    0x1f, 0x8b, 0x08, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x06, 0x00,
    0x42, 0x43, 0x02, 0x00, 0x1b, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00
};

static inline uint16_t le16(const uint8_t *p) { return p[0] | p[1] << 8; }
static inline uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
           (uint32_t)p[3] << 24;
}

/* Read raw (compressed) bytes, draining the detection peek buffer first. */
static size_t raw_read(sv_stream *s, void *dst, size_t n)
{
    uint8_t *d = dst;
    size_t got = 0;
    while (got < n && s->ipeek < s->npeek)
        d[got++] = s->peek[s->ipeek++];
    if (got < n)
        got += fread(d + got, 1, n - got, s->fp);
    return got;
}

int sv_stream_open(sv_stream *s, FILE *fp, sv_ctx *c)
{
    memset(s, 0, sizeof(*s));
    s->fp = fp;
    s->c = c;
    s->npeek = (int)fread(s->peek, 1, sizeof(s->peek), fp);
    s->bgzf = s->npeek >= 2 && s->peek[0] == 0x1f && s->peek[1] == 0x8b;
    if (s->bgzf) {
        z_stream *zs = calloc(1, sizeof(*zs));
        if (!zs || inflateInit2(zs, -15) != Z_OK) {
            free(zs);
            return -1;
        }
        s->zs = zs;
    }
    s->buf = s->bgzf ? s->ubuf : s->cbuf;
    return 0;
}

void sv_stream_close(sv_stream *s)
{
    if (s->zs) {
        inflateEnd(s->zs);
        free(s->zs);
        s->zs = NULL;
    }
}

/* Report a BGZF diagnostic located at a compressed offset. */
#define BGZF_DIAG(s, at, cls, code, ...) do {                               \
        sv_loc saved_ = (s)->c->loc;                                        \
        (s)->c->loc.kind = SV_LOC_BGZF;                                     \
        (s)->c->loc.pos = (at);                                             \
        sv_diag((s)->c, cls, code, SV_NOOFF, __VA_ARGS__);                  \
        (s)->c->loc = saved_;                                               \
    } while (0)

#define BGZF_FATAL(s, at, code, ...) do {                                   \
        BGZF_DIAG(s, at, SV_SYNTAX, code, __VA_ARGS__);                     \
        (s)->fatal = 1;                                                     \
        return -1;                                                          \
    } while (0)

/* Read and validate one BGZF block.  1 = block read (possibly empty),
 * 0 = clean end of file, -1 = fatal. */
static int bgzf_read_block(sv_stream *s)
{
    uint8_t h[12], ex6[6] = {0};
    uint64_t at = s->next_coff;
    size_t n = raw_read(s, h, 12);

    if (n == 0)
        return 0;
    if (n < 12)
        BGZF_FATAL(s, at, "bgzf.truncated",
                   "block header truncated (%zu of 12 bytes)", n);
    if (h[0] != 0x1f || h[1] != 0x8b)
        BGZF_FATAL(s, at, "bgzf.magic", "bad gzip magic %02x %02x",
                   h[0], h[1]);
    if (h[2] != 8)
        BGZF_FATAL(s, at, "bgzf.cm", "CM is %u, expected 8 (deflate)", h[2]);
    if (h[3] != 4)
        BGZF_FATAL(s, at, "bgzf.flg",
                   "FLG is 0x%02x, expected 0x04 (FEXTRA only); "
                   "plain gzip is not BGZF", h[3]);

    unsigned xlen = le16(h + 10);
    if (raw_read(s, s->cbuf, xlen) != xlen)
        BGZF_FATAL(s, at, "bgzf.truncated", "extra field truncated");
    if (xlen == 6)
        memcpy(ex6, s->cbuf, 6);

    int nbc = 0;
    unsigned bsize = 0, i = 0;
    while (i < xlen) {
        if (xlen - i < 4)
            BGZF_FATAL(s, at, "bgzf.extra",
                       "partial subfield header at extra offset %u", i);
        unsigned slen = le16(s->cbuf + i + 2);
        if (i + 4 + slen > xlen)
            BGZF_FATAL(s, at, "bgzf.extra",
                       "subfield at extra offset %u overruns XLEN", i);
        if (s->cbuf[i] == 'B' && s->cbuf[i + 1] == 'C') {
            if (slen != 2)
                BGZF_FATAL(s, at, "bgzf.bc", "BC subfield SLEN is %u, "
                           "expected 2", slen);
            bsize = le16(s->cbuf + i + 4);
            nbc++;
        }
        i += 4 + slen;
    }
    if (nbc != 1)
        BGZF_FATAL(s, at, "bgzf.bc", "%d BC subfields, expected exactly 1",
                   nbc);
    if (bsize < xlen + 19)
        BGZF_FATAL(s, at, "bgzf.bsize", "BSIZE %u too small for XLEN %u",
                   bsize, xlen);

    size_t cdlen = bsize - xlen - 19;
    if (raw_read(s, s->cbuf, cdlen + 8) != cdlen + 8)
        BGZF_FATAL(s, at, "bgzf.truncated",
                   "block truncated (BSIZE says %u bytes)", bsize + 1);
    uint32_t crc = le32(s->cbuf + cdlen), isize = le32(s->cbuf + cdlen + 4);
    if (isize > 65536)
        BGZF_FATAL(s, at, "bgzf.isize", "ISIZE %u exceeds 65536", isize);

    z_stream *zs = s->zs;
    inflateReset(zs);
    zs->next_in = s->cbuf;
    zs->avail_in = (uInt)cdlen;
    zs->next_out = s->ubuf;
    zs->avail_out = sizeof(s->ubuf);
    int ret = inflate(zs, Z_FINISH);
    if (ret != Z_STREAM_END)
        BGZF_FATAL(s, at, "bgzf.inflate", "deflate data invalid: %s",
                   zs->msg ? zs->msg : "incomplete stream");
    size_t outlen = sizeof(s->ubuf) - zs->avail_out;
    if (zs->avail_in)
        BGZF_DIAG(s, at, SV_SYNTAX, "bgzf.cdata",
                  "%u bytes of CDATA after end of deflate stream",
                  zs->avail_in);
    if (outlen != isize)
        BGZF_DIAG(s, at, SV_SYNTAX, "bgzf.isize",
                  "ISIZE %u but block inflates to %zu bytes", isize, outlen);
    if (crc32(crc32(0L, Z_NULL, 0), s->ubuf, (uInt)outlen) != crc)
        BGZF_DIAG(s, at, SV_SYNTAX, "bgzf.crc", "CRC32 mismatch");

    int is_eof = 0;
    if (bsize == 27 && xlen == 6 && cdlen == 2) {
        uint8_t blk[28];
        memcpy(blk, h, 12);
        memcpy(blk + 12, ex6, 6);
        memcpy(blk + 18, s->cbuf, 10);
        is_eof = memcmp(blk, bgzf_eof, 28) == 0;
    }

    if (s->pending_empty)
        BGZF_DIAG(s, s->pending_empty_coff, SV_LINT, "bgzf.empty-block",
                  "empty block (or EOF marker) before end of file");
    s->pending_empty = outlen == 0;
    s->pending_empty_coff = at;
    s->last_block_eof = is_eof;

    s->ubase += s->len;
    s->coff = at;
    s->next_coff = at + bsize + 1;
    s->len = outlen;
    s->pos = 0;
    return 1;
}

int sv_fill(sv_stream *s)
{
    if (s->fatal)
        return -1;
    if (!s->bgzf) {
        s->ubase += s->len;
        s->len = raw_read(s, s->cbuf, sizeof(s->cbuf));
        s->pos = 0;
        return s->len > 0;
    }
    for (;;) {
        int r = bgzf_read_block(s);
        if (r <= 0)
            return r;
        if (s->len > 0)
            return 1;
    }
}

size_t sv_read(sv_stream *s, void *dst, size_t n)
{
    uint8_t *d = dst;
    size_t got = 0;
    while (got < n) {
        if (s->pos == s->len && sv_fill(s) <= 0)
            break;
        size_t k = s->len - s->pos;
        if (k > n - got) k = n - got;
        memcpy(d + got, s->buf + s->pos, k);
        s->pos += k;
        got += k;
    }
    return got;
}

uint64_t sv_uoffset(const sv_stream *s) { return s->ubase + s->pos; }

uint64_t sv_voffset(const sv_stream *s)
{
    if (!s->bgzf)
        return sv_uoffset(s);
    if (s->pos == s->len)
        return s->next_coff << 16;
    return s->coff << 16 | s->pos;
}

void sv_finish(sv_stream *s)
{
    if (s->bgzf && !s->fatal && !s->last_block_eof) {
        sv_loc saved = s->c->loc;
        s->c->loc.kind = SV_LOC_FILE;
        sv_diag(s->c, SV_LINT, "bgzf.no-eof", SV_NOOFF,
                "no BGZF EOF marker block; file may be truncated");
        s->c->loc = saved;
    }
}

int sv_buf_append(sv_buf *b, const void *p, size_t n)
{
    if (b->l + n + 1 > b->m) {
        size_t m = b->m ? b->m : 256;
        while (m < b->l + n + 1) m *= 2;
        char *t = realloc(b->s, m);
        if (!t) return -1;
        b->s = t;
        b->m = m;
    }
    memcpy(b->s + b->l, p, n);
    b->l += n;
    b->s[b->l] = 0;
    return 0;
}

int sv_getline(sv_stream *s, sv_buf *b, int *had_lf)
{
    b->l = 0;
    for (;;) {
        if (s->pos == s->len) {
            int r = sv_fill(s);
            if (r < 0) return -1;
            if (r == 0) {
                *had_lf = 0;
                return b->l > 0;
            }
        }
        const uint8_t *p = s->buf + s->pos, *nl;
        size_t n = s->len - s->pos;
        nl = memchr(p, '\n', n);
        size_t take = nl ? (size_t)(nl - p) : n;
        if (sv_buf_append(b, p, take) < 0) return -1;
        s->pos += take;
        if (nl) {
            s->pos++;
            *had_lf = 1;
            return 1;
        }
    }
}

/* A corrupt length field cannot force a huge allocation: the buffer grows
 * only as data arrives. */
size_t sv_read_n(sv_stream *s, sv_buf *b, uint64_t n)
{
    uint8_t chunk[65536];
    b->l = 0;
    while (b->l < n) {
        uint64_t want = n - b->l;
        size_t k = sv_read(s, chunk, want > sizeof(chunk) ? sizeof(chunk)
                                                          : (size_t)want);
        if (k == 0) break;
        if (sv_buf_append(b, chunk, k) < 0) return (size_t)-1;
    }
    return b->l;
}

/*
 * BAM stream grammar: grammar/bam.grammar layer L1.
 */
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include "sv.h"

#define SYN(code, at, ...) sv_diag(c, SV_SYNTAX, code, at, __VA_ARGS__)
#define DOM(code, at, ...) sv_diag(c, SV_DOMAIN, code, at, __VA_ARGS__)
#define LINT(code, at, ...) sv_diag(c, SV_LINT, code, at, __VA_ARGS__)

static inline uint16_t le16(const uint8_t *p) { return p[0] | p[1] << 8; }
static inline uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
           (uint32_t)p[3] << 24;
}

/* Read n bytes into b (replacing its contents), growing the buffer only as
 * data arrives so that a corrupt length cannot force a huge allocation.
 * Returns bytes read, or (size_t)-1 on allocation failure. */
static size_t read_n(sv_stream *s, sv_buf *b, uint64_t n)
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

/* 1 = ok, 0 = clean EOF (nothing read), -1 = partial / fatal */
static int read_u32(sv_stream *s, uint32_t *v)
{
    uint8_t b[4];
    size_t n = sv_read(s, b, 4);
    if (n == 4) { *v = le32(b); return 1; }
    return n == 0 && !s->fatal ? 0 : -1;
}

/* ------------------------------------------------------------------------
 * Header text: trailing NULs are padding, the rest is sam.abnf:header
 * ---------------------------------------------------------------------- */
static void bam_text(sv_ctx *c, const char *t, size_t n, uint64_t at)
{
    size_t end = n;
    while (end && t[end - 1] == 0) end--;

    const char *z = memchr(t, 0, end);
    if (z) {
        c->loc.kind = SV_LOC_BAM_HDR;
        c->loc.pos = at + (uint64_t)(z - t);
        SYN("bam.text.nul", SV_NOOFF, "NUL byte inside header text");
    }

    sv_hdr_state hs = { 0 };
    c->loc.kind = SV_LOC_BAM_TEXT;
    c->loc.line = 0;
    for (size_t i = 0; i < end;) {
        const char *nl = memchr(t + i, '\n', end - i);
        size_t raw = nl ? (size_t)(nl - (t + i)) : end - i, l = raw;
        c->loc.line++;
        if (!nl)
            LINT("line.no-final-lf", SV_NOOFF, "header text does not end "
                 "with a newline");
        if (l && t[i + l - 1] == '\r') {
            LINT("line.crlf", l - 1, "CR before LF (CRLF line ending)");
            l--;
        }
        if (l == 0)
            SYN("line.empty", SV_NOOFF, "empty line in header text");
        else if (t[i] != '@')
            SYN("bam.text.not-header", 0, "header text line does not "
                "start with '@'");
        else
            sv_hdr_line(c, &hs, t + i, l);
        i += raw + 1;
    }
}

/* ------------------------------------------------------------------------
 * Aux fields
 * ---------------------------------------------------------------------- */
static void bam_aux(sv_ctx *c, const uint8_t *r, const uint8_t *p,
                    const uint8_t *end, size_t B)
{
#define NEED(n) do {                                                        \
        if (avail < (size_t)(n)) {                                          \
            SYN("bam.aux.overrun", off, "%.2s:%c value needs %zu bytes, "   \
                "%zu left in record", tag, type, (size_t)(n), avail);       \
            return;                                                         \
        }                                                                   \
    } while (0)

    while (p < end) {
        size_t off = B + (size_t)(p - r);
        if (end - p < 3) {
            SYN("bam.aux.truncated", off, "%td trailing byte(s) cannot hold "
                "a tag and type", end - p);
            return;
        }
        char tag[2] = { (char)p[0], (char)p[1] };
        char type = (char)p[2];
        const uint8_t *v = p + 3;
        size_t avail = (size_t)(end - v), voff = off + 3;
        const char *str = NULL;
        size_t slen = 0;
        char samtype = type, sub = 0;

        if (!sv_is_tag(tag))
            SYN("aux.tag", off, "invalid tag %s%s", SV_CH(tag[0]),
                SV_CH(tag[1]));

        switch (type) {
        case 'A':
            NEED(1);
            if (v[0] < 0x21 || v[0] > 0x7E)
                SYN("aux.A", voff, "%.2s:A: %s is not printable", tag,
                    SV_CH(v[0]));
            str = (const char *)v;
            slen = 1;
            p = v + 1;
            break;
        case 'c': case 'C':
            NEED(1); samtype = 'i'; p = v + 1; break;
        case 's': case 'S':
            NEED(2); samtype = 'i'; p = v + 2; break;
        case 'i': case 'I':
            NEED(4); samtype = 'i'; p = v + 4; break;
        case 'f': {
            NEED(4);
            uint32_t u = le32(v);
            float f;
            memcpy(&f, &u, 4);
            if (!isfinite(f))
                LINT("aux.f.nonfinite", voff, "%.2s:f: NaN or Inf is not "
                     "expressible in SAM", tag);
            p = v + 4;
            break;
        }
        case 'Z': case 'H': {
            const uint8_t *z = memchr(v, 0, avail);
            if (!z) {
                SYN("bam.aux.unterminated", off, "%.2s:%c: no NUL "
                    "terminator before end of record", tag, type);
                return;
            }
            slen = (size_t)(z - v);
            str = (const char *)v;
            for (size_t k = 0; k < slen; k++) {
                int ok = type == 'Z' ? (v[k] >= 0x20 && v[k] <= 0x7E)
                                     : ((v[k] >= '0' && v[k] <= '9') ||
                                        (v[k] >= 'A' && v[k] <= 'F'));
                if (!ok) {
                    SYN(type == 'Z' ? "aux.Z" : "aux.H", voff + k,
                        "%.2s:%c: %s not allowed", tag, type, SV_CH(v[k]));
                    break;
                }
            }
            if (type == 'H' && (slen & 1))
                SYN("aux.H", voff, "%.2s:H: odd number of hex digits", tag);
            p = z + 1;
            break;
        }
        case 'B': {
            NEED(5);
            sub = (char)v[0];
            uint32_t cnt = le32(v + 1);
            size_t sz = 0;
            switch (sub) {
            case 'c': case 'C': sz = 1; break;
            case 's': case 'S': sz = 2; break;
            case 'i': case 'I': case 'f': sz = 4; break;
            }
            if (!sz) {
                SYN("aux.B", voff, "%.2s:B: invalid subtype %s", tag,
                    SV_CH(sub));
                return;
            }
            if ((uint64_t)cnt * sz > avail - 5) {
                SYN("bam.aux.overrun", off, "%.2s:B:%c count %u needs "
                    "%llu bytes, %zu left in record", tag, sub, cnt,
                    (unsigned long long)cnt * sz, avail - 5);
                return;
            }
            p = v + 5 + (size_t)cnt * sz;
            break;
        }
        default:
            SYN("aux.type", off + 2, "%.2s: unknown type code %s; cannot "
                "continue parsing aux data", tag, SV_CH(type));
            return;
        }
        sv_aux_predef(c, tag, samtype, sub,
                      (type == 'Z' || type == 'A') ? str : NULL, slen, voff);
    }
#undef NEED
}

/* ------------------------------------------------------------------------
 * Alignment record.  r points just after block_size; offsets in messages
 * are from the start of block_size, so B = 4.
 * ---------------------------------------------------------------------- */
static void bam_record(sv_ctx *c, const uint8_t *r, uint32_t bs)
{
    const size_t B = 4;

    if (bs < 32) {
        SYN("bam.block_size", 0, "block_size %u is less than the 32-byte "
            "fixed part", bs);
        return;
    }
    int32_t refID = (int32_t)le32(r), pos = (int32_t)le32(r + 4);
    uint8_t l_read_name = r[8];
    uint16_t n_cigar = le16(r + 12);
    uint32_t l_seq = le32(r + 16);
    int32_t next_refID = (int32_t)le32(r + 20);
    int32_t next_pos = (int32_t)le32(r + 24), tlen = (int32_t)le32(r + 28);

    if (refID < -1) DOM("bam.refID", B + 0, "refID %d < -1", refID);
    if (pos < -1)   DOM("bam.pos", B + 4, "pos %d < -1", pos);
    if (next_refID < -1)
        DOM("bam.next_refID", B + 20, "next_refID %d < -1", next_refID);
    if (next_pos < -1)
        DOM("bam.next_pos", B + 24, "next_pos %d < -1", next_pos);
    if (tlen == INT32_MIN)
        DOM("bam.tlen", B + 28, "tlen -2^31 is outside the SAM TLEN range");
    if (l_read_name == 0)
        SYN("bam.l_read_name", B + 8, "l_read_name is 0 (must include NUL)");

    uint64_t need = 32 + (uint64_t)l_read_name + 4ull * n_cigar +
                    ((uint64_t)l_seq + 1) / 2 + l_seq;
    if (need > bs) {
        SYN("bam.overrun", 0, "fixed and variable-length fields need %llu "
            "bytes but block_size is %u", (unsigned long long)need, bs);
        return;
    }

    const uint8_t *p = r + 32;
    if (l_read_name) {
        const uint8_t *z = memchr(p, 0, l_read_name);
        if (!z)
            SYN("bam.read_name", B + 32 + l_read_name - 1,
                "read_name is not NUL-terminated");
        else if (z != p + l_read_name - 1)
            SYN("bam.read_name", B + 32 + (size_t)(z - p),
                "NUL inside read_name");
        else
            sv_qname(c, (const char *)p, l_read_name - 1u, B + 32);
    }
    p += l_read_name;

    for (unsigned k = 0; k < n_cigar; k++, p += 4) {
        uint32_t op = le32(p);
        if ((op & 0xF) > 8)
            DOM("bam.cigar.op", B + (size_t)(p - r), "CIGAR op %u has "
                "invalid code %u", k, op & 0xF);
        else if ((op >> 4) == 0)
            LINT("cigar.zero", B + (size_t)(p - r), "CIGAR op %u has zero "
                 "length", k);
    }

    size_t sl = ((size_t)l_seq + 1) / 2;
    if ((l_seq & 1) && (p[sl - 1] & 0xF))
        LINT("bam.seq.pad", B + (size_t)(p - r) + sl - 1,
             "odd-length seq has non-zero padding nibble");
    p += sl;

    if (l_seq) {
        int absent = p[0] == 0xFF;
        for (uint32_t k = 0; k < l_seq; k++) {
            if (absent ? p[k] != 0xFF : p[k] == 0xFF) {
                DOM("bam.qual.partial", B + (size_t)(p - r) + k,
                    "qual mixes absent (0xFF) and present values");
                break;
            }
            if (!absent && p[k] > 93) {
                DOM("bam.qual.range", B + (size_t)(p - r) + k,
                    "quality %u exceeds 93 (not expressible in SAM)", p[k]);
                break;
            }
        }
    }
    p += l_seq;

    bam_aux(c, r, p, r + bs, B);
}

/* ------------------------------------------------------------------------
 * File driver
 * ---------------------------------------------------------------------- */
#define TRUNC(what) do {                                                    \
        if (!s->fatal)                                                      \
            SYN("bam.truncated", SV_NOOFF, "file ends inside %s", what);    \
        goto done;                                                          \
    } while (0)

int sv_validate_bam(sv_ctx *c, sv_stream *s)
{
    sv_buf b = { 0 };
    uint8_t magic[4];
    uint32_t l_text, n_ref, v;
    int ret = 0;

    if (!s->bgzf) {
        c->loc.kind = SV_LOC_FILE;
        SYN("bam.not-bgzf", SV_NOOFF, "BAM data is not BGZF-compressed");
    }

    c->loc.kind = SV_LOC_BAM_HDR;
    c->loc.pos = 0;
    if (sv_read(s, magic, 4) != 4) TRUNC("magic");
    if (memcmp(magic, "BAM\1", 4)) {
        SYN("bam.magic", SV_NOOFF, "bad magic; expected \"BAM\\1\"");
        goto done;
    }

    c->loc.pos = sv_uoffset(s);
    if (read_u32(s, &l_text) != 1) TRUNC("l_text");
    uint64_t text_at = sv_uoffset(s);
    size_t got = read_n(s, &b, l_text);
    if (got == (size_t)-1) { ret = -1; goto done; }
    if (got < l_text) TRUNC("header text");
    bam_text(c, b.s ? b.s : "", got, text_at);

    c->loc.kind = SV_LOC_BAM_HDR;
    c->loc.pos = sv_uoffset(s);
    if (read_u32(s, &n_ref) != 1) TRUNC("n_ref");

    for (uint32_t i = 0; i < n_ref; i++) {
        c->loc.kind = SV_LOC_BAM_REF;
        c->loc.line = i;
        if (read_u32(s, &v) != 1) TRUNC("l_name");
        if (v == 0) {
            SYN("bam.ref.l_name", 0, "l_name is 0 (must include NUL)");
        }
        got = read_n(s, &b, v);
        if (got == (size_t)-1) { ret = -1; goto done; }
        if (got < v) TRUNC("reference name");
        if (v) {
            const char *z = memchr(b.s, 0, v);
            if (!z)
                SYN("bam.ref.name", 4 + v - 1, "name is not NUL-terminated");
            else if (z != b.s + v - 1)
                SYN("bam.ref.name", 4 + (size_t)(z - b.s),
                    "NUL inside reference name");
            else
                sv_refname(c, "ref name", b.s, v - 1, 4);
        }
        if (read_u32(s, &v) != 1) TRUNC("l_ref");
        if (v > INT32_MAX)
            DOM("bam.ref.l_ref", SV_NOOFF, "l_ref %u exceeds 2^31-1", v);
    }

    c->loc.kind = SV_LOC_BAM_REC;
    for (uint64_t recno = 1;; recno++) {
        c->loc.line = recno;
        c->loc.pos = sv_voffset(s);
        int r = read_u32(s, &v);
        if (r == 0) break;
        if (r < 0) TRUNC("block_size");
        if (c->max_recs && c->nrecs == c->max_recs) {
            c->limit_hit = 1;   /* more data follows: skip EOF checks */
            goto done;
        }
        c->nrecs++;
        got = read_n(s, &b, v);
        if (got == (size_t)-1) { ret = -1; goto done; }
        if (got < v) {
            if (!s->fatal)
                SYN("bam.truncated", 0, "record block_size %u but only %zu "
                "bytes remain", v, got);
            goto done;
        }
        bam_record(c, (const uint8_t *)b.s, v);
    }
    sv_finish(s);

done:
    free(b.s);
    return s->fatal ? -1 : ret;
}

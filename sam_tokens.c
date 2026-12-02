/*
 * SAM token grammar: grammar/sam.abnf layers L1, L2 and DOMAIN.
 *
 * Conventions: every checker takes (s, len, off) where off is the byte
 * offset of s within the current location, and reports at off + i.  Only
 * the first offending character in a token is reported, so one bad token
 * gives one message.
 */
#include <float.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include "sv.h"

#define SYN(code, at, ...) sv_diag(c, SV_SYNTAX, code, at, __VA_ARGS__)
#define DOM(code, at, ...) sv_diag(c, SV_DOMAIN, code, at, __VA_ARGS__)
#define LINT(code, at, ...) sv_diag(c, SV_LINT, code, at, __VA_ARGS__)

static inline int is_digit(int ch) { return ch >= '0' && ch <= '9'; }
static inline int is_upper(int ch) { return ch >= 'A' && ch <= 'Z'; }
static inline int is_lower(int ch) { return ch >= 'a' && ch <= 'z'; }
static inline int is_alpha(int ch) { return is_upper(ch) || is_lower(ch); }
static inline int is_alnum(int ch) { return is_alpha(ch) || is_digit(ch); }
static inline int is_uhex(int ch)
{
    return is_digit(ch) || (ch >= 'A' && ch <= 'F');
}
static inline int is_hex(int ch)
{
    return is_uhex(ch) || (ch >= 'a' && ch <= 'f');
}

/* refname-first / refname-char (sam.abnf; verified against the spec regex) */
static inline int is_refname_first(int ch)
{
    return ch == 0x21 || (ch >= 0x23 && ch <= 0x26) || ch == 0x2B ||
           (ch >= 0x2D && ch <= 0x3B) || (ch >= 0x3F && ch <= 0x5A) ||
           ch == 0x5E || ch == 0x5F || (ch >= 0x61 && ch <= 0x7A) ||
           ch == 0x7C || ch == 0x7E;
}
static inline int is_refname_char(int ch)
{
    return is_refname_first(ch) || ch == '*' || ch == '=';
}
static inline int is_qname_char(int ch)
{
    return (ch >= 0x21 && ch <= 0x3F) || (ch >= 0x41 && ch <= 0x7E);
}

/* Show at most 40 bytes of a token in a message. */
#define TOK(s, len) (int)((len) > 40 ? 40 : (len)), (s)

static int enum_match(const char *s, size_t len, const char *const *list)
{
    for (; *list; list++)
        if (strlen(*list) == len && memcmp(*list, s, len) == 0)
            return 1;
    return 0;
}

/* ------------------------------------------------------------------------
 * Numbers
 * ---------------------------------------------------------------------- */

/* int = [ "+" / "-" ] 1*DIGIT.  On success sets *v, saturating at the
 * int64 limits (which are outside every domain).  Returns 0 after reporting
 * a syntax error. */
static int parse_int(sv_ctx *c, const char *what, const char *code,
                     const char *s, size_t len, size_t off, int64_t *v)
{
    size_t i = 0, d0;
    int neg = 0, sat = 0;
    uint64_t u = 0;

    if (len && (s[0] == '+' || s[0] == '-')) {
        neg = s[0] == '-';
        i = 1;
    }
    if (i == len) {
        SYN(code, off + i, "%s: expected digits", what);
        return 0;
    }
    for (d0 = i; i < len; i++) {
        if (!is_digit(s[i])) {
            SYN(code, off + i, "%s: unexpected %s in integer", what,
                SV_CH(s[i]));
            return 0;
        }
        if (u > UINT64_MAX / 10 - 1) sat = 1;
        else u = u * 10 + (uint64_t)(s[i] - '0');
    }
    if (s[0] == '+')
        LINT("int.plus", off, "%s: leading '+'", what);
    if (len - d0 > 1 && s[d0] == '0')
        LINT("int.zeros", off, "%s: leading zeros", what);
    if (sat || u > (uint64_t)INT64_MAX)
        u = INT64_MAX;
    *v = neg ? -(int64_t)u : (int64_t)u;
    return 1;
}

static void int_field(sv_ctx *c, const char *what, const char *syn,
                      const char *dom, const char *s, size_t len,
                      size_t off, int64_t lo, int64_t hi)
{
    int64_t v;
    if (!parse_int(c, what, syn, s, len, off, &v))
        return;
    if (v < lo || v > hi)
        DOM(dom, off, "%s: %.*s outside [%lld, %lld]", what, TOK(s, len),
            (long long)lo, (long long)hi);
}

/* 1*DIGIT, no sign (used inside SA, VN, ...).  Returns digit count. */
static size_t digits(const char *s, size_t len)
{
    size_t i = 0;
    while (i < len && is_digit(s[i])) i++;
    return i;
}

/* float = [+-] ( 1*DIGIT / *DIGIT "." 1*DIGIT ) [ e [+-] 1*DIGIT ]
 * Returns the offset of the first bad byte, or -1 if the token matches. */
static long float_syntax(const char *s, size_t len)
{
    size_t i = 0, d;
    if (i < len && (s[i] == '+' || s[i] == '-')) i++;
    d = i;
    while (i < len && is_digit(s[i])) i++;
    if (i < len && s[i] == '.') {
        i++;
        d = i;
        while (i < len && is_digit(s[i])) i++;
        if (i == d) return (long)i;
    } else if (i == d) {
        return (long)i;
    }
    if (i < len && (s[i] == 'e' || s[i] == 'E')) {
        i++;
        if (i < len && (s[i] == '+' || s[i] == '-')) i++;
        d = i;
        while (i < len && is_digit(s[i])) i++;
        if (i == d) return (long)i;
    }
    return i == len ? -1 : (long)i;
}

static double to_double(const char *s, size_t len)
{
    char tmp[64], *p = len < sizeof(tmp) ? tmp : malloc(len + 1);
    if (!p) return NAN;
    memcpy(p, s, len);
    p[len] = 0;
    double d = strtod(p, NULL);
    if (p != tmp) free(p);
    return d;
}

/* ------------------------------------------------------------------------
 * Names
 * ---------------------------------------------------------------------- */

int sv_refname(sv_ctx *c, const char *what, const char *s, size_t len,
               size_t off)
{
    if (len == 0) {
        SYN("refname.empty", off, "%s: empty reference name", what);
        return 0;
    }
    if (s[0] == '*' || s[0] == '=') {
        SYN("refname.first", off, "%s: reference name may not start "
            "with %s", what, SV_CH(s[0]));
        return 0;
    }
    if (!is_refname_first((unsigned char)s[0])) {
        SYN("refname.char", off, "%s: %s not allowed in reference name",
            what, SV_CH(s[0]));
        return 0;
    }
    for (size_t i = 1; i < len; i++)
        if (!is_refname_char((unsigned char)s[i])) {
            SYN("refname.char", off + i, "%s: %s not allowed in reference "
                "name", what, SV_CH(s[i]));
            return 0;
        }
    return 1;
}

void sv_qname(sv_ctx *c, const char *s, size_t len, size_t off)
{
    if (len == 0) {
        SYN("qname.empty", off, "QNAME: empty");
        return;
    }
    for (size_t i = 0; i < len; i++)
        if (!is_qname_char((unsigned char)s[i])) {
            SYN("qname.char", off + i, "QNAME: %s not allowed", SV_CH(s[i]));
            return;
        }
    if (len > 254)
        DOM("qname.length", off, "QNAME: length %zu exceeds 254", len);
}

int sv_is_tag(const char *s)
{
    return is_alpha((unsigned char)s[0]) && is_alnum((unsigned char)s[1]);
}

/* ------------------------------------------------------------------------
 * Alignment columns
 * ---------------------------------------------------------------------- */

/* cigar = "*" / 1*( 1*DIGIT cigar-op ).  Returns op count or -1. */
static long cigar(sv_ctx *c, const char *what, const char *s, size_t len,
                  size_t off)
{
    if (len == 1 && s[0] == '*')
        return 0;
    if (len == 0) {
        SYN("cigar.empty", off, "%s: empty (use '*')", what);
        return -1;
    }
    size_t i = 0;
    long n = 0;
    while (i < len) {
        size_t d = i;
        uint64_t v = 0;
        int big = 0;
        for (; i < len && is_digit(s[i]); i++) {
            if (v <= 0xFFFFFFF) v = v * 10 + (uint64_t)(s[i] - '0');
            else big = 1;
        }
        if (i == d) {
            SYN("cigar.syntax", off + i, "%s: expected operation length, "
                "found %s", what, SV_CH(s[i]));
            return -1;
        }
        if (i == len) {
            SYN("cigar.syntax", off + i, "%s: length without operator",
                what);
            return -1;
        }
        if (!memchr("MIDNSHP=X", s[i], 9)) {
            SYN("cigar.op", off + i, "%s: invalid operator %s", what,
                SV_CH(s[i]));
            return -1;
        }
        if (big || v > 0xFFFFFFF)
            DOM("cigar.oplen", off + d, "%s: operation length exceeds "
                "2^28-1", what);
        else if (v == 0)
            LINT("cigar.zero", off + d, "%s: zero-length operation", what);
        i++;
        n++;
    }
    return n;
}

static void seq_field(sv_ctx *c, const char *s, size_t len, size_t off)
{
    if (len == 1 && s[0] == '*')
        return;
    if (len == 0) {
        SYN("seq.empty", off, "SEQ: empty (use '*')");
        return;
    }
    size_t lc = SV_NOOFF, dot = SV_NOOFF;
    for (size_t i = 0; i < len; i++) {
        int ch = (unsigned char)s[i];
        if (is_upper(ch) || ch == '=')
            continue;
        if (is_lower(ch)) {
            if (lc == SV_NOOFF) lc = i;
        } else if (ch == '.') {
            if (dot == SV_NOOFF) dot = i;
        } else {
            SYN("seq.char", off + i, "SEQ: %s not allowed", SV_CH(ch));
            return;
        }
    }
    if (lc != SV_NOOFF)
        LINT("seq.lowercase", off + lc, "SEQ: lowercase bases are not "
             "preserved in BAM");
    if (dot != SV_NOOFF)
        LINT("seq.dot", off + dot, "SEQ: '.' is not representable in BAM");
}

static void qual_field(sv_ctx *c, const char *s, size_t len, size_t off)
{
    if (len == 0) {
        SYN("qual.empty", off, "QUAL: empty (use '*')");
        return;
    }
    for (size_t i = 0; i < len; i++)
        if (s[i] < 0x21 || s[i] > 0x7E) {
            SYN("qual.char", off + i, "QUAL: %s not allowed", SV_CH(s[i]));
            return;
        }
}

/* ------------------------------------------------------------------------
 * Aux fields: L1 typed values
 * ---------------------------------------------------------------------- */

static void b_array(sv_ctx *c, const char *s, size_t len, size_t off)
{
    if (len == 0 || !memchr("cCsSiIf", s[0], 7)) {
        SYN("aux.B", off, "B array: invalid subtype %s",
            len ? SV_CH(s[0]) : "(none)");
        return;
    }
    char sub = s[0];
    double lo = 0, hi = 0;
    switch (sub) {
    case 'c': lo = -128;        hi = 127;         break;
    case 'C': lo = 0;           hi = 255;         break;
    case 's': lo = -32768;      hi = 32767;       break;
    case 'S': lo = 0;           hi = 65535;       break;
    case 'i': lo = -2147483648.0; hi = 2147483647.0; break;
    case 'I': lo = 0;           hi = 4294967295.0; break;
    }
    size_t i = 1, n = 0;
    while (i < len) {
        if (s[i] != ',') {
            SYN("aux.B", off + i, "B array: expected ',' but found %s",
                SV_CH(s[i]));
            return;
        }
        i++;
        const char *e = memchr(s + i, ',', len - i);
        size_t el = e ? (size_t)(e - (s + i)) : len - i;
        long bad = float_syntax(s + i, el);
        if (bad >= 0) {
            SYN("aux.B", off + i + (size_t)bad, "B array element %zu: "
                "not a number", n);
            return;
        }
        double v = to_double(s + i, el);
        if (sub == 'f') {
            if (fabs(v) > FLT_MAX)
                LINT("aux.f.overflow", off + i, "B:f element %zu overflows "
                     "float32", n);
        } else if (v != floor(v) || v < lo || v > hi) {
            DOM("aux.B.range", off + i, "B:%c element %zu (%.*s) is not an "
                "integer in [%.0f, %.0f]", sub, n, TOK(s + i, el), lo, hi);
        }
        i += el;
        n++;
    }
}

static void aux_field(sv_ctx *c, const char *s, size_t len, size_t off)
{
    if (len < 5 || s[2] != ':' || s[4] != ':') {
        SYN("aux.format", off, "optional field '%.*s' is not TAG:TYPE:VALUE",
            TOK(s, len));
        return;
    }
    if (!sv_is_tag(s))
        SYN("aux.tag", off, "invalid tag '%.2s'", s);

    char type = s[3];
    const char *v = s + 5;
    size_t vl = len - 5, voff = off + 5, i;
    char sub = 0;

    switch (type) {
    case 'A':
        if (vl != 1 || v[0] < 0x21 || v[0] > 0x7E) {
            SYN("aux.A", voff, "%.2s:A: value must be one printable "
                "character", s);
            return;
        }
        break;
    case 'i': {
        int64_t x;
        if (!parse_int(c, "aux i", "aux.i", v, vl, voff, &x))
            return;
        if (x < -2147483648LL || x > 4294967295LL)
            DOM("aux.i.range", voff, "%.2s:i: %.*s outside "
                "[-2^31, 2^32-1]", s, TOK(v, vl));
        break;
    }
    case 'f': {
        long bad = float_syntax(v, vl);
        if (bad >= 0) {
            SYN("aux.f", voff + (size_t)bad, "%.2s:f: '%.*s' is not a valid "
                "float", s, TOK(v, vl));
            return;
        }
        if (fabs(to_double(v, vl)) > FLT_MAX)
            LINT("aux.f.overflow", voff, "%.2s:f: overflows float32", s);
        break;
    }
    case 'Z':
        for (i = 0; i < vl; i++)
            if (v[i] < 0x20 || v[i] > 0x7E) {
                SYN("aux.Z", voff + i, "%.2s:Z: %s not allowed", s,
                    SV_CH(v[i]));
                return;
            }
        break;
    case 'H':
        if (vl & 1) {
            SYN("aux.H", voff, "%.2s:H: odd number of hex digits", s);
            return;
        }
        for (i = 0; i < vl; i++)
            if (!is_uhex((unsigned char)v[i])) {
                SYN("aux.H", voff + i, "%.2s:H: %s is not an uppercase hex "
                    "digit", s, SV_CH(v[i]));
                return;
            }
        break;
    case 'B':
        b_array(c, v, vl, voff);
        sub = vl ? v[0] : 0;
        break;
    default:
        SYN("aux.type", off + 3, "%.2s: unknown type %s", s, SV_CH(type));
        return;
    }
    sv_aux_predef(c, s, type, sub,
                  (type == 'Z' || type == 'A') ? v : NULL, vl, voff);
}

/* ------------------------------------------------------------------------
 * Aux fields: L2 predefined tags (SAMtags)
 * ---------------------------------------------------------------------- */

typedef struct { char tag[3]; char type; char sub; } predef_t;

static const predef_t predef[] = {
    {"AM",'i',0},{"AS",'i',0},{"CM",'i',0},{"CP",'i',0},{"FI",'i',0},
    {"H0",'i',0},{"H1",'i',0},{"H2",'i',0},{"HI",'i',0},{"IH",'i',0},
    {"MN",'i',0},{"MQ",'i',0},{"NH",'i',0},{"NM",'i',0},{"OP",'i',0},
    {"PQ",'i',0},{"SM",'i',0},{"TC",'i',0},{"UQ",'i',0},
    {"BC",'Z',0},{"BQ",'Z',0},{"BZ",'Z',0},{"CB",'Z',0},{"CC",'Z',0},
    {"CO",'Z',0},{"CQ",'Z',0},{"CR",'Z',0},{"CS",'Z',0},{"CT",'Z',0},
    {"CY",'Z',0},{"E2",'Z',0},{"FS",'Z',0},{"LB",'Z',0},{"MC",'Z',0},
    {"MD",'Z',0},{"MI",'Z',0},{"MM",'Z',0},{"OA",'Z',0},{"OC",'Z',0},
    {"OQ",'Z',0},{"OX",'Z',0},{"PG",'Z',0},{"PT",'Z',0},{"PU",'Z',0},
    {"Q2",'Z',0},{"QT",'Z',0},{"QX",'Z',0},{"R2",'Z',0},{"RG",'Z',0},
    {"RX",'Z',0},{"SA",'Z',0},{"U2",'Z',0},
    {"TS",'A',0},
    {"CG",'B','I'},{"FZ",'B','S'},{"ML",'B','C'},
};

static const predef_t *predef_find(const char *tag)
{
    static signed char idx[128][128];
    static int init;
    if (!init) {
        memset(idx, -1, sizeof(idx));
        for (size_t i = 0; i < sizeof(predef) / sizeof(*predef); i++)
            idx[(int)predef[i].tag[0]][(int)predef[i].tag[1]] = (signed char)i;
        init = 1;
    }
    unsigned char a = (unsigned char)tag[0], b = (unsigned char)tag[1];
    if (a >= 128 || b >= 128 || idx[a][b] < 0)
        return NULL;
    return &predef[(int)idx[a][b]];
}

/* TAG-MD = 1*DIGIT *( ( UPPER / "^" 1*UPPER ) 1*DIGIT ) */
static void tag_md(sv_ctx *c, const char *s, size_t len, size_t off)
{
    size_t i = digits(s, len);
    if (i == 0) {
        SYN("aux.MD", off, "MD:Z: must start with a digit");
        return;
    }
    while (i < len) {
        if (s[i] == '^') {
            size_t d = ++i;
            while (i < len && is_upper(s[i])) i++;
            if (i == d) {
                SYN("aux.MD", off + i, "MD:Z: '^' must be followed by "
                    "deleted bases");
                return;
            }
        } else if (is_upper(s[i])) {
            i++;
        } else {
            SYN("aux.MD", off + i, "MD:Z: unexpected %s", SV_CH(s[i]));
            return;
        }
        size_t d = digits(s + i, len - i);
        if (d == 0) {
            SYN("aux.MD", off + i, "MD:Z: expected a digit");
            return;
        }
        i += d;
    }
}

/* TAG-SA = 1*( refname "," 1*DIGIT "," ("+"/"-") "," cigar ","
 *              1*DIGIT "," 1*DIGIT ";" ) */
static void tag_sa(sv_ctx *c, const char *s, size_t len, size_t off)
{
    if (len == 0 || s[len - 1] != ';') {
        SYN("aux.SA", off + len, "SA:Z: must end with ';'");
        if (len == 0) return;
    }
    size_t i = 0;
    while (i < len) {
        const char *e = memchr(s + i, ';', len - i);
        size_t end = e ? (size_t)(e - s) : len;
        const char *f[6];
        size_t fl[6], fo[6];
        int nf = 0;
        for (size_t j = i;;) {
            const char *cm = memchr(s + j, ',', end - j);
            size_t l = cm ? (size_t)(cm - (s + j)) : end - j;
            if (nf < 6) { f[nf] = s + j; fl[nf] = l; fo[nf] = off + j; }
            nf++;
            if (!cm) break;
            j += l + 1;
        }
        if (nf != 6) {
            SYN("aux.SA", off + i, "SA:Z: entry has %d fields, expected 6 "
                "(rname,pos,strand,CIGAR,mapQ,NM)", nf);
        } else {
            sv_refname(c, "SA:Z rname", f[0], fl[0], fo[0]);
            if (!fl[1] || digits(f[1], fl[1]) != fl[1])
                SYN("aux.SA", fo[1], "SA:Z: pos must be digits");
            if (fl[2] != 1 || (f[2][0] != '+' && f[2][0] != '-'))
                SYN("aux.SA", fo[2], "SA:Z: strand must be '+' or '-'");
            cigar(c, "SA:Z CIGAR", f[3], fl[3], fo[3]);
            if (!fl[4] || digits(f[4], fl[4]) != fl[4])
                SYN("aux.SA", fo[4], "SA:Z: mapQ must be digits");
            if (!fl[5] || digits(f[5], fl[5]) != fl[5])
                SYN("aux.SA", fo[5], "SA:Z: NM must be digits");
        }
        if (!e) break;
        i = end + 1;
    }
}

/* TAG-MM = *( base ("+"/"-") mods [ "." / "?" ] *( "," 1*DIGIT ) ";" ) */
static void tag_mm(sv_ctx *c, const char *s, size_t len, size_t off)
{
    size_t i = 0;
    while (i < len) {
        if (!memchr("ACGTUN", s[i], 6)) {
            SYN("aux.MM", off + i, "MM:Z: expected base, found %s",
                SV_CH(s[i]));
            return;
        }
        i++;
        if (i >= len || (s[i] != '+' && s[i] != '-')) {
            SYN("aux.MM", off + i, "MM:Z: expected strand '+' or '-'");
            return;
        }
        i++;
        size_t d = i;
        if (i < len && is_lower(s[i]))
            while (i < len && is_lower(s[i])) i++;
        else
            while (i < len && is_digit(s[i])) i++;
        if (i == d) {
            SYN("aux.MM", off + i, "MM:Z: expected modification code");
            return;
        }
        if (i < len && (s[i] == '.' || s[i] == '?')) i++;
        while (i < len && s[i] == ',') {
            i++;
            size_t n = digits(s + i, len - i);
            if (!n) {
                SYN("aux.MM", off + i, "MM:Z: expected skip count");
                return;
            }
            i += n;
        }
        if (i >= len || s[i] != ';') {
            SYN("aux.MM", off + i, "MM:Z: expected ';'");
            return;
        }
        i++;
    }
}

void sv_aux_predef(sv_ctx *c, const char *tag, char type, char sub,
                   const char *val, size_t vlen, size_t off)
{
    const predef_t *p = predef_find(tag);
    if (!p)
        return;
    if (p->type != type) {
        SYN("aux.predef-type", off, "%.2s: predefined as type %c, found %c",
            tag, p->type, type);
        return;
    }
    if (p->type == 'B' && sub != p->sub) {
        SYN("aux.predef-type", off, "%.2s: predefined as B:%c, found B:%c",
            tag, p->sub, sub ? sub : '?');
        return;
    }
    if (!val)
        return;
    if (!memcmp(tag, "MD", 2)) tag_md(c, val, vlen, off);
    else if (!memcmp(tag, "SA", 2)) tag_sa(c, val, vlen, off);
    else if (!memcmp(tag, "MM", 2)) tag_mm(c, val, vlen, off);
    else if (!memcmp(tag, "MC", 2)) cigar(c, "MC:Z", val, vlen, off);
    else if (!memcmp(tag, "OC", 2)) cigar(c, "OC:Z", val, vlen, off);
    else if (!memcmp(tag, "TS", 2) && val[0] != '+' && val[0] != '-')
        SYN("aux.TS", off, "TS:A: must be '+' or '-'");
}

/* ------------------------------------------------------------------------
 * Alignment line
 * ---------------------------------------------------------------------- */

void sv_aln_line(sv_ctx *c, const char *s, size_t len)
{
    size_t i = 0, col = 0;
    for (;;) {
        const char *t = memchr(s + i, '\t', len - i);
        size_t fl = t ? (size_t)(t - (s + i)) : len - i;
        const char *f = s + i;

        switch (col) {
        case 0: sv_qname(c, f, fl, i); break;
        case 1: int_field(c, "FLAG", "flag.syntax", "flag.range", f, fl, i,
                          0, 65535); break;
        case 2:
            if (!(fl == 1 && f[0] == '*'))
                sv_refname(c, "RNAME", f, fl, i);
            break;
        case 3: int_field(c, "POS", "pos.syntax", "pos.range", f, fl, i,
                          0, INT32_MAX); break;
        case 4: int_field(c, "MAPQ", "mapq.syntax", "mapq.range", f, fl, i,
                          0, 255); break;
        case 5: cigar(c, "CIGAR", f, fl, i); break;
        case 6:
            if (!(fl == 1 && (f[0] == '*' || f[0] == '=')))
                sv_refname(c, "RNEXT", f, fl, i);
            break;
        case 7: int_field(c, "PNEXT", "pnext.syntax", "pnext.range", f, fl,
                          i, 0, INT32_MAX); break;
        case 8: int_field(c, "TLEN", "tlen.syntax", "tlen.range", f, fl, i,
                          -INT32_MAX, INT32_MAX); break;
        case 9: seq_field(c, f, fl, i); break;
        case 10: qual_field(c, f, fl, i); break;
        default: aux_field(c, f, fl, i); break;
        }
        col++;
        if (!t) break;
        i += fl + 1;
    }
    if (col < 11)
        SYN("aln.columns", SV_NOOFF, "alignment line has %zu columns, "
            "expected at least 11", col);
}

/* ------------------------------------------------------------------------
 * Header lines
 * ---------------------------------------------------------------------- */

typedef enum {
    HT_ASCII, HT_UTF8, HT_VN, HT_SO, HT_GO, HT_SS, HT_REFNAME, HT_LN,
    HT_AH, HT_AN, HT_M5, HT_TP, HT_DT, HT_FO, HT_PI, HT_PL
} htype;

static const struct { char rec[3], tag[3]; htype t; } hdr_tags[] = {
    {"HD","VN",HT_VN}, {"HD","SO",HT_SO}, {"HD","GO",HT_GO},
    {"HD","SS",HT_SS},
    {"SQ","SN",HT_REFNAME}, {"SQ","LN",HT_LN}, {"SQ","AH",HT_AH},
    {"SQ","AN",HT_AN}, {"SQ","AS",HT_ASCII}, {"SQ","DS",HT_UTF8},
    {"SQ","M5",HT_M5}, {"SQ","SP",HT_ASCII}, {"SQ","TP",HT_TP},
    {"SQ","UR",HT_ASCII},
    {"RG","ID",HT_ASCII}, {"RG","BC",HT_ASCII}, {"RG","CN",HT_ASCII},
    {"RG","DS",HT_UTF8}, {"RG","DT",HT_DT}, {"RG","FO",HT_FO},
    {"RG","KS",HT_ASCII}, {"RG","LB",HT_ASCII}, {"RG","PG",HT_ASCII},
    {"RG","PI",HT_PI}, {"RG","PL",HT_PL}, {"RG","PM",HT_ASCII},
    {"RG","PU",HT_ASCII}, {"RG","SM",HT_ASCII},
    {"PG","ID",HT_ASCII}, {"PG","PN",HT_ASCII}, {"PG","CL",HT_ASCII},
    {"PG","PP",HT_ASCII}, {"PG","DS",HT_UTF8}, {"PG","VN",HT_ASCII},
};

static const char *const so_vals[] = {
    "unknown", "unsorted", "queryname", "coordinate", NULL };
static const char *const go_vals[] = { "none", "query", "reference", NULL };
static const char *const ss_vals[] = {
    "coordinate", "queryname", "unsorted", NULL };
static const char *const tp_vals[] = { "linear", "circular", NULL };
static const char *const pl_vals[] = {
    "CAPILLARY", "DNBSEQ", "ELEMENT", "HELICOS", "ILLUMINA", "IONTORRENT",
    "LS454", "ONT", "PACBIO", "SINGULAR", "SOLID", "ULTIMA", NULL };

/* RFC 3629 UTF-8.  Returns offset of the first bad byte or -1. */
static long utf8_check(const unsigned char *s, size_t len)
{
    size_t i = 0;
    while (i < len) {
        unsigned char b = s[i];
        size_t n;
        unsigned char lo = 0x80, hi = 0xBF;
        if (b < 0x80) { i++; continue; }
        else if (b >= 0xC2 && b <= 0xDF) n = 1;
        else if (b == 0xE0) { n = 2; lo = 0xA0; }
        else if (b >= 0xE1 && b <= 0xEC) n = 2;
        else if (b == 0xED) { n = 2; hi = 0x9F; }
        else if (b >= 0xEE && b <= 0xEF) n = 2;
        else if (b == 0xF0) { n = 3; lo = 0x90; }
        else if (b >= 0xF1 && b <= 0xF3) n = 3;
        else if (b == 0xF4) { n = 3; hi = 0x8F; }
        else return (long)i;
        if (i + n >= len) return (long)i;
        if (s[i + 1] < lo || s[i + 1] > hi) return (long)(i + 1);
        for (size_t k = 2; k <= n; k++)
            if (s[i + k] < 0x80 || s[i + k] > 0xBF) return (long)(i + k);
        i += n + 1;
    }
    return -1;
}

/* Read exactly n digits at *i. */
static int ndig(const char *s, size_t len, size_t *i, int n, int *out)
{
    int v = 0;
    for (int k = 0; k < n; k++, (*i)++) {
        if (*i >= len || !is_digit(s[*i])) return 0;
        v = v * 10 + (s[*i] - '0');
    }
    *out = v;
    return 1;
}

/* RG-DT = iso-date [ "T" iso-time ] */
static void hdr_dt(sv_ctx *c, const char *s, size_t len, size_t off)
{
    static const int dim[12] = {31,29,31,30,31,30,31,31,30,31,30,31};
    size_t i = 0;
    int y, mo, d, h = 0, mi = 0, sec = 0, th = 0, tm = 0;

    if (!ndig(s, len, &i, 4, &y) || i >= len || s[i++] != '-' ||
        !ndig(s, len, &i, 2, &mo) || i >= len || s[i++] != '-' ||
        !ndig(s, len, &i, 2, &d))
        goto bad;
    if (i < len) {
        if (s[i++] != 'T' || !ndig(s, len, &i, 2, &h) ||
            i >= len || s[i++] != ':' || !ndig(s, len, &i, 2, &mi))
            goto bad;
        if (i < len && s[i] == ':') {
            i++;
            if (!ndig(s, len, &i, 2, &sec)) goto bad;
            if (i < len && s[i] == '.') {
                i++;
                size_t n = digits(s + i, len - i);
                if (!n) goto bad;
                i += n;
            }
        }
        if (i < len && s[i] == 'Z') {
            i++;
        } else if (i < len && (s[i] == '+' || s[i] == '-')) {
            i++;
            if (!ndig(s, len, &i, 2, &th)) goto bad;
            if (i < len && s[i] == ':') i++;
            if (!ndig(s, len, &i, 2, &tm)) goto bad;
        }
        if (i != len) goto bad;
    }
    if (mo < 1 || mo > 12 || d < 1 || d > dim[mo - 1] ||
        (mo == 2 && d == 29 && !(y % 4 == 0 && (y % 100 || y % 400 == 0))) ||
        h > 23 || mi > 59 || sec > 60 || th > 23 || tm > 59)
        DOM("hdr.DT.range", off, "@RG DT: '%.*s' is not a valid date/time",
            TOK(s, len));
    return;

bad:
    if (len >= 8 && digits(s, 8) == 8 && (len == 8 || s[8] == 'T'))
        LINT("hdr.DT.basic", off, "@RG DT: ISO 8601 basic format; extended "
             "(YYYY-MM-DD) expected");
    else
        SYN("hdr.DT", off + (i < len ? i : len), "@RG DT: '%.*s' is not an "
            "ISO 8601 date or date/time", TOK(s, len));
}

static void hdr_value(sv_ctx *c, const char *rec, const char *tag,
                      const char *v, size_t vl, size_t off)
{
    htype t = HT_ASCII;
    int known_rec = 0, found = 0;
    size_t i;

    for (i = 0; i < sizeof(hdr_tags) / sizeof(*hdr_tags); i++) {
        if (memcmp(hdr_tags[i].rec, rec, 2)) continue;
        known_rec = 1;
        if (!memcmp(hdr_tags[i].tag, tag, 2)) {
            t = hdr_tags[i].t;
            found = 1;
            break;
        }
    }
    if (known_rec && !found && !is_lower(tag[0]) && !is_lower(tag[1]))
        LINT("hdr.unknown-tag", off - 3, "@%.2s: unknown tag %.2s", rec, tag);

    if (t == HT_UTF8) {
        long bad = utf8_check((const unsigned char *)v, vl);
        if (bad >= 0) {
            SYN("hdr.utf8", off + (size_t)bad, "@%.2s %.2s: invalid UTF-8",
                rec, tag);
            return;
        }
    } else {
        for (i = 0; i < vl; i++)
            if ((unsigned char)v[i] >= 0x80) {
                SYN("hdr.non-ascii", off + i, "@%.2s %.2s: non-ASCII byte %s",
                    rec, tag, SV_CH(v[i]));
                return;
            }
    }

    switch (t) {
    case HT_ASCII:
    case HT_UTF8:
        break;
    case HT_VN:
        i = digits(v, vl);
        if (!i || i >= vl || v[i] != '.' || !digits(v + i + 1, vl - i - 1) ||
            i + 1 + digits(v + i + 1, vl - i - 1) != vl)
            SYN("hdr.VN", off, "@HD VN: '%.*s' does not match "
                "/^[0-9]+\\.[0-9]+$/", TOK(v, vl));
        break;
    case HT_SO:
        if (!enum_match(v, vl, so_vals))
            SYN("hdr.SO", off, "@HD SO: invalid value '%.*s'", TOK(v, vl));
        break;
    case HT_GO:
        if (!enum_match(v, vl, go_vals))
            SYN("hdr.GO", off, "@HD GO: invalid value '%.*s'", TOK(v, vl));
        break;
    case HT_SS: {
        const char *colon = memchr(v, ':', vl);
        size_t pl = colon ? (size_t)(colon - v) : vl;
        int ok = colon && enum_match(v, pl, ss_vals);
        for (i = pl; ok && i < vl;) {
            size_t d = ++i;     /* skip ':' */
            while (i < vl && (is_alnum(v[i]) || v[i] == '_' || v[i] == '-'))
                i++;
            if (i == d || (i < vl && v[i] != ':')) ok = 0;
        }
        if (!ok)
            SYN("hdr.SS", off, "@HD SS: '%.*s' is not "
                "<sort-order>:<sub-sort>[:...]", TOK(v, vl));
        break;
    }
    case HT_REFNAME:
        sv_refname(c, "@SQ SN", v, vl, off);
        break;
    case HT_LN:
        int_field(c, "@SQ LN", "hdr.LN", "hdr.LN.range", v, vl, off,
                  1, INT32_MAX);
        break;
    case HT_AH:
        if (!(vl == 1 && v[0] == '*'))
            sv_refname(c, "@SQ AH", v, vl, off);
        break;
    case HT_AN:
        for (i = 0;;) {
            const char *cm = memchr(v + i, ',', vl - i);
            size_t l = cm ? (size_t)(cm - (v + i)) : vl - i;
            sv_refname(c, "@SQ AN", v + i, l, off + i);
            if (!cm) break;
            i += l + 1;
        }
        break;
    case HT_M5: {
        int upper = 0;
        for (i = 0; i < vl && is_hex(v[i]); i++)
            upper |= is_upper(v[i]);
        if (vl != 32 || i != vl)
            SYN("hdr.M5", off, "@SQ M5: expected 32 hex digits");
        else if (upper)
            LINT("hdr.M5.case", off, "@SQ M5: uppercase hex digits");
        break;
    }
    case HT_TP:
        if (!enum_match(v, vl, tp_vals))
            SYN("hdr.TP", off, "@SQ TP: invalid value '%.*s'", TOK(v, vl));
        break;
    case HT_DT:
        hdr_dt(c, v, vl, off);
        break;
    case HT_FO:
        if (vl == 1 && v[0] == '*') break;
        for (i = 0; i < vl; i++)
            if (!memchr("ACMGRSVTWYHKDBN", v[i], 15)) {
                SYN("hdr.FO", off + i, "@RG FO: %s not a flow base",
                    SV_CH(v[i]));
                break;
            }
        break;
    case HT_PI:
        int_field(c, "@RG PI", "hdr.PI", "hdr.PI.range", v, vl, off,
                  0, INT64_MAX);
        break;
    case HT_PL:
        if (!enum_match(v, vl, pl_vals))
            SYN("hdr.PL", off, "@RG PL: invalid platform '%.*s'",
                TOK(v, vl));
        break;
    }
}

void sv_hdr_line(sv_ctx *c, sv_hdr_state *hs, const char *s, size_t len)
{
    unsigned long lineno = hs->nlines++;

    if (len < 3 || s[0] != '@' || !is_upper(s[1]) || !is_upper(s[2])) {
        SYN("hdr.type", 0, "header line must start with '@' and two "
            "uppercase letters");
        return;
    }
    const char *rec = s + 1;
    if (!memcmp(rec, "HD", 2) && lineno > 0)
        SYN("hdr.hd-not-first", 0, "@HD must be the first header line");

    if (!memcmp(rec, "CO", 2)) {
        if (len < 4 || s[3] != '\t') {
            SYN("hdr.co", 3, "@CO must be followed by a TAB");
            return;
        }
        const char *z = memchr(s + 4, 0, len - 4);
        if (z)
            SYN("hdr.co", (size_t)(z - s), "@CO: NUL byte in comment");
        return;
    }

    if (memcmp(rec, "HD", 2) && memcmp(rec, "SQ", 2) &&
        memcmp(rec, "RG", 2) && memcmp(rec, "PG", 2))
        LINT("hdr.unknown-type", 0, "unknown header record type @%.2s", rec);

    if (len == 3) {
        SYN("hdr.no-fields", 3, "@%.2s line has no fields", rec);
        return;
    }
    if (s[3] != '\t') {
        SYN("hdr.type", 3, "expected TAB after @%.2s, found %s", rec,
            SV_CH(s[3]));
        return;
    }

    size_t i = 4;
    for (;;) {
        const char *t = memchr(s + i, '\t', len - i);
        size_t fl = t ? (size_t)(t - (s + i)) : len - i;
        const char *f = s + i;

        if (fl < 4 || f[2] != ':') {
            SYN("hdr.field", i, "header field '%.*s' is not TAG:VALUE "
                "with a non-empty value", TOK(f, fl));
        } else if (!sv_is_tag(f)) {
            SYN("hdr.tag", i, "invalid header tag '%.2s'", f);
        } else {
            size_t k;
            for (k = 3; k < fl; k++) {
                unsigned char ch = (unsigned char)f[k];
                if (ch < 0x20 || ch == 0x7F) {
                    SYN("hdr.char", i + k, "@%.2s %.2s: %s not allowed",
                        rec, f, SV_CH(ch));
                    break;
                }
            }
            if (k == fl)
                hdr_value(c, rec, f, f + 3, fl - 3, i + 3);
        }
        if (!t) break;
        i += fl + 1;
    }
}

#include <stdarg.h>
#include <string.h>
#include "sv.h"

static const char *cls_name[3] = { "SYNTAX", "DOMAIN", "LINT" };

void sv_ctx_init(sv_ctx *c, const char *fname)
{
    int show_lint = c->show_lint, quiet = c->quiet;
    unsigned long mm = c->max_msgs, mpc = c->max_per_code;
    uint64_t mr = c->max_recs;
    memset(c, 0, sizeof(*c));
    c->fname = fname;
    c->show_lint = show_lint;
    c->quiet = quiet;
    c->max_msgs = mm;
    c->max_per_code = mpc;
    c->max_recs = mr;
    c->loc.kind = SV_LOC_FILE;
}

const char *sv_chdesc(int ch, char buf[12])
{
    if (ch > 0x20 && ch < 0x7f && ch != '\'')
        snprintf(buf, 12, "'%c'", ch);
    else
        snprintf(buf, 12, "0x%02X", ch & 0xff);
    return buf;
}

static sv_code_count *code_slot(sv_ctx *c, const char *code, sv_class cls)
{
    for (int i = 0; i < c->ncodes; i++)
        if (c->codes[i].cls == cls && strcmp(c->codes[i].code, code) == 0)
            return &c->codes[i];
    if (c->ncodes == SV_MAX_CODES)
        return NULL;
    sv_code_count *k = &c->codes[c->ncodes++];
    k->code = code;
    k->cls = cls;
    k->n = 0;
    return k;
}

static void print_loc(const sv_ctx *c, size_t off)
{
    const sv_loc *l = &c->loc;
    unsigned long long line = l->line, pos = l->pos;

    switch (l->kind) {
    case SV_LOC_FILE:
        printf("%s:", c->fname);
        break;
    case SV_LOC_LINE:
        if (off == SV_NOOFF) printf("%s:%llu:", c->fname, line);
        else                 printf("%s:%llu:%zu:", c->fname, line, off + 1);
        break;
    case SV_LOC_BGZF:
        printf("%s:bgzf@%llu:", c->fname, pos);
        break;
    case SV_LOC_BAM_HDR:
        printf("%s:header@%llu:", c->fname, pos);
        break;
    case SV_LOC_BAM_TEXT:
        if (off == SV_NOOFF) printf("%s:text:%llu:", c->fname, line);
        else                 printf("%s:text:%llu:%zu:", c->fname, line,
                                    off + 1);
        break;
    case SV_LOC_BAM_REF:
        if (off == SV_NOOFF) printf("%s:ref[%llu]:", c->fname, line);
        else                 printf("%s:ref[%llu]+%zu:", c->fname, line, off);
        break;
    case SV_LOC_BAM_REC:
        printf("%s:rec %llu [voff %llu:%llu]", c->fname, line,
               pos >> 16, pos & 0xffff);
        if (off != SV_NOOFF) printf("+%zu", off);
        putchar(':');
        break;
    }
}

void sv_diag(sv_ctx *c, sv_class cls, const char *code, size_t off,
             const char *fmt, ...)
{
    c->count[cls]++;
    sv_code_count *k = code_slot(c, code, cls);
    if (k) k->n++;

    if (c->quiet || (cls == SV_LINT && !c->show_lint))
        return;
    if (k && k->n > c->max_per_code)
        return;
    if (c->emitted >= c->max_msgs) {
        if (c->emitted++ == c->max_msgs)
            printf("%s: further messages suppressed (-m)\n", c->fname);
        return;
    }
    c->emitted++;

    print_loc(c, off);
    printf(" %s [%s] ", cls_name[cls], code);
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    if (k && k->n == c->max_per_code)
        printf(" (further [%s] suppressed)", code);
    putchar('\n');
}

void sv_summary(const sv_ctx *c, FILE *fp, int per_code)
{
    int bad = c->count[SV_SYNTAX] || c->count[SV_DOMAIN];
    fprintf(fp, "%s: %s: %lu syntax, %lu domain, %lu lint; %llu records%s\n",
            c->fname, bad ? "INVALID" : "OK", c->count[SV_SYNTAX],
            c->count[SV_DOMAIN], c->count[SV_LINT],
            (unsigned long long)c->nrecs,
            c->limit_hit ? " (stopped at -N limit)" : "");
    if (!per_code)
        return;
    for (int cls = 0; cls < 3; cls++)
        for (int i = 0; i < c->ncodes; i++)
            if ((int)c->codes[i].cls == cls)
                fprintf(fp, "  %-6s %-24s %lu\n", cls_name[cls],
                        c->codes[i].code, c->codes[i].n);
}

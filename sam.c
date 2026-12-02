/*
 * SAM file driver: sam.abnf  sam-file = header *alignment-line
 */
#include <stdlib.h>
#include "sv.h"

int sv_validate_sam(sv_ctx *c, sv_stream *s)
{
    sv_buf b = { 0 };
    sv_hdr_state hs = { 0 };
    int had_lf, r;

    c->loc.kind = SV_LOC_LINE;
    c->loc.line = 0;

    while ((r = sv_getline(s, &b, &had_lf)) > 0) {
        size_t len = b.l;
        const char *p = b.s;

        if (c->max_recs && len && p[0] != '@' && c->nrecs == c->max_recs) {
            c->limit_hit = 1;
            break;
        }
        c->loc.line++;
        if (!had_lf)
            sv_diag(c, SV_LINT, "line.no-final-lf", SV_NOOFF,
                    "last line has no terminating newline");
        if (len && p[len - 1] == '\r') {
            sv_diag(c, SV_LINT, "line.crlf", len - 1,
                    "CR before LF (CRLF line ending)");
            len--;
        }
        if (len == 0) {
            sv_diag(c, SV_SYNTAX, "line.empty", SV_NOOFF, "empty line");
            continue;
        }
        if (p[0] == '@') {
            if (hs.seen_body)
                sv_diag(c, SV_SYNTAX, "hdr.after-body", 0,
                        "header line after the first alignment line");
            sv_hdr_line(c, &hs, p, len);
        } else {
            hs.seen_body = 1;
            c->nrecs++;
            sv_aln_line(c, p, len);
        }
    }
    free(b.s);
    if (r == 0)
        sv_finish(s);       /* skipped when stopped early (r == 1) */
    return r < 0 ? -1 : 0;
}

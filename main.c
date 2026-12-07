#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "sv.h"

static void usage(FILE *fp)
{
    fprintf(fp,
"Usage: samval [options] FILE...   ('-' for stdin)\n"
"\n"
"Strict grammar validation against grammar/sam.abnf, grammar/bam.grammar\n"
"and grammar/cram.grammar.  SEMANTIC checks so far cover CRAM structure\n"
"and records only.\n"
"\n"
"  -W      do not print LINT messages (still counted)\n"
"  -q      print only the per-file summary\n"
"  -s      add per-code counts to the summary\n"
"  -m INT  max messages printed per file [1000]\n"
"  -n INT  max messages printed per diagnostic code [10]\n"
"  -N INT  stop after INT alignment records per file; 0 = all [0]\n"
"          The header is always checked in full.  End-of-file checks\n"
"          (e.g. BGZF EOF marker) are skipped if the limit stops the scan.\n"
"\n"
"INT values accept k, M, G suffixes (powers of 1000), e.g. -N 1M.\n"
"\n"
"Input may be SAM, BGZF-compressed SAM, BAM, or CRAM 3.0/3.1.  CRAM slices\n"
"needing a block codec not listed below are not record-decoded.\n"
"\n"
"CRAM block codecs: %s\n"
"\n"
"Exit status: 0 all files valid, 1 SYNTAX, DOMAIN or SEMANTIC errors,\n"
"             2 usage or I/O error.\n", sv_cram_codecs());
}

/* Non-negative integer with optional k/M/G (x1000) suffix. */
static int parse_count(const char *s, unsigned long long *v)
{
    char *end;
    unsigned long long mult = 1;
    if (!*s || *s == '-' || *s == '+' || *s == ' ')
        return -1;
    errno = 0;
    unsigned long long x = strtoull(s, &end, 10);
    if (end == s || errno)
        return -1;
    switch (*end) {
    case 'k': case 'K': mult = 1000ULL; end++; break;
    case 'm': case 'M': mult = 1000000ULL; end++; break;
    case 'g': case 'G': mult = 1000000000ULL; end++; break;
    }
    if (*end || (x && mult > ULLONG_MAX / x))
        return -1;
    *v = x * mult;
    return 0;
}

static int validate_file(sv_ctx *c, const char *fn)
{
    FILE *fp = strcmp(fn, "-") ? fopen(fn, "rb") : stdin;
    if (!fp) {
        fprintf(stderr, "samval: %s: %s\n", fn, strerror(errno));
        return 2;
    }

    sv_stream *s = malloc(sizeof(*s));
    if (!s || sv_stream_open(s, fp, c) < 0) {
        fprintf(stderr, "samval: %s: out of memory\n", fn);
        free(s);
        if (fp != stdin) fclose(fp);
        return 2;
    }

    int ret = 0, r;
    if (!s->bgzf && s->npeek == 4 && !memcmp(s->peek, "CRAM", 4)) {
        r = sv_validate_cram(c, s);
        if (r == -2) {
            fprintf(stderr, "samval: %s: CRAM major version %d is not "
                    "supported (3.0 and 3.1 only)\n", fn, c->cram_major);
            ret = 2;
            goto out;
        }
        goto report;
    }

    int is_bam;
    if (s->bgzf) {
        if (sv_fill(s) < 0) {           /* first block is unreadable */
            is_bam = 0;
            r = -1;
            goto report;
        }
        is_bam = s->len >= 3 && !memcmp(s->buf, "BAM", 3);
    } else {
        is_bam = s->npeek >= 3 && !memcmp(s->peek, "BAM", 3);
    }

    r = is_bam ? sv_validate_bam(c, s) : sv_validate_sam(c, s);

report:
    if (ferror(fp)) {
        fprintf(stderr, "samval: %s: read error\n", fn);
        ret = 2;
    }
    (void)r;    /* a fatal container error is already a SYNTAX diagnostic */
    if (!ret && (c->count[SV_SYNTAX] || c->count[SV_DOMAIN] ||
                 c->count[SV_SEMANTIC]))
        ret = 1;

out:
    sv_stream_close(s);
    free(s);
    if (fp != stdin) fclose(fp);
    return ret;
}

int main(int argc, char **argv)
{
    sv_ctx c = { 0 };
    int opt, per_code = 0, status = 0;
    unsigned long long n;

    c.show_lint = 1;
    c.max_msgs = 1000;
    c.max_per_code = 10;

    while ((opt = getopt(argc, argv, "Wqsm:n:N:h")) != -1) {
        switch (opt) {
        case 'W': c.show_lint = 0; break;
        case 'q': c.quiet = 1; break;
        case 's': per_code = 1; break;
        case 'm': case 'n': case 'N':
            if (parse_count(optarg, &n) < 0 ||
                (opt != 'N' && n > ULONG_MAX)) {
                fprintf(stderr, "samval: -%c: invalid count '%s'\n", opt,
                        optarg);
                return 2;
            }
            if (opt == 'm')      c.max_msgs = (unsigned long)n;
            else if (opt == 'n') c.max_per_code = (unsigned long)n;
            else                 c.max_recs = n;
            break;
        case 'h': usage(stdout); return 0;
        default:  usage(stderr); return 2;
        }
    }
    if (optind == argc) {
        usage(stderr);
        return 2;
    }

    for (int i = optind; i < argc; i++) {
        sv_ctx_init(&c, argv[i]);
        int r = validate_file(&c, argv[i]);
        fflush(stdout);
        if (r != 2)
            sv_summary(&c, stdout, per_code);
        if (r > status)
            status = r;
    }
    return status;
}

/*
 * samval - strict grammar validator for SAM and BAM.
 *
 * Implements grammar/sam.abnf and grammar/bam.grammar.  Every check here is
 * decidable from a single token (plus the line or record it sits in);
 * cross-field, cross-record and header-vs-record checks are semantic and
 * belong to a later layer.
 */
#ifndef SV_H
#define SV_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* ------------------------------------------------------------------------
 * Diagnostics
 * ---------------------------------------------------------------------- */

typedef enum {
    SV_SYNTAX = 0, SV_DOMAIN = 1, SV_LINT = 2, SV_SEMANTIC = 3
} sv_class;
#define SV_NCLASS 4

typedef enum {
    SV_LOC_FILE,      /* whole file                                     */
    SV_LOC_LINE,      /* SAM text: line, column                         */
    SV_LOC_BGZF,      /* BGZF block: pos = compressed offset            */
    SV_LOC_BAM_HDR,   /* BAM binary header: pos = uncompressed offset   */
    SV_LOC_BAM_TEXT,  /* BAM l_text header: line, column                */
    SV_LOC_BAM_REF,   /* BAM reference entry: line = index, off = byte  */
    SV_LOC_BAM_REC,   /* BAM record: line = recno, pos = virtual offset */
    SV_LOC_CRAM       /* CRAM: line = container no, pos = file offset of
                         container, blk = block index or -1             */
} sv_loc_kind;

typedef struct {
    sv_loc_kind kind;
    uint64_t line;
    uint64_t pos;
    int64_t blk;
    int payload;    /* SV_LOC_CRAM: offsets are within decoded block data */
    int64_t rec;    /* SV_LOC_CRAM: record number (from the record counter)
                       or -1; offsets are not shown for records          */
} sv_loc;

#define SV_NOOFF ((size_t)-1)
#define SV_MAX_CODES 256

typedef struct {
    const char *code;
    sv_class cls;
    unsigned long n;
} sv_code_count;

typedef struct {
    const char *fname;
    sv_loc loc;
    int show_lint;              /* print lint messages                   */
    int quiet;                  /* print nothing but the summary         */
    unsigned long max_msgs;     /* per-file cap on printed messages      */
    unsigned long max_per_code; /* per-code cap on printed messages      */
    uint64_t max_recs;          /* stop after this many records, 0 = all */
    uint64_t nrecs;             /* alignment records processed           */
    int limit_hit;              /* stopped early because of max_recs     */
    int cram_major;             /* CRAM major version, once read         */
    unsigned long emitted;
    unsigned long count[SV_NCLASS];
    unsigned long undecoded[16];  /* CRAM blocks by method, not decoded */
    unsigned long l3[3];          /* CRAM slices: records decoded, not
                                     decodable here, aborted on error   */
    sv_code_count codes[SV_MAX_CODES];
    int ncodes;
} sv_ctx;

/* Report a diagnostic.  'off' is a 0-based byte offset within the current
 * location (line for SAM text, record for BAM), or SV_NOOFF. */
void sv_diag(sv_ctx *c, sv_class cls, const char *code, size_t off,
             const char *fmt, ...)
    __attribute__((format(printf, 5, 6)));

void sv_ctx_init(sv_ctx *c, const char *fname);
void sv_summary(const sv_ctx *c, FILE *fp, int per_code);

/* Printable description of a byte, for messages. */
const char *sv_chdesc(int ch, char buf[12]);
#define SV_CH(ch) sv_chdesc((unsigned char)(ch), (char[12]){0})

/* ------------------------------------------------------------------------
 * Byte stream: plain file or BGZF (grammar layer L0)
 * ---------------------------------------------------------------------- */

typedef struct {
    FILE *fp;
    sv_ctx *c;
    int bgzf;                   /* input is a BGZF container             */
    uint8_t peek[4];
    int npeek, ipeek;
    uint8_t *buf;               /* current uncompressed data             */
    size_t len, pos;
    uint64_t coff;              /* BGZF: compressed offset of buf block  */
    uint64_t next_coff;         /* BGZF: offset of the next block        */
    uint64_t ubase;             /* uncompressed offset of buf[0]         */
    int fatal;                  /* unrecoverable container error         */
    int last_block_eof;         /* most recent block was the EOF marker  */
    int pending_empty;          /* an empty block awaits a successor     */
    uint64_t pending_empty_coff;
    void *zs;                   /* z_stream                              */
    uint8_t ubuf[65536];
    uint8_t cbuf[65536];
} sv_stream;

int  sv_stream_open(sv_stream *s, FILE *fp, sv_ctx *c);
void sv_stream_close(sv_stream *s);
int  sv_fill(sv_stream *s);                 /* 1 data, 0 EOF, -1 fatal  */
size_t sv_read(sv_stream *s, void *dst, size_t n);
uint64_t sv_uoffset(const sv_stream *s);
uint64_t sv_voffset(const sv_stream *s);
void sv_finish(sv_stream *s);               /* end-of-file BGZF checks  */

/* Growable byte buffer */
typedef struct { char *s; size_t l, m; } sv_buf;
int sv_buf_append(sv_buf *b, const void *p, size_t n);
int sv_getline(sv_stream *s, sv_buf *b, int *had_lf);  /* 1, 0 EOF, -1 */
/* Read up to n bytes into b (replacing its contents), growing the buffer
 * only as data arrives.  Returns bytes read, or (size_t)-1 if out of
 * memory. */
size_t sv_read_n(sv_stream *s, sv_buf *b, uint64_t n);

/* ------------------------------------------------------------------------
 * SAM grammar checkers (sam_tokens.c).  Each takes the token, its length,
 * and the byte offset of the token within the current location.
 * ---------------------------------------------------------------------- */

typedef struct {
    unsigned long nlines;       /* header lines seen so far              */
    int seen_body;              /* an alignment line has been seen       */
} sv_hdr_state;

void sv_hdr_line(sv_ctx *c, sv_hdr_state *hs, const char *s, size_t len);
/* A complete SAM header text, as embedded in BAM and CRAM.  Trailing NULs
 * are padding.  Sets c->loc to SV_LOC_BAM_TEXT. */
void sv_hdr_text(sv_ctx *c, const char *t, size_t n);
/* Binary (BAM-style) aux fields in [p, end); r is the base for offsets,
 * which are reported as B + (p - r). */
void sv_bin_aux(sv_ctx *c, const uint8_t *r, const uint8_t *p,
                const uint8_t *end, size_t B);
void sv_aln_line(sv_ctx *c, const char *s, size_t len);

int  sv_refname(sv_ctx *c, const char *what, const char *s, size_t len,
                size_t off);
void sv_qname(sv_ctx *c, const char *s, size_t len, size_t off);
int  sv_is_tag(const char *s);

/* L2 checks for predefined aux tags.  'type' is the SAM type letter (BAM
 * integer encodings map to 'i'); 'sub' is the B subtype; 'val' is the
 * string value for A and Z types, otherwise NULL. */
void sv_aux_predef(sv_ctx *c, const char *tag, char type, char sub,
                   const char *val, size_t vlen, size_t off);

/* ------------------------------------------------------------------------
 * File-level drivers
 * ---------------------------------------------------------------------- */

int sv_validate_sam(sv_ctx *c, sv_stream *s);
int sv_validate_bam(sv_ctx *c, sv_stream *s);
int sv_validate_cram(sv_ctx *c, sv_stream *s);  /* -2: unsupported version */
const char *sv_cram_codecs(void);   /* CRAM block codecs compiled in */

#endif

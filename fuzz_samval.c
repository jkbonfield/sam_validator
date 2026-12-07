/*
 * libFuzzer harness:
 *   clang -g -O1 -fsanitize=fuzzer,address,undefined -I. \
 *       tests/fuzz_samval.c diag.c stream.c sam_tokens.c sam.c bam.c \
 *       cram.c -lz -lm   (add -DHAVE_BZIP2 -lbz2 -DHAVE_LZMA -llzma, and
 *       -DHAVE_HTSCODECS -Ihtscodecs plus the htscodecs objects, as wanted)
 * "make fuzz-replay" builds it with -DSTANDALONE (any compiler) to replay
 * files without libFuzzer.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sv.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static sv_ctx c;
    static sv_stream s;
    if (size == 0)
        return 0;
    FILE *fp = fmemopen((void *)data, size, "rb");
    if (!fp)
        return 0;
    c.quiet = 1;
    c.max_msgs = c.max_per_code = 0;
    sv_ctx_init(&c, "fuzz");
    if (sv_stream_open(&s, fp, &c) == 0) {
        int bam, cram = !s.bgzf && s.npeek == 4 && !memcmp(s.peek, "CRAM", 4);
        if (cram) {
            sv_validate_cram(&c, &s);
            goto out;
        }
        if (s.bgzf)
            bam = sv_fill(&s) > 0 && s.len >= 3 && !memcmp(s.buf, "BAM", 3);
        else
            bam = s.npeek >= 3 && !memcmp(s.peek, "BAM", 3);
        if (!s.fatal)
            bam ? sv_validate_bam(&c, &s) : sv_validate_sam(&c, &s);
    }
out:
    sv_stream_close(&s);
    fclose(fp);
    return 0;
}

#ifdef STANDALONE
int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        FILE *fp = fopen(argv[i], "rb");
        if (!fp) { perror(argv[i]); continue; }
        fseek(fp, 0, SEEK_END);
        long n = ftell(fp);
        rewind(fp);
        uint8_t *buf = malloc(n > 0 ? (size_t)n : 1);
        if (buf && fread(buf, 1, (size_t)n, fp) == (size_t)n)
            LLVMFuzzerTestOneInput(buf, (size_t)n);
        free(buf);
        fclose(fp);
    }
    return 0;
}
#endif

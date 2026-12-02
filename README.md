# samval

Strict grammar validator for SAM and BAM, implementing `grammar/sam.abnf`
and `grammar/bam.grammar`. It does not perform semantic (cross-field,
cross-record, header-vs-record) checks; those are the next layer.

    make            # needs zlib
    make check      # test cases + mutation fuzz under ASan/UBSan
    ./samval [-W] [-q] [-s] [-m N] [-n N] [-N N] FILE...
    ./samval -q -N 1M *.bam      # first million records of each file

Input may be SAM, BGZF-compressed SAM, or BAM; the format is detected from
content. CRAM is not supported. Exit status: 0 valid, 1 SYNTAX/DOMAIN errors,
2 usage or I/O error. LINT never affects the exit status.

`-N` stops after that many alignment records per file. The header is always
checked in full. If records remain beyond the limit, end-of-file checks
(missing BGZF EOF marker, truncation) are skipped, and the summary line says
`(stopped at -N limit)`. A file with exactly N records is read to the end
and checked normally.

Each diagnostic has a class and a stable code:

    file:LINE:COL: SYNTAX [cigar.op] CIGAR: invalid operator 'Q'
    file:rec N [voff C:U]+OFF: DOMAIN [bam.qual.range] ...
    file:text:LINE:COL: ...      BAM l_text header
    file:ref[I]+OFF: ...         BAM reference list
    file:bgzf@COFF: ...          BGZF block at compressed offset

SYNTAX = fails an L1 or L2 production; DOMAIN = parses but a single value
is out of range; LINT = legal but suspicious. BAM byte offsets are from
the start of the record's block_size field.

## Layout

| file           | grammar layer                                          |
|----------------|--------------------------------------------------------|
| stream.c       | L0: plain bytes or BGZF blocks (CRC, ISIZE, EOF marker) |
| sam_tokens.c   | SAM L1 columns, L2 header/aux value grammars, DOMAIN    |
| sam.c          | SAM file: line handling, header-before-body ordering    |
| bam.c          | BAM header, reference list, records, typed aux          |
| diag.c         | reporting, per-code caps, summary                       |

BAM string-valued items (read names, reference names, header text, Z/H/A
values) are passed through the same SAM token checkers, so the two formats
cannot drift apart.

`tests/fuzz_samval.c` is a libFuzzer entry point; build with
`-DSTANDALONE` to replay files with any compiler.

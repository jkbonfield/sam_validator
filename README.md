# samval

Strict validator for SAM, BAM and CRAM 3.0/3.1, implementing
`grammar/sam.abnf`, `grammar/bam.grammar` and `grammar/cram.grammar`.
SAM/BAM checks are grammar-level only. For CRAM, the container, block,
header, compression-header and slice-header structure is validated, and
CRAM records are decoded from the core and external blocks and checked
(part 4 of the grammar), along with the cross-structure (SEMANTIC) rules.
Records are not reconstructed against a reference.

    git submodule update --init    # htscodecs, for the CRAM 3.x codecs
    make            # needs zlib; also bzip2 and liblzma unless
                    # HAVE_BZIP2=0 / HAVE_LZMA=0
    make check      # test cases + mutation fuzz under ASan/UBSan
    ./samval [-W] [-q] [-s] [-m N] [-n N] [-N N] FILE...
    ./samval -q -N 1M *.bam      # first million records of each file

Input may be SAM, BGZF-compressed SAM, BAM or CRAM; the format is detected
from content. CRAM 1.x, 2.x and 4.x are reported as unsupported. Exit status:
0 valid, 1 SYNTAX/DOMAIN/SEMANTIC errors, 2 usage, I/O or unsupported
version. LINT never affects the exit status.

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

    file:container N @OFF block B+OFF: ...        CRAM block header
    file:container N @OFF block B data+OFF: ...   CRAM decoded block data

SYNTAX = fails an L1 or L2 production; DOMAIN = parses but a single value
is out of range; SEMANTIC = two or more values disagree; LINT = legal but
suspicious. BAM byte offsets are from the start of the record's block_size
field. CRAM containers are numbered from 0 (the header container) and @OFF
is the container's file offset.

    file:container N @OFF record R: ...           CRAM record (R from the
                                                  record counter, 0-based)

The CRAM codecs rANS4x8, rANS4x16, arith, fqzcomp and tok3 come from
htscodecs, used automatically when its sources are in `./htscodecs`
(a git submodule; `HTSCODECS_DIR=path` to use another checkout,
`HAVE_HTSCODECS=0` to build without). Its sources are compiled directly,
as htslib does, with the root `config.h`, which leaves htscodecs' SIMD
paths off; the build writes `htscodecs/htscodecs/version.h`. `samval -h`
lists the codecs compiled in. htscodecs reports only success or failure,
so a bad stream is one diagnostic with no position inside the block.

Blocks whose codec is not compiled in have their CRC checked but are not
decompressed, and a slice whose records need such a block is not decoded.
The summary counts both:

    x.cram: OK: 0 syntax, 0 domain, 0 semantic, 0 lint; 15 records
      blocks not decompressed: rans4x8=1 rans4x16=1 fqzcomp=1 tok3=1
      slices: 4 decoded, 1 not decodable here, 0 aborted on error

`-N` stops at container granularity.

## Layout

| file           | grammar layer                                          |
|----------------|--------------------------------------------------------|
| stream.c       | L0: plain bytes or BGZF blocks (CRC, ISIZE, EOF marker) |
| sam_tokens.c   | SAM L1 columns, L2 header/aux value grammars, DOMAIN    |
| sam.c          | SAM file: line handling, header-before-body ordering    |
| bam.c          | BAM header, reference list, records, typed aux          |
| cram.c         | CRAM containers, blocks, codecs, headers, slices        |
| diag.c         | reporting, per-code caps, summary                       |

BAM string-valued items (read names, reference names, header text, Z/H/A
values) are passed through the same SAM token checkers, so the two formats
cannot drift apart.

`tests/cramgen.py` is a minimal CRAM structure writer used by the tests.
`tests/fuzz_samval.c` is a libFuzzer entry point; build with
`-DSTANDALONE` to replay files with any compiler.

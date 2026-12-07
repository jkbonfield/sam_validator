#!/usr/bin/env python3
"""
Test suite for samval.

Each case is an input plus the set of diagnostic codes that must appear.
Valid inputs must produce no SYNTAX or DOMAIN diagnostics.  BAM inputs are
built here with struct/zlib so no htslib is needed.  Finally a short
mutation fuzz runs the sanitizer build over corrupted SAM and BAM.

Usage: tests/run_tests.py [--fuzz N]
"""
import os, random, re, struct, subprocess, sys, zlib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(HERE, "out")
BIN = os.path.join(ROOT, "samval")
ASAN = os.path.join(ROOT, "samval-asan")

# --------------------------------------------------------------------------
# BGZF / BAM encoders
# --------------------------------------------------------------------------
EOF_BLOCK = bytes.fromhex("1f8b08040000000000ff0600424302001b0003000000000000000000")

def bgzf_block(data, crc=None, isize=None):
    co = zlib.compressobj(6, zlib.DEFLATED, -15)
    cd = co.compress(data) + co.flush()
    hdr = struct.pack("<BBBBIBBHBBHH", 0x1f, 0x8b, 8, 4, 0, 0, 0xff, 6,
                      ord("B"), ord("C"), 2, len(cd) + 25)
    crc = zlib.crc32(data) & 0xffffffff if crc is None else crc
    isize = len(data) if isize is None else isize
    return hdr + cd + struct.pack("<II", crc, isize)

def bgzf(data, eof=True, chunk=65280):
    out = b"".join(bgzf_block(data[i:i + chunk])
                   for i in range(0, len(data), chunk))
    return out + (EOF_BLOCK if eof else b"")

def reg2bin(beg, end):
    end -= 1
    for shift, base in ((14, 4681), (17, 585), (20, 73), (23, 9), (26, 1)):
        if beg >> shift == end >> shift:
            return base + (beg >> shift)
    return 0

CIGOPS = "MIDNSHP=X"
NT16 = "=ACMGRSVTWYHKDBN"

def bam_rec(qname, flag, refid, pos, mapq, cigar, nref, npos, tlen, seq,
            qual, aux=b"", raw_cigar=None, raw_qual=None, raw_name=None):
    ops = re.findall(r"(\d+)([MIDNSHP=X])", cigar) if cigar != "*" else []
    cig = raw_cigar if raw_cigar is not None else b"".join(
        struct.pack("<I", int(n) << 4 | CIGOPS.index(o)) for n, o in ops)
    rlen = sum(int(n) for n, o in ops if o in "MDN=X") or 1
    b = reg2bin(pos, pos + rlen) if pos >= 0 else 4680
    s = [NT16.index(x) for x in seq.upper()] if seq != "*" else []
    sb = bytes((s[i] << 4) | (s[i + 1] if i + 1 < len(s) else 0)
               for i in range(0, len(s), 2))
    if raw_qual is not None:
        q = raw_qual
    else:
        q = bytes(ord(ch) - 33 for ch in qual) if qual != "*" else b"\xff" * len(s)
    rn = raw_name if raw_name is not None else qname.encode() + b"\0"
    body = struct.pack("<iiBBHHHIiii", refid, pos, len(rn), mapq, b,
                       len(cig) // 4, flag, len(s), nref, npos, tlen)
    body += rn + cig + sb + q + aux
    return struct.pack("<I", len(body)) + body

def aZ(tag, s):   return tag.encode() + b"Z" + s.encode() + b"\0"
def aI(tag, v, t="i"):
    return tag.encode() + t.encode() + struct.pack("<" + {"c": "b", "C": "B",
        "s": "h", "S": "H", "i": "i", "I": "I", "f": "f"}[t], v)
def aB(tag, sub, vals):
    fmt = {"c": "b", "C": "B", "s": "h", "S": "H", "i": "i", "I": "I", "f": "f"}[sub]
    return (tag.encode() + b"B" + sub.encode() + struct.pack("<I", len(vals)) +
            b"".join(struct.pack("<" + fmt, v) for v in vals))

def bam_header(text, refs, raw_refs=None):
    t = text.encode() if isinstance(text, str) else text
    out = b"BAM\1" + struct.pack("<I", len(t)) + t + struct.pack("<I", len(refs))
    for n, l in refs:
        nb = n if isinstance(n, bytes) else n.encode() + b"\0"
        out += struct.pack("<I", len(nb)) + nb + struct.pack("<I", l)
    return out

# --------------------------------------------------------------------------
# Fixtures
# --------------------------------------------------------------------------
HDR = ("@HD\tVN:1.6\tSO:coordinate\tSS:coordinate:queryname\n"
       "@SQ\tSN:chr1\tLN:1000\tM5:0123456789abcdef0123456789abcdef\tTP:linear\n"
       "@SQ\tSN:chr2\tLN:500\tAN:2,two\tDS:caf\u00e9\n"
       "@RG\tID:rg1\tSM:s1\tPL:ILLUMINA\tDT:2024-02-29T12:00:00+01:00\tPI:300\tFO:*\n"
       "@PG\tID:p1\tPN:x\tCL:x -y\n"
       "@CO\tfree text, anything goes\n"
       "@SQ\tSN:chr3\tLN:10\tzz:user tag\n")

REC = "r1\t99\tchr1\t100\t60\t10M\t=\t200\t110\tACGTACGTAC\tIIIIIIIIII"

GOOD_SAM = HDR + "\n".join([
    REC + "\tNM:i:0\tMD:Z:10\tRG:Z:rg1\tMC:Z:10M",
    "r1\t147\tchr1\t200\t60\t5S5M\t=\t100\t-110\tACGTACGTAC\t*\tAS:i:-5",
    "r2\t0\tchr1\t300\t30\t2M1I2D3M\t*\t0\t0\tACGTAC\t!!!!!!"
    "\tXA:A:x\tXF:f:-.5e3\tXG:f:12\tXH:H:00FF\tXE:H:\tXZ:Z:\tXB:B:c,-128,127"
    "\tXC:B:I,4294967295\tXD:B:f,1.5,-2e-3\tXN:B:s\tTS:A:+",
    "r3\t2048\tchr2\t5\t0\t3H5M\tchr1\t100\t0\tACGTA\t#####"
    "\tSA:Z:chr1,100,+,5M3S,60,0;chr2,7,-,8M,0,1;",
    "r4\t0\tchr2\t1\t60\t4M\t*\t0\t0\tCCGA\t####"
    "\tMM:Z:C+m,0;C+h?,1,0;A-21839.;\tML:B:C,200,10,5\tMN:i:4",
    "*\t4\t*\t0\t0\t*\t*\t0\t0\t*\t*",
    "u1\t4\tchr1\t100\t0\t*\t=\t100\t0\tACGT\t!!!!\tNM:i:+0",
]) + "\n"

def bam_from_good(eof=True, text=None, extra_recs=b""):
    text = HDR if text is None else text
    hdr = bam_header(text, [("chr1", 1000), ("chr2", 500), ("chr3", 10)])
    recs = [
        bam_rec("r1", 99, 0, 99, 60, "10M", 0, 199, 110, "ACGTACGTAC",
                "IIIIIIIIII", aI("NM", 0, "C") + aZ("MD", "10") +
                aZ("RG", "rg1") + aZ("MC", "10M")),
        bam_rec("r1", 147, 0, 199, 60, "5S5M", 0, 99, -110, "ACGTACGTAC",
                "*", aI("AS", -5, "c")),
        bam_rec("r2", 0, 0, 299, 30, "2M1I2D3M", -1, -1, 0, "ACGTAC",
                "!!!!!!", b"XAAx" + aI("XF", -500.0, "f") + b"XHH00FF\0" +
                aB("XB", "c", [-128, 127]) + aB("XC", "I", [4294967295]) +
                b"TSA+"),
        bam_rec("r3", 2048, 1, 4, 0, "3H5M", 0, 99, 0, "ACGTA", "#####",
                aZ("SA", "chr1,100,+,5M3S,60,0;")),
        bam_rec("r4", 0, 1, 0, 60, "4M", -1, -1, 0, "CCGA", "####",
                aZ("MM", "C+m,0;") + aB("ML", "C", [200])),
        bam_rec("u1", 4, -1, -1, 0, "*", -1, -1, 0, "ACG", "*"),
    ]
    return hdr + b"".join(recs) + extra_recs

# --------------------------------------------------------------------------
# Cases: (name, bytes, expected codes, must_be_valid)
# --------------------------------------------------------------------------
def sam_case(line, hdr=HDR):
    return (hdr + line + "\n").encode()

def rec_with(col, val, aux=""):
    f = REC.split("\t")
    f[col] = val
    return "\t".join(f) + aux

CASES = [
    ("good.sam", GOOD_SAM.encode(), set(), True),
    ("empty.sam", b"", set(), True),
    ("bgzf.sam", bgzf(GOOD_SAM.encode()), set(), True),

    # L1 alignment columns
    ("qname.char", sam_case(rec_with(0, "r 1")), {"qname.char"}, False),
    ("qname.len", sam_case(rec_with(0, "q" * 255)), {"qname.length"}, False),
    ("flag.range", sam_case(rec_with(1, "70000")), {"flag.range"}, False),
    ("flag.syntax", sam_case(rec_with(1, "0x10")), {"flag.syntax"}, False),
    ("rname.first", sam_case(rec_with(2, "*chr")), {"refname.first"}, False),
    ("rname.char", sam_case(rec_with(2, "chr(1)")), {"refname.char"}, False),
    ("pos.range", sam_case(rec_with(3, "-1")), {"pos.range"}, False),
    ("pos.huge", sam_case(rec_with(3, "99999999999999999999999")),
     {"pos.range"}, False),
    ("mapq.range", sam_case(rec_with(4, "256")), {"mapq.range"}, False),
    ("cigar.op", sam_case(rec_with(5, "10Q")), {"cigar.op"}, False),
    ("cigar.syntax", sam_case(rec_with(5, "M")), {"cigar.syntax"}, False),
    ("cigar.oplen", sam_case(rec_with(5, "300000000M")), {"cigar.oplen"}, False),
    ("cigar.zero", sam_case(rec_with(5, "0M10M")), {"cigar.zero"}, True),
    ("rnext.first", sam_case(rec_with(6, "=x")), {"refname.first"}, False),
    ("tlen.range", sam_case(rec_with(8, "-2147483648")), {"tlen.range"}, False),
    ("seq.char", sam_case(rec_with(9, "AC-TACGTAC")), {"seq.char"}, False),
    ("seq.lower", sam_case(rec_with(9, "acgtACGTAC")), {"seq.lowercase"}, True),
    ("qual.char", sam_case(rec_with(10, "IIII IIIII")), {"qual.char"}, False),
    ("columns", sam_case("r1\t0\t*\t0\t0\t*\t*\t0\t0\t*"), {"aln.columns"}, False),
    ("int.plus", sam_case(rec_with(3, "+100")), {"int.plus"}, True),

    # L1 aux
    ("aux.format", sam_case(REC + "\tNM:i"), {"aux.format"}, False),
    ("aux.tag", sam_case(REC + "\t1M:i:1"), {"aux.tag"}, False),
    ("aux.type", sam_case(REC + "\tXX:Q:1"), {"aux.type"}, False),
    ("aux.A", sam_case(REC + "\tXA:A:ab"), {"aux.A"}, False),
    ("aux.i.range", sam_case(REC + "\tXI:i:4294967296"), {"aux.i.range"}, False),
    ("aux.f", sam_case(REC + "\tXF:f:1."), {"aux.f"}, False),
    ("aux.f.inf", sam_case(REC + "\tXF:f:inf"), {"aux.f"}, False),
    ("aux.H.odd", sam_case(REC + "\tXH:H:ABC"), {"aux.H"}, False),
    ("aux.H.lower", sam_case(REC + "\tXH:H:ab"), {"aux.H"}, False),
    ("aux.B.range", sam_case(REC + "\tXB:B:c,1,300"), {"aux.B.range"}, False),
    ("aux.B.frac", sam_case(REC + "\tXB:B:S,1.5"), {"aux.B.range"}, False),
    ("aux.B.sub", sam_case(REC + "\tXB:B:q,1"), {"aux.B"}, False),
    ("aux.B.trail", sam_case(REC + "\tXB:B:i,1,"), {"aux.B"}, False),
    ("aux.Z.tab", sam_case(REC + "\tXZ:Z:a\x01b"), {"aux.Z"}, False),

    # L2 predefined tags
    ("NM.type", sam_case(REC + "\tNM:Z:0"), {"aux.predef-type"}, False),
    ("ML.type", sam_case(REC + "\tML:B:S,1"), {"aux.predef-type"}, False),
    ("MD", sam_case(REC + "\tMD:Z:10A"), {"aux.MD"}, False),
    ("MD.del", sam_case(REC + "\tMD:Z:5^3"), {"aux.MD"}, False),
    ("SA.semi", sam_case(REC + "\tSA:Z:chr1,100,+,10M,60,0"), {"aux.SA"}, False),
    ("SA.fields", sam_case(REC + "\tSA:Z:chr1,100,+,10M,60;"), {"aux.SA"}, False),
    ("SA.cigar", sam_case(REC + "\tSA:Z:chr1,100,+,10Q,60,0;"), {"cigar.op"}, False),
    ("MM", sam_case(REC + "\tMM:Z:C+m,1"), {"aux.MM"}, False),
    ("MM.base", sam_case(REC + "\tMM:Z:X+m;"), {"aux.MM"}, False),
    ("TS", sam_case(REC + "\tTS:A:x"), {"aux.TS"}, False),
    ("MC", sam_case(REC + "\tMC:Z:10Q"), {"cigar.op"}, False),

    # Header
    ("hd.vn", sam_case(REC, "@HD\tVN:1\n"), {"hdr.VN"}, False),
    ("hd.so", sam_case(REC, "@HD\tVN:1.6\tSO:sorted\n"), {"hdr.SO"}, False),
    ("hd.go", sam_case(REC, "@HD\tVN:1.6\tGO:yes\n"), {"hdr.GO"}, False),
    ("hd.ss", sam_case(REC, "@HD\tVN:1.6\tSS:coordinate\n"), {"hdr.SS"}, False),
    ("hd.ss2", sam_case(REC, "@HD\tVN:1.6\tSS:coordinate:\n"), {"hdr.SS"}, False),
    ("sq.ln", sam_case(REC, "@SQ\tSN:c\tLN:0\n"), {"hdr.LN.range"}, False),
    ("sq.sn", sam_case(REC, "@SQ\tSN:*x\tLN:1\n"), {"refname.first"}, False),
    ("sq.an", sam_case(REC, "@SQ\tSN:c\tLN:1\tAN:a,,b\n"), {"refname.empty"}, False),
    ("sq.m5", sam_case(REC, "@SQ\tSN:c\tLN:1\tM5:abc\n"), {"hdr.M5"}, False),
    ("sq.m5uc", sam_case(REC, "@SQ\tSN:c\tLN:1\tM5:" + "AB" * 16 + "\n"),
     {"hdr.M5.case"}, True),
    ("sq.tp", sam_case(REC, "@SQ\tSN:c\tLN:1\tTP:round\n"), {"hdr.TP"}, False),
    ("rg.pl", sam_case(REC, "@RG\tID:a\tPL:illumina\n"), {"hdr.PL"}, False),
    ("rg.dt.range", sam_case(REC, "@RG\tID:a\tDT:2023-02-29\n"),
     {"hdr.DT.range"}, False),
    ("rg.dt", sam_case(REC, "@RG\tID:a\tDT:yesterday\n"), {"hdr.DT"}, False),
    ("rg.dt.basic", sam_case(REC, "@RG\tID:a\tDT:20240101\n"),
     {"hdr.DT.basic"}, True),
    ("rg.fo", sam_case(REC, "@RG\tID:a\tFO:ACGX\n"), {"hdr.FO"}, False),
    ("rg.pi", sam_case(REC, "@RG\tID:a\tPI:-5\n"), {"hdr.PI.range"}, False),
    ("rg.utf8.id", sam_case(REC, "@RG\tID:caf\u00e9\n"), {"hdr.non-ascii"}, False),
    ("rg.utf8.bad", sam_case(REC).replace(b"@HD\tVN:1.6",
     b"@HD\tVN:1.6\n@RG\tID:a\tDS:\xc3\x28", 1), {"hdr.utf8"}, False),
    ("hdr.unknown-type", sam_case(REC, "@XY\tAB:c\n"), {"hdr.unknown-type"}, True),
    ("hdr.unknown-tag", sam_case(REC, "@SQ\tSN:c\tLN:1\tXX:1\n"),
     {"hdr.unknown-tag"}, True),
    ("hdr.trailing-tab", sam_case(REC, "@SQ\tSN:c\tLN:1\t\n"), {"hdr.field"}, False),
    ("hdr.no-colon", sam_case(REC, "@SQ\tSN\n"), {"hdr.field"}, False),
    ("hdr.lower", sam_case(REC, "@sq\tSN:c\n"), {"hdr.type"}, False),
    ("hdr.co", sam_case(REC, "@CO\n"), {"hdr.co"}, False),
    ("hdr.nofields", sam_case(REC, "@SQ\n"), {"hdr.no-fields"}, False),
    ("hdr.hd2", sam_case(REC, "@SQ\tSN:c\tLN:1\n@HD\tVN:1.6\n"),
     {"hdr.hd-not-first"}, False),
    ("hdr.after", sam_case("@CO\tlate", HDR + REC + "\n"),
     {"hdr.after-body"}, False),

    # Lines
    ("line.empty", (HDR + "\n" + REC + "\n").encode(), {"line.empty"}, False),
    ("line.crlf", (HDR + REC + "\r\n").encode(), {"line.crlf"}, True),
    ("line.nolf", (HDR + REC).encode(), {"line.no-final-lf"}, True),
]

# ---- BAM ----
def brec(**kw):
    a = dict(qname="r", flag=0, refid=0, pos=0, mapq=0, cigar="4M", nref=-1,
             npos=-1, tlen=0, seq="ACGT", qual="!!!!")
    a.update(kw)
    return bam_rec(**a)

def mutate_body(rec, offset, data):
    """Overwrite bytes in an encoded record (offset from block_size)."""
    return rec[:offset] + data + rec[offset + len(data):]

good = bam_from_good()
CASES += [
    ("good.bam", bgzf(good), set(), True),
    ("noeof.bam", bgzf(good, eof=False), {"bgzf.no-eof"}, True),
    ("emptyblk.bam", bgzf_block(good[:100]) + EOF_BLOCK + bgzf_block(good[100:])
     + EOF_BLOCK, {"bgzf.empty-block"}, True),
    ("raw.bam", good, {"bam.not-bgzf"}, False),
    ("crc.bam", bgzf_block(good, crc=0) + EOF_BLOCK, {"bgzf.crc"}, False),
    ("isize.bam", bgzf_block(good, isize=len(good) + 1) + EOF_BLOCK,
     {"bgzf.isize"}, False),
    ("ctrunc.bam", bgzf(good)[:-40], {"bgzf.truncated"}, False),
    ("gzip.sam", __import__("gzip").compress(GOOD_SAM.encode()), {"bgzf.flg"},
     False),
    ("utrunc.bam", bgzf(good[:-7]), {"bam.truncated"}, False),
    ("magic.bam", bgzf(b"BAM\2" + good[4:]), {"bam.magic"}, False),
    ("text.nonhdr.bam", bgzf(bam_from_good(text=HDR + "oops\n")),
     {"text.not-header"}, False),
    ("text.pad.bam", bgzf(bam_from_good(text=HDR + "\0\0\0\0")), set(), True),
    ("text.nul.bam", bgzf(bam_from_good(text=HDR[:20] + "\0" + HDR[20:])),
     {"text.nul"}, False),
    ("ref.lname.bam", bgzf(bam_header("", [(b"", 10)])), {"bam.ref.l_name"},
     False),
    ("ref.name.bam", bgzf(bam_header("", [("*x", 10)])), {"refname.first"},
     False),
    ("ref.nonul.bam", bgzf(bam_header("", [(b"chr1", 10)])),
     {"bam.ref.name"}, False),
    ("ref.lref.bam", bgzf(bam_header("", [("c", 2**31)])), {"bam.ref.l_ref"},
     False),
]

H0 = bam_header("@SQ\tSN:c\tLN:100\n", [("c", 100)])
def bcase(name, rec, codes, valid=False):
    CASES.append((name, bgzf(H0 + rec), codes, valid))

bcase("rec.ok.bam", brec(), set(), True)
bcase("rec.bs.bam", struct.pack("<I", 8) + b"\0" * 8, {"bam.block_size"})
bcase("rec.overrun.bam", mutate_body(brec(), 20, struct.pack("<I", 1000)),
      {"bam.overrun"})
bcase("rec.refid.bam", brec(refid=-2), {"bam.refID"})
bcase("rec.pos.bam", brec(pos=-5), {"bam.pos"})
bcase("rec.tlen.bam", brec(tlen=-2**31), {"bam.tlen"})
bcase("rec.lrn0.bam", brec(raw_name=b""), {"bam.l_read_name"})
bcase("rec.name.nonul.bam", brec(raw_name=b"abc"), {"bam.read_name"})
bcase("rec.name.nul.bam", brec(raw_name=b"a\0c\0"), {"bam.read_name"})
bcase("rec.name.char.bam", brec(raw_name=b"a@b\0"), {"qname.char"})
bcase("rec.cigar.op.bam", brec(raw_cigar=struct.pack("<I", 4 << 4 | 9)),
      {"bam.cigar.op"})
bcase("rec.cigar.zero.bam", brec(raw_cigar=struct.pack("<II", 0, 4 << 4)),
      {"cigar.zero"}, True)
bcase("rec.qual.partial.bam", brec(raw_qual=b"\xff\x01\xff\xff"),
      {"bam.qual.partial"})
bcase("rec.qual.range.bam", brec(raw_qual=b"\x01\x64\x01\x01"),
      {"bam.qual.range"})
bcase("rec.seq.pad.bam", mutate_body(brec(seq="ACG", qual="!!!"), 4 + 32 + 2 + 4 + 1,
      b"\x2f"), {"bam.seq.pad"}, True)
bcase("aux.z.unterm.bam", brec(aux=b"XZZabc"), {"aux.bin.unterminated"})
bcase("aux.b.over.bam", brec(aux=b"XBBc" + struct.pack("<I", 100) + b"\0"),
      {"aux.bin.overrun"})
bcase("aux.b.sub.bam", brec(aux=b"XBBq" + struct.pack("<I", 0)), {"aux.B"})
bcase("aux.type.bam", brec(aux=b"XXq\0\0"), {"aux.type"})
bcase("aux.trunc.bam", brec(aux=b"XA"), {"aux.bin.truncated"})
bcase("aux.i.over.bam", brec(aux=b"XIi\0\0"), {"aux.bin.overrun"})
bcase("aux.nm.Z.bam", brec(aux=aZ("NM", "0")), {"aux.predef-type"})
bcase("aux.nm.S.bam", brec(aux=aI("NM", 3, "S")), set(), True)
bcase("aux.md.bam", brec(aux=aZ("MD", "4A")), {"aux.MD"})
bcase("aux.h.bam", brec(aux=b"XHHabc\0"), {"aux.H"})
bcase("aux.a.bam", brec(aux=b"XAA\x01"), {"aux.A"})
bcase("aux.f.nan.bam", brec(aux=b"XFf" + struct.pack("<f", float("nan"))),
      {"aux.f.nonfinite"}, True)
bcase("aux.ml.bam", brec(aux=aB("ML", "S", [1])), {"aux.predef-type"})

# ---- -N record limit ----
# (name, data, args, must-appear codes, must-not-appear codes, rc, summary)
three_then_bad = (HDR + "\n".join([REC] * 3) + "\n" + rec_with(5, "10Q") +
                  "\n").encode()
bad_rec3 = bgzf(H0 + brec() + brec() + brec(refid=-2), eof=False)
six = bgzf(good, eof=False)
LIMIT_CASES = [
    ("N.sam.before", three_then_bad, ["-N", "3"], set(), {"cigar.op"}, 0,
     "3 records (stopped at -N limit)"),
    ("N.sam.reach", three_then_bad, ["-N", "4"], {"cigar.op"}, set(), 1,
     "4 records\n"),
    ("N.sam.zero", three_then_bad, ["-N", "0"], {"cigar.op"}, set(), 1,
     "4 records\n"),
    ("N.sam.exact", (HDR + REC + "\n" + REC).encode(), ["-N", "2"],
     {"line.no-final-lf"}, set(), 0, "2 records\n"),
    ("N.hdr", sam_case(REC, "@HD\tVN:1\n"), ["-N", "1"], {"hdr.VN"}, set(), 1,
     "1 records"),
    ("N.bgzf.sam", bgzf(three_then_bad), ["-N", "3"], set(),
     {"cigar.op", "bgzf.no-eof"}, 0, "stopped"),
    ("N.bam.before", bad_rec3, ["-N", "2"], set(),
     {"bam.refID", "bgzf.no-eof"}, 0, "2 records (stopped at -N limit)"),
    ("N.bam.reach", bad_rec3, ["-N", "3"], {"bam.refID", "bgzf.no-eof"},
     set(), 1, "3 records\n"),
    ("N.bam.exact", six, ["-N", "6"], {"bgzf.no-eof"}, set(), 0,
     "6 records\n"),
    ("N.bam.suffix", bgzf(H0 + brec() * 2500), ["-N", "2k"], set(), set(), 0,
     "2000 records (stopped"),
    ("N.bad", b"", ["-N", "abc"], set(), set(), 2, None),
    ("N.neg", b"", ["-N", "-1"], set(), set(), 2, None),
]

sys.path.insert(0, HERE)
# CRAM cases depend on whether samval decodes the htscodecs methods
try:
    _h = subprocess.run([BIN, "-h"], capture_output=True).stdout
    os.environ["SAMVAL_HTSCODECS"] = "1" if b"rans4x16" in _h else "0"
except OSError:
    pass
import cramgen
CASES += cramgen.CASES
LIMIT_CASES += cramgen.LIMIT_CASES

# --------------------------------------------------------------------------
def run(binary, path, args=()):
    p = subprocess.run([binary, "-n", "1000", *args, path], capture_output=True)
    out = p.stdout.decode("utf-8", "replace")
    codes = set(re.findall(r" (?:SYNTAX|DOMAIN|SEMANTIC|LINT) \[([^\]]+)\]", out))
    errs = set(re.findall(r" (?:SYNTAX|DOMAIN|SEMANTIC) \[([^\]]+)\]", out))
    return p.returncode, codes, errs, out, p.stderr.decode("utf-8", "replace")

def main():
    fuzz_n = 1500
    if "--fuzz" in sys.argv:
        fuzz_n = int(sys.argv[sys.argv.index("--fuzz") + 1])
    os.makedirs(OUT, exist_ok=True)
    fails = 0
    for name, data, expect, valid in CASES:
        path = os.path.join(OUT, name)
        with open(path, "wb") as f:
            f.write(data)
        for binary in (BIN, ASAN):
            rc, codes, errs, out, err = run(binary, path)
            problems = []
            if not expect <= codes:
                problems.append("missing %s" % sorted(expect - codes))
            if valid and (errs or rc != 0):
                problems.append("expected valid, got rc=%d %s" % (rc, sorted(errs)))
            if not valid and rc != 1:
                problems.append("expected rc=1, got %d" % rc)
            if err.strip():
                problems.append("stderr: " + err.strip()[:300])
            if problems:
                fails += 1
                print("FAIL %-22s %s %s" % (name, os.path.basename(binary),
                                            "; ".join(problems)))
                print("     " + out.replace("\n", "\n     ")[:1500])
    for name, data, args, want, absent, want_rc, summ in LIMIT_CASES:
        path = os.path.join(OUT, name)
        with open(path, "wb") as f:
            f.write(data)
        for binary in (BIN, ASAN):
            rc, codes, errs, out, err = run(binary, path, args)
            problems = []
            if not want <= codes:
                problems.append("missing %s" % sorted(want - codes))
            if absent & codes:
                problems.append("unexpected %s" % sorted(absent & codes))
            if rc != want_rc:
                problems.append("rc=%d, expected %d" % (rc, want_rc))
            if summ is not None and summ not in out:
                problems.append("summary lacks %r" % summ)
            if want_rc != 2 and err.strip():
                problems.append("stderr: " + err.strip()[:300])
            if problems:
                fails += 1
                print("FAIL %-22s %s %s" % (name, os.path.basename(binary),
                                            "; ".join(problems)))
                print("     " + out.replace("\n", "\n     ")[:1500])
    print("%d cases, %d failures" % (len(CASES) + len(LIMIT_CASES), fails))

    # ---- mutation fuzz under ASan/UBSan ----
    rnd = random.Random(1)
    seeds = [("sam", GOOD_SAM.encode(), False), ("bam", good, True),
             ("cram", cramgen.GOOD, False),
             ("cram", cramgen.FUZZ_RAW, False)]
    crashes = 0
    path = os.path.join(OUT, "fuzz.in")
    for i in range(fuzz_n):
        kind, seed, compress = seeds[i % len(seeds)]
        d = bytearray(seed)
        for _ in range(rnd.randint(1, 8)):
            op = rnd.random()
            pos = rnd.randrange(len(d)) if d else 0
            if op < 0.6 and d:
                d[pos] = rnd.randrange(256)
            elif op < 0.75:
                d[pos:pos] = bytes([rnd.randrange(256)]) * rnd.randint(1, 4)
            elif op < 0.9 and d:
                del d[pos:pos + rnd.randint(1, 8)]
            else:
                d = d[:pos]
        data = bytes(d)
        if compress and rnd.random() < 0.8:
            data = bgzf(data, eof=rnd.random() < 0.9)
        with open(path, "wb") as f:
            f.write(data)
        p = subprocess.run([ASAN, "-q", path], capture_output=True)
        unsupported = (p.returncode == 2 and
                       b"is not supported" in p.stderr and
                       b"Sanitizer" not in p.stderr)
        if not unsupported and (p.returncode not in (0, 1) or p.stderr):
            crashes += 1
            keep = os.path.join(OUT, "crash-%d.%s" % (i, kind))
            os.replace(path, keep)
            print("CRASH rc=%d %s\n%s" % (p.returncode, keep,
                                          p.stderr.decode()[:2000]))
            if crashes > 5:
                break
    print("fuzz: %d inputs, %d crashes" % (fuzz_n, crashes))
    sys.exit(1 if fails or crashes else 0)

if __name__ == "__main__":
    main()

"""
Minimal CRAM 3.0/3.1 writer for samval tests.

Produces the file definition, header container, compression header, slice
headers, blocks (raw / gzip / bzip2 / xz, or opaque payloads for the 3.1
codecs) and real CRAM records.  Each data series is described by a "spec"
tuple from which both the compression-header encoding and the record
encoder are derived, so the two always agree:

  ("ext", id)                    EXTERNAL
  ("huff", syms, lens)           HUFFMAN (canonical)
  ("beta", offset, nbits)        BETA
  ("gamma", offset)              GAMMA
  ("subexp", offset, k)          SUBEXP
  ("golomb", offset, M)          GOLOMB
  ("grice", offset, log2m)       GOLOMB_RICE
  ("null",)                      NULL
  ("bas", stop, id)              BYTE_ARRAY_STOP
  ("bal", lenspec, valspec)      BYTE_ARRAY_LEN
"""
import bz2, copy, gzip, lzma, os, struct, zlib
from collections import defaultdict

EOF = bytes.fromhex("0f000000ffffffff0fe0454f4600000000010005bdd94f00"
                    "01000606010001000100ee63014b")

# --------------------------------------------------------------------------
# Primitives
# --------------------------------------------------------------------------
def itf8(v):
    v &= 0xffffffff
    if v < 0x80:       return bytes([v])
    if v < 0x4000:     return bytes([0x80 | v >> 8, v & 0xff])
    if v < 0x200000:   return bytes([0xC0 | v >> 16, (v >> 8) & 0xff, v & 0xff])
    if v < 0x10000000: return bytes([0xE0 | v >> 24, (v >> 16) & 0xff,
                                     (v >> 8) & 0xff, v & 0xff])
    return bytes([0xF0 | v >> 28, (v >> 20) & 0xff, (v >> 12) & 0xff,
                  (v >> 4) & 0xff, v & 0x0f])

def ltf8(v):
    v &= (1 << 64) - 1
    for n in range(1, 9):
        if v < 1 << (7 * n if n < 8 else 56):
            if n == 1:
                return bytes([v])
            prefix = (0xff << (9 - n)) & 0xff
            return (bytes([prefix | (v >> (8 * (n - 1)))]) +
                    (v & ((1 << (8 * (n - 1))) - 1)).to_bytes(n - 1, "big"))
    return b"\xff" + v.to_bytes(8, "big")

# True when samval was built with htscodecs (set by run_tests.py)
HTSCODECS = os.environ.get("SAMVAL_HTSCODECS") == "1"

def uint7(v):
    """CRAMcodecs uint7: 7-bit groups, most significant first, top bit
    set on every byte but the last."""
    out = [v & 0x7f]
    v >>= 7
    while v:
        out.append(0x80 | (v & 0x7f))
        v >>= 7
    return bytes(reversed(out))

def cat_stream(raw):
    """A valid rANS4x16 / arith stream with the CAT flag: order byte 0x20,
    uint7 uncompressed size, then the data verbatim."""
    return b"\x20" + uint7(len(raw)) + raw

# Methods 5 and 6 use real (CAT) streams; 4, 7 and 8 get opaque bytes.
COMP = {0: lambda d: d, 1: gzip.compress, 2: bz2.compress,
        3: lambda d: lzma.compress(d, format=lzma.FORMAT_XZ),
        5: cat_stream, 6: cat_stream}

def block(method, ctype, cid, raw, data=None, csize=None, rsize=None,
          crc=None):
    if data is None:
        data = COMP[method](raw) if method in COMP else b"\x01opaque" + raw
    h = (bytes([method, ctype]) + itf8(cid) +
         itf8(len(data) if csize is None else csize) +
         itf8(len(raw) if rsize is None else rsize))
    b = h + data
    return b + struct.pack("<I", zlib.crc32(b) if crc is None else crc)

def container(blocks, ref=-1, start=0, span=0, nrec=0, counter=0, bases=0,
              landmarks=(), length=None, nblocks=None, crc=None, pad=b"",
              raw_n_records=None):
    body = b"".join(blocks) + pad
    h = (struct.pack("<i", len(body) if length is None else length) +
         itf8(ref) + itf8(start) + itf8(span) +
         (raw_n_records if raw_n_records is not None else itf8(nrec)) +
         ltf8(counter) + ltf8(bases) +
         itf8(len(blocks) if nblocks is None else nblocks) +
         itf8(len(landmarks)) + b"".join(itf8(x) for x in landmarks))
    return h + struct.pack("<I", zlib.crc32(h) if crc is None else crc) + body

def filedef(major=3, minor=1):
    return b"CRAM" + bytes([major, minor]) + b"samval-test".ljust(20, b"\0")

# --------------------------------------------------------------------------
# Encodings
# --------------------------------------------------------------------------
def enc(codec, params):  return itf8(codec) + itf8(len(params)) + params
def ext(i):              return enc(1, itf8(i))
def bal(lens, vals):     return enc(4, lens + vals)
def bas(stop, i):        return enc(5, bytes([stop]) + itf8(i))
def beta(off, bits):     return enc(6, itf8(off) + itf8(bits))
def huff(alpha, lens):
    return enc(3, itf8(len(alpha)) + b"".join(map(itf8, alpha)) +
               itf8(len(lens)) + b"".join(map(itf8, lens)))

def enc_bytes(spec):
    k = spec[0]
    if k == "ext":    return ext(spec[1])
    if k == "huff":   return huff(spec[1], spec[2])
    if k == "beta":   return beta(spec[1], spec[2])
    if k == "gamma":  return enc(9, itf8(spec[1]))
    if k == "subexp": return enc(7, itf8(spec[1]) + itf8(spec[2]))
    if k == "golomb": return enc(2, itf8(spec[1]) + itf8(spec[2]))
    if k == "grice":  return enc(8, itf8(spec[1]) + itf8(spec[2]))
    if k == "null":   return enc(0, b"")
    if k == "bas":    return bas(spec[1], spec[2])
    if k == "bal":    return bal(enc_bytes(spec[1]), enc_bytes(spec[2]))
    raise ValueError(k)

def canonical(syms, lens):
    pairs = sorted(zip(lens, syms))
    codes, code, prev = {}, 0, pairs[0][0]
    for i, (L, s) in enumerate(pairs):
        if i:
            code = (code + 1) << (L - prev)
        prev = L
        codes[s] = (code, L)
    return codes

class Writer:
    def __init__(self):
        self.ext = defaultdict(bytearray)
        self.bits = []

    def put(self, v, n):
        for i in range(n - 1, -1, -1):
            self.bits.append((v >> i) & 1)

    def unary(self, n, bit):
        self.bits.extend([bit] * n)
        self.bits.append(1 - bit)

    def core(self):
        b = self.bits + [0] * (-len(self.bits) % 8)
        return bytes(int("".join(map(str, b[i:i + 8])), 2)
                     for i in range(0, len(b), 8))

    def value(self, spec, v, is_byte):
        k = spec[0]
        if k == "ext":
            self.ext[spec[1]] += bytes([v & 0xff]) if is_byte else itf8(v)
        elif k == "huff":
            code, L = canonical(spec[1], spec[2])[v]
            self.put(code, L)
        elif k == "beta":
            self.put(v + spec[1], spec[2])
        elif k == "gamma":
            n = v + spec[1]
            N = n.bit_length() - 1
            self.bits.extend([0] * N)
            self.put(n, N + 1)
        elif k == "subexp":
            n, kk = v + spec[1], spec[2]
            if n < 1 << kk:
                self.unary(0, 1); self.put(n, kk)
            else:
                b = n.bit_length() - 1
                self.unary(b - kk + 1, 1); self.put(n, b)
        elif k == "golomb":
            n, M = v + spec[1], spec[2]
            q, r = divmod(n, M)
            b = (M - 1).bit_length()
            self.unary(q, 1)
            cut = (1 << b) - M
            if r < cut: self.put(r, b - 1)
            else:       self.put(r + cut, b)
        elif k == "grice":
            n, lg = v + spec[1], spec[2]
            self.unary(n >> lg, 1); self.put(n & ((1 << lg) - 1), lg)
        elif k == "null":
            pass
        else:
            raise ValueError(k)

    def array(self, spec, data):
        k = spec[0]
        if k == "bas":
            self.ext[spec[2]] += data + bytes([spec[1]])
        elif k == "bal":
            self.value(spec[1], len(data), False)
            if spec[2][0] == "ext":
                self.ext[spec[2][1]] += data
            else:
                for x in data:
                    self.value(spec[2], x, True)
        elif k == "null":
            pass
        else:
            raise ValueError(k)

INTS = ["BF", "CF", "RI", "RL", "AP", "RG", "MF", "NS", "NP", "TS", "NF",
        "TL", "FN", "FP", "DL", "RS", "PD", "HC", "MQ"]
BYTES = ["FC", "BS", "BA", "QS"]

def default_spec():
    s = {k: ("ext", 10 + i) for i, k in enumerate(INTS)}
    s.update({"FC": ("ext", 40), "BS": ("huff", [0, 1, 2, 3], [2, 2, 2, 2]),
              "BA": ("ext", 41), "QS": ("ext", 42), "RN": ("bas", 0, 43),
              "BB": ("bal", ("ext", 44), ("ext", 45)),
              "QQ": ("bal", ("ext", 44), ("ext", 46)),
              "IN": ("bas", 0, 47), "SC": ("bas", 0, 48)})
    return s

def default_tagspec():
    return {b"X1C": ("bal", ("huff", [1], [0]), ("ext", 60)),
            b"BCZ": ("bas", ord("\t"), 61)}

TD_LISTS = [[b"X1C", b"BCZ"], []]
SM = bytes([0x1b] * 5)

def td_bytes(lists):
    return b"".join(b"".join(l) + b"\0" for l in lists)

def cmap(entries):
    inner = itf8(len(entries)) + b"".join(entries)
    return itf8(len(inner)) + inner

def tagkey(t):
    return itf8(t[0] << 16 | t[1] << 8 | t[2])

def comp_header(spec=None, tagspec=None, td=None, rn=1, ap=1, pmap=None,
                ds=None, tags=None, extra_ds=(), trailing=b""):
    """ds / tags / pmap given as raw entry lists override everything;
    extra_ds raw entries replace same-key entries derived from spec."""
    spec = default_spec() if spec is None else spec
    tagspec = default_tagspec() if tagspec is None else tagspec
    td = TD_LISTS if td is None else td
    if pmap is None:
        tdb = td_bytes(td)
        pmap = [b"RN" + bytes([rn]), b"AP" + bytes([ap]), b"RR\1",
                b"SM" + SM, b"TD" + itf8(len(tdb)) + tdb]
    if ds is None:
        keys = {e[:2] for e in extra_ds}
        ds = [k.encode() + enc_bytes(v) for k, v in spec.items()
              if k.encode() not in keys] + list(extra_ds)
    if tags is None:
        tags = [tagkey(k) + enc_bytes(v) for k, v in tagspec.items()]
    return cmap(pmap) + cmap(ds) + cmap(tags) + trailing

# --------------------------------------------------------------------------
# Records
# --------------------------------------------------------------------------
def ref_len(r):
    rl = r["rl"]
    for code, pos, data in r.get("feats", []):
        if code in "IS": rl -= len(data)
        elif code == "i": rl -= 1
        elif code in "DN": rl += data
    return rl

def encode_records(recs, slice_ref=0, slice_start=None, spec=None,
                   tagspec=None, td=None, rn=1, ap=1):
    spec = default_spec() if spec is None else spec
    tagspec = default_tagspec() if tagspec is None else tagspec
    td = TD_LISTS if td is None else td
    mapped = [r for r in recs if not r["bf"] & 4]
    if slice_start is None:
        slice_start = min((r["ap"] for r in mapped), default=0) \
            if slice_ref >= 0 else 0
    end = max((r["ap"] + ref_len(r) - 1 for r in mapped), default=slice_start)
    w = Writer()
    I = lambda k, v: w.value(spec[k], v, False)
    B = lambda k, v: w.value(spec[k], v, True)
    A = lambda k, v: w.array(spec[k], v)
    last = slice_start
    for r in recs:
        I("BF", r["bf"]); I("CF", r["cf"])
        if slice_ref == -2: I("RI", r.get("ref", 0))
        I("RL", r["rl"])
        if ap: I("AP", r["ap"] - last); last = r["ap"]
        else:  I("AP", r["ap"])
        I("RG", r.get("rg", -1))
        if rn: A("RN", r["name"])
        if r["cf"] & 2:
            I("MF", r.get("mf", 0))
            if not rn: A("RN", r["name"])
            I("NS", r.get("ns", -1)); I("NP", r.get("np", 0))
            I("TS", r.get("ts", 0))
        elif r["cf"] & 4:
            I("NF", r["nf"])
        I("TL", r.get("tl", 1))
        if 0 <= r.get("tl", 1) < len(td):
            for key, val in zip(td[r.get("tl", 1)], r.get("tags", [])):
                w.array(tagspec[key], val)
        if not r["bf"] & 4:
            feats = r.get("feats", [])
            I("FN", r.get("fn", len(feats)))
            lp = 0
            for code, pos, data in feats:
                B("FC", ord(code)); I("FP", pos - lp); lp = pos
                if code == "B":   B("BA", data[0]); B("QS", data[1])
                elif code == "X": B("BS", data)
                elif code == "I": A("IN", data)
                elif code == "i": B("BA", data)
                elif code == "S": A("SC", data)
                elif code == "b": A("BB", data)
                elif code == "q": A("QQ", data)
                elif code == "Q": B("QS", data)
                elif code == "D": I("DL", data)
                elif code == "N": I("RS", data)
                elif code == "P": I("PD", data)
                elif code == "H": I("HC", data)
            I("MQ", r.get("mq", 0))
            if r["cf"] & 1:
                for q in r["quals"]: B("QS", q)
        else:
            for b in r["seq"]: B("BA", b)
            if r["cf"] & 1:
                for q in r["quals"]: B("QS", q)
    return w, slice_start, end - slice_start + 1

def encode_slice(recs, slice_ref=0, methods=None, post=None, **kw):
    w, start, span = encode_records(recs, slice_ref, **kw)
    core = w.core()
    if post:
        core = post(w.ext, core)
    methods = methods or {}
    blocks = [(methods.get(0, 0), 5, 0, core)]
    for i in sorted(w.ext):
        blocks.append((methods.get(i, 0), 4, i, bytes(w.ext[i])))
    return {"nrec": len(recs), "start": start, "span": span,
            "blocks": blocks, "bases": sum(r["rl"] for r in recs),
            "ref": slice_ref}

REC_A = dict(name=b"r1", bf=99, cf=1 | 2, rl=10, ap=10, rg=0, mf=1, ns=0,
             np=200, ts=250, tl=0, tags=[b"\x07", b"hello\0"],
             feats=[("X", 3, 1), ("I", 5, b"AC"), ("D", 8, 2)], mq=60,
             quals=[30] * 10)
REC_B = dict(name=b"r2", bf=0, cf=1, rl=8, ap=15, tl=1,
             feats=[("S", 1, b"GG"), ("B", 4, (ord("T"), 30)), ("Q", 6, 20),
                    ("H", 9, 5)], mq=30, quals=[20] * 8)
REC_C = dict(name=b"r3", bf=4, cf=1, rl=4, ap=20, rg=0, tl=1, seq=b"ACGT",
             quals=[10] * 4)
REC_D = dict(name=b"p1", bf=0x41, cf=1 | 4, nf=0, rl=5, ap=30, rg=0, tl=0,
             tags=[b"\x01", b"x\0"], mq=10, quals=[5] * 5)
REC_E = dict(name=b"p1", bf=0x81, cf=0, rl=5, ap=40, rg=0, tl=1,
             feats=[("b", 1, b"ACGTA"), ("Q", 2, 7), ("N", 3, 4),
                    ("P", 4, 1), ("i", 5, ord("G"))], mq=10)
RECS = [REC_A, REC_B, REC_C, REC_D, REC_E]
UNMAPPED = [dict(name=b"u%d" % i, bf=4, cf=1, rl=3, ap=0, tl=1, seq=b"NNA",
                 quals=[2, 3, 4]) for i in range(3)]
MULTI = [dict(REC_B, ref=0, ap=5), dict(REC_C, ref=-1, ap=0)]

def recs_with(i, **kw):
    out = copy.deepcopy(RECS)
    out[i].update(kw)
    return out

def data_container(counter, slices, ref=0, start=1, span=1000, chdr=None,
                   chdr_method=0, landmarks=None, nrec=None, bases=None,
                   **kw):
    blocks = [block(chdr_method, 1, 0, comp_header() if chdr is None else chdr)]
    lms, off, ctr, total, nb = [], len(blocks[0]), counter, 0, 0
    for s in slices:
        dblocks = s["blocks"]
        ids = s.get("ids", [b[2] for b in dblocks])
        sh = slice_hdr(s.get("ref", ref), s.get("start", start),
                       s.get("span", 100), s["nrec"], s.get("counter", ctr),
                       ids, s.get("embedded", -1), s.get("md5", b"\0" * 16),
                       s.get("tags", b""), s.get("nblocks", len(dblocks)),
                       s.get("raw_nrec"))
        shb = block(s.get("method", 0), 2, 0, sh)
        lms.append(off)
        blocks.append(shb)
        off += len(shb)
        for (m, ct, cid, raw) in dblocks:
            b = block(m, ct, cid, raw)
            blocks.append(b)
            off += len(b)
        ctr += s["nrec"]
        total += s["nrec"]
        nb += s.get("bases", 0)
    return container(blocks, ref, start, span,
                     total if nrec is None else nrec, counter,
                     nb if bases is None else bases,
                     landmarks=lms if landmarks is None else landmarks, **kw)

def slice_hdr(ref, start, span, nrec, counter, ids, embedded=-1,
              md5=b"\0" * 16, tags=b"", nblocks=None, raw_nrec=None):
    return (itf8(ref) + itf8(start) + itf8(span) +
            (raw_nrec if raw_nrec is not None else itf8(nrec)) +
            ltf8(counter) + itf8(len(ids) if nblocks is None else nblocks) +
            itf8(len(ids)) + b"".join(map(itf8, ids)) + itf8(embedded) +
            md5 + tags)

def header_container(text, method=0, expansion=200, pad=b"", ltext=None,
                     ctype=0):
    t = text.encode() if isinstance(text, str) else text
    hb = block(method, ctype, 0,
               struct.pack("<i", len(t) if ltext is None else ltext) + t)
    blocks = [hb]
    if expansion:
        blocks.append(block(0, 0, 0, b"\0" * expansion))
    return container(blocks, landmarks=[0, len(hb)][:len(blocks)], pad=pad)

SAMHDR = ("@HD\tVN:1.6\tSO:coordinate\n"
          "@SQ\tSN:chr1\tLN:1000\tM5:0123456789abcdef0123456789abcdef\n"
          "@RG\tID:rg1\tSM:s1\n")

def one(ctr=0, recs=None, ref=None, enc_kw=None, methods=None, post=None,
        chdr_kw=None, **kw):
    """One data container holding one slice.  kw keys starting c_ go to
    the container, the rest override slice fields."""
    recs = RECS if recs is None else recs
    sref = kw.get("ref", 0) if ref is None else ref
    enc_kw = enc_kw or {}
    s = encode_slice(recs, sref, methods=methods, post=post, **enc_kw)
    ckw = {k[2:]: v for k, v in kw.items() if k.startswith("c_")}
    s.update({k: v for k, v in kw.items() if not k.startswith("c_")})
    if chdr_kw is not None and "chdr" not in ckw:
        ckw["chdr"] = comp_header(**chdr_kw)
    ckw.setdefault("ref", sref if sref >= -1 else -2)
    return data_container(ctr, [s], **ckw)

def coded(spec_over=None, recs=None, post=None, **ekw):
    """A container whose series use the given specs throughout."""
    spec = default_spec()
    spec.update(spec_over or {})
    ekw.setdefault("spec", spec)
    hk = {k: v for k, v in ekw.items() if k in ("spec", "tagspec", "td",
                                                  "rn", "ap")}
    return one(recs=recs, enc_kw=ekw, chdr_kw=hk, post=post)

def cram(containers=None, minor=1, eof=True, hdr=None):
    if containers is None:
        s1 = encode_slice(RECS[:3], methods={10: 1, 11: 1, 41: 1, 42: 1})
        s2 = encode_slice(RECS[3:], methods={10: 2, 11: 3, 42: 2, 45: 3})
        s3 = encode_slice(RECS, methods={10: 5, 11: 6, 42: 5, 43: 6})
        n12 = s1["nrec"] + s2["nrec"]
        containers = [
            data_container(0, [s1, s2], start=1, span=1000),
            data_container(n12, [s3], start=1, span=1000),
            data_container(n12 + 5, [encode_slice(MULTI, -2)], ref=-2,
                           start=0, span=0),
            data_container(n12 + 7, [encode_slice(UNMAPPED, -1)], ref=-1,
                           start=0, span=0),
        ]
    return (filedef(minor=minor) +
            (header_container(SAMHDR) if hdr is None else hdr) +
            b"".join(containers) + (EOF if eof else b""))

GOOD = cram()

def flip_last(b):
    return b[:-1] + bytes([b[-1] ^ 0xff])

def with_ds(entries):
    return one(c_chdr=comp_header(extra_ds=entries))

# --------------------------------------------------------------------------
# Cases: (name, data, expected codes, valid)
# --------------------------------------------------------------------------
EXT_IDS = [b[2] for b in encode_slice(RECS)["blocks"] if b[1] == 4]
MQ_ID = default_spec()["MQ"][1]

CASES = [
    ("good.cram", GOOD, set(), True),
    ("good30.cram", cram(minor=0, containers=[one()]), set(), True),
    ("empty.cram", cram(containers=[]), set(), True),

    # L0 framing
    ("noeof.cram", cram(eof=False), {"cram.no-eof"}, False),
    ("eofmid.cram", filedef() + header_container(SAMHDR) + EOF + one() + EOF,
     {"cram.eof-mid"}, True),
    ("trunc.cram", GOOD[:-60], {"cram.truncated"}, False),
    ("nohdr.cram", filedef() + EOF, {"cram.hdr.missing"}, False),
    ("ccrc.cram", one(c_crc=0), {"cram.container.crc"}, False),
    ("bcrc.cram", flip_last(one()), {"cram.block.crc"}, False),
    ("overlong.cram", one(raw_nrec=b"\x80" + bytes([len(RECS)]),
     c_raw_n_records=b"\x80" + bytes([len(RECS)])), {"itf8.overlong"}, True),
    ("clen.cram", one(c_pad=b"\0\0"), {"cram.container.padding"}, False),
    ("nblocks.cram", one(c_nblocks=40), {"cram.container.nblocks"}, False),
    ("cgarbage.cram", one(c_pad=b"\0\1\2"), {"cram.container.blocks"},
     False),
    ("hdrpad.cram", cram(hdr=header_container(SAMHDR, pad=b"\0\0x")),
     {"cram.hdr.padding"}, True),
    ("hdrpad0.cram", cram(hdr=header_container(SAMHDR, pad=b"\0" * 50)),
     set(), True),

    # Blocks and codecs
    ("method30.cram", cram(minor=0, containers=[one(methods={10: 5})]),
     {"cram.method-version"}, False),
    ("method12.cram", one(blocks=[(0, 5, 0, b""), (12, 4, 1, b"xx")]),
     {"cram.block.method"}, False),
    ("ctype3.cram", one(blocks=[(0, 5, 0, b""), (0, 3, 1, b"xx")]),
     {"cram.block.type"}, False),
    ("extid0.cram", one(blocks=[(0, 5, 0, b""), (0, 4, 0, b"xx")]),
     {"cram.block.id"}, False),
]

def raw_block_container(b):
    shdr = slice_hdr(0, 1, 100, 1, 0, [0, 9])
    blocks = [block(0, 1, 0, comp_header()), block(0, 2, 0, shdr),
              block(0, 5, 0, b""), b]
    return container(blocks, 0, 1, 1000, 1, 0, landmarks=[len(blocks[0])])

payload = b"hello world " * 50
CASES += [
    ("rawsize.cram", raw_block_container(
        block(0, 4, 9, payload, rsize=len(payload) + 1)),
     {"cram.block.rawsize"}, False),
    ("gzsize.cram", raw_block_container(
        block(1, 4, 9, payload, rsize=len(payload) - 1)),
     {"cram.block.rsize"}, False),
    ("gzbad.cram", raw_block_container(
        block(1, 4, 9, payload, data=gzip.compress(payload)[:-12] +
              b"\0" * 12)), {"cram.block.codec"}, False),
    ("gztrail.cram", raw_block_container(
        block(1, 4, 9, payload, data=gzip.compress(payload) + b"xx")),
     {"cram.block.codec"}, False),
    ("bzsize.cram", raw_block_container(
        block(2, 4, 9, payload, rsize=len(payload) + 5)),
     {"cram.block.rsize"}, False),
    ("bzbad.cram", raw_block_container(
        block(2, 4, 9, payload, data=bz2.compress(payload)[:20])),
     {"cram.block.codec"}, False),
    ("xzbad.cram", raw_block_container(
        block(3, 4, 9, payload, data=lzma.compress(payload,
              format=lzma.FORMAT_XZ)[:-30])), {"cram.block.codec"}, False),
    ("xzsize.cram", raw_block_container(block(3, 4, 9, payload, rsize=10)),
     {"cram.block.rsize"}, False),

    # Header container
    ("hdr.vn.cram", cram(hdr=header_container("@HD\tVN:1\n")), {"hdr.VN"},
     False),
    ("hdr.gzip.cram", cram(hdr=header_container(SAMHDR, method=1)), set(),
     True),
    ("hdr.rans.cram", cram(hdr=header_container(SAMHDR, method=4)),
     {"cram.hdr.method"}, False),
    ("hdr.ltext.cram", cram(hdr=header_container(SAMHDR, ltext=5000)),
     {"cram.hdr.ltext"}, False),
    ("hdr.type.cram", cram(hdr=header_container(SAMHDR, ctype=1)),
     {"cram.hdr.type"}, False),

    # Container / slice semantics
    ("landmark.cram", one(c_landmarks=[3]), {"cram.landmark"}, False),
    ("cnrec.cram", one(c_nrec=7), {"cram.container.nrec"}, False),
    ("cbases.cram", one(c_bases=7), {"cram.container.bases"}, False),
    ("ccounter.cram", cram(containers=[one(), one(ctr=9)]),
     {"cram.container.counter"}, False),
    ("scounter.cram", one(counter=9), {"cram.slice.counter"}, False),
    ("sref.cram", one(ref=1, c_ref=0), {"cram.slice.ref"}, False),
    ("srange.cram", one(start=950, span=100), {"cram.slice.range"}, False),
    ("sids.cram", one(ids=[0, 99]), {"cram.slice.ids"}, False),
    ("sdup.cram", one(blocks=[(0, 5, 0, b""), (0, 4, 7, b"a"),
                              (0, 4, 7, b"b")]), {"cram.slice.dup-id"}, False),
    ("score.cram", one(blocks=[(0, 4, 7, b"a")]), {"cram.slice.core"}, False),
    ("score-unlisted.cram", one(ids=EXT_IDS), set(), True),
    ("sembed.cram", one(embedded=33), {"cram.slice.embedded"}, False),
    ("smd5.cram", one(recs=UNMAPPED, ref=-1, md5=b"\1" * 16),
     {"cram.slice.md5"}, True),
    ("smethod.cram", one(method=1), {"cram.slice.method"}, False),
    ("sblocks.cram", one(nblocks=40), {"cram.slice.blocks"}, False),
    ("stags.cram", one(tags=b"XAi\1"), {"aux.bin.overrun"}, False),
    ("stags.ok.cram", one(tags=b"XAZhello\0"), set(), True),

    # Compression header
    ("ch.codec.cram", with_ds([b"BF" + enc(42, b"")]), {"cram.enc.codec"},
     False),
    ("ch.rnext.cram", with_ds([b"RN" + ext(5)]), {"cram.enc.type"}, False),
    ("ch.bab.cram", with_ds([b"BA" + beta(0, 8)]), {"cram.enc.type"}, False),
    ("ch.huffn.cram", with_ds([b"BF" + enc(3, itf8(2) + itf8(0) + itf8(1) +
     itf8(1) + itf8(1))]), {"cram.enc.huffman"}, False),
    ("ch.kraft.cram", with_ds([b"BF" + huff([0, 1, 2], [1, 1, 1])]),
     {"cram.enc.huffman"}, False),
    ("ch.huff0.cram", with_ds([b"BF" + huff([0, 1], [0, 1])]),
     {"cram.enc.huffman"}, False),
    ("ch.huffdup.cram", with_ds([b"BF" + huff([4, 4], [1, 1])]),
     {"cram.enc.huffman"}, False),
    ("ch.extid.cram", with_ds([b"BF" + ext(0)]), {"cram.enc.id"}, False),
    ("ch.params.cram", with_ds([b"BF" + enc(1, itf8(5) + b"zz")]),
     {"cram.enc.params"}, False),
    ("ch.beta.cram", with_ds([b"BF" + beta(0, 40)]), {"cram.enc.param"},
     False),
    ("ch.golomb.cram", with_ds([b"RI" + enc(2, itf8(0) + itf8(4))]),
     {"cram.enc.deprecated"}, True),
    ("ch.legacy.cram", with_ds([b"TC" + bas(0, 5)]), {"cram.ds.legacy"},
     True),
    ("ch.unknown.cram", with_ds([b"ZZ" + ext(5)]), {"cram.ds.key"}, True),
    ("ch.dup.cram", one(c_chdr=comp_header(extra_ds=[b"BF" + ext(10),
     b"BF" + ext(10)])), {"cram.map.dup"}, False),
    ("ch.nested.cram", with_ds([b"QQ" + bal(huff([5], [0]), ext(5))]),
     set(), True),
    ("ch.nestbad.cram", with_ds([b"QQ" + bal(bas(0, 5), ext(5))]),
     {"cram.enc.type"}, False),
    ("ch.mapsize.cram", one(c_chdr=itf8(3) + b"\0" + cmap([]) + cmap([])),
     {"cram.map.size"}, False),
    ("ch.nosm.cram", one(c_chdr=comp_header(pmap=[b"TD" +
     itf8(len(td_bytes(TD_LISTS))) + td_bytes(TD_LISTS)])),
     {"cram.pmap.sm"}, False),
    ("ch.sm.cram", one(c_chdr=comp_header(pmap=[b"SM\x1b\x1b\x00\x1b\x1b",
     b"TD" + itf8(len(td_bytes(TD_LISTS))) + td_bytes(TD_LISTS)])),
     {"cram.sm"}, False),
    ("ch.bool.cram", one(c_chdr=comp_header(pmap=[b"RN\2", b"SM" + SM,
     b"TD" + itf8(len(td_bytes(TD_LISTS))) + td_bytes(TD_LISTS)])),
     {"cram.bool"}, False),
    ("ch.tdtype.cram", one(c_chdr=comp_header(pmap=[b"SM" + SM,
     b"TD" + itf8(4) + b"X1Q\0"], tags=[])), {"cram.td"}, False),
    ("ch.tddup.cram", one(c_chdr=comp_header(pmap=[b"SM" + SM,
     b"TD" + itf8(7) + b"X1CX1C\0"], tags=[tagkey(b"X1C") + bas(0, 9)])),
     {"cram.td.dup"}, False),
    ("ch.tdterm.cram", one(c_chdr=comp_header(pmap=[b"SM" + SM,
     b"TD" + itf8(3) + b"X1C"], tags=[tagkey(b"X1C") + bas(0, 9)])),
     {"cram.td"}, False),
    ("ch.tagmiss.cram", one(c_chdr=comp_header(tags=[tagkey(b"X1C") +
     bas(0, 9)])), {"cram.tag.missing"}, False),
    ("ch.tagunused.cram", one(c_chdr=comp_header(tags=[tagkey(k) +
     enc_bytes(v) for k, v in default_tagspec().items()] +
     [tagkey(b"OQZ") + bas(0, 9)])), {"cram.tag.unused"}, True),
    ("ch.tagkey.cram", one(c_chdr=comp_header(tags=[tagkey(k) +
     enc_bytes(v) for k, v in default_tagspec().items()] +
     [itf8(0x31315A) + bas(0, 9)])), {"cram.tag.key"}, False),
    ("ch.tagtype.cram", one(c_chdr=comp_header(tagspec={b"X1C": ("ext", 9),
     b"BCZ": ("bas", 9, 61)})), {"cram.enc.type"}, False),
    ("ch.trailing.cram", one(c_chdr=comp_header(trailing=b"\0")),
     {"cram.chdr.trailing"}, False),
    ("ch.gzip.cram", one(c_chdr_method=1), set(), True),
    ("ch.missing.cram", container([block(0, 2, 0, slice_hdr(0, 1, 1, 0, 0,
     []))], 0, 1, 1, 0, 0, landmarks=[0]), {"cram.chdr.missing"}, False),
]

# ---- L3: records ----
H4 = ("huff", [0, 4, 99, 65, 129], [2, 2, 2, 3, 3])
CASES += [
    # every codec round trip
    ("codec.beta.cram", coded({"MQ": ("beta", 0, 8)}), set(), True),
    ("codec.beta-off.cram", coded({"RG": ("beta", 1, 2)}), set(), True),
    ("codec.gamma.cram", coded({"FN": ("gamma", 1)}), set(), True),
    ("codec.subexp.cram", coded({"FP": ("subexp", 0, 1),
                                 "DL": ("subexp", 0, 0)}), set(), True),
    ("codec.golomb.cram", coded({"RL": ("golomb", 0, 3)}),
     {"cram.enc.deprecated"}, True),
    ("codec.grice.cram", coded({"TL": ("grice", 0, 1)}),
     {"cram.enc.deprecated"}, True),
    ("codec.huff.cram", coded({"BF": H4}), set(), True),
    ("codec.huffbyte.cram", coded({"BA": ("huff", [65, 67, 71, 84],
                                          [2, 2, 2, 2])}), set(), True),
    ("codec.bal.cram", coded({"SC": ("bal", ("huff", [2], [0]),
                                     ("ext", 48))}), set(), True),
    ("codec.balbits.cram", coded({"IN": ("bal", ("beta", 0, 4),
                                  ("huff", [65, 67], [1, 1]))}), set(), True),
    ("codec.null.cram", coded({"PD": ("null",)},
     recs=[dict(REC_E, feats=REC_E["feats"][:3])]), set(), True),
    ("rec.apabs.cram", coded(ap=0), set(), True),
    ("rec.norn.cram", coded(rn=0), set(), True),
    ("rec.multi.cram", cram(containers=[one(recs=MULTI, ref=-2,
     c_start=0, c_span=0)]), set(), True),

    # record errors
    ("rec.fc.cram", one(recs=recs_with(1, feats=[("Z", 1, None)])),
     {"cram.rec.fc"}, False),
    ("rec.bs.cram", coded({"BS": ("ext", 49)},
     recs=recs_with(0, feats=[("X", 3, 5)])), {"cram.rec.bs"}, False),
    ("rec.feature.cram", one(recs=recs_with(0, feats=[("X", 12, 1)])),
     {"cram.rec.feature"}, False),
    ("rec.feature0.cram", one(recs=recs_with(0, feats=[("X", 0, 1)])),
     {"cram.rec.feature"}, False),
    ("rec.tl.cram", one(recs=recs_with(1, tl=5)), {"cram.rec.tl"}, False),
    ("rec.noenc.cram", one(c_chdr=comp_header(spec={k: v for k, v in
     default_spec().items() if k != "FN"})), {"cram.rec.noenc"}, False),
    ("rec.noblock.cram", one(post=lambda ext, core: (ext.pop(MQ_ID), core)[1]),
     {"cram.rec.noblock"}, False),
    ("rec.ext.cram", one(post=lambda ext, core: (ext[MQ_ID].pop(), core)[1]),
     {"cram.rec.ext"}, False),
    ("rec.core.cram", one(post=lambda ext, core: b""), {"cram.rec.core"},
     False),
    ("rec.unconsumed.cram", one(post=lambda ext, core:
     (ext[MQ_ID].extend(b"\0"), core)[1]), {"cram.slice.unconsumed"}, False),
    ("rec.coreleft.cram", one(post=lambda ext, core: core + b"\0\0"),
     {"cram.slice.unconsumed"}, False),
    ("rec.taglen.cram", coded(tagspec={b"X1C": ("bal", ("ext", 62),
     ("ext", 60)), b"BCZ": ("bas", 9, 61)},
     recs=recs_with(0, tags=[b"\1\2", b"hi\0"])), {"cram.rec.tag"}, False),
    ("rec.tagstr.cram", one(recs=recs_with(0, tags=[b"\1", b"hi"])),
     {"cram.rec.tag"}, False),
    ("rec.tagZ.cram", one(recs=recs_with(0, tags=[b"\1", b"h\x01i\0"])),
     {"aux.Z"}, False),
    ("rec.predef.cram", coded(td=[[b"NMZ"], []],
     tagspec={b"NMZ": ("bas", 9, 61)},
     recs=recs_with(0, tags=[b"0\0"])), {"aux.predef-type"}, False),
    ("rec.qname.cram", one(recs=recs_with(1, name=b"r 2")), {"qname.char"},
     False),
    ("rec.rg.cram", one(recs=recs_with(1, rg=5)), {"cram.rec.rg"}, False),
    ("rec.nf.cram", one(recs=recs_with(3, nf=10)), {"cram.rec.nf"}, False),
    ("rec.mate.cram", one(recs=recs_with(4, cf=2, mf=0, ns=0, np=30,
     ts=-15)), {"cram.rec.mate"}, False),
    ("rec.range.cram", one(start=12, enc_kw={"slice_start": 12}),
     {"cram.rec.range"}, False),
    ("rec.unmapped-slice.cram", one(recs=[REC_B], ref=-1, start=0),
     {"cram.rec.unmapped-slice"}, False),
    ("rec.base.cram", one(recs=recs_with(2, seq=b"AC-T")), {"cram.rec.base"},
     False),
    ("rec.lower.cram", one(recs=recs_with(2, seq=b"acgt")),
     {"cram.rec.lowercase"}, True),
    ("rec.qual.cram", one(recs=recs_with(2, quals=[10, 100, 10, 10])),
     {"cram.rec.qual"}, False),
    ("rec.mq.cram", one(recs=recs_with(1, mq=300)), {"cram.rec.mq"}, False),
    ("rec.ri.cram", cram(containers=[one(recs=[dict(MULTI[0], ref=5)],
     ref=-2, c_start=0, c_span=0)]), {"cram.rec.ri"}, False),
    ("rec.rl.cram", one(recs=recs_with(2, rl=-1, seq=b"", quals=[])),
     {"cram.rec.rl"}, False),
    ("rec.huffbad.cram", coded({"FN": ("huff", [0, 1], [1, 2])},
     recs=[dict(REC_B, feats=[("S", 1, b"GG")])],
     post=lambda ext, core: b"\xc0"), {"cram.rec.huffman"},
     False),
    ("rec.notdecodable.cram", one(methods={EXT_IDS[0]: 4}), set(),
     not HTSCODECS),
]

# ---- htscodecs-backed methods ----
# Without htscodecs these blocks are only CRC-checked, so every case is
# valid; with it, opaque data must be rejected and CAT streams accepted.
CASES += [
    ("codec.cat16.cram", one(methods={i: 5 for i in EXT_IDS}), set(), True),
    ("codec.catarith.cram", one(methods={i: 6 for i in EXT_IDS}), set(),
     True),
    ("codec.cat16-rsize.cram", raw_block_container(block(5, 4, 9, payload,
     rsize=len(payload) + 3)),
     {"cram.block.rsize"} if HTSCODECS else set(), False),
    ("codec.rans4x8-bad.cram", one(methods={EXT_IDS[0]: 4}), set(),
     not HTSCODECS),
    ("codec.fqz-bad.cram", one(methods={default_spec()["QS"][1]: 7}),
     set(), not HTSCODECS),
    ("codec.tok3-bad.cram", one(methods={default_spec()["RN"][2]: 8}),
     set(), not HTSCODECS),
]

# Bare data containers above are wrapped into a complete file.
CASES = [(n, d if d.startswith(b"CRAM") else cram(containers=[d]), e, v)
         for n, d, e, v in CASES]

# A block count covering only the slice's own blocks (as seen in one
# htsjdk-written file) must give one diagnostic, not a cascade.
_s = encode_slice(RECS)
CNB = one(c_nblocks=len(_s["blocks"]))

RECS3 = RECS[:3]
three = lambda n: one(ctr=n, recs=RECS3)
LIMIT_CASES = [
    ("cnblocks-slice.cram", cram(containers=[CNB]), [],
     {"cram.container.nblocks"},
     {"cram.slice.blocks", "cram.slice.ids", "cram.container.padding",
      "cram.container.blocks"}, 1, "slices: 1 decoded"),
    ("N.cram.stop", cram(containers=[three(0), three(3)], eof=False),
     ["-N", "3"], set(), {"cram.no-eof"}, 0,
     "3 records (stopped at -N limit)"),
    ("N.cram.exact", cram(containers=[three(0), three(3)], eof=False),
     ["-N", "6"], {"cram.no-eof"}, set(), 1, "6 records\n"),
    ("N.cram.eof", cram(containers=[three(0), three(3)]), ["-N", "6"],
     set(), set(), 0, "6 records\n"),
    ("N.cram.v21", filedef(2, 1) + b"\0" * 20, [], set(), set(), 2, None),
    ("N.cram.v9", filedef(9, 0) + b"\0" * 20, [], {"cram.version"}, set(),
     1, None),
]

# Fuzz seed with every block raw, so mutations reach the record decoder
FUZZ_RAW = cram(containers=[one(), coded({
    "BF": H4, "FN": ("gamma", 1), "FP": ("subexp", 0, 1),
    "MQ": ("beta", 0, 8), "RL": ("golomb", 0, 3), "TL": ("grice", 0, 1),
    "IN": ("bal", ("beta", 0, 4), ("huff", [65, 67], [1, 1]))}),
    one(recs=MULTI, ref=-2, c_start=0, c_span=0, ctr=10)])

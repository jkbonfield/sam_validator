CC      ?= cc
CFLAGS  ?= -O2 -g
CFLAGS  += -std=c99 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Wshadow -Wconversion -Wno-sign-conversion
LDLIBS  = -lz -lm

# Optional CRAM block codecs: make HAVE_BZIP2=0 HAVE_LZMA=0 to disable
HAVE_BZIP2 ?= 1
HAVE_LZMA  ?= 1
ifeq ($(HAVE_BZIP2),1)
CPPFLAGS += -DHAVE_BZIP2 -DHAVE_LIBBZ2
LDLIBS   += -lbz2
endif
ifeq ($(HAVE_LZMA),1)
CPPFLAGS += -DHAVE_LZMA
LDLIBS   += -llzma
endif

# htscodecs (git submodule in ./htscodecs) supplies the CRAM codecs rANS4x8,
# rANS4x16, arith, fqzcomp and tok3.  It is used automatically when its
# sources are present; HAVE_HTSCODECS=0 disables it.  HTSCODECS_DIR may
# point elsewhere.  The sources are compiled directly, as htslib does,
# with their own flags.
HTSCODECS_DIR ?= htscodecs
HTSCODECS_CFLAGS ?= -O2 -g
HTSCODECS_SRC := $(wildcard $(addprefix $(HTSCODECS_DIR)/htscodecs/, \
	arith_dynamic.c fqzcomp_qual.c htscodecs.c pack.c rANS_static.c \
	rANS_static4x16pr.c rANS_static32x16pr.c rANS_static32x16pr_avx2.c \
	rANS_static32x16pr_avx512.c rANS_static32x16pr_sse4.c \
	rANS_static32x16pr_neon.c rle.c tokenise_name3.c utils.c))
ifeq ($(HTSCODECS_SRC),)
HAVE_HTSCODECS ?= 0
else
HAVE_HTSCODECS ?= 1
endif
ifeq ($(HAVE_HTSCODECS),1)
CPPFLAGS += -DHAVE_HTSCODECS -I$(HTSCODECS_DIR)
HTSCODECS_OBJS = $(HTSCODECS_SRC:.c=.o)
HTSCODECS_ASAN_OBJS = $(HTSCODECS_SRC:.c=.asan.o)
LDLIBS += -lpthread
endif
HTSCODECS_VERSION_H = $(HTSCODECS_DIR)/htscodecs/version.h

OBJS = main.o diag.o stream.o sam_tokens.o sam.o bam.o cram.o

samval: $(OBJS) $(HTSCODECS_OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(OBJS) $(HTSCODECS_OBJS) $(LDLIBS)

$(OBJS): sv.h
cram.o: $(if $(HTSCODECS_OBJS),$(HTSCODECS_VERSION_H))

$(HTSCODECS_OBJS): %.o: %.c config.h $(HTSCODECS_VERSION_H)
	$(CC) $(HTSCODECS_CFLAGS) -I. $(CPPFLAGS) -c -o $@ $<

# htscodecs.c includes a generated version.h (as in htslib's build)
$(HTSCODECS_VERSION_H):
	echo '#define HTSCODECS_VERSION_TEXT "'"$$(cd $(HTSCODECS_DIR) && \
	    git describe --always --dirty 2>/dev/null || echo unknown)"'"' > $@

# Sanitizer build used by the test suite (htscodecs included)
SAN_FLAGS = -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all

samval-asan: $(OBJS:.o=.c) sv.h $(HTSCODECS_ASAN_OBJS)
	$(CC) $(CPPFLAGS) -std=c99 -D_POSIX_C_SOURCE=200809L $(SAN_FLAGS) \
	    $(LDFLAGS) -o $@ $(OBJS:.o=.c) $(HTSCODECS_ASAN_OBJS) $(LDLIBS)

$(HTSCODECS_ASAN_OBJS): %.asan.o: %.c config.h $(HTSCODECS_VERSION_H)
	$(CC) $(SAN_FLAGS) -I.  $(CPPFLAGS) -c -o $@ $<

# Replay files through the libFuzzer entry point without libFuzzer
fuzz-replay: tests/fuzz_samval.c $(OBJS:.o=.c) sv.h $(HTSCODECS_ASAN_OBJS)
	$(CC) $(CPPFLAGS) -std=c99 -D_POSIX_C_SOURCE=200809L -DSTANDALONE \
	    $(SAN_FLAGS) -I. $(LDFLAGS) -o $@ tests/fuzz_samval.c \
	    $(filter-out main.c,$(OBJS:.o=.c)) $(HTSCODECS_ASAN_OBJS) $(LDLIBS)

check: samval samval-asan
	python3 tests/run_tests.py

clean:
	rm -f samval samval-asan fuzz-replay $(OBJS) $(HTSCODECS_OBJS) \
	    $(HTSCODECS_ASAN_OBJS)
	rm -rf tests/out

.PHONY: check clean

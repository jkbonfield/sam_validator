CC      ?= cc
CFLAGS  ?= -O2 -g
CFLAGS  += -std=c99 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Wshadow -Wconversion -Wno-sign-conversion
LDLIBS  = -lz -lm

# Optional CRAM block codecs: make HAVE_BZIP2=0 HAVE_LZMA=0 to disable
HAVE_BZIP2 ?= 1
HAVE_LZMA  ?= 1
ifeq ($(HAVE_BZIP2),1)
CPPFLAGS += -DHAVE_BZIP2
LDLIBS   += -lbz2
endif
ifeq ($(HAVE_LZMA),1)
CPPFLAGS += -DHAVE_LZMA
LDLIBS   += -llzma
endif

OBJS = main.o diag.o stream.o sam_tokens.o sam.o bam.o cram.o

samval: $(OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(OBJS) $(LDLIBS)

$(OBJS): sv.h

# Sanitizer build used by the test suite
samval-asan: $(OBJS:.o=.c) sv.h
	$(CC) $(CPPFLAGS) -std=c99 -D_POSIX_C_SOURCE=200809L -g -O1 -fsanitize=address,undefined \
	    -fno-sanitize-recover=all $(LDFLAGS) -o $@ $(OBJS:.o=.c) $(LDLIBS)

check: samval samval-asan
	python3 tests/run_tests.py

clean:
	rm -f samval samval-asan $(OBJS)
	rm -rf tests/out

.PHONY: check clean

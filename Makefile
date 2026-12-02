CC      ?= cc
CFLAGS  ?= -O2 -g
CFLAGS  += -std=c99 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Wshadow -Wconversion -Wno-sign-conversion
LDLIBS  = -lz -lm

OBJS = main.o diag.o stream.o sam_tokens.o sam.o bam.o

samval: $(OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(OBJS) $(LDLIBS)

$(OBJS): sv.h

# Sanitizer build used by the test suite
samval-asan: $(OBJS:.o=.c) sv.h
	$(CC) -std=c99 -D_POSIX_C_SOURCE=200809L -g -O1 -fsanitize=address,undefined \
	    -fno-sanitize-recover=all -o $@ $(OBJS:.o=.c) $(LDLIBS)

check: samval samval-asan
	python3 tests/run_tests.py

clean:
	rm -f samval samval-asan $(OBJS)
	rm -rf tests/out

.PHONY: check clean

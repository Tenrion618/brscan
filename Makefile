CC      ?= cc
CFLAGS  ?= -O2 -march=native -Wall -Wextra
BROTLI  ?= -lbrotlidec -lbrotlicommon
# fallback when the distro has no libbrotli-dev: make BROTLI="brotli/c/dec/*.c brotli/c/common/*.c"
LIBS     = -lpthread $(BROTLI)
SRC      = brscan.c scan.c
HDR      = scan.h

all: brscan

brscan: $(SRC) $(HDR)
	$(CC) $(CFLAGS) -o $@ $(SRC) $(LIBS)

clean:
	rm -f brscan

# loopback only, builds its own binaries in /tmp, exits 0 only when all is green
check:
	sh tests/check.sh

.PHONY: all clean check

CC      ?= cc
CFLAGS  ?= -O2 -g
CFLAGS  += -Wall -Wextra -Wpedantic -fstack-protector-strong -fPIE
CFLAGS  += -D_FORTIFY_SOURCE=3 -D_FILE_OFFSET_BITS=64 -D_TIME_BITS=64
LDFLAGS ?=
LDFLAGS += -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack
BROTLI  ?= -lbrotlidec -lbrotlicommon
# fallback when the distro has no libbrotli-dev: make BROTLI="brotli/c/dec/*.c brotli/c/common/*.c"
LIBS     = -lpthread $(BROTLI)
SRC      = brscan.c scan.c
HDR      = scan.h

# release builds stay portable; `make NATIVE=1` is for local benchmarks
NATIVE  ?= 0
ifeq ($(NATIVE),1)
CFLAGS  += -march=native
endif

PREFIX  ?= /usr/local

all: brscan

brscan: $(SRC) $(HDR)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(SRC) $(LIBS)

check: brscan
	./tests/run.sh

# the long loopback matrix: both brotli versions, routes, dedupe, scan mode
check-all: brscan
	sh tests/check.sh

test: check

install: brscan
	install -Dm755 brscan $(DESTDIR)$(PREFIX)/bin/brscan
	install -Dm644 man/brscan.1 $(DESTDIR)$(PREFIX)/share/man/man1/brscan.1

clean:
	rm -f brscan

.PHONY: all check check-all test install clean

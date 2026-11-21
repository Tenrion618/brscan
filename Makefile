CC      ?= cc
CFLAGS  ?= -O2 -march=native -Wall
BROTLI  ?= -lbrotlidec -lbrotlicommon
# fallback when the distro has no libbrotli-dev: make BROTLI="brotli/c/dec/*.c brotli/c/common/*.c"
LIBS     = -lpthread $(BROTLI)
SRC      = brscan.c

all: brscan

brscan: $(SRC)
	$(CC) $(CFLAGS) -o $@ $(SRC) $(LIBS)

clean:
	rm -f brscan

.PHONY: all clean

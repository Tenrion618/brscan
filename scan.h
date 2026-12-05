#ifndef BRSCAN_SCAN_H
#define BRSCAN_SCAN_H

#include <brotli/decode.h>

#define BRSCAN_VERSION "0.3.0"

// 1.2.0 headers predate the block switch code, the number is stable
#ifndef BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH
#define BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH (-17)
#endif

int scan_main(int argc, char **argv);
void scan_set_full(int on);

#endif

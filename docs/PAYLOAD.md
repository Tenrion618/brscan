# payload

The trigger is a brotli stream followed by a 127 byte tail. `gen` builds it
deterministically:

    stage1  23068693 bytes
    stage2       127 bytes
    total   23068820 bytes

    sha256  98ec777fc3500c74dc090df301e3fa672390e0fbc9874f176463cd90411e0e8a

The last three bytes of stage1 are zero alignment. They belong to stage1, not to
stage2; moving the boundary by even three bytes breaks the trigger. The server
sends stage1, waits `HOLDMS`, then sends stage2 in 16 byte chunks with a
`TAILMS` pause between them. The pause is what lets the decoder accept the block
switch before the next command arrives.

## what is inside

The stream opens a brotli window, emits 2^24 commands, and ends with a block
switch that selects distance symbol 184. In 1.2.0 the switch is accepted and the
copy distance points past the ring buffer; the decoder keeps reading memory and
writes it out. In 1.2.1 the switch is rejected with
`BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH` (-17) after 5098 decoded bytes.

The command count matters. With fewer than 2^24 commands the decoder never
reaches the switch and fails around 5500 bytes without the leak.

## stage2

The 127 byte tail is reproduced byte for byte from the public PoC
[MchinaMd57764/CVE-2026-111497-PoC](https://github.com/MchinaMd57764/CVE-2026-111497-PoC)
(MIT). Two variants exist there: the native decoder crashes at about 5119 bytes,
while the Apple CFNetwork path returns 8391286 bytes. `brscan` uses the CFNetwork
variant because it gives a stable length verdict.

Do not prepend a magic header to the stream. Brotli would try to decode it. A
sidecar file or a length and hash check is the way to tag a payload; `serve`
already checks the tail when the file has the default length.

## invariants

- `stage1_len = payload_len - 127` for the built-in payload
- stage2 starts with `00 00 00 00 00 00 00 08`
- total length is exactly 23068820
- the stream is sent chunked; `Content-Length` breaks the trigger
- stage1 is sent in one piece, then the pause, then 16 byte tail chunks

Русская версия: [PAYLOAD.ru.md](PAYLOAD.ru.md).

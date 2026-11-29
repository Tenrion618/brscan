# trigger internals

This is the part the public PoC writeups leave out: why the decoder keeps
going after a bad block switch, which state is lost, and what the two observed
body lengths actually mean.

## the unchecked status

In vulnerable `c/dec/decode.c` (upstream parent `34f020f`) the helper returns a
plain `BROTLI_BOOL`:

```c
static BROTLI_INLINE BROTLI_BOOL DecodeBlockTypeAndLength(
    int safe, BrotliDecoderState* s, int tree_type) {
  brotli_reg_t max_block_type = s->num_block_types[tree_type];
  ...
  if (max_block_type <= 1) {
    return BROTLI_FALSE;
  }
```

Stage1 sets `num_block_types` to 1 for literals and distances, so those
block-type trees are skipped. A later switch for one of them takes that early
return. The wrappers pass the `FALSE` up, but `ProcessCommandsInternal()` calls
them through the old macro whose fast path throws the result away:

```c
#define BROTLI_SAFE(METHOD)                       \
  {                                               \
    if (safe) {                                   \
      if (!Safe##METHOD) {                        \
        result = BROTLI_DECODER_NEEDS_MORE_INPUT; \
        goto saveStateAndReturn;                  \
      }                                           \
    } else {                                      \
      METHOD;                                     \
    }                                             \
  }

BROTLI_SAFE(DecodeCommandBlockSwitch(s));
BROTLI_SAFE(DecodeDistanceBlockSwitch(s));
BROTLI_SAFE(DecodeLiteralBlockSwitch(s));
```

In safe mode `FALSE` is reported as `NEEDS_MORE_INPUT`. The only write-back on
that path is `s->pos = pos; s->loop_counter = i;` — no error is recorded and no
bits are consumed. Decoding resumes at the same command with stale block
lengths and attacker-controlled bits interpreted as a block type.

The backward copy then uses a corrupted position:

```c
int src_start = (pos - s->distance_code) & s->ringbuffer_mask;
uint8_t* copy_dst = &s->ringbuffer[pos];
uint8_t* copy_src = &s->ringbuffer[src_start];
memmove16(copy_dst, copy_src);
memcpy(copy_dst + 16, copy_src + 16, (size_t)(i - 16));
```

`copy_dst` can leave the ring buffer. `UnwrittenBytes()` and `WriteRingBuffer()`
derive the amount to emit from the same `s->pos`, so the same corruption can
also make the decoder hand out bytes outside the ring buffer.

The fix in `0ed4268a4401abcb4472096340477cf4af7d1a2b` changes the helpers to
return `BrotliDecoderErrorCode`, adds code `-17`
(`BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH`) for `max_block_type <= 1`, and
replaces the macro with `BROTLI_SAFE_WITH_STATUS`, which propagates the real
status. Apple shipped the same check in 27.2.1 (advisory 149715).

## why the pause matters

A single buffer with both stages concatenated does not crash. Stage1 must be
fully consumed first: the decoder drains the ring buffer, stores the leftover
bit-reader bytes (at most 8) in `s->buffer.u8`, sets `*available_in` to 0 and
returns `NEEDS_MORE_INPUT`. Its state stays in the `COMMAND_*` family. Stage2
then re-enters the same BlockSwitch and drives the corrupted copy. The server
sends stage1 in 1 MiB chunks, waits `hold` ms, then writes the 127-byte tail in
16-byte chunks with `tail` ms between them; a proxy that coalesces them erases
the primitive.

## stage2 layout

The 127-byte tail is fixed except for four bytes:

| offset | value | meaning |
| --- | --- | --- |
| `0x07` | `08` | command bit pattern |
| `0x0b..0x0e` | `28 ff 00 00` or `28 00 00 00` | destination offset `d`, little endian |
| `0x0f`, `0x13`, `0x17` | `ff ff ff 7f` × 3 | `INT32_MAX` fields |
| rest | `00` | padding |

`gen --variant leak` uses `d = 0x28ff` (the default here);
`gen --variant crash` uses `d = 0x2800`. `serve --variant` must match the
payload, because the built-in tail check compares those bytes. Other published
`d` values (`0x2400`, `0x2a00`, `0x60000000`) either stay inside the decoder's
own slot or fault before the copy; none of them produced a controlled write
outside it.

## 5098, 5119 and 8391286

- **5098** — stage1 alone decodes to exactly this many bytes and then parks on
  `NEEDS_MORE_INPUT`. Patched 1.2.1 rejects stage2 at the same point with code
  `-17`.
- **5119** — native vulnerable decoder faults about 21 bytes into stage2, when
  the backward copy reaches unmapped memory. This is an out-of-bounds write /
  denial of service on that build.
- **8391286** — with `d = 0x28ff` the address stays mapped on the CFNetwork
  path. The stream ends normally and the decoder returns 8,386,188 bytes more
  than stage1 alone. That is an out-of-bounds read; it is not evidence of a
  controlled write on that path.

The browser page cancels after 6 KB, so a phone reports 10495 or 1053674
depending on how much the stream buffered before the cancel. Both are above the
5200 threshold. Open `?full=1` to read to the end instead (12 MB cap) and check
for the 8391286-byte body.

## what is proven

- Unchecked status in vulnerable Brotli; `-17` added upstream and backported.
- Two stages must be delivered separately.
- Stage1 decodes to 5098 bytes; patched decoders reject stage2 with `-17`.
- ASan invalid write in `memmove16` on the native build; MTE crash in
  `WebKit.Networking` on vulnerable iOS.
- The oversized 8391286-byte body over `fetch()`, with three matching runs and
  canary controls showing the decode happens outside the page process. On
  iOS 27.2 (24B119) this server reproduced it twice with `?full=1`, `err=0`.

## what is not proven

- No code execution, control-flow hijack, PAC bypass or kernel compromise.
- No controlled write into a neighbouring live object over the network path;
  writes outside the decoder's own allocation end in a crash.
- No extraction of a chosen secret. Published attempts with secret-bearing
  responses did not land the window on the target objects.
- The 5119 figure is a fault point, not an authoritative stream length; it
  moves with the build and chunking.

## reproduce here

    ./brscan gen --variant leak leak.bin
    ./brscan gen --variant crash crash.bin
    ./brscan serve --variant leak leak.bin 8088 4
    ./brscan probe http://127.0.0.1:8088/oob?force=1

The default payload is the leak variant. With a vulnerable libbrotli the local
`probe` dies at 5119; with 1.2.1 it reports 5098 and code `-17`.

## sources

- https://github.com/google/brotli/commit/0ed4268a4401abcb4472096340477cf4af7d1a2b
- https://github.com/google/brotli/blob/34f020f/c/dec/decode.c
- https://github.com/MchinaMd57764/CVE-2026-111497-PoC
- https://github.com/SKVLENT/iOS27-Research-Exploits
- https://support.apple.com/en-us/149715

Русская версия: [ANALYSIS.ru.md](ANALYSIS.ru.md).

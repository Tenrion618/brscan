# brscan

Detector for CVE-2026-111497. One HTTP request, a 23 MB brotli stream, verdict by
the length of the decoded body. C, single file, one dependency (libbrotlidec, and
only for `probe`).

Русская версия: [README.ru.md](README.ru.md).

A vulnerable decoder answers the stream with 8 391 286 bytes where a patched one
stops at 5 098: the block switch overrides the distance, the copy runs past the
ring buffer, and the decoder keeps reading whatever memory follows it. 1.2.1
rejects the switch with code -17 (`0ed4268a`, "Detect and report invalid stream
earlier") and returns the same 5 098 as before, so the two differ by 1600x. No
exploit is needed to tell them apart, only the length.

The CVE is rated 9.2 (CVSS 4.0, CNA Google, affected 1.0.3 - 1.2.0, fixed in
1.0.10, 1.1.1, 1.2.1) and has been on CISA KEV since 27 October. Apple patched it
in 27.2.1, 26.7.3 and 18.7.12 on 9 November. Google notes the corrupter can lead
to RCE; Apple files it under memory corruption.

## build

    apt install libbrotli-dev
    make

## payload

23 MB does not belong in a repo, so it is generated:

    ./brscan gen payload.bin
    wrote payload.bin
    stage1 23068693, stage2 127, total 23068820

The stream is identical every time, so the file only has to exist once.

## server

    ./brscan serve payload.bin 8088 4
    ./brscan serve 8088                 # build in memory, no file
    ./brscan serve - 8088 4             # same, explicitly

arguments are `[payload|-] [port] [workers]`. A bare number in the first position
is taken as the port. `-` builds the stream into a sealed memfd
(`F_SEAL_SHRINK|GROW|WRITE`) and keeps it there; with a file the same bytes are
read into memory at startup anyway, memfd only removes the file from the picture.

Workers share the port through `SO_REUSEPORT`, each with its own epoll, its own
client pool and its own timerfd queue for the pauses. The pool grows in chunks of
128 structs, so an idle worker costs nothing and the hot path never calls malloc. The body leaves through
`sendfile()` from the page cache, so memory is one buffer for all connections.
Descriptors are raised to `workers * 20000` when the limit allows, and a spare
descriptor keeps the accept loop alive at `EMFILE`.

| route | |
|---|---|
| `/oob` | the probe: chunked, 23 MB, stage2 in 16 byte pieces with a pause |
| `/report?len=N` | clients send the length here, it lands in the log |
| `/brscan.js` | drop-in page snippet |
| `/stats` | counters |
| `/` | page that runs the probe on load |

by hand (curl speaks br):

    curl -s --compressed http://host:8088/oob?force=1 | wc -c
    5098        # patched
    8391286     # vulnerable

any `force=` skips the dedupe and the UA filter. Without it a repeat from the
same ip and ua gets 204 and the log says `SEEN`, because spending 23 MB twice on
the same client is pointless. Seen pairs are kept six hours.

The page and `/brscan.js` stop pulling at 6 KB and keep what they got: a patched
decoder never gets past 5172 bytes, so anything above that already means the
switch was accepted. A vulnerable visitor therefore costs about a megabyte
instead of 23, and the verdict arrives without waiting for the end of the stream.

## probe

    ./brscan probe http://127.0.0.1:8088/oob?force=1

fetches the stream and decodes it with the local libbrotli. A patched build
prints `5098`, `brotli code -17` and `patched`. 1.2.0 dies inside the decoder
instead; a SIGSEGV handler on an alternate stack reports how far it got and exits
0, so an old build is a normal result and not a crash of brscan. Chunks are read
by the length they announce, a socket read boundary would otherwise drop the
trailing CRLF into brotli data.

## numbers

loopback, Intel Ultra 9 275HX, four workers:

    one probe        190 ms, 120 MB/s
    64 parallel      207 probes/s
    256 parallel     318 probes/s

160 of those 190 ms are the pauses in the tail, they disappear on a real link.
The server is not the bottleneck there, memory bandwidth and the uplink are.

## limits

- the 23 MB does not shrink. CFNetwork ignores `Content-Encoding: br, gzip`
  whatever the spelling, `Content-Length` instead of chunked breaks the trigger
  (body comes back 5172 bytes), HTTP/1.0 with EOF just hangs. Only chunked with a
  pause between the stages works.
- fewer than 2^24 commands do not work either: at any other size the decoder
  never reaches the switch and fails silently, around 5 500 bytes.
- the 20 ms pause in the tail has to stay longer than whatever coalesces the
  stream: a proxy that glues segments for 10 ms still works, 15 ms already cuts
  the leak at 5 119 bytes. That is the whole margin.
- the body has to be split at a fixed offset: the 127 byte tail starts right
  after the stream, and the three alignment bytes in front of it belong to
  stage1. Shifting that boundary by even three bytes breaks the trigger, which is
  what the 16 byte steps and the stage1 length in the payload are for.
- the UA filter lets `iPhone OS` below 27.2 and Android through, everything else
  gets 204. Safari freezes its UA at 18_7, so it only screens non-safari clients.
- 100 Mbit gives 0.78 probes a second, a million addresses is 192 days. A
  gigabit is 28 days, ten gigabits 3 days. 13 million addresses is 300 TB of
  traffic either way, the size of the stream decides.

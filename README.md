# brscan

Detector for CVE-2026-111497. One HTTP request, 23 MB of brotli, verdict by the
length of the decoded body. C, single file, one dependency (libbrotlidec, and
only for `probe`).

A vulnerable decoder answers the PoC stream with 8 391 286 bytes where a patched
one stops at 5 098: the block switch overrides the distance, the copy runs past
the ring buffer, and the decoder keeps reading whatever memory follows it.
1.2.1 rejects the switch with code -17 (`0ed4268a`, "Detect and report invalid
stream earlier") and returns the same 5 098 as before. A 1600x difference
between the two, hard to get wrong, and no exploit is needed to detect.

CVE is rated 9.2 (CVSS 4.0, CNA Google, affected 1.0.3 - 1.2.0, fixed in 1.0.10,
1.1.1, 1.2.1) and was on CISA KEV since 27 October. Apple patched it in 27.2.1,
26.7.3 and 18.7.12 on 9 November.

## build

## check

    make check

loopback only, ports 8401-8404, about a minute and a half. Builds both
variants in a temp dir - one against the bundled 1.2.0 sources (BROTLI_SRC,
default /home/user/build/brotli) that must crash and say `vulnerable`, one
against the system 1.2.1 that must say `patched` - then checks payload
reproducibility against the reference md5, the routes, dedupe, keep-alive and
descriptor growth. Nothing is written into the repo.

## payload

23 MB does not belong in a repo, generate it:

    ./brscan gen payload.bin
    wrote payload.bin
    stage1 23068693, stage2 127, total 23068820

## server

    ./brscan serve payload.bin 8088 4

port and worker count. Workers share the port through SO_REUSEPORT, each has its
own epoll. The body leaves through `sendfile()` straight from the page cache, so
memory is one buffer for all of them, not one per connection.

| route | |
|---|---|
| `/oob` | the probe, chunked, 23 MB, stage2 in small pieces |
| `/report?len=N` | clients report the length here, lands in the log |
| `/brscan.js` | drop-in page snippet |
| `/stats` | counters |
| `/` | page that runs the probe on load |

check by hand (curl speaks br):

    curl -s --compressed http://host:8088/oob?force=1 | wc -c
    5098       # patched
    8391286    # vulnerable

any `force=` skips the dedupe and the UA filter; without it a repeat from the
same ip and ua gets 204 and the log says `SEEN`, since spending 23 MB twice is
pointless.

## probe

    ./brscan probe http://127.0.0.1:8088/oob?force=1

fetches and decodes with the local libbrotli. A patched build prints `5098` and
`patched`, 1.2.0 dies inside the decoder, which the SIGSEGV handler reports
before exiting 0. Chunks are read by the length they announce, a socket read
boundary would otherwise drop the trailing CRLF into brotli data.

## numbers

loopback, Intel Ultra 9 275HX, four workers:

    one probe        190 ms, 120 MB/s
    64 parallel      207 probes/s
    256 parallel     318 probes/s

160 of those 190 ms are the tail pauses, they disappear on a real link. The
server is not the bottleneck, memory bandwidth and the uplink are.

## limits

- 23 MB does not compress down. CFNetwork ignores `Content-Encoding: br, gzip`
  whatever the spelling, `Content-Length` instead of chunked breaks the trigger
  (body comes back 5172 bytes), HTTP/1.0 with EOF just hangs. Only chunked with
  a pause between the stages works.
- fewer than 2^24 commands do not work either: at any other size the decoder
  never reaches the switch and fails silently.
- the UA filter lets `iPhone OS` below 27.2 and Android through, everything else
  gets 204. Safari freezes its UA at 18_7, so it only screens non-safari
  clients.
- 100 Mbit gives 0.07 million probes a day, a million addresses is 192 days.
  A gigabit is 28 days, ten gigabits 3 days.

## todo

- [ ] shrink the stream, the 11 bit distance code is the expensive part
- [ ] run it against 27.2.1, only 27.2 is tested live so far
- [ ] send stage1 without the intermediate window, 10 Gbit already feels it

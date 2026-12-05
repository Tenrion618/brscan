# changelog

## unreleased

- serve: `/healthz`, `--lan`, startup links and `--hold`/`--tail` defaults
- serve: the UA filter follows 27.2.1, 26.7.3 and 15.8.3; 27.3 beta stays probed
- scan: a vulnerable verdict needs the full read length, hostnames work as
  targets, and JSONL escapes control characters
- probe/scan: decoder loops stop when the library makes no progress

## 0.3.0 (29 November 2026)

- scan: replace fork-per-target with long-lived workers connected by
  `SOCK_SEQPACKET`; results are written by the parent, so a crashed decoder
  cannot lose or interleave a verdict
- scan: `epoll` plus `signalfd` instead of a 5 ms tick loop
- scan: smooth global rate limit capped at 10 tokens, `force=1` on every
  request so one target costs one connect
- scan: seeded permutation of the target space, `--shard k/n --seed S` for
  multi-host runs
- scan: `--country`, `--world`, `--exclude`, `--zone-dir`, `--refresh-zones`,
  `--include-private`; ipdeny zones are cached, bogons are dropped, and mass
  scans require `--authorized`
- scan: merge overlapping ranges, drop the 16M target cap, store resume hashes
  instead of URL strings
- scan: three modes; `clients` and `services` print a link and instructions
  when an IP scan cannot answer the question
- scan: `--port` for bare IPs, `--contact` in User-Agent, absolute deadline,
  128 KB reads, `AI_NUMERICHOST` for literals, SIGTERM drain, strict number
  parsing, IPv6-with-port parsing
- gen/serve: `--variant crash|leak` selects the stage2 destination offset;
  the leak variant (0x28ff) stays the default
- serve: `full=1` reads the stream to the end with a 12 MB cap
- serve: `hold=` and `tail=` query parameters vary the stage pause, the page
  forwards its query string, and verdict logs carry the variant, elapsed time
  and report errors
- serve: `--json-log FILE` writes probe and verdict events as JSON lines, and
  `report FILE` summarizes them by variant
- probe/scan: `--full` keeps decoding past the verdict, records the final
  length and adds `full=1` to scan output
- scan: bracketed IPv6 addresses as single targets; overlapping URLs and ranges
  no longer double-free their source entries
- tools: `candidates.py` converts Censys and Shodan exports into target lists
- docs: English and Russian scan guides with speed numbers and a ZMap/masscan
  pipeline
- docs: device testing guide with a USB backup, timing matrix, negative
  control and recovery steps
- docs: trigger analysis with the unchecked status, stage2 byte layout and the
  boundary between the write, the read and the unproven claims

## 0.2.0

- fix the client pool chunk boundary: `active_clients` could overflow by up to
  96 entries when `MAXCONN` was not a multiple of `POOLCHUNK`
- keep the hold queue sorted by deadline; a 20 ms tail behind a 40 ms stage
  pause used to wait for the stage pause
- dual-stack listener, `--bind`, `--port`, `--workers`, `--trust-proxy`
- strict command dispatch, `--help`, `--version`, unknown options exit 2
- probe: non-blocking connect, 30 s deadline, 16 MB output limit, exit 3 for
  timeout and for a crash before the trigger
- rate-limit `/oob` and `/report`; `force` is limited separately
- browser page asks before it starts; `/brscan.js` is opt-in and reports its
  own origin
- payload tail check for files with the default length
- 64-bit monotonic timestamps, sanitized header values, accept burst cap
- hardening flags in the Makefile, portable release builds
- tests, CI, Dockerfile, systemd unit, nginx example, man page
- readme: fix the Apple versions, the UA filter description and the bandwidth
  table; add references, timeline and payload provenance

## 0.1.0

First cut: payload builder, `serve`, `probe`, browser page, dedupe, timerfd
pauses, `sendfile` from a sealed memfd.

Русская версия: [CHANGELOG.ru.md](CHANGELOG.ru.md).

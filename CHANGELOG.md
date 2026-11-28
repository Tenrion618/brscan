# changelog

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

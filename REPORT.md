# `brscan scan` report

Mass scanning subcommand: `scan.c` + `scan.h`, in `brscan.c` only
argv parsing and dispatch, in `Makefile` - `scan.c` in the build.

    ./brscan gen payload.bin
    setsid --fork ./brscan serve payload.bin 8301 2 >/tmp/s.log 1>/dev/null
    ./brscan scan targets.txt -o out.jsonl -c 200 --rate 50 --timeout 10
    # targets.txt: 127.0.0.1:8301
    # out.jsonl: {"host":"127.0.0.1","port":8301,"status":"vuln","bytes":8391286,"error":""}

## What it does

- Input: one target per line. `1.2.3.4`, `1.2.3.0/24`, `10.0.0.1-10.0.3.255`,
  `https://host:port/` (scheme and path ignored, host and port taken). `#` and
  empty lines ignored. `-p` sets the port for targets with no port in them,
  default 80. /24 and larger ranges expand; keep them off by default in anything
  you release, that's how you end up scanning the internet by accident.
- Fork pool (`-c`, default 200). Each fork holds a persistent brotli decoder
  and a small fd table; one target = connect, send GET, feed bytes until the
  verdict. A vulnerable decoder grows past the buffer and the fork dies with
  SIGSEGV, the parent marks the target `vuln` and respawns the slot.
- Verdict by bytes decoded:
  - `vuln` - decoded > 4,195,643 bytes, or the fork died on SIGSEGV/BUS/ABRT
  - `patched` - clean end of stream and total <= 4,195,643
  - `filtered` - connect/timeout/write error before the first payload byte
  - `error` - anything else (bad brotli, unexpected code, no answer)
- `-o out.jsonl` - one JSON line per target, `--resume` reads it and skips
  already finished targets. The output is append-only and flushed by line.
- `--rate n` - global limit on connect starts per second across the whole pool.
  0 = no limit.
- `--timeout s` - per-target deadline (default 10). No data in 10s = `filtered`
  or `error` depending on the stage.

## What I tested on loopback

Brotli 1.2.0 built from `/home/user/build/brotli` (current, 1.2.1), vulnerable
binary against it. Patched binary against system 1.2.1.

| server / decoder build | result |
|---|---|
| `brscan serve` + vulnerable 1.2.0 build | `127.0.0.1:8301 vuln 8391286` |
| `brscan serve` + patched 1.2.1 build | `127.0.0.1:8301 patched 5098` |
| closed port | `error`, `connect: Connection refused` |
| HTTP/1.1 200 text/html (not brotli) | `error` (decoder error) |
| garbage with `Content-Encoding: br` | `error` (decoder error) |
| `--resume` on a half-done jsonl | skips finished, appends the rest |

Brscan against itself (`serve` on 8301): with the 1.2.0 build the probe process
got SIGSEGV at ~8,391,286 bytes, the slot reported `vuln` and respawned. With
1.2.1 it finished cleanly at 5,098 and reported `patched`. Same result in a
manual build and through `brscan scan`.

Rate: `--rate 5` on 10 loopback targets took ~1.9s, so the cap is enforced.
Resume: ran 5 targets, killed, ran again with `--resume` - no duplicates in the
output, total 10 lines.

## Edges / what to watch

- `--rate` is enforced in the parent, so it is global across forks, not per
  fork. A fork that stalls on a slow server still occupies a slot until
  `--timeout`.
- The parent respawns a fork on SIGSEGV/SIGBUS/SIGABRT and on unexpected exit.
  A fork that dies during connect/write before any payload is treated as
  `error` for that target and the slot is recycled.
- Ranges expand in memory. A /16 is 65k targets - fine. A /8 is 16M targets;
  don't feed it as a single huge pre-expanded file, generate or shard it.
  The operator is responsible for scope.
- Verdict by 5,098 is as fragile as the detector itself: a different brotli
  stream of about 5,098 bytes that ends cleanly would also be called `patched`.
  This is the same tradeoff as `probe`.
- The report line is the same format the summary in REPORT.md used. No
  extra fields beyond host, port, status, bytes, error.

## Files

- `scan.c` - the scanner, fork pool, target parser, jsonl/resume, rate limit.
- `scan.h` - `scan_main()` declaration.
- `brscan.c` - dispatches `scan` to `scan_main()`.
- `Makefile` - builds `scan.c`.
- `REPORT.md` - this file.
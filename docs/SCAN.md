# scan

`scan` probes a list of hosts. The scanner lives in `scan.c`; `brscan.c` only
parses the command and calls `scan_main()`.

    ./brscan scan targets.txt -o out.jsonl -c 200 --rate 50 --timeout 10

One target per line: `1.2.3.4`, `1.2.3.0/24`, `10.0.0.1-10.0.3.255`, or an
`http://host:port/` URL. Scheme and path are ignored. `#` and blank lines are
skipped. Ranges expand in memory before the pool starts.

Each target runs in a forked child with its own decoder. A vulnerable decoder
dies inside the child; the parent records `vuln` and reuses the slot.

| verdict | condition |
|---|---|
| `vuln` | decoded more than 4,195,643 bytes, or the child died on a signal |
| `patched` | clean end of stream, at most 4,195,643 bytes |
| `filtered` | connect, write or timeout before the first payload byte |
| `error` | anything else |

`-o out.jsonl` appends one JSON line per target. `--resume` skips hosts already
in that file. `--rate` caps connect starts across the whole pool, not per slot.
`--timeout` is a per-target deadline in seconds, default 10.

A /16 is fine. A /8 is 16M targets and should be sharded. Scope is the
operator's responsibility.

Русская версия: [SCAN.ru.md](SCAN.ru.md).

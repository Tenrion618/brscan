# scan

`scan` probes endpoints that serve the CVE-2026-111497 stream. The scanner
lives in `scan.c`; `brscan.c` only parses the command.

## modes

    ./brscan scan --mode servers   # default
    ./brscan scan --mode clients
    ./brscan scan --mode services

`servers` needs targets. `clients` prints a link and the exact steps: browsers
and phones do not listen on a port, so an IP scan cannot find them. `services`
explains why a remote decoder gives no reliable verdict and points at local
PoCs. Both fallback modes exit 0 and make no connections.

## targets

    ./brscan scan targets.txt -o out.jsonl -c 64 --rate 50 --timeout 10
    ./brscan scan --full targets.txt -o out.jsonl
    ./brscan scan --country RU,DE --authorized --rate 20 -c 64
    ./brscan scan --world --authorized --exclude bad.txt -c 64

One target per line: `1.2.3.4`, `1.2.3.0/24`, `10.0.0.1-10.0.3.255`, `host`,
`host:port`, `[2001:db8::1]:port`, or `http://[2001:db8::1]:port/path`.
Scheme and path are ignored for range entries; IPv6 CIDRs are not supported,
list the addresses instead. Hostnames are resolved by the scanner; a bare name
uses `--port` (80 by default). `#` and blank lines are skipped. Overlapping
ranges are merged before the run so one address never costs two 23 MB probes.

Ranges are not materialized: `struct src` holds `[lo,hi]` and the counter is
mapped to an address at dispatch time. A `/8` costs one entry, not 16M. The
counter is 64-bit, so the old 16M cap is gone.

Country modes fetch zone files from
`https://www.ipdeny.com/ipblocks/data/countries/` and cache them in
`$HOME/.cache/brscan/zones`. `--zone-dir` moves the cache, `--refresh-zones`
re-downloads it. `curl` and `tar` must be installed. `--world` uses
`all-zones.tar.gz`. RFC1918, loopback, link-local, multicast, 240/4 and the
TEST-NET blocks are dropped automatically; `--include-private` keeps them.
`--exclude` takes a file of CIDRs, one per line. Mass scans require
`--authorized`.

`--dry-run` counts the targets after zone loading, exclusion and shard split,
and prints a few URLs. Use it before a large run to check the scope.

## feeding it from a port scan

`scan` makes a full request for every target. Do not point it at `0.0.0.0/0`
and hope for the best. Find hosts with the port open first, then feed only
those; a bare IP in the list takes `--port`.

    zmap -p 8088 -r 10000 -o open.txt <cidr>
    brscan scan open.txt --port 8088 -c 256 --rate 1000 --authorized

    masscan -p8088 <cidr> --rate 10000 -oL open.txt
    brscan scan open.txt --port 8088 -c 256 --rate 1000 --authorized

ZMap and masscan do the stateless discovery orders of magnitude faster than a
stateful HTTP probe can. Keep their rate below what the target networks can
absorb, set a contactable rDNS/WHOIS and a `security.txt`, and use
`--shard k/n --seed S` when one host is not enough. Shodan and Censys can also
supply candidate hosts, but their APIs are rate-limited and need a key.

`tools/candidates.py` converts an existing Censys or Shodan export into that
target list. It makes no API calls and needs only Python 3:

    python3 tools/candidates.py censys hosts.json > targets.txt
    python3 tools/candidates.py shodan -o targets.txt matches.json

Censys reads `result.hosts[].ip` and `services[].port`; Shodan reads
`matches[].ip_str` and `port`. A bare list of records and a `hits` array work
too. Addresses are validated, duplicates are dropped, and IPv6 is bracketed.
Filter the export to the ports you are authorized to probe before the scan.

## ordering and shards

Targets are visited in a seeded permutation of the counter space. The low bits
of an odd multiply plus xorshifts are a bijection on 2^k; cycle walking maps
that back to `[0,total)` without a table. Random order spreads load instead of
sweeping one subnet at a time.

    host1: ./brscan scan --world --authorized --shard 1/8 --seed 12345 -c 64
    host2: ./brscan scan --world --authorized --shard 2/8 --seed 12345 -c 64
    ...

Shards take disjoint counter ranges. Seed, shard count and the target set must
match on every host; changing the zone files between runs changes the mapping.

## workers and rate

Each target runs in a long-lived worker process. The decoder state, the 128 KB
read buffer and the signal handlers live in the worker. A vulnerable decoder
dies inside it; the SIGSEGV handler writes the result over a `SOCK_SEQPACKET`
socket and exits. The parent respawns that worker. Results are formatted and
written by the parent only, so a crash cannot lose or interleave a line.

The parent uses `epoll` on the worker sockets plus a `signalfd`. There is no
fixed tick loop. `--rate` is a smooth token bucket refilled on every pass,
capped at 10 tokens so a saturated pool cannot build a burst. One token is one
target start. The request always carries `force=1`, so there is no second
connect after a 204 and the documented rate is the real connect rate.

`--contact TEXT` puts a contact string in the User-Agent. Set it to a URL or
mail address when scanning networks you do not own. Keep the rate low enough
that the owner can reach you.

## verdicts and output

| verdict | condition |
|---|---|
| `vuln` | decoded at least 8,387,190 bytes (the full read minus 4 KB), or the worker died after 5,000 decoded bytes |
| `patched` | block-switch error (-17), or a clean end at 5,098 ± 64 bytes |
| `error` | connect/read/protocol failure, or anything outside those windows |

Verdicts go to stdout and, with `-o`, to an append-only jsonl file. `--resume`
loads URL hashes from that file and skips matches; new verdicts are added as
they arrive. The set stores only 64-bit hashes, about 16 bytes per URL at load
factor 0.5, so a ten-million-line resume file stays under 200 MB. Hash
collisions are possible in theory and are treated as already-scanned.

By default the decoder stops as soon as the verdict is clear. `--full` keeps
reading to the end with a 9,391,286-byte cap, so a vulnerable endpoint reports
the full 8,391,286 bytes instead of a partial length. Every line then carries
`"full":1`. `probe --full` does the same for one URL and prints the final length.

## limits

- 23 MB per live endpoint is irreducible. The switch sits at the end of stage1,
  so the whole stream has to be received and decoded.
- Decoder CPU is about 0.3 s per probe. On 24 cores the pool saturates near
  67 probes/s; more workers add scheduling overhead.
- `MAXCONC` is 4096 workers. Each one keeps a 128 KB buffer, so size the host
  accordingly.
- DNS is bounded by `--timeout` only after resolution. Numeric targets use
  `AI_NUMERICHOST` and never hit a resolver; hostname targets do resolve.
- IPv4 only for ranges. Bracketed IPv6 addresses work as single targets,
  with or without an explicit port.
- Output writes are not retried on ENOSPC; a full disk stops the run.

Русская версия: [SCAN.ru.md](SCAN.ru.md).

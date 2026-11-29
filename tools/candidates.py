#!/usr/bin/env python3
"""Convert Censys or Shodan host exports into a brscan target list.

The adapters read a JSON export from a file or stdin and write unique
"address:port" lines, which are accepted by `brscan scan`. No API calls are
made: export the results with the provider's own CLI or web UI first.

    python3 tools/candidates.py censys hosts.json > targets.txt
    python3 tools/candidates.py shodan --out targets.txt matches.json

Censys Search v2 hosts use `result.hosts[].ip` and `services[].port`.
Shodan search results use `matches[].ip_str` and `matches[].port`.
Both adapters also accept a bare list of records and a `hits` array.
"""

import argparse
import ipaddress
import json
import sys


def records(doc, kind):
    if isinstance(doc, dict):
        if kind == "censys":
            result = doc.get("result", doc)
            if isinstance(result, dict):
                for key in ("hosts", "hits"):
                    if isinstance(result.get(key), list):
                        return result[key]
        for key in ("matches", "hosts", "hits", "results"):
            if isinstance(doc.get(key), list):
                return doc[key]
    if isinstance(doc, list):
        return doc
    raise ValueError("no host records found in the JSON input")


def addresses(rec, kind):
    if not isinstance(rec, dict):
        return
    if kind == "censys":
        addr = rec.get("ip")
        services = rec.get("services") or [{}]
    else:
        addr = rec.get("ip_str") or rec.get("ip")
        services = [rec]
    if not addr:
        return
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return
    host = f"[{ip}]" if ip.version == 6 else str(ip)
    ports = set()
    for service in services:
        if isinstance(service, dict):
            try:
                port = int(service.get("port", 80))
            except (TypeError, ValueError):
                port = 80
            if 1 <= port <= 65535:
                ports.add(port)
    for port in sorted(ports) or {80}:
        yield f"{host}:{port}"


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("kind", choices=("censys", "shodan"))
    ap.add_argument("input", nargs="?", default="-", help="JSON export, default stdin")
    ap.add_argument("-o", "--out", help="target list, default stdout")
    args = ap.parse_args()

    if args.input == "-":
        doc = json.load(sys.stdin)
    else:
        with open(args.input, encoding="utf-8") as f:
            doc = json.load(f)

    seen = set()
    lines = []
    for rec in records(doc, args.kind):
        for target in addresses(rec, args.kind):
            if target not in seen:
                seen.add(target)
                lines.append(target)

    out = open(args.out, "w", encoding="utf-8") if args.out else sys.stdout
    try:
        for line in lines:
            out.write(line + "\n")
    finally:
        if args.out:
            out.close()

    print(f"wrote {len(lines)} targets from {args.input}", file=sys.stderr)
    return 0 if lines else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, json.JSONDecodeError) as e:
        print(f"candidates: {e}", file=sys.stderr)
        sys.exit(2)

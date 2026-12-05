#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
port=$(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(('127.0.0.1', 0))
print(s.getsockname()[1])
s.close()
PY
)
pid=

cleanup() {
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
    rm -rf "$tmp"
}
trap cleanup EXIT INT TERM

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

make -s

./brscan --help >/dev/null || fail "--help"
./brscan --version | grep -q '^brscan ' || fail "--version"
if ./brscan nonsense >/dev/null 2>&1; then fail "unknown command accepted"; fi

./brscan gen "$tmp/payload.bin" >/dev/null
size=$(wc -c < "$tmp/payload.bin")
[ "$size" = 23068820 ] || fail "payload size $size"
sum=$(sha256sum "$tmp/payload.bin" | cut -d' ' -f1)
[ "$sum" = 98ec777fc3500c74dc090df301e3fa672390e0fbc9874f176463cd90411e0e8a ] ||
    fail "payload hash $sum"

cp "$tmp/payload.bin" "$tmp/bad.bin"
printf '\102' | dd of="$tmp/bad.bin" bs=1 seek=23068704 conv=notrunc status=none
if ./brscan serve --port "$port" "$tmp/bad.bin" 1 >/dev/null 2>&1; then
    fail "bad payload accepted"
fi

./brscan serve --port "$port" --workers 1 >"$tmp/server.log" 2>&1 &
pid=$!

i=0
while [ $i -lt 50 ]; do
    if curl -fsS "http://127.0.0.1:$port/stats" >/dev/null 2>&1; then break; fi
    i=$((i + 1))
    sleep 0.1
done
[ $i -lt 50 ] || { cat "$tmp/server.log"; fail "server did not start"; }

[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/")" = 200 ] ||
    fail "index"
[ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/brscan.js")" = 200 ] ||
    fail "brscan.js"
curl -s "http://127.0.0.1:$port/stats" | grep -q '"probes"' || fail "stats"
curl -s "http://127.0.0.1:$port/healthz" | grep -q '"ok":true' || fail "healthz"

set +e
out=$(./brscan probe --timeout 15000 "http://127.0.0.1:$port/oob?force=1" 2>&1)
rc=$?
set -e
echo "$out"
echo "$out" | grep -q 'decoded ' || fail "probe produced no verdict"
[ "$rc" = 0 ] || [ "$rc" = 1 ] || fail "probe exit $rc"

curl -s --compressed "http://127.0.0.1:$port/oob?force=1" -o "$tmp/body" || true
body=$(wc -c < "$tmp/body")
[ "$body" = 5098 ] || [ "$body" -gt 1000000 ] || fail "decoded body $body"

printf '127.0.0.1:%s\nlocalhost:%s\n' "$port" "$port" >"$tmp/targets"
./brscan scan "$tmp/targets" -c 1 --timeout 15 -o "$tmp/out.jsonl" \
    >/dev/null 2>&1 || fail "scan"
grep -Eq '"verdict":"(patched|vuln)"' "$tmp/out.jsonl" || fail "scan verdict"
grep -q '"host":"localhost' "$tmp/out.jsonl" || fail "scan hostname"

echo "ok"

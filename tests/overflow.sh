#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
pid=
cleanup() {
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
    rm -rf "$tmp"
}
trap cleanup EXIT INT TERM

port=$(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(('127.0.0.1', 0))
print(s.getsockname()[1])
s.close()
PY
)

if cc -O1 -g -DMAXCONN=130 -fsanitize=address -fno-omit-frame-pointer \
      -o "$tmp/brscan-overflow" brscan.c scan.c \
      -lpthread -lbrotlidec -lbrotlicommon 2>/dev/null; then
    san=1
else
    cc -O1 -g -DMAXCONN=130 -o "$tmp/brscan-overflow" brscan.c scan.c \
       -lpthread -lbrotlidec -lbrotlicommon
    san=0
fi

ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 \
    "$tmp/brscan-overflow" serve --port "$port" --workers 1 \
    >"$tmp/server.log" 2>&1 &
pid=$!

i=0
while [ $i -lt 50 ]; do
    if curl -fsS "http://127.0.0.1:$port/stats" >/dev/null 2>&1; then break; fi
    i=$((i + 1))
    sleep 0.1
done
[ $i -lt 50 ] || { cat "$tmp/server.log"; exit 1; }

python3 - "$port" <<'PY'
import socket, sys, time
port = int(sys.argv[1])
socks = []
for i in range(140):
    try:
        socks.append(socket.create_connection(('127.0.0.1', port), timeout=2))
    except OSError as e:
        print('connect', i, e)
        break
print('opened', len(socks))
time.sleep(0.5)
for s in socks:
    s.close()
PY

sleep 0.5
if ! kill -0 "$pid" 2>/dev/null; then
    cat "$tmp/server.log"
    echo "server died" >&2
    exit 1
fi

if [ "$san" = 1 ] && grep -q 'AddressSanitizer' "$tmp/server.log"; then
    cat "$tmp/server.log"
    exit 1
fi

echo "ok"

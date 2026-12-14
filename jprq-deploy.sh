#!/bin/sh
# jprq server deploy (acdn-server: /usr/local/sbin/jprq-deploy).
#
# CI (.github/workflows/build-deploy.yml) pipes the freshly built server binary
# over SSH as user `jprq-deploy`, whose authorized_keys entry forces
#   restrict,command="sudo -n /usr/local/sbin/jprq-deploy"
# so the deploy key can do nothing but this. The script swaps the binary in,
# restarts jprq.service and rolls back to the previous binary if /healthz does
# not answer.
set -eu

BIN=/usr/local/bin/jprq
TMP=$(mktemp /usr/local/bin/.jprq.XXXXXX)
trap 'rm -f "$TMP"' EXIT

head -c 104857600 > "$TMP" # 100 MB cap
if [ "$(head -c 4 "$TMP" | od -An -c | tr -d ' ')" != "177ELF" ]; then
    echo "jprq-deploy: stdin is not an ELF binary" >&2
    exit 1
fi
chmod 755 "$TMP"

cp -p "$BIN" "$BIN.prev"
mv "$TMP" "$BIN"
systemctl restart jprq

for _ in 1 2 3 4 5 6 7 8 9 10; do
    sleep 1
    if curl -fsS --max-time 2 http://127.0.0.1/healthz >/dev/null 2>&1; then
        echo "jprq-deploy: ok $(sha256sum "$BIN" | cut -c1-16)"
        exit 0
    fi
done

echo "jprq-deploy: /healthz failed, rolling back" >&2
cp -p "$BIN.prev" "$BIN"
systemctl restart jprq
exit 1

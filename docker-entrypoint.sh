#!/bin/sh
set -eu

if [ "$(id -u)" = "0" ]; then
    PUID="${PUID:-1000}"
    PGID="${PGID:-1000}"
    DATA_DIR="$(dirname "${CACHE_DB_PATH:-/data/cache.db}")"
    mkdir -p "$DATA_DIR"
    if [ "$(stat -c '%u:%g' "$DATA_DIR")" != "${PUID}:${PGID}" ]; then
        chown -R "${PUID}:${PGID}" "$DATA_DIR"
    fi
    exec gosu "${PUID}:${PGID}" /usr/local/bin/marquee-metadata-relay "$@"
fi

exec /usr/local/bin/marquee-metadata-relay "$@"

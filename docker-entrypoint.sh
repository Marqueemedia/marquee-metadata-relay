#!/bin/sh
set -eu

if [ "$(id -u)" = "0" ]; then
    PUID="${PUID:-1000}"
    PGID="${PGID:-1000}"
    case "$PUID" in
        ''|*[!0-9]*) echo "Invalid PUID: $PUID" >&2; exit 1 ;;
    esac
    case "$PGID" in
        ''|*[!0-9]*) echo "Invalid PGID: $PGID" >&2; exit 1 ;;
    esac
    DATA_DIR="$(dirname "${CACHE_DB_PATH:-/data/cache.db}")"
    mkdir -p "$DATA_DIR"
    if [ -n "$(find "$DATA_DIR" -maxdepth 1 \( ! -user "$PUID" -o ! -group "$PGID" \) -print -quit)" ]; then
        chown -R "${PUID}:${PGID}" "$DATA_DIR"
    fi
    export HOME="$DATA_DIR"
    exec gosu "${PUID}:${PGID}" /usr/local/bin/marquee-metadata-relay "$@"
fi

exec /usr/local/bin/marquee-metadata-relay "$@"

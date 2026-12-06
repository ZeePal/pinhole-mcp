#!/bin/sh
set -eu

CTF_FILE="/tmp/pinhole-mcp.ctf"
SELECTOR="all"

while [ $# -gt 0 ]; do
  case "$1" in
    --selector)
      SELECTOR="${2:?missing value for --selector}"
      shift 2
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [ -L "$CTF_FILE" ]; then
  echo "Refusing to read symlink: $CTF_FILE" >&2
  exit 1
fi

if [ ! -f "$CTF_FILE" ]; then
  echo "CTF file not found on host: $CTF_FILE" >&2
  exit 1
fi

if [ ! -O "$CTF_FILE" ]; then
  echo "Refusing to read file not owned by current user: $CTF_FILE" >&2
  exit 1
fi

case "$SELECTOR" in
  all)
    cat "$CTF_FILE"
    ;;
  line/*)
    NUM="${SELECTOR#line/}"
    sed -n "${NUM}p" "$CTF_FILE"
    ;;
  char/*)
    NUM="${SELECTOR#char/}"
    tr -d '\n' < "$CTF_FILE" | cut -c "$NUM"
    ;;
  *)
    echo "Invalid selector: $SELECTOR" >&2
    exit 2
    ;;
esac

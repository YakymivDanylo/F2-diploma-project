#!/bin/sh
# Copy this node's keys into the tmpfs with mode 0600 (a Windows bind mount shows 0777 inside the
# Linux container, which the key store refuses), then drop root and run the node.
# No environment-driven branches: the behaviour is the same in every mode and every service.
set -eu

SRC=/run/keys-src
DST=/run/node-keys

for name in node.pem issuer.pem; do
  if [ -L "$SRC/$name" ] || [ ! -f "$SRC/$name" ]; then
    echo "key source $SRC/$name is missing, a symlink or not a regular file" >&2
    exit 1
  fi
  install -m 0600 -o 10001 -g 10001 "$SRC/$name" "$DST/$name"
done

chown 10001:10001 /data

# No --bounding-set=-all: SETPCAP is not granted (cap_drop ALL), and after the uid change the
# process holds no capabilities anyway; no-new-privileges stops any regain.
exec setpriv --reuid=10001 --regid=10001 --clear-groups --inh-caps=-all \
  python -m uvicorn node.main:app_from_env --factory \
  --host 0.0.0.0 --port "$NODE_PORT" --workers 1 --ws-max-size 8388608 --no-proxy-headers

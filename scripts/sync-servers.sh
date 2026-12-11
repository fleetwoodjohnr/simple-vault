#!/bin/sh
# Runs the sync tests against real server software: throwaway WebDAV and S3 servers (rclone, in
# podman containers) that only this computer can reach and that are removed afterwards.
# Needs: podman, cargo.
set -eu
cd "$(dirname "$0")/.."
# rclone 1.71, pinned.
image=docker.io/rclone/rclone@sha256:27ab8e572a2e048b68783ce1f27fec4a54a0c2175a3e7e54c33079c67d90fc88
webdav= s3=
trap '[ -z "$webdav" ] || podman rm -f "$webdav" >/dev/null; [ -z "$s3" ] || podman rm -f "$s3" >/dev/null' EXIT
# The credentials are the test's own and protect nothing.
webdav=$(podman run --rm -d -p 127.0.0.1::8080 --entrypoint sh "$image" -c \
  'mkdir -p /data/dav/files && exec rclone serve webdav /data --addr :8080 --user tester --pass test-secret')
s3=$(podman run --rm -d -p 127.0.0.1::8080 --entrypoint sh "$image" -c \
  'mkdir -p /data/vaults && exec rclone serve s3 /data --addr :8080 --auth-key tester,test-secret')
address() { podman port "$1" 8080/tcp | head -n 1; }
for server in "$(address "$webdav")" "$(address "$s3")"; do
  tries=0
  until curl -s -o /dev/null "http://$server/"; do
    tries=$((tries + 1))
    [ "$tries" -lt 50 ] || { echo "no answer from $server" >&2; exit 1; }
    sleep 0.2
  done
done
SIMPLE_VAULT_TEST_WEBDAV="http://$(address "$webdav")/dav/files" SIMPLE_VAULT_TEST_S3="http://$(address "$s3")/vaults" \
  cargo test -p simple-vault-remote real_server -- --ignored --nocapture

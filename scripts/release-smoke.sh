#!/bin/sh
# Runs a release AppImage in a virtual display with a throwaway home (see e2e/release.py).
#   scripts/release-smoke.sh Simple-Vault_0.1.0_linux-x86_64.AppImage [NEW_VERSION]
# With NEW_VERSION it expects the published release information to offer that version, installs it
# and checks the result. The AppImage given is copied, not changed.
# Needs: tauri-driver, WebKitWebDriver, Xvfb, dbus-run-session, python3, ImageMagick.
# The system WebKitWebDriver must match the WebKit inside the AppImage, so run it on the system
# the release was built on (.github/workflows/verify-release.yml); a newer one cannot drive it.
set -eu
repo=$(cd "$(dirname "$0")/.." && pwd)
image=$(realpath "$1")
unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_STATE_HOME
tmp=$(mktemp -d "${TMPDIR:-/var/tmp}/simple-vault-release.XXXXXX")
xvfb= driver=
cleanup() {
  [ -z "$driver" ] || kill -TERM "-$driver" || true
  [ -z "$xvfb" ] || kill "$xvfb" || true
  # A failed run can leave a drive mounted.
  awk -v t="$tmp/" 'index($2, t) == 1 && $3 == "fuse" { print $2 }' /proc/self/mounts | while read -r m; do fusermount3 -u -z -- "$m" || true; done
  # Whatever a test opened (a file manager) may still be writing; leftovers do not fail the check.
  sleep 2
  rm -rf "$tmp/home" "$tmp/unpack" "$tmp/installed.AppImage" || echo "left some files in $tmp"
}
trap cleanup EXIT
mkdir "$tmp/home" "$tmp/unpack" "$tmp/shots"
cp "$image" "$tmp/installed.AppImage"
chmod +x "$tmp/installed.AppImage"
Xvfb -displayfd 3 -screen 0 1400x1000x24 -nolisten tcp 3> "$tmp/display" 2>/dev/null &
xvfb=$!
while [ ! -s "$tmp/display" ]; do sleep 0.2; done
display=":$(cat "$tmp/display")"
start_driver() {
  env -u WAYLAND_DISPLAY -u DBUS_SESSION_BUS_ADDRESS DISPLAY="$display" HOME="$tmp/home" TMPDIR="$tmp/unpack" \
    GDK_BACKEND=x11 WEBKIT_DISABLE_COMPOSITING_MODE=1 APPIMAGE_EXTRACT_AND_RUN=1 \
    setsid dbus-run-session -- tauri-driver --port 4444 >> "$tmp/driver.log" 2>&1 &
  driver=$!
  sleep 3
}
check() { (cd "$repo/e2e" && python3 -B release.py "$tmp/installed.AppImage" "$tmp/shots" "$display" "$@"); }
start_driver
status=0
check ${2:+"$2"} || status=$?
if [ "$status" -eq 0 ] && [ -n "${2:-}" ]; then
  # Quit everything, including the copy the app restarted, and open it afresh.
  kill -TERM "-$driver" || true
  sleep 5
  start_driver
  check "$2" after || status=$?
fi
[ "$status" -eq 0 ] || grep -v MESA "$tmp/driver.log" | tail -n 30
echo "Screenshots: $tmp/shots"
exit $status

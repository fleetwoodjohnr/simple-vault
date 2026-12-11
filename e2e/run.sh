#!/bin/sh
# Drives the real apps through tauri-driver in a virtual X display, with a throwaway home and a
# private D-Bus session, so your own data and keychain are never touched.
#   e2e/run.sh
#   E2E_X11_SHOTS=1 e2e/run.sh    screenshots of the X screen (ImageMagick); WebDriver screenshots
#                                 can hang on Ubuntu 22.04
# Needs: tauri-driver (cargo install tauri-driver), WebKitWebDriver, Xvfb, dbus-run-session, python3, `npm ci`.
set -eu
cd "$(dirname "$0")/.."
unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_STATE_HOME
fix=$(mktemp -d "${TMPDIR:-/tmp}/simple-vault-e2e.XXXXXX")
mkdir -p "$fix/home" "$fix/work"
: > "$fix/pick"
npm run build >/dev/null
# Debug builds: only they accept scripted file dialogs.
cargo build -q -p simple-vault -p simple-vault-reader --features tauri/custom-protocol
target=${CARGO_TARGET_DIR:-$PWD/target}
Xvfb -displayfd 3 -screen 0 1400x1000x24 -nolisten tcp 3> "$fix/display" 2>/dev/null &
xvfb=$!
driver=
trap '[ -z "$driver" ] || kill -TERM "-$driver" || true; kill "$xvfb" || true' EXIT
while [ ! -s "$fix/display" ]; do sleep 0.2; done
env -u WAYLAND_DISPLAY -u DBUS_SESSION_BUS_ADDRESS DISPLAY=":$(cat "$fix/display")" HOME="$fix/home" \
  SIMPLE_VAULT_HOME="$fix/home/sv" SIMPLE_VAULT_E2E_PICK="$fix/pick" GDK_BACKEND=x11 \
  WEBKIT_DISABLE_COMPOSITING_MODE=1 setsid dbus-run-session -- tauri-driver --port 4444 > "$fix/driver.log" 2>&1 &
driver=$!
sleep 3
status=0
x11=; [ -z "${E2E_X11_SHOTS:-}" ] || x11=":$(cat "$fix/display")"
E2E_X11_SHOTS=$x11 python3 e2e/smoke.py "$target/debug/simple-vault" "$target/debug/simple-vault-reader" "$fix/shots" "$fix/work" "$fix/pick" || status=$?
if [ "$status" -ne 0 ]; then
  echo "--- last lines of $fix/driver.log ---"
  grep -v MESA "$fix/driver.log" | tail -n 40 || true
fi
# Keep only the screenshots after a clean run.
[ "$status" -ne 0 ] || rm -rf "$fix/home" "$fix/work"
echo "Screenshots: $fix/shots"
exit $status

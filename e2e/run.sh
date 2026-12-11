#!/bin/sh
# Drives the real apps through tauri-driver in a virtual X display, with a throwaway home and a
# private D-Bus session, so your own data and keychain are never touched.
# With gnome-keyring installed, a throwaway keyring inside that home tests keyring unlock.
#   e2e/run.sh
#   E2E_X11_SHOTS=1 e2e/run.sh    screenshots of the X screen (ImageMagick); WebDriver screenshots
#                                 can hang on Ubuntu 22.04
# The browser extension is tested too when a Chromium that still allows --load-extension is
# there: E2E_CHROMIUM, or Playwright's download.
# Needs: tauri-driver (cargo install tauri-driver), WebKitWebDriver, Xvfb, dbus-run-session, python3, `npm ci`.
set -eu
cd "$(dirname "$0")/.."
unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_STATE_HOME
fix=$(mktemp -d "${TMPDIR:-/tmp}/simple-vault-e2e.XXXXXX")
mkdir -p "$fix/home" "$fix/work"
mkdir -m 700 "$fix/run" # gnome-keyring finds a running daemon here: never the real one
keyring=; ! command -v gnome-keyring-daemon > /dev/null || keyring=1
: > "$fix/pick"
npm run build >/dev/null
# Debug builds: only they accept scripted file dialogs.
cargo build -q -p simple-vault -p simple-vault-reader --features tauri/custom-protocol
target=${CARGO_TARGET_DIR:-$PWD/target}
python3 -B e2e/hostcheck.py "$target/debug/simple-vault"
Xvfb -displayfd 3 -screen 0 1400x1000x24 -nolisten tcp 3> "$fix/display" 2>/dev/null &
xvfb=$!
driver=
# The last line unmounts drives a failed run left behind.
trap '[ -z "$driver" ] || kill -TERM "-$driver" || true; kill "$xvfb" || true
  awk -v t="$fix/home/" "index(\$2, t) == 1 && \$3 == \"fuse\" { print \$2 }" /proc/self/mounts | while read -r m; do fusermount3 -u -z -- "$m" || true; done' EXIT
while [ ! -s "$fix/display" ]; do sleep 0.2; done
env -u WAYLAND_DISPLAY -u DBUS_SESSION_BUS_ADDRESS -u GNOME_KEYRING_CONTROL DISPLAY=":$(cat "$fix/display")" HOME="$fix/home" \
  SIMPLE_VAULT_HOME="$fix/home/sv" SIMPLE_VAULT_E2E_PICK="$fix/pick" GDK_BACKEND=x11 XDG_RUNTIME_DIR="$fix/run" \
  WEBKIT_DISABLE_COMPOSITING_MODE=1 E2E_KEYRING="$keyring" setsid dbus-run-session -- sh -c '
    [ -z "$E2E_KEYRING" ] || { printf test | gnome-keyring-daemon --foreground --unlock --components=secrets > /dev/null & }
    exec tauri-driver --port 4444' > "$fix/driver.log" 2>&1 &
driver=$!
sleep 3
status=0
chromium=${E2E_CHROMIUM:-$(ls "$HOME"/.cache/ms-playwright/chromium-*/chrome-linux*/chrome 2>/dev/null | tail -n 1)}
x11=; [ -z "${E2E_X11_SHOTS:-}" ] || x11=":$(cat "$fix/display")"
E2E_X11_SHOTS=$x11 E2E_KEYRING=$keyring E2E_CHROMIUM=$chromium python3 e2e/smoke.py "$target/debug/simple-vault" "$target/debug/simple-vault-reader" "$fix/shots" "$fix/work" "$fix/pick" || status=$?
if [ "$status" -ne 0 ]; then
  echo "--- last lines of $fix/driver.log ---"
  grep -v MESA "$fix/driver.log" | tail -n 40 || true
fi
# Stop the private session first: services in it mount filesystems inside $fix/run.
kill -TERM "-$driver" || true
driver=
sleep 2
# Keep only the screenshots after a clean run.
[ "$status" -ne 0 ] || rm -rf "$fix/home" "$fix/work" "$fix/run" 2> /dev/null || echo "left some files in $fix"
echo "Screenshots: $fix/shots"
exit $status

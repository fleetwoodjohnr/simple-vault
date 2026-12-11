#!/bin/sh
# Rehearses a real self-update on Linux with a throwaway signing key and a local server: builds the
# same source as two AppImages, runs the old one, and drives its Settings page. Forged, expired,
# older and tampered releases must be refused; a good one must install, restart and keep the vault.
# The key is made for this run and deleted with it; it is not the release key.
# Needs: tauri-driver, WebKitWebDriver, Xvfb, dbus-run-session, python3, `npm ci`.
set -eu
cd "$(dirname "$0")/.."
unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_STATE_HOME
tmp=$(mktemp -d "${TMPDIR:-/var/tmp}/simple-vault-rehearsal.XXXXXX")
server= xvfb= driver=
trap '[ -z "$driver" ] || kill -TERM "-$driver" || true; [ -z "$server" ] || kill "$server" || true; [ -z "$xvfb" ] || kill "$xvfb" || true; rm -rf "$tmp/work" "$tmp/www" "$tmp/unpack" "$tmp/installed.AppImage"' EXIT
mkdir "$tmp/www" "$tmp/work" "$tmp/home" "$tmp/unpack"
# AppImages (the bundling tools and the app under test) unpack here, not into a small /tmp.
export TMPDIR="$tmp/unpack"
: > "$tmp/pick"
npx tauri signer generate --ci -p '' -w "$tmp/work/test.key" > /dev/null
npx tauri signer generate --ci -p '' -w "$tmp/work/other.key" > /dev/null
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
pubkey=$(cat "$tmp/work/test.key.pub")
target=${CARGO_TARGET_DIR:-$PWD/target}

build() { # <version> <destination>
  rm -rf "$target/debug/bundle/appimage"
  (cd src-tauri && env NO_STRIP=true SIMPLE_VAULT_REHEARSAL_VERSION="$1" SIMPLE_VAULT_UPDATE_BASE="http://127.0.0.1:$port" \
    SIMPLE_VAULT_UPDATE_KEY="$pubkey" npx tauri build --debug --bundles appimage \
    --config "{\"version\":\"$1\",\"plugins\":{\"updater\":{\"pubkey\":\"$pubkey\",\"dangerousInsecureTransportProtocol\":true}}}" > "$tmp/work/build-$1.log" 2>&1) ||
    { tail -n 40 "$tmp/work/build-$1.log"; exit 1; }
  cp "$target"/debug/bundle/appimage/*.AppImage "$2"
}
build 0.1.1 "$tmp/www/Simple-Vault_0.1.1_linux-x86_64.AppImage"
build 0.1.0 "$tmp/installed.AppImage"
chmod +x "$tmp/installed.AppImage"

python3 -m http.server --bind 127.0.0.1 --directory "$tmp/www" "$port" > /dev/null 2>&1 &
server=$!
Xvfb -displayfd 3 -screen 0 1400x1000x24 -nolisten tcp 3> "$tmp/display" 2>/dev/null &
xvfb=$!
while [ ! -s "$tmp/display" ]; do sleep 0.2; done
start_driver() {
  env -u WAYLAND_DISPLAY -u DBUS_SESSION_BUS_ADDRESS DISPLAY=":$(cat "$tmp/display")" HOME="$tmp/home" \
    SIMPLE_VAULT_HOME="$tmp/home/sv" SIMPLE_VAULT_E2E_PICK="$tmp/pick" GDK_BACKEND=x11 APPIMAGE_EXTRACT_AND_RUN=1 \
    WEBKIT_DISABLE_COMPOSITING_MODE=1 setsid dbus-run-session -- tauri-driver --port 4444 >> "$tmp/driver.log" 2>&1 &
  driver=$!
  sleep 3
}
start_driver
status=0
python3 e2e/update.py "$tmp" "$port" "$PWD" || status=$?
if [ "$status" -eq 0 ]; then
  # Quit everything, including the copy the app restarted, and open it afresh.
  kill -TERM "-$driver" || true
  sleep 5
  start_driver
  python3 e2e/update.py "$tmp" "$port" "$PWD" after || status=$?
fi
[ "$status" -eq 0 ] || { echo "--- driver log ---"; grep -vE 'MESA|atspi|a11y|dbus' "$tmp/driver.log" | tail -n 30 || true; }
echo "Screenshots: $tmp/shots"
exit $status

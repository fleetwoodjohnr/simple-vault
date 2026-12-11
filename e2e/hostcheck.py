"""Starts a build the way a browser starts a native messaging host, with no app running and no
display. It must answer with exactly one message on stdout, then end when stdin does.

Usage: hostcheck.py PROGRAM"""
import json, os, struct, subprocess, sys, tempfile

ORIGIN = "chrome-extension://bhcifkmpemflglmjcbkecnppbigipgda/"
body = json.dumps({"type": "matches", "url": "https://example.com/"}).encode()

with tempfile.TemporaryDirectory() as home:
    env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY")}
    env.update(HOME=home, SIMPLE_VAULT_HOME=os.path.join(home, "sv"))
    out = subprocess.run([sys.argv[1], ORIGIN], input=struct.pack("=I", len(body)) + body, stdout=subprocess.PIPE, env=env, timeout=120, check=True).stdout

assert len(out) >= 4 and len(out) == 4 + struct.unpack("=I", out[:4])[0], f"not one message: {out[:200]!r}"
assert json.loads(out[4:])["error"] == "not-running", out[4:]
print("native messaging host: ok")

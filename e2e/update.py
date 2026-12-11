"""Drives scripts/update-rehearsal.sh: refusals first, then a real self-update.

Usage: update.py TMP PORT REPO [after]"""
import hashlib, json, os, shutil, subprocess, sys, time

from wd import Session

tmp, port, repo = sys.argv[1:4]
www, work = f"{tmp}/www", f"{tmp}/work"
app = f"{tmp}/installed.AppImage"
NAME = "Simple-Vault_0.1.1_linux-x86_64.AppImage"
PASSWORD = "an update must not lose this 2026"
now = int(time.time())


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def sign(path, key="test", version=None):
    args = ["npx", "tauri", "signer", "sign", "-f", f"{work}/{key}.key", "-p", ""]
    if version:
        args += ["--app-version", version]
    subprocess.run(args + [path], check=True, capture_output=True, cwd=repo)
    return open(path + ".sig").read().strip()


signature = sign(f"{www}/{NAME}", version="0.1.1")
good_hash = sha(f"{www}/{NAME}")
issued = [now - 1000]


def publish(version="0.1.1", expires=None, key="test", tamper=False, digest=good_hash):
    """Writes release information, each newer than the last."""
    issued[0] += 1
    meta = {"version": version, "channel": "stable", "issued": issued[0], "expires": expires or now + 86400,
            "min_version": "0.1.0", "artifacts": {NAME: digest}}
    path = f"{www}/release-meta.json"
    open(path, "w").write(json.dumps(meta))
    sign(path, key)
    if tamper:
        open(path, "w").write(json.dumps(meta).replace('"min_version"', '"min_version" '))
    plat = {"url": f"http://127.0.0.1:{port}/{NAME}", "signature": signature}
    feed = {"version": version, "notes": "Rehearsal release", "pub_date": "2026-01-01T00:00:00Z",
            "platforms": {"linux-x86_64": plat, "linux-x86_64-appimage": plat}}
    json.dump(feed, open(f"{www}/latest.json", "w"))


def button(text):
    return f"//button[normalize-space(.)='{text}']"


def field(label):
    return f"//*[self::input or self::textarea][@aria-label='{label}']"


def says(text):
    return f"//*[contains(normalize-space(.), '{text}') and not(*[contains(normalize-space(.), '{text}')])]"


def check(s, expect):
    s.click(button("Check now"))
    s.wait(says(expect), 60)
    print(f"  refused or reported: {expect}", flush=True)
    time.sleep(8)  # let the message disappear before the next case


# The second run, with a new driver: the old session cannot follow an app that replaces itself.
if sys.argv[4:] == ["after"]:
    s = Session(app, f"{tmp}/shots")
    s.type_into(field("Master password"), PASSWORD)
    s.click(button("Unlock"))
    s.click("//button[@aria-label='All Items']", 120)
    s.wait(says("Survives updates"))
    s.click("//button[@aria-label='Settings']")
    s.wait(says("This is version 0.1.1"))
    s.shot("updated")
    s.close()
    print("update rehearsal passed")
    sys.exit(0)

old_hash = sha(app)
s = Session(app, f"{tmp}/shots")
s.click(button("Create a vault"))
s.type_into(field("Name"), "Kept")
s.type_into(field("Master password"), PASSWORD)
s.type_into(field("Confirm master password"), PASSWORD)
s.click("//button[@role='radio'][normalize-space(.)='Performance']")
s.click(button("Create vault"))
code = s.text("//*[@data-testid='recovery-code']")
s.type_into(field("Last group of the recovery key"), code.split("-")[-1])
s.click(button("I have stored it"))
s.click(button("Skip setup"))
s.click("//button[@aria-label='All Items']")
s.click(button("New"))
s.type_into(field("Title"), "Survives updates")
s.click(button("Save"))
s.wait(says("Survives updates"))
s.click("//button[@aria-label='Settings']")
s.wait(says("This is version 0.1.0"))

publish(tamper=True)
check(s, "not signed by Simple Vault")
publish(key="other")
check(s, "not signed by Simple Vault")
publish(version="0.0.9")
check(s, "Simple Vault is up to date")
publish(expires=now - 10)
s.click(button("Check now"))
s.wait(says("has expired"), 60)
assert not s.els(button("Install…")), "expired information must not offer an install"
s.shot("expired")
print("  refused: expired information", flush=True)

# A download that does not match the signed information is not installed.
publish(digest="0" * 64)
s.click(button("Check now"))
s.click(button("Install…"), 60)
s.click("//*[@role='dialog']//button[normalize-space(.)='Install']")
s.wait(says("does not match the signed release information"), 120)
assert sha(app) == old_hash, "the app file changed"
print("  refused: download not matching the release information", flush=True)
time.sleep(8)

# Replaying older release information than already seen is refused.
issued[0] -= 100
publish()
check(s, "older than one already seen")
issued[0] += 200

publish()
s.click(button("Check now"))
s.wait(says("Version 0.1.1 is available"), 60)
s.shot("available")
s.click(button("Install…"))
s.click("//*[@role='dialog']//button[normalize-space(.)='Install']")
for _ in range(240):
    if os.path.exists(app) and sha(app) == good_hash:
        break
    time.sleep(1)
assert sha(app) == good_hash, "the update was not installed"
print("  installed: the app file is now the signed 0.1.1", flush=True)
time.sleep(3)

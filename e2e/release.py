"""Checks a real release AppImage: first run, a vault and a record, lock and unlock, with NEW_VERSION
a self-update from the published release that keeps the data, and a native file dialog.

The update is checked in two runs, each with its own driver session (release-smoke.sh), as the
old session cannot follow an app that replaces itself.

Usage: release.py APPIMAGE SHOTS DISPLAY [NEW_VERSION]     up to and including the install
       release.py APPIMAGE SHOTS DISPLAY NEW_VERSION after  reopens the updated app"""
import hashlib, os, shutil, subprocess, sys, time

import xkeys
from wd import Session

app, shots, display = sys.argv[1:4]
new = sys.argv[4] if len(sys.argv) > 4 else None
after = sys.argv[5:] == ["after"]
PASSWORD = "released and still here 2026"


def button(text):
    return f"//button[normalize-space(.)='{text}']"


def field(label):
    return f"//*[self::input or self::textarea][@aria-label='{label}']"


def says(text):
    return f"//*[contains(normalize-space(.), '{text}') and not(*[contains(normalize-space(.), '{text}')])]"


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def screen(name):
    subprocess.run(["import", "-display", display, "-window", "root", f"{shots}/{name}.png"], check=True)


def running():
    """Processes started from this test's own folder. (The release hides its environment and
    executable path from other processes, not its command line.)"""
    here = os.path.dirname(app) + "/"
    found = set()
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            if open(f"/proc/{pid}/cmdline", "rb").read().decode(errors="replace").startswith(here):
                found.add(int(pid))
        except OSError:
            pass  # just ended
    return found


def first_run():
    global s
    s = Session(app, shots)
    s.wait(says("Welcome to Simple Vault"), 120)
    s.click(button("Create a vault"))
    s.type_into(field("Name"), "Released")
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
    screen("release-record")
    print("  vault and record", flush=True)

    s.click("//button[@aria-label='Lock all vaults']")
    s.click("//button[@aria-label='All Items']")
    s.type_into(field("Master password"), PASSWORD)
    s.click(button("Unlock"))
    s.wait(says("Survives updates"), 120)
    print("  lock and unlock", flush=True)

    if new:
        before = sha(app)
        s.click("//button[@aria-label='Settings']")
        s.click(button("Check now"))
        s.wait(says(f"Version {new} is available"), 90)
        screen("release-available")
        old = running()
        assert old, "cannot see the running app"
        s.click(button("Install…"))
        s.click("//*[@role='dialog']//button[normalize-space(.)='Install']")
        for _ in range(600):
            time.sleep(1)
            try:
                if sha(app) != before:
                    break
            except FileNotFoundError:
                pass  # being replaced
        assert sha(app) != before, "the update was not installed"
        for _ in range(60):
            time.sleep(1)
            if running() - old:
                break
        assert running() - old, "the app did not restart itself"
        print("  installed, and the app restarted itself", flush=True)
        sys.exit(0)  # the driver session, and the restarted app in it, are shut down by the caller
    else:
        # A fresh install must be able to ask: an error here would mean it can never update.
        s.click("//button[@aria-label='Settings']")
        s.click(button("Check now"))
        s.wait("//*[contains(normalize-space(.), 'is up to date') or contains(normalize-space(.), 'is available')]", 90)
        print("  asked for updates without an error", flush=True)


def drive():
    """The hardened AppImage can mount a drive (0.3.0 and later), and save into one if offered."""
    s.click("//button[@aria-label='Folders']")
    time.sleep(2)  # the button appears once the app has said whether it can
    if not s.els("//*[@aria-label='Open as a drive']"):
        s.click("//button[@aria-label='Settings']")
        version = s.text(says("This is version")).split()[-1]
        fuse = os.path.exists("/dev/fuse") and shutil.which("fusermount3")
        # A skip is only right where there can be no drive.
        assert not fuse or tuple(map(int, version.split("."))) < (0, 3, 0), f"{version} offers no drive although FUSE is here"
        print(f"  no drive: version {version}, FUSE {'present' if fuse else 'absent'}", flush=True)
        return
    s.click("//*[@aria-label='New folder']")
    s.type_into("//*[@role='dialog']//input", "inside")
    s.keys("\ue007")
    s.wait(says("inside"))
    s.click("//*[@aria-label='Open as a drive']")
    writable = False
    s.wait("//*[@role='dialog']//button[normalize-space(.)='Continue' or normalize-space(.)='Open drive']")
    if s.els("//*[@role='dialog']//button[normalize-space(.)='Continue']"):
        s.click("//*[@role='dialog']//button[normalize-space(.)='Continue']")
        s.click("//*[@role='dialog']//button[starts-with(normalize-space(.), 'Allow saving')]")
        writable = True
    else:
        s.click("//*[@role='dialog']//button[normalize-space(.)='Open drive']")
    s.wait("//*[@role='status']//code", 60)
    mounted = s.js("return document.querySelector('[role=status] code').textContent")
    assert os.listdir(mounted) == ["inside"], os.listdir(mounted)
    if writable:
        path = os.path.join(mounted, "inside", "note.txt")
        with open(path, "w") as f:
            f.write("saved into a released build")
        assert open(path).read() == "saved into a released build"
    s.click(button("Show"))
    time.sleep(3)
    screen("release-drive")
    s.click(button("Close drive"))
    s.wait("//*[@aria-label='Open as a drive']")
    assert not os.path.exists(mounted)
    print(f"  drive mounted and closed{', and a file saved into it' if writable else ''}", flush=True)


if after:
    s = Session(app, shots)
    s.type_into(field("Master password"), PASSWORD)
    s.click(button("Unlock"))
    s.click("//button[@aria-label='All Items']", 120)
    s.wait(says("Survives updates"))
    s.click("//button[@aria-label='Settings']")
    s.wait(says(f"This is version {new}"))
    screen("release-updated")
    print(f"  updated itself to {new}; the vault and record are intact", flush=True)
else:
    first_run()

drive()

# The system file chooser must work in the hardened release build. Last, because it stays open:
# without a window manager a keypress cannot be aimed at it.
s.click("//button[@aria-label='Files']")
s.js("setTimeout(() => [...document.querySelectorAll('button')].find(b => b.textContent.includes('Add files')).click(), 100)")
time.sleep(5)
assert "Add files to the vault" in xkeys.titles(display), "no file chooser appeared"
screen("release-file-chooser")
print("  native file chooser", flush=True)

try:
    s.close()
except Exception:
    pass  # the open dialog can hold up a clean exit
print("release check passed")

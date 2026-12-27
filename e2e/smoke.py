"""The 15 acceptance steps of the specification, on the real apps. Step 1 (install) and step 15
(verified update) are covered by the release rehearsal, not here.

Usage: smoke.py APP READER SHOTS WORK PICKFILE"""
import filecmp, json, os, shutil, subprocess, sys, time, tempfile

import xkeys
import browser
import dav
from wd import Session

app, reader, shots, work, pickfile = sys.argv[1:6]
PASSWORD = "correct horse battery staple 2026"
NEW_PASSWORD = "a different long passphrase, also 2026"
PACKAGE_PASSWORD = "package password for the other computer"


def button(text):
    return f"//button[normalize-space(.)='{text}']"


def labelled(label, tag="*"):
    return f"//{tag}[@aria-label='{label}']"


def field(label):
    return f"//*[self::input or self::textarea][@aria-label='{label}']"


def says(text):
    """The innermost element showing the text, however React split it into text nodes."""
    return f"//*[contains(normalize-space(.), '{text}') and not(*[contains(normalize-space(.), '{text}')])]"


# Drives need FUSE; without it the button is not offered and these steps are skipped.
FUSE = os.path.exists("/dev/fuse") and shutil.which("fusermount3") is not None


def open_drive(mode="Read-only"):
    s.click(labelled("Folders", "button"))
    s.click(labelled("Open as a drive"))
    s.click("//*[@role='dialog']//button[normalize-space(.)='Continue']")
    s.click(f"//*[@role='dialog']//button[starts-with(normalize-space(.), '{mode}')]")
    s.wait("//*[@role='status']//code")
    return s.js("return document.querySelector('[role=status] code').textContent")


def pick(*paths):
    """What the next native file dialog will answer."""
    with open(pickfile, "w") as f:
        f.write("\n".join(paths) + "\n")


def step(n, what):
    print(f"step {n}: {what}", flush=True)


def environment_of(program):
    """That of the running app, so that a second launch of it finds the first."""
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            if os.readlink(f"/proc/{pid}/exe") == os.path.realpath(program):
                return dict(e.split("=", 1) for e in open(f"/proc/{pid}/environ").read().split("\0") if "=" in e)
        except OSError:
            pass  # Another user's process, or one that just ended.
    raise AssertionError(f"{program} is not running")


# ----- test data -----
source = os.path.join(work, "source")
folder = os.path.join(source, "Documents")
os.makedirs(os.path.join(folder, "nested"), exist_ok=True)
files = {"notes.md": "# Plans\n\nSecret **plans** inside.\n", "nested/data.csv": "a,b\n1,2\n"}
for name, text in files.items():
    open(os.path.join(folder, name), "w").write(text)
single = os.path.join(source, "letter.txt")
open(single, "w").write("Dear reader\n")


def tiny_pdf(path):
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
               b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] /Contents 4 0 R >>",
               b"<< /Length 24 >>\nstream\n0 0 1 rg 20 20 80 40 re f\nendstream"]
    out, offsets = b"%PDF-1.4\n", []
    for n, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (n, body)
    table = b"".join(b"%010d 00000 n \n" % o for o in offsets)
    out += b"xref\n0 5\n0000000000 65535 f \n%strailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (table, len(out))
    open(path, "wb").write(out)


drawing = os.path.join(source, "drawing.pdf")
tiny_pdf(drawing)
package = os.path.join(work, "Documents.svpack")
backup = os.path.join(work, "vault.svbackup")
extracted = os.path.join(work, "extracted")
exported = os.path.join(work, "exported")
os.makedirs(extracted)
os.makedirs(exported)

s = Session(app, shots)

step(2, "create a password vault")
s.wait(says("Welcome to Simple Vault"))
s.shot("01-welcome")
s.click(button("Create a vault"))
s.type_into(field("Name"), "Personal")
s.type_into(field("Master password"), PASSWORD)
s.type_into(field("Confirm master password"), PASSWORD)
step(3, "select an encryption profile")
s.click("//button[@role='radio'][normalize-space(.)='Balanced']")
s.shot("02-new-vault")
s.click(button("Create vault"))
code = s.text("//*[@data-testid='recovery-code']")
assert len(code.replace("-", "")) == 32, code
sheet = os.path.join(work, "recovery.svfile")
s.click(button("Save encrypted copy…"))
s.type_into(field("Password for the copy"), "another long passphrase")
s.type_into(field("Confirm password for the copy"), "another long passphrase")
pick(sheet)
s.click(button("Save…"))
s.wait(says("Saved the encrypted recovery key"), 120)
assert code.encode() not in open(sheet, "rb").read()
s.type_into(field("Last group of the recovery key"), code.split("-")[-1])
s.click(button("I have stored it"))
# First vault: the short setup follows.
s.wait(says("Keep a second copy"))
s.click(button("Next"))
s.shot("02b-setup")
s.click(button("Skip setup"))
s.click(labelled("Help with this page"))
s.wait(says("A vault is an encrypted folder"))
s.shot("02c-help")
s.keys("\ue00c")

step(5, "generate a password")
s.click(labelled("Passwords", "button"))
s.click(button("New"))
s.type_into(field("Title"), "Example account")
s.type_into(field("Username"), "alice@example.com")
# A new login starts with a generated password; one click makes another.
first = s.js("return document.querySelector(\"input[aria-label='Password']\").value")
assert len(first) == 20, first
s.click(labelled("Generate a new password"))
time.sleep(0.5)
assert s.js("return document.querySelector(\"input[aria-label='Password']\").value") != first
s.click(labelled("Generator options"))
s.shot("03-generator")
s.click(button("Use"))
step(4, "store and retrieve passwords")
s.type_into(field("Website"), "https://example.com")
s.chord("\ue009", "\ue007")  # Ctrl+Enter saves
s.wait("//dt[normalize-space(.)='Password']")
# Ctrl+C on the selected record copies its password, Ctrl+Shift+C its username.
s.chord("\ue009", "c")
s.wait(says("Password copied"))
s.chord("\ue009", "\ue008", "c")
s.wait(says("Username copied"))
s.click(labelled("Show Password"))
secret = s.text("//dt[normalize-space(.)='Password']/following-sibling::dd")
assert len(secret) == 20 and "•" not in secret, secret
s.shot("04-record")
s.click(labelled("Copy Password"))
s.wait(says("Password copied"))
# The colour button changes the highlight colour and remembers it.
s.click(labelled("Colour", "button"))
s.click("//*[@role='menuitem'][contains(normalize-space(.), 'Rose')]")
assert s.js("return getComputedStyle(document.documentElement).getPropertyValue('--accent').trim()") == "#d52954"
assert s.js("return localStorage.getItem('simple-vault-accent')") == "rose"
s.shot("04b-rose")
s.click(labelled("Colour", "button"))
s.click("//*[@role='menuitem'][contains(normalize-space(.), 'Emerald')]")
# With nothing selected the list uses its width: website, tags, date and copy buttons.
s.click(labelled("Close record", "button"))
s.wait(labelled("Copy password of Example account", "button"))
s.shot("04c-list")

step("4b", "import from another password manager, and export")
csv = os.path.join(work, "lastpass.csv")
open(csv, "w").write("url,username,password,totp,extra,name,grouping,fav\n"
                     "https://one.test,bob,pw-one,,,Imported one,Web,0\n"
                     "http://sn,,,,kept text,Imported note,,0\n")
s.click(labelled("Import and export"))
s.click("//*[@role='menuitem'][contains(., 'Import')]")
pick(csv)
s.click(button("Choose file…"))
s.click(button("Preview"))
s.wait(says("Imported note"))
s.shot("04b-import")
s.click(button("Import 2 records"))
s.wait(says("Added 2, updated 0, skipped 0"))
s.click(button("Done"))
s.wait(says("Imported one"))
plain = os.path.join(work, "plain.csv")
s.click(labelled("Import and export"))
s.click("//*[@role='menuitem'][contains(., 'Export all')]")
s.click("//button[@role='radio'][normalize-space(.)='CSV']")
s.click("//label[contains(., 'not encrypted')]//input")
s.shot("04c-export")
pick(plain)
s.click(button("Export…"))
s.type_into(field("Master password"), PASSWORD)
s.click(button("OK"))
s.wait(says("Exported to"), 120)
written = open(plain).read()
assert "pw-one" in written and "kept text" in written and "alice@example.com" in written
os.remove(plain)

step(6, "import files and folders")
s.click(labelled("Folders", "button"))
pick(folder)
s.click(labelled("Add a folder"))
s.wait(button("Documents"))
pick(single, drawing)
s.click(button("Add files"))
s.wait(says("letter.txt"))

step(7, "browse encrypted files")
s.click("//button[.//span[normalize-space(.)='Documents']]")
s.click("//button[.//span[normalize-space(text())='notes.md']]")
s.wait("//*[@role='dialog']//strong[normalize-space(.)='plans']")
s.shot("05-preview")
s.keys("")
s.click(button("Vault"))
s.click("//button[.//span[normalize-space(text())='drawing.pdf']]")
s.wait("//*[@role='dialog']//canvas[@aria-label='Page 1']", 60)
time.sleep(1)
pixel = s.js("const c = document.querySelector('canvas[aria-label=\\'Page 1\\']'); return Array.from(c.getContext('2d').getImageData(c.width * 0.3, c.height * 0.6, 1, 1).data)")
assert pixel[:3] == [0, 0, 255], f"the PDF was not drawn: {pixel}"
s.shot("05b-pdf")
s.keys("\ue00c")

if FUSE:
    step("7b", "open the files as a drive")
    mounted = open_drive()
    with open(os.path.join(mounted, "letter.txt"), "rb") as shown, open(single, "rb") as original:
        assert shown.read() == original.read()
    assert os.path.isdir(os.path.join(mounted, "Documents"))
    try:
        open(os.path.join(mounted, "new.txt"), "w")
        raise AssertionError("the drive can be written to")
    except OSError:
        pass
    s.shot("05c-drive")
    s.click(button("Close drive"))
    s.wait(labelled("Open as a drive"))
    assert not os.path.exists(mounted)

    # Saving into it: the new file shows up in the app.
    mounted = open_drive("Allow saving")
    with open(os.path.join(mounted, "saved-on-drive.txt"), "w") as f:
        f.write("written through the drive\n")
    s.wait(says("saved-on-drive.txt"), 15)
    # Many saves in a row, while the window reloads after each: none may be lost.
    os.mkdir(os.path.join(mounted, "many"))
    failed, started = [], time.time()
    for i in range(100):
        try:
            with open(os.path.join(mounted, "many", f"f{i}"), "w") as f:
                f.write(str(i))
        except OSError as error:
            failed.append((i, error.errno))
    print(f"  100 saves in {time.time() - started:.1f} s, {len(failed)} refused", flush=True)
    # A file manager's "Move to Trash" must not make a trash folder inside the vault.
    if shutil.which("gio"):
        victim = os.path.join(mounted, "many", "f0")
        with tempfile.TemporaryDirectory() as home:
            env = dict(os.environ, HOME=home, XDG_DATA_HOME=os.path.join(home, "data"))
            trashed = subprocess.run(["gio", "trash", victim], env=env, capture_output=True, text=True)
        print(f"  gio trash: exit {trashed.returncode} {trashed.stderr.strip()[:160]}", flush=True)
        assert not [n for n in os.listdir(mounted) if n.startswith(".Trash")]
        assert os.path.exists(victim) == (trashed.returncode != 0)
        if not os.path.exists(victim):
            with open(victim, "w") as f:
                f.write("0")
    time.sleep(2)
    s.click(button("Close drive"))
    s.wait(labelled("Open as a drive"))
    # A new drive reads from the vault itself.
    mounted = open_drive()
    wrong = [i for i in range(100) if not os.path.exists(os.path.join(mounted, "many", f"f{i}")) or open(os.path.join(mounted, "many", f"f{i}")).read() != str(i)]
    assert not failed and not wrong, f"refused {failed[:5]}, lost or wrong {wrong[:10]}"
    s.click(button("Close drive"))
    s.wait(labelled("Open as a drive"))

else:
    print("step 7b: SKIPPED, no FUSE here")

# An original can be deleted once its exact contents are in the vault.
spare = os.path.join(work, "spare.txt")
open(spare, "w").write("only a copy\n")
pick(spare)
s.click(button("Add files"))
s.wait(says("spare.txt"))
s.click(button("Delete originals…"))
s.click("//*[@role='dialog']//button[normalize-space(.)='Delete originals']")
s.wait(says("Deleted 1 original"), 60)
assert not os.path.exists(spare)

step(8, "export an independent encrypted folder package")
s.click(labelled("Select Documents"))
s.click(button("Package"))
s.type_into(field("Package password"), PACKAGE_PASSWORD)
s.type_into(field("Confirm package password"), PACKAGE_PASSWORD)
s.shot("06-encrypt")
pick(package)
s.click(button("Create encrypted package…"))
s.wait(says("Created and verified"), 120)
assert os.path.getsize(package) > 0
assert b"notes.md" not in open(package, "rb").read(), "file names must not be readable"
s.close()

step(9, "open the package on another computer (Simple Vault Reader)")
r = Session(reader, shots, [package])
r.type_into(field("Package password"), "wrong password")
r.click(button("Open"))
r.wait("//*[@role='alert']")
assert not r.els(says("Documents/")) and not r.els("//li//button[normalize-space(.)='Documents']")
step(10, "open it with the password")
r.type_into(field("Package password"), PACKAGE_PASSWORD)
r.click(button("Open"))
r.wait("//li//button[normalize-space(.)='Documents']", 120)
r.shot("07-reader")
step(11, "extract one file and all files")
r.click("//li//button[normalize-space(.)='Documents']")
r.click(labelled("Select notes.md"))
pick(exported)
r.click(button("Extract 1 selected"))
r.wait(says("Extracted 1 file"), 60)
assert filecmp.cmp(os.path.join(folder, "notes.md"), os.path.join(exported, "Documents", "notes.md"), shallow=False)
r.click(button("Package"))
pick(extracted)
r.click(button("Extract all"))
r.wait(says("Extracted 2 files"), 60)
for name in files:
    assert filecmp.cmp(os.path.join(folder, name), os.path.join(extracted, "Documents", name), shallow=False), name
r.close()

s = Session(app, shots)
step(14, "locked on start; nothing visible")
s.wait(field("Master password"))
assert not s.els(says("Example account"))
s.shot("08-locked")
s.type_into(field("Master password"), PASSWORD)
s.click(button("Unlock"))
s.wait(says("In this vault"), 120)
s.shot("09-dashboard")

step(12, "create and restore an encrypted backup")
s.click(labelled("Vaults", "button"))
s.click(button("Back up…"))
pick(backup)
s.click(button("Save…"))
s.wait(says("Backed up to"), 120)
s.keys("")
s.click(button("Restore backup…"))
pick(backup)
s.click(button("Backup file…"))
s.type_into(field("Backup password"), PASSWORD)
s.click(button("Check and preview"))
s.wait(says("Every part is intact"), 120)
s.type_into(field("Name for the restored vault"), "Restored")
s.shot("10-restore")
s.click(button("Restore"))
s.wait(field("Master password"), 120)
s.type_into(field("Master password"), PASSWORD)
s.click(button("Unlock"))
s.wait(says("Restored"), 120)
s.click(labelled("All Items", "button"))
s.wait(says("Example account"))

step(13, "change the master password")
s.click(labelled("Security Center", "button"))
# The imported "pw-one" is weak; the generated password is not.
s.click("//summary[contains(., 'Weak passwords')]")
s.wait(says("Imported one"))
s.shot("10b-health")
s.click(button("Change password…"))
s.type_into(field("Current master password"), PASSWORD)
s.type_into(field("New master password"), NEW_PASSWORD)
s.type_into(field("Confirm new master password"), NEW_PASSWORD)
s.click(button("Change password"))
s.wait(says("Master password changed"), 120)
s.shot("11-security")

step(14, "lock and prevent access")
if FUSE:
    # Locking closes a drive even while a program holds files open, one of them half saved.
    mounted = open_drive("Allow saving")
    held = open(os.path.join(mounted, "letter.txt"), "rb", buffering=0)
    assert held.read()  # now cached by the kernel
    writer = open(os.path.join(mounted, "saved-on-drive.txt"), "ab", buffering=0)
    writer.write(b"not yet closed")
# With a record open, locking must not leave an error behind.
s.click(labelled("All Items", "button"))
s.click("(//*[normalize-space(text())='Example account'])[1]")
s.wait(button("Edit"))
s.click(labelled("Lock all vaults"))
time.sleep(1)
assert not s.els(says("the vault is locked")), "an error appeared on locking"
if FUSE:
    assert not os.path.exists(os.path.join(mounted, "letter.txt")), "the drive is still there after locking"
    try:
        held.seek(0)
        raise AssertionError(f"read after locking: {held.read(4)!r}")
    except OSError:
        pass
    held.close()  # closing a file that was only read is not an error
    try:
        writer.close()
        raise AssertionError("closing a half-saved file reported success")
    except OSError:
        pass
s.click(labelled("All Items", "button"))
s.wait(field("Master password"))
assert not s.els(says("Example account"))
s.type_into(field("Master password"), PASSWORD)
s.click(button("Unlock"))
s.wait("//*[@role='alert']", 60)
assert not s.els(says("Example account"))
s.type_into(field("Master password"), NEW_PASSWORD)
s.click(button("Unlock"))
s.wait(says("Example account"), 120)

# Opt-in unlock through the system keyring: on, used, removed.
s.click(labelled("Security Center", "button"))
if os.environ.get("E2E_KEYRING"):
    def confirm_password():
        s.type_into("//*[@role='dialog']//input[@aria-label='Master password']", NEW_PASSWORD)
        s.click("//*[@role='dialog']//button[normalize-space(.)='OK']")

    s.click(button("Turn on…"))
    confirm_password()
    s.wait(labelled("Remove System keyring"), 120)
    s.click(labelled("Lock all vaults"))
    s.click(labelled("All Items", "button"))
    s.click(button("Unlock with the system keyring"))
    s.wait(says("Example account"), 120)
    s.click(labelled("Security Center", "button"))
    s.click(labelled("Remove System keyring"))
    s.click("//*[@role='dialog']//button[normalize-space(.)='Remove']")
    confirm_password()
    s.wait(button("Turn on…"), 60)
    s.click(labelled("Lock all vaults"))
    s.click(labelled("All Items", "button"))
    s.wait(field("Master password"))
    assert not s.els(button("Unlock with the system keyring"))
    s.type_into(field("Master password"), NEW_PASSWORD)
    s.click(button("Unlock"))
    s.wait(says("Example account"), 120)
else:
    s.wait(says("no keyring service is running"), 60)
    s.click(labelled("All Items", "button"))

# Sync: send this vault to a (stand-in) WebDAV server, then fetch it as another computer would.
address = dav.start()


def server_fields():
    s.type_into(field("Folder address"), address)
    s.type_into(field("User name"), dav.USER)
    s.type_into(field("Password for the server"), dav.SECRET)


s.click(labelled("Security Center", "button"))
s.click(button("Set up…"))
server_fields()
s.click("//*[@role='dialog']//button[normalize-space(.)='Save']")
s.type_into("(//*[@role='dialog']//input[@aria-label='Master password'])[last()]", NEW_PASSWORD)
s.click("//*[@role='dialog']//button[normalize-space(.)='OK']")
s.wait(says("WebDAV: http://127.0.0.1"), 120)
s.click(button("Sync now"))
s.wait(says("file(s) sent"), 120)
s.shot("12-synced")
s.click(labelled("Vaults", "button"))
s.click(button("Download a synced vault…"))
server_fields()
s.type_into(field("Name on this computer"), "Fetched")
s.type_into(field("Master password of the vault"), NEW_PASSWORD)
s.click("//*[@role='dialog']//button[normalize-space(.)='Download']")
s.wait(says("Unlock it with its master password"), 120)
s.type_into(field("Master password"), NEW_PASSWORD)
s.click(button("Unlock"))
s.click(labelled("All Items", "button"), 120)
s.wait(says("Example account"))

# What `simple-vault-cli lock-all` does: a second launch tells the running app to lock.
env = environment_of(app)


def browser_extension(chrome):
    """Connect the extension, save a login from a page, fill it back, then turn it all off."""
    manifest = os.path.join(env["HOME"], ".config/chromium/NativeMessagingHosts/dev.simplevault.browser.json")
    os.makedirs(os.path.join(env["HOME"], ".config/chromium"), exist_ok=True)
    switch = "//button[@role='switch'][@aria-label='Browser integration']"
    s.click(labelled("Settings", "button"))
    s.click(switch)
    s.type_into("(//*[@role='dialog']//input[@aria-label='Master password'])[last()]", NEW_PASSWORD)
    s.click("//*[@role='dialog']//button[normalize-space(.)='OK']")
    s.wait(says("Chromium"), 120)
    assert os.path.isfile(manifest), manifest

    url = browser.site()
    b = browser.Browser(chrome, env, work)
    try:
        page = b.open(url)
        extension = f"chrome-extension://{browser.EXTENSION_ID}/popup.html"
        helper = b.open(extension)
        tab = b.run(helper, "chrome.tabs.query({url: 'http://127.0.0.1/*'}).then(t => t[0].id)")
        popup = b.open(f"{extension}?tab={tab}")
        b.click(popup, "Connect")
        code = b.wait(popup, "document.querySelector('.code')?.textContent")
        s.wait(says(code), 30)
        s.shot("14-pairing")
        s.click("//*[@role='dialog']//button[normalize-space(.)='Allow']")
        b.shows(popup, "No login saved for this site.")

        fields = "[document.querySelector('[name=username]').value, document.querySelector('[name=password]').value]"
        typed = ["me@example.com", "typed into the page"]
        b.run(page, f"document.querySelector('[name=username]').value = {typed[0]!r}; document.querySelector('[name=password]').value = {typed[1]!r}")
        b.click(popup, "Save the login on this page…")
        # Two vaults are unlocked; save into the one the app is showing.
        b.wait(popup, "(() => { const s = document.querySelector('select'); const o = [...(s?.options ?? [])].find(o => o.text === 'Fetched'); if (o) s.value = o.value; return !!o })()")
        b.click(popup, "Save login")
        b.shows(popup, "Saved in Simple Vault.")

        b.run(page, "document.forms[0].reset()")
        b.click(popup, "Fill")
        b.shows(popup, "Filled in.")
        assert b.run(page, fields) == typed, b.run(page, fields)
        framed = b.run(page, "[...frames[0].document.querySelectorAll('input')].map(i => i.value)")
        assert framed == ["", "", ""], f"the frame was filled: {framed}"
        b.click(popup, "Fill a new password")
        b.shows(popup, "New password filled in.")
        fresh = b.run(page, fields)[1]
        assert len(fresh) >= 16 and fresh != typed[1]
        b.click(popup, "Save the login on this page…")
        b.click(popup, "Update password")
        b.shows(popup, "Saved in Simple Vault.")
        b.run(page, "document.forms[0].reset()")
        b.click(popup, "Fill")
        b.shows(popup, "Filled in.")
        assert b.run(page, fields) == [typed[0], fresh]

        # A one-time code, from a record made in the app.
        secret = "JBSWY3DPEHPK3PXP"
        s.click(labelled("Passwords", "button"))
        s.click(button("New"))
        s.type_into(field("Title"), "Code site")
        s.type_into(field("Website"), url)
        s.type_into(field("One-time code"), secret)
        s.click(button("Save"))
        s.wait(says("Code site"), 30)
        b.reload(popup)
        b.click(popup, "Code")
        b.shows(popup, "Filled in.")
        given = b.run(page, "document.querySelector('[name=otp]').value")
        assert given in (browser.totp(secret, time.time()), browser.totp(secret, time.time() - 30)), given

        # A page the site has sandboxed has the same address, but gets nothing.
        b.run(page, f"location.href = {url + 'sandboxed'!r}")
        b.wait(page, "location.pathname === '/sandboxed' && document.readyState === 'complete' && self.origin === 'null'")
        b.reload(popup)
        b.click(popup, "Fill")
        b.shows(popup, "Not filled")
        assert b.run(page, fields) == ["", ""], b.run(page, fields)
        b.watch(page)
        b.run(page, "document.querySelector('[name=username]').focus()")
        time.sleep(2)
        assert not b.run(page, "!!box", isolated=True), "logins were offered on a sandboxed page"
        b.run(page, f"location.href = {url!r}")
        b.wait(page, f"location.href === {url!r} && document.readyState === 'complete' && !!document.forms[0]")
        b.reload(popup)

        # In the page itself, as in Brave: the box under the field fills on a click, and signing
        # in with a changed password offers to update the saved one.
        b.watch(page)
        b.run(page, "document.forms[0].reset(); document.querySelector('[name=username]').focus()")
        b.press(page, "box?.querySelector('button')")
        b.wait(page, f"document.querySelector('[name=password]').value === {fresh!r}")
        assert b.run(page, fields) == [typed[0], fresh], b.run(page, fields)
        changed = "changed in the page"
        b.run(page, f"document.querySelector('[name=password]').value = {changed!r}; document.forms[0].requestSubmit()")
        # The offer waits on the page signed in to.
        b.press(page, "card && [...card.querySelectorAll('button')].find(b => b.textContent === 'Update')")
        b.wait(page, "card?.textContent.includes('Saved in Simple Vault.')", isolated=True)
        b.run(page, f"location.href = {url!r}")
        b.wait(page, f"location.href === {url!r} && document.readyState === 'complete' && !!document.forms[0]")
        b.reload(popup)
        b.click(popup, "Fill")
        b.shows(popup, "Filled in.")
        assert b.run(page, fields) == [typed[0], changed], b.run(page, fields)

        s.click(labelled("Settings", "button"))
        s.wait(says("Chrome or Chromium"), 30)
        s.shot("15-browser")
        s.click(switch)
        s.wait(switch + "[@aria-checked='false']", 30)
        assert not os.path.exists(manifest)
        b.reload(popup)
        b.wait(popup, "/browser integration/i.test(document.body.innerText)")
    finally:
        b.close()
    s.click(labelled("All Items", "button"))
    s.wait(says("127.0.0.1"), 30)


if os.environ.get("E2E_CHROMIUM"):
    browser_extension(os.environ["E2E_CHROMIUM"])
else:
    print("browser extension: SKIPPED, no Chromium (set E2E_CHROMIUM)")

# Lock while a sync is stuck on the server: the lock screen must not wait for it.
s.click(labelled("Security Center", "button"))
s.click("//button[@role='switch'][@aria-label='Lock when the window is minimized']")
s.wait("//button[@role='switch'][@aria-label='Lock when the window is minimized'][@aria-checked='true']", 15)
dav.answering.clear()
s.click(button("Sync now"))
assert dav.held.wait(60), "the sync never reached the server"
subprocess.run([app, "--lock-all"], env=env, timeout=30, check=True)
s.wait(field("Master password"), 15)
assert not s.els(says("Example account"))
assert not s.els("//*[@role='dialog']"), "the progress box is still over the lock screen"
s.shot("12a-locked-during-sync")
dav.answering.set()
time.sleep(3)  # The cancelled sync lets go of the vault's file lock.
s.type_into(field("Master password"), NEW_PASSWORD)
s.click(button("Unlock"))
s.click(labelled("All Items", "button"), 120)
s.wait(says("Example account"), 120)

s.click(labelled("Settings", "button"))
s.click("//button[@role='radio'][normalize-space(.)='Dark']")
# File-manager menu entry, written into the throwaway home.
menu = os.path.join(os.path.dirname(work), "home", ".local/share/kio/servicemenus/simple-vault.desktop")
s.click("//button[@role='switch'][@aria-label='File manager menu']")
s.wait("//button[@role='switch'][@aria-label='File manager menu'][@aria-checked='true']", 15)
assert os.path.isfile(menu), menu
# System-wide shortcut: Ctrl+Shift+Space.
s.click("//*[contains(text(), 'Quick access from anywhere')]/ancestor::*[.//button][1]//button[normalize-space(.)='Set']")
s.chord("\ue009", "\ue008", "\ue00d")
s.wait(says("Ctrl+Shift+Space"), 15)
s.shot("12b-desktop")
display = ":" + open(os.path.join(os.path.dirname(work), "display")).read().strip()
assert not s.els("//*[@role='dialog']")
xkeys.press(display, 0xFFE3, 0xFFE1, 0x20)  # Control_L, Shift_L, space
s.wait("//*[@role='dialog']//input", 15)
# With nothing typed it lists recently used records, ready to copy.
s.wait("//*[@role='option'][contains(., 'Recent')]//button[@aria-label='Copy password']", 15)
s.shot("12c-quick-access")
s.keys("\ue00c")
s.shot("12-settings-dark")
s.click(labelled("Dashboard", "button"))
s.shot("13-dashboard-dark")

# A vault that asks for the password before showing a secret.
CAREFUL = "careful vault password, also long"


def confirm(password):
    s.type_into("(//*[@role='dialog']//input[@aria-label='Master password'])[last()]", password)
    s.click("//*[@role='dialog']//button[normalize-space(.)='OK']")


s.click(labelled("Vaults", "button"))
s.click(button("New vault"))
s.type_into(field("Name"), "Careful")
s.type_into(field("Master password"), CAREFUL)
s.type_into(field("Confirm master password"), CAREFUL)
s.click(button("Create vault"))
code = s.text("//*[@data-testid='recovery-code']")
s.type_into(field("Last group of the recovery key"), code.split("-")[-1])
s.click(button("I have stored it"))
s.click(labelled("Passwords", "button"))
s.click(button("New"))
s.type_into(field("Title"), "Guarded")
s.type_into(field("One-time code"), "JBSWY3DPEHPK3PXP")
s.click(button("Save"))
shown_code = "//span[contains(@class, 'tracking-widest')]"
s.wait(shown_code)
s.click(labelled("Security Center", "button"))
asks = "//button[@role='switch'][@aria-label='Ask for the password before showing, copying or exporting secrets and files']"
s.click(asks)
s.wait(asks + "[@aria-checked='true']", 15)
s.click(labelled("Passwords", "button"))
s.click("(//*[normalize-space(text())='Guarded'])[1]")
s.wait(button("Show code"))
assert not s.els(shown_code)
s.click(button("Show code"))
if time.time() % 30 > 15:
    time.sleep(30 - time.time() % 30)  # It is hidden again when the code changes.
confirm(CAREFUL)
s.wait(shown_code, 60)

# Making the field visible text would show it as well.
s.click(button("Edit"))
s.click("//select[@aria-label='Type of Password']/option[@value='text']")
s.click(button("Save"))
s.wait(says("before changing it to a type that is not hidden"))
s.click(button("Cancel"))

# So would a copy in a vault that does not ask.
s.js("const e = [...document.querySelectorAll('[data-id]')].find(e => e.textContent.includes('Guarded')); const r = e.getBoundingClientRect();"
     "e.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: r.x + 20, clientY: r.y + 10 }))")
s.click("//*[@role='menuitem'][normalize-space(.)='Copy to another vault…']")
s.click("(//*[@role='dialog']//form//button)[1]")
s.wait("//*[@role='dialog']//input[@aria-label='Master password']", 15)
s.shot("16-copy-asks")
assert s.js("return document.activeElement.getAttribute('aria-label')") == "Master password", "the question does not have the keyboard"
confirm(CAREFUL)
end = time.time() + 60
while s.els("//*[@role='dialog']") and time.time() < end:
    time.sleep(0.3)
assert not s.els("//*[@role='dialog']"), "the copy did not finish"

# Files are asked about too, each time.
s.click(labelled("Folders", "button"))
pick(single)
s.click(button("Add files"))
s.wait(says("letter.txt"), 60)
s.click("//button[.//span[normalize-space(text())='letter.txt']]")
s.wait("//*[@role='dialog']//input[@aria-label='Master password']", 15)
assert not s.els("//*[@role='dialog']//pre"), "shown before the password"
confirm(CAREFUL)
s.wait("//*[@role='dialog']//pre", 60)
s.keys("\ue00c")
s.click(labelled("Passwords", "button"))
s.click("(//*[normalize-space(text())='Guarded'])[1]")

# Guesses are slowed, as they are on the lock screen.
for _ in range(9):
    s.click(labelled("Show Password"))
    confirm("not the password")
    s.wait(f"{says('the password or keyfile is not correct')} | {says('too many attempts')}")
    if s.els(says("too many attempts")):
        break
else:
    raise AssertionError("password guesses are not slowed")

# Locking closes an open package too, also when no vault was open.
s.click(labelled("Lock all vaults"))
s.wait(field("Master password"))
pick(package)
s.js("document.activeElement.blur()")  # Shortcuts do not act while typing.
s.chord("\ue009", "o")
s.type_into(field("Package password"), PACKAGE_PASSWORD)
s.click(button("Open"))
s.wait("//li//button[normalize-space(.)='Documents']", 120)
with open(os.path.join(os.path.dirname(work), "home", "sv", "config", "app.json")) as f:
    known = json.load(f)["vaults"]
subprocess.run([app, f"--lock={known[0]['id']}"], env=environment_of(app), timeout=30, check=True)
s.wait(field("Master password"), 15)
assert not s.els("//li//button[normalize-space(.)='Documents']"), "the package is still open"
s.close()
print("all steps passed")

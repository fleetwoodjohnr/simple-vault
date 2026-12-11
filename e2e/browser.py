"""The extension in a real Chromium, headless, with a throwaway profile inside the test's home.
Chromium is driven over its debugging pipe, so nothing beyond the standard library is needed."""

import base64, fcntl, hashlib, hmac, http.server, json, os, shutil, struct, subprocess, threading, time

EXTENSION_ID = "bhcifkmpemflglmjcbkecnppbigipgda"

# A login form, and the same fields again inside a frame, which must stay empty.
FORM = '<form><input name="username" autocomplete="username"><input type="password" name="password"><input name="otp" autocomplete="one-time-code"></form>'
PAGE = f'<!doctype html><title>Login</title>{FORM}<iframe src="/frame" width="400" height="80"></iframe>'


def totp(secret, at):
    mac = hmac.new(base64.b32decode(secret), struct.pack(">Q", int(at) // 30), hashlib.sha1).digest()
    start = mac[-1] & 15
    return f"{(int.from_bytes(mac[start:start + 4]) & 0x7FFFFFFF) % 1_000_000:06}"


def site():
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            body = (FORM if self.path == "/frame" else PAGE).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_address[1]}/"


class Browser:
    def __init__(self, program, env, work):
        # The extension as shipped, plus permission for the test page: a click on the toolbar
        # button, which would grant that, cannot be scripted.
        extension = os.path.join(work, "extension")
        shutil.copytree(os.path.join(os.path.dirname(__file__), "..", "extension"), extension)
        manifest = os.path.join(extension, "manifest.json")
        with open(manifest) as f:
            content = json.load(f)
        content["host_permissions"] = ["http://127.0.0.1/*"]
        with open(manifest, "w") as f:
            json.dump(content, f)

        # High numbers, so that wiring them to 3 and 4 below cannot clobber one with the other.
        high = lambda fd: fcntl.fcntl(fd, fcntl.F_DUPFD, 20)
        read, self.out = os.pipe()
        self.back, write = os.pipe()
        read, write = high(read), high(write)
        arguments = [
            "--headless=new", "--remote-debugging-pipe", "--no-first-run", "--password-store=basic",
            f"--user-data-dir={env['HOME']}/.config/chromium",
            f"--load-extension={extension}", f"--disable-extensions-except={extension}", "about:blank",
        ]
        self.log = open(os.path.join(work, "chromium.log"), "w")
        self.process = subprocess.Popen(
            ["bash", "-c", f'exec "$0" "$@" 3<&{read} 4>&{write}', program, *arguments],
            pass_fds=(read, write), env=env, stdout=self.log, stderr=self.log,
        )
        os.close(read)
        os.close(write)
        self.id = 0
        self.buffer = b""

    def send(self, method, params=None, session=None):
        self.id += 1
        message = {"id": self.id, "method": method, "params": params or {}}
        if session:
            message["sessionId"] = session
        os.write(self.out, json.dumps(message).encode() + b"\0")
        while True:
            while b"\0" not in self.buffer:
                chunk = os.read(self.back, 65536)
                assert chunk, "Chromium went away; see chromium.log"
                self.buffer += chunk
            raw, self.buffer = self.buffer.split(b"\0", 1)
            answer = json.loads(raw)
            if answer.get("id") == self.id:
                assert "error" not in answer, answer["error"]
                return answer["result"]

    def open(self, url):
        target = self.send("Target.createTarget", {"url": url})["targetId"]
        session = self.send("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]
        self.wait(session, f"location.href === {json.dumps(url)} && document.readyState === 'complete'")
        return session

    def run(self, session, script):
        result = self.send("Runtime.evaluate", {"expression": script, "returnByValue": True, "awaitPromise": True}, session)
        assert "exceptionDetails" not in result, result["exceptionDetails"]
        return result["result"].get("value")

    def wait(self, session, script, timeout=30):
        end = time.time() + timeout
        while time.time() < end:
            try:
                value = self.run(session, script)
            except AssertionError:
                value = None  # The page is still loading.
            if value:
                return value
            time.sleep(0.2)
        raise AssertionError(f"timed out in the browser: {script}\n{self.run(session, 'document.body.innerText')}")

    def click(self, session, label):
        self.wait(session, f"(() => {{ const b = [...document.querySelectorAll('button')].find(b => b.textContent === {json.dumps(label)}); b?.click(); return !!b }})()")

    def shows(self, session, text):
        self.wait(session, f"document.body.innerText.includes({json.dumps(text)})")

    def close(self):
        self.process.terminate()
        self.process.wait(timeout=30)

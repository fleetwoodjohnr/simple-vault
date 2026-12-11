"""A stand-in WebDAV server for the end-to-end test: enough for sync, in memory, on loopback.
It shows that the app's sync screens work, not that any real server behaves this way."""

import base64, http.server, threading
from urllib.parse import quote, unquote

USER, SECRET = "tester", "server password"
# Cleared by a test to leave uploads unanswered, as a stalled connection would.
answering = threading.Event()
answering.set()
held = threading.Event()


def start():
    files, folders = {}, {""}

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def reply(self, status, body=b""):
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def handle_request(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            if self.headers.get("Authorization") != "Basic " + base64.b64encode(f"{USER}:{SECRET}".encode()).decode():
                return self.reply(401)
            name = unquote(self.path).strip("/")
            parent = name.rpartition("/")[0]
            if self.command == "MKCOL":
                if name in folders:
                    return self.reply(405)
                folders.add(name)
                return self.reply(201)
            if self.command == "PUT":
                if parent not in folders:
                    return self.reply(409)
                if not answering.is_set():
                    held.set()
                    answering.wait(120)
                files[name] = body
                return self.reply(201)
            if self.command == "GET":
                return self.reply(200, files[name]) if name in files else self.reply(404)
            if self.command == "DELETE":
                return self.reply(204 if files.pop(name, None) is not None else 404)
            if name not in folders:
                return self.reply(404)
            xml = "".join(
                f"<d:response><d:href>/{quote(f)}</d:href><d:getcontentlength>{len(data)}</d:getcontentlength></d:response>"
                for f, data in list(files.items())
                if f.rpartition("/")[0] == name
            )
            self.reply(207, f'<d:multistatus xmlns:d="DAV:">{xml}</d:multistatus>'.encode())

        do_MKCOL = do_PUT = do_GET = do_DELETE = do_PROPFIND = handle_request

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_address[1]}/vault"

#!/usr/bin/env python3
"""Toy training service for the local lab: a tiny notes API with one deliberate access-control bug.
Listens on loopback only. Never deploy it anywhere else.

  POST /register            -> {"token": ...}
  POST /note   (X-Token)    -> {"id": ...}      body = note text
  GET  /note/<id> (X-Token) -> note text
  GET  /health              -> ok

The bug: GET /note/<id> returns any note without checking who owns it.
The fix (what you would deploy with deploy_patch.sh): compare the note's owner to the token.
Run with --patched to see the fixed behaviour.
"""
import argparse, http.server, json, secrets

ap = argparse.ArgumentParser()
ap.add_argument("--host", default="127.0.0.1")
ap.add_argument("--port", type=int, default=8000)
ap.add_argument("--patched", action="store_true")


def make_handler(patched):
    notes = {}  # id -> (owner token, text)

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass

        def reply(self, code, body):
            body = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code); self.send_header("Content-Length", str(len(body))); self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            text = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode(errors="ignore")
            if self.path == "/register":
                return self.reply(200, {"token": secrets.token_hex(8)})
            if self.path == "/note" and self.headers.get("X-Token"):
                nid = secrets.token_hex(6)
                notes[nid] = (self.headers["X-Token"], text)
                return self.reply(200, {"id": nid})
            self.reply(400, {"error": "bad request"})

        def do_GET(self):
            if self.path == "/health":
                return self.reply(200, b"ok")
            if self.path.startswith("/note/"):
                note = notes.get(self.path[6:])
                if not note:
                    return self.reply(404, {"error": "no such note"})
                if patched and note[0] != self.headers.get("X-Token"):
                    return self.reply(403, {"error": "not your note"})
                return self.reply(200, note[1].encode())
            self.reply(404, {"error": "not found"})

    return H


def serve(host, port, patched):
    return http.server.ThreadingHTTPServer((host, port), make_handler(patched))


if __name__ == "__main__":
    a = ap.parse_args()
    assert a.host.startswith("127."), "loopback only"
    serve(a.host, a.port, a.patched).serve_forever()

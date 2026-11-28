#!/usr/bin/env python3
"""Backup store in a second building (runs on radius-2 in B2).

campus-ops PUTs a pg_dump every few minutes; the restore script GETs the newest.
HTTPS with the campus CA, a bearer token, SHA-256 checked on upload, last 50 kept."""
import hashlib
import json
import os
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

DIR = Path(os.environ.get("BACKUP_DIR", "/srv/backups"))
TOKEN = hashlib.sha256(f"{os.environ['CAMPUS_TOKEN_SEED']}:backup".encode()).hexdigest()
KEEP = 50


class H(BaseHTTPRequestHandler):
    def _auth(self):
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            self.send_error(401)
            return False
        return True

    def _name(self):
        name = self.path.removeprefix("/backups/")
        if not name or "/" in name or name.startswith("."):
            self.send_error(400)
            return None
        return name

    def do_PUT(self):
        if not self._auth() or not (name := self._name()):
            return
        data = self.rfile.read(int(self.headers["Content-Length"]))
        if hashlib.sha256(data).hexdigest() != self.headers.get("X-SHA256"):
            self.send_error(422, "checksum mismatch")
            return
        DIR.mkdir(parents=True, exist_ok=True)
        (DIR / name).write_bytes(data)
        for old in sorted(DIR.glob("*.dump"))[:-KEEP]:
            old.unlink()
        self._json({"stored": name, "bytes": len(data)})

    def do_GET(self):
        if not self._auth():
            return
        if self.path in ("/backups", "/backups/"):
            files = sorted(DIR.glob("*.dump"))
            self._json([{"name": f.name, "bytes": f.stat().st_size, "mtime": f.stat().st_mtime} for f in files])
            return
        if not (name := self._name()):
            return
        f = DIR / ("latest" if name == "latest" else name)
        if name == "latest":
            files = sorted(DIR.glob("*.dump"))
            if not files:
                self.send_error(404)
                return
            f = files[-1]
        if not f.exists():
            self.send_error(404)
            return
        data = f.read_bytes()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Backup-Name", f.name)
        self.send_header("X-SHA256", hashlib.sha256(data).hexdigest())
        self.end_headers()
        self.wfile.write(data)

    def _json(self, obj):
        body = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        sys.stdout.write("%s %s\n" % (self.address_string(), fmt % args))


def main():
    srv = ThreadingHTTPServer(("0.0.0.0", 8443), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/etc/campus/backup.crt", "/etc/campus/backup.key")
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()

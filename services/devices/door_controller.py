#!/usr/bin/env python3
"""Simulated door controller (one per building, several readers).

Like a real access-control panel it decides at the door, from an access list it
syncs from campus-ops every 10 s, so doors keep working when campus-ops or the
network is down. Every event gets a sequence number, is queued on disk and is
sent until campus-ops acknowledges it (a replay is harmless: campus-ops ignores a
(door, seq) it already has). Security events also go to Wazuh as syslog.

Local control for the tests (127.0.0.1:8080, JSON):
  POST /swipe {"zone": "B2-SECURE", "badge": "0453"}  -> decision
  POST /force {"zone": ...}   door opened without a valid badge
  POST /held  {"zone": ...}   door left open past its limit
  POST /clock {"offset_h": 12}  shift the controller clock (after-hours tests)
  GET  /state                  sync age, queue length, last sequence
"""
from __future__ import annotations

import json
import os
import socket
import ssl
import sys
import threading
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, "/opt/campus")
from campus_ops.rules import decide  # noqa: E402  (shared decision logic)

import yaml  # noqa: E402

CFG = yaml.safe_load(Path(sys.argv[1] if len(sys.argv) > 1 else "/etc/campus/device.yaml").read_text())
ASSET, URL, TOKEN = CFG["asset"], CFG["campus_ops_url"], CFG["token"]
QUEUE = Path("/var/lib/campus/door-queue.jsonl")
CACHE = Path("/var/lib/campus/door-access.json")
CTX = ssl.create_default_context(cafile="/etc/campus/ca.crt")
LOCAL_TZ = timezone(timedelta(hours=-5))   # campus local time for opening hours

lock = threading.Lock()
state = {"seq": 0, "synced": None, "sync_error": None, "access": None, "pending": {}, "offset_h": 0.0,
         "sent": 0}


def api(method: str, path: str, body=None, timeout=4):
    req = urllib.request.Request(URL + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, context=CTX, timeout=timeout) as r:
        return json.loads(r.read() or b"null")


def syslog(rec: dict):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(f"<134>{time.strftime('%b %d %H:%M:%S')} {ASSET} kp-door: {json.dumps(rec, separators=(',', ':'))}".encode(),
                 (CFG["syslog_server"], 514))
    except OSError:
        pass


def load():
    QUEUE.parent.mkdir(parents=True, exist_ok=True)
    if CACHE.exists():
        state["access"] = json.loads(CACHE.read_text())
    if QUEUE.exists():
        for line in QUEUE.read_text().splitlines():
            state["seq"] = max(state["seq"], json.loads(line)["seq"])
    seqf = QUEUE.with_suffix(".seq")
    if seqf.exists():
        state["seq"] = max(state["seq"], int(seqf.read_text()))


def now_local() -> datetime:
    return datetime.now(LOCAL_TZ) + timedelta(hours=state["offset_h"])


def record(zone: str, result: str, reason: str, badge=None, uid=None) -> dict:
    with lock:
        state["seq"] += 1
        ev = {"seq": state["seq"], "ts": datetime.now(timezone.utc).isoformat(), "zone": zone, "badge": badge,
              "uid": uid, "result": result, "reason": reason}
        with QUEUE.open("a") as f:
            f.write(json.dumps(ev) + "\n")
        QUEUE.with_suffix(".seq").write_text(str(state["seq"]))
    syslog({"door": zone, "controller": ASSET, **ev})
    return ev


def swipe(zone: str, badge: str) -> dict:
    acc = state["access"]
    if not acc or zone not in acc["zones"]:
        return record(zone, "denied", "no_access_list" if not acc else "zone_not_on_controller", badge)
    person = acc["badges"].get(badge)
    rule = acc["zones"][zone]
    result, reason, pend = decide(person, zone, rule, now_local(),
                                  state["pending"].get(zone) and {**state["pending"][zone]})
    state["pending"][zone] = pend
    return record(zone, result, reason, badge, person["uid"] if person else None)


def syncer():
    while True:
        try:
            acc = api("GET", f"/api/doors/{ASSET}/access-list")
            state.update(access=acc, synced=time.time(), sync_error=None)
            CACHE.write_text(json.dumps(acc))
        except Exception as e:
            state["sync_error"] = repr(e)[:200]
        time.sleep(CFG.get("sync_s", 10))


def sender():
    while True:
        time.sleep(1)
        with lock:
            lines = QUEUE.read_text().splitlines() if QUEUE.exists() else []
        if not lines:
            continue
        batch = [json.loads(x) for x in lines[:200]]
        try:
            r = api("POST", "/api/access-events", {"events": batch})
        except Exception:
            time.sleep(2)
            continue
        acked = set(r["acked"])
        with lock:
            rest = [x for x in (QUEUE.read_text().splitlines()) if json.loads(x)["seq"] not in acked]
            QUEUE.write_text("".join(x + "\n" for x in rest))
            state["sent"] += len(acked)


class Control(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/state":
            q = len(QUEUE.read_text().splitlines()) if QUEUE.exists() else 0
            self._send({"asset": ASSET, "seq": state["seq"], "queued": q, "sent": state["sent"],
                        "sync_age_s": time.time() - state["synced"] if state["synced"] else None,
                        "sync_error": state["sync_error"],
                        "badges": len(state["access"]["badges"]) if state["access"] else 0})
        else:
            self.send_error(404)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        if self.path == "/swipe":
            self._send(swipe(body["zone"], body["badge"]))
        elif self.path in ("/force", "/held"):
            self._send(record(body["zone"], self.path[1:].replace("force", "forced"), "sensor"))
        elif self.path == "/clock":
            state["offset_h"] = float(body.get("offset_h", 0))
            self._send({"offset_h": state["offset_h"], "local": now_local().isoformat()})
        else:
            self.send_error(404)

    def _send(self, obj):
        b = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


def main():
    load()
    threading.Thread(target=syncer, daemon=True).start()
    threading.Thread(target=sender, daemon=True).start()
    ThreadingHTTPServer(("127.0.0.1", 8080), Control).serve_forever()


if __name__ == "__main__":
    main()

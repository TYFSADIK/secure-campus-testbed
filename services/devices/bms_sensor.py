#!/usr/bin/env python3
"""Simulated building device: BMS controller, meter, fridge, generator or camera.

Reports its readings to campus-ops every few seconds (a camera only sends a
heartbeat). Readings wander slightly around a baseline. BMS devices also answer
Modbus/TCP on 502 (holding registers; writes change the setpoint), which is what
the HVAC contractor's VPN access is for.

Tests change values through /run/campus/override.json, e.g. {"fridge_c": 9.5},
and take a device offline by stopping the program. Readings that cannot be sent
are kept (up to 500) and sent when campus-ops is back.
"""
from __future__ import annotations

import json
import random
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.request
from pathlib import Path

import yaml

CFG = yaml.safe_load(Path(sys.argv[1] if len(sys.argv) > 1 else "/etc/campus/device.yaml").read_text())
OVERRIDE = Path("/run/campus/override.json")
CTX = ssl.create_default_context(cafile="/etc/campus/ca.crt")
BASELINE = {"temperature_c": 21.5, "humidity_pct": 45.0, "fridge_c": 4.5, "feeder_load_pct": 46.0,
            "boiler_bar": 1.6, "generator_state": 0.0}
registers = [0] * 16          # Modbus holding registers; 0 = setpoint x10
registers[0] = 215
backlog: list[dict] = []


def post(path: str, body: dict):
    req = urllib.request.Request(CFG["campus_ops_url"] + path, data=json.dumps(body).encode(), method="POST",
                                 headers={"Authorization": f"Bearer {CFG['token']}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, context=CTX, timeout=4) as r:
        r.read()


def reading() -> dict:
    over = {}
    if OVERRIDE.exists():
        try:
            over = json.loads(OVERRIDE.read_text())
        except ValueError:
            pass
    out = {}
    for m in CFG.get("reports", []):
        if m in over:
            out[m] = float(over[m])
        elif m == "generator_state":
            out[m] = 0.0
        else:
            out[m] = round(BASELINE.get(m, 0) + random.uniform(-0.3, 0.3), 2)
    return out


def reporter():
    while True:
        try:
            if CFG.get("reports"):
                backlog.append(reading())
                del backlog[:-500]
                while backlog:
                    post("/api/readings", {"readings": backlog[0]})
                    backlog.pop(0)
            else:
                post("/api/heartbeat", {})
        except Exception as e:
            print("report failed:", repr(e)[:160], flush=True)
        time.sleep(CFG.get("interval_s", 5))


def modbus_server():
    """Minimal Modbus/TCP: function 3 (read holding), 6 (write single), 16 (write multiple)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 502))
    s.listen(8)
    while True:
        c, addr = s.accept()
        threading.Thread(target=modbus_client, args=(c, addr), daemon=True).start()


def modbus_client(c: socket.socket, addr):
    c.settimeout(10)
    try:
        while True:
            hdr = c.recv(7)
            if len(hdr) < 7:
                return
            tid, pid, ln, unit = struct.unpack("!HHHB", hdr)
            pdu = c.recv(ln - 1)
            fc = pdu[0]
            if fc == 3:
                start, count = struct.unpack("!HH", pdu[1:5])
                vals = registers[start:start + count]
                resp = struct.pack("!BB", 3, 2 * len(vals)) + b"".join(struct.pack("!H", v) for v in vals)
            elif fc == 6:
                reg, val = struct.unpack("!HH", pdu[1:5])
                registers[reg] = val
                print(f"modbus write from {addr[0]}: register {reg} = {val}", flush=True)
                resp = pdu[:5]
            elif fc == 16:
                start, count, _ = struct.unpack("!HHB", pdu[1:6])
                for i in range(count):
                    registers[start + i] = struct.unpack("!H", pdu[6 + 2 * i:8 + 2 * i])[0]
                print(f"modbus write from {addr[0]}: registers {start}..{start + count - 1}", flush=True)
                resp = pdu[:5]
            else:
                resp = struct.pack("!BB", fc | 0x80, 1)
            c.sendall(struct.pack("!HHHB", tid, pid, len(resp) + 1, unit) + resp)
    except OSError:
        return
    finally:
        c.close()


def main():
    threading.Thread(target=reporter, daemon=True).start()
    if CFG.get("modbus"):
        modbus_server()
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()

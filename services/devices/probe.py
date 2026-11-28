#!/usr/bin/env python3
"""Probe tool used by the rehearsal tests inside the lab containers.

  probe.py matrix < probes.json      run TCP/UDP probes concurrently, print JSON results
  probe.py watch NAME KIND TARGET    probe every 0.2 s forever, append "ts ok|fail" lines
                                     to /var/log/campus/watch-NAME.log
                                     KIND: https (GET /healthz), tcp (host:port), dns (name@server)
"""
import concurrent.futures as cf
import json
import socket
import ssl
import struct
import sys
import time


def tcp(ip, port, timeout=1.5):
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        return "allow"
    except (socket.timeout, TimeoutError):
        return "deny"
    except ConnectionRefusedError:
        return "refused"
    except OSError as e:
        return "deny" if e.errno in (101, 113) else f"error:{e.errno}"
    finally:
        s.close()


def dns_query(name, server, timeout=1.5):
    q = struct.pack("!HHHHHH", 0x4b50, 0x0100, 1, 0, 0, 0) + b"".join(
        bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(q, (server, 53))
        data, _ = s.recvfrom(512)
        return "allow" if data[:2] == b"\x4b\x50" else "deny"
    except OSError:
        return "deny"
    finally:
        s.close()


def one(p):
    if p["proto"] == "udp" and p["port"] == 53:
        r = dns_query("campus-ops.kp.campus.test" if p["ip"].startswith("10.") else "www.example.test", p["ip"])
    else:
        r = tcp(p["ip"], p["port"])
    return {**p, "got": r}


def matrix():
    probes = json.load(sys.stdin)
    with cf.ThreadPoolExecutor(16) as ex:
        print(json.dumps(list(ex.map(one, probes))))


def watch(name, kind, target):
    ctx = ssl.create_default_context(cafile="/etc/campus/ca.crt")
    log = open(f"/var/log/campus/watch-{name}.log", "a", buffering=1)
    while True:
        t = time.time()
        ok = False
        try:
            if kind == "https":
                host = target
                s = socket.create_connection((host, 443), timeout=0.8)
                ss = ctx.wrap_socket(s, server_hostname="campus-ops.kp.campus.test")
                ss.sendall(b"GET /healthz HTTP/1.0\r\nHost: campus-ops.kp.campus.test\r\n\r\n")
                ok = b" 200 " in ss.recv(64)
                ss.close()
            elif kind == "tcp":
                h, p = target.rsplit(":", 1)
                ok = tcp(h, int(p), 0.8) == "allow"
            elif kind == "dns":
                n, srv = target.split("@")
                ok = dns_query(n, srv, 0.8) == "allow"
        except OSError:
            ok = False
        log.write(f"{t:.3f} {'ok' if ok else 'fail'}\n")
        time.sleep(max(0.0, 0.2 - (time.time() - t)))


if __name__ == "__main__":
    if sys.argv[1] == "matrix":
        matrix()
    else:
        watch(*sys.argv[2:5])

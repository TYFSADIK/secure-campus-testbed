#!/usr/bin/env python3
"""Probe listener: accepts TCP on the given ports so a refused or timed-out probe in
the segmentation test means the firewall stopped it, not that nothing listens.
HTTP ports answer a one-line page; other ports print a banner and close."""
import argparse
import socket
import threading


def serve(bind: str, port: int):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((bind, port))
    s.listen(64)
    while True:
        c, _ = s.accept()
        try:
            c.settimeout(2)
            if port in (80, 443, 8080):
                try:
                    c.recv(1024)
                except OSError:
                    pass
                body = f"kp listener {socket.gethostname()}:{port}\n".encode()
                c.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s"
                          % (len(body), body))
            else:
                c.sendall(f"KP-{socket.gethostname()}-{port}\r\n".encode())
        except OSError:
            pass
        finally:
            c.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--ports", required=True)
    a = ap.parse_args()
    ports = [int(p) for p in a.ports.split(",")]
    for p in ports[1:]:
        threading.Thread(target=serve, args=(a.bind, p), daemon=True).start()
    serve(a.bind, ports[0])


if __name__ == "__main__":
    main()

"""Helpers for the rehearsal tests: run commands in lab containers, call campus-ops,
read NAC state and Wazuh alerts, and record checks with evidence."""
from __future__ import annotations

import hashlib
import json
import os
import shlex
import subprocess
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUILD = ROOT / "build"
SECRETS = json.loads((ROOT / ".secrets" / "secrets.json").read_text())
MODEL = json.loads((BUILD / "model.json").read_text())


# Rehearsal: docker exec into kp-<node>. Proxmox: KP_EXEC="ssh root@pve pct exec" and the
# node's VMID (topology order from KP_VMID_BASE, as proxmox/create-lab.sh assigns them).
KP_EXEC = os.environ.get("KP_EXEC")
_ORDER = list(json.loads(json.dumps(__import__("yaml").safe_load((BUILD / "clab" / "campus.clab.yml").read_text())))
              ["topology"]["nodes"]) if KP_EXEC else []


def _exec(node: str, interactive: bool = False) -> list[str]:
    if KP_EXEC:
        return KP_EXEC.split() + [str(int(os.environ.get("KP_VMID_BASE", "6000")) + _ORDER.index(node)), "--"]
    return ["docker", "exec"] + (["-i"] if interactive else []) + [f"kp-{node}"]


def sh(node: str, cmd: str, timeout: float = 60, check: bool = False) -> tuple[int, str]:
    p = subprocess.run(_exec(node) + ["bash", "-c", cmd], capture_output=True, text=True, timeout=timeout)
    out = (p.stdout + p.stderr).strip()
    if check and p.returncode:
        raise RuntimeError(f"{node}: {cmd}: rc={p.returncode}: {out[-400:]}")
    return p.returncode, out


def put(node: str, path: str, content: str):
    subprocess.run(_exec(node, True) + ["bash", "-c", f"cat > {shlex.quote(path)}"],
                   input=content, text=True, check=True)


def token(principal: str) -> str:
    return hashlib.sha256(f"{SECRETS['token-seed']}:{principal}".encode()).hexdigest()


def api(method: str, path: str, as_: str, body=None, node: str = "campus-ops") -> tuple[int, object]:
    """Call campus-ops as a principal. Default: from the campus-ops host itself."""
    data = f"-d {shlex.quote(json.dumps(body))} -H 'Content-Type: application/json'" if body is not None else ""
    cmd = (f"curl -s -m 10 -o /tmp/api.out -w '%{{http_code}}' --cacert /etc/campus/ca.crt "
           f"-H 'Authorization: Bearer {token(as_)}' -X {method} {data} https://10.60.100.10{path}; "
           f"echo; cat /tmp/api.out")
    rc, out = sh(node, cmd, timeout=20)
    code, _, rest = out.partition("\n")
    try:
        return int(code), json.loads(rest) if rest else None
    except ValueError:
        return int(code or 0), rest


def nac_state() -> dict:
    out = {}
    for sw in MODEL["switches"]:
        _, raw = sh(sw, "cat /run/nac/state.json")
        for p, d in json.loads(raw)["ports"].items():
            out[f"{sw}:{p}"] = d
    return out


def port_of(endpoint: str) -> str:
    e = MODEL["endpoints"][endpoint]
    return f"{e['switch']}:{e['port']}"


def ip_of(node: str) -> str | None:
    _, out = sh(node, "ip -4 -o addr show eth1 | awk '{print $4}' | cut -d/ -f1")
    return out.strip() or None


def wazuh_alerts(since: float, rule_ids: set[str] | None = None) -> list[dict]:
    _, out = sh("wazuh", "cat /var/ossec/logs/alerts/alerts.json", timeout=30)
    res = []
    for line in out.splitlines():
        try:
            a = json.loads(line)
        except ValueError:
            continue
        ts = datetime.strptime(a["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
        if ts >= since and (not rule_ids or a["rule"]["id"] in rule_ids):
            a["_ts"] = ts
            res.append(a)
    return res


def wait(fn, timeout: float, every: float = 0.5):
    """Poll fn() until it returns something truthy; return (value, seconds) or (None, timeout)."""
    t0 = time.time()
    while time.time() - t0 < timeout:
        v = fn()
        if v:
            return v, time.time() - t0
        time.sleep(every)
    return None, timeout


def lab_now() -> float:
    _, out = sh("campus-ops", "date +%s.%N")
    return float(out)


class Report:
    def __init__(self, name: str):
        self.name = name
        self.checks: list[dict] = []
        self.metrics: dict = {}
        self.notes: list[str] = []

    def check(self, what: str, ok: bool, evidence=None):
        self.checks.append({"check": what, "pass": bool(ok), "evidence": evidence})
        print(f"  [{'PASS' if ok else 'FAIL'}] {what}" + (f"  ({evidence})" if evidence is not None and not ok else ""),
              flush=True)
        return ok

    def metric(self, key: str, value):
        self.metrics[key] = value
        print(f"  {key} = {value}", flush=True)

    def note(self, s: str):
        self.notes.append(s)
        print(f"  note: {s}", flush=True)

    def to_json(self):
        return {"scenario": self.name, "passed": sum(c["pass"] for c in self.checks), "total": len(self.checks),
                "checks": self.checks, "metrics": self.metrics, "notes": self.notes}

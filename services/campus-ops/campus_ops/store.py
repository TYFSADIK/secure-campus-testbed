"""Database access, schema and the hash-chained audit log."""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from datetime import timezone
from contextlib import contextmanager
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

DSN = os.environ.get("CAMPUS_OPS_DSN", "postgresql://campus_ops@10.60.100.11/campus_ops")
AUDIT_LOG = Path(os.environ.get("CAMPUS_OPS_AUDIT_LOG", "/var/log/campus/campus-ops-audit.jsonl"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS zones (
  id text PRIMARY KEY, name text NOT NULL, building text NOT NULL, profile text NOT NULL,
  security text NOT NULL, two_person boolean NOT NULL DEFAULT false);
CREATE TABLE IF NOT EXISTS assets (
  id text PRIMARY KEY, type text NOT NULL, zone text NOT NULL REFERENCES zones(id),
  criticality text NOT NULL DEFAULT 'normal', networked boolean NOT NULL DEFAULT false,
  status text NOT NULL DEFAULT 'ok', last_seen timestamptz, hostname text, ip text, mac text,
  vlan integer);
CREATE TABLE IF NOT EXISTS people (
  uid text PRIMARY KEY, name text NOT NULL, dept text, roles text[] NOT NULL DEFAULT '{}',
  badge text UNIQUE, zones text[] NOT NULL DEFAULT '{}', hours text, status text NOT NULL DEFAULT 'active');
CREATE TABLE IF NOT EXISTS readings (
  id bigserial PRIMARY KEY, asset text NOT NULL REFERENCES assets(id), metric text NOT NULL,
  value double precision NOT NULL, ts timestamptz NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS readings_asset_ts ON readings(asset, ts DESC);
CREATE TABLE IF NOT EXISTS work_orders (
  id serial PRIMARY KEY, title text NOT NULL, kind text NOT NULL, priority text NOT NULL,
  status text NOT NULL DEFAULT 'open', asset text REFERENCES assets(id), zone text REFERENCES zones(id),
  source text NOT NULL, created_by text NOT NULL, assigned_to text, completed_by text, verified_by text,
  created timestamptz NOT NULL DEFAULT now(), updated timestamptz NOT NULL DEFAULT now(),
  started timestamptz, completed timestamptz, closed timestamptz, notes jsonb NOT NULL DEFAULT '[]');
CREATE TABLE IF NOT EXISTS alarms (
  id serial PRIMARY KEY, asset text NOT NULL REFERENCES assets(id), zone text NOT NULL, kind text NOT NULL,
  metric text, value double precision, limit_text text, severity text NOT NULL,
  opened timestamptz NOT NULL DEFAULT now(), cleared timestamptz, work_order integer REFERENCES work_orders(id));
CREATE UNIQUE INDEX IF NOT EXISTS alarms_one_open ON alarms(asset, kind, coalesce(metric, '')) WHERE cleared IS NULL;
CREATE TABLE IF NOT EXISTS inspections (
  id serial PRIMARY KEY, asset text NOT NULL REFERENCES assets(id), rule_id text NOT NULL, name text NOT NULL,
  every_days integer NOT NULL, last_done timestamptz, next_due timestamptz NOT NULL, last_by text,
  work_order integer REFERENCES work_orders(id), UNIQUE (asset, rule_id));
CREATE TABLE IF NOT EXISTS access_events (
  id bigserial PRIMARY KEY, door text NOT NULL, seq bigint NOT NULL, ts timestamptz NOT NULL,
  zone text NOT NULL, badge text, uid text, result text NOT NULL, reason text,
  received timestamptz NOT NULL DEFAULT now(), UNIQUE (door, seq));
CREATE TABLE IF NOT EXISTS incidents (
  id serial PRIMARY KEY, ts timestamptz NOT NULL DEFAULT now(), source text NOT NULL, rule_id text,
  level integer NOT NULL, title text NOT NULL, src_ip text, asset text, zone text, dedupe_key text,
  details jsonb NOT NULL DEFAULT '{}', status text NOT NULL DEFAULT 'open', work_order integer REFERENCES work_orders(id));
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS last_seen timestamptz NOT NULL DEFAULT now();
CREATE INDEX IF NOT EXISTS incidents_dedupe ON incidents(dedupe_key, ts DESC);
CREATE TABLE IF NOT EXISTS audit (
  seq bigserial PRIMARY KEY, ts timestamptz NOT NULL DEFAULT now(), actor text NOT NULL, action text NOT NULL,
  object text NOT NULL, details jsonb NOT NULL DEFAULT '{}', prev text NOT NULL, hash text NOT NULL);
CREATE TABLE IF NOT EXISTS meta (key text PRIMARY KEY, value jsonb NOT NULL);
"""

_lock = threading.Lock()


@contextmanager
def db():
    conn = psycopg.connect(DSN, row_factory=dict_row, connect_timeout=3)
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def init_schema():
    with db() as c:
        c.execute(SCHEMA)


# ------------------------------------------------------------------ audit
GENESIS = "0" * 64


def _digest(prev: str, ts: str, actor: str, action: str, obj: str, details: dict) -> str:
    body = json.dumps({"prev": prev, "ts": ts, "actor": actor, "action": action, "object": obj,
                       "details": details}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()


def audit(c, actor: str, action: str, obj: str, details: dict | None = None):
    """Append to the hash chain inside the caller's transaction."""
    details = details or {}
    c.execute("LOCK TABLE audit IN EXCLUSIVE MODE")
    row = c.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
    prev = row["hash"] if row else GENESIS
    now = time.time()
    ts = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now)) + f".{int(now * 1e6) % 1000000:06d}Z"
    h = _digest(prev, ts, actor, action, obj, details)
    c.execute("INSERT INTO audit (ts, actor, action, object, details, prev, hash) VALUES (%s,%s,%s,%s,%s,%s,%s)",
              (ts, actor, action, obj, json.dumps(details), prev, h))
    rec = {"kp_source": "campus-ops", "ts": ts, "actor": actor, "action": action, "object": obj,
           "details": details, "hash": h}
    try:
        AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
        with _lock, AUDIT_LOG.open("a") as f:
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
    except OSError:
        pass


def verify_audit(c) -> dict:
    prev = GENESIS
    n = 0
    for r in c.execute("SELECT seq, ts, actor, action, object, details, prev, hash FROM audit ORDER BY seq"):
        ts = r["ts"].astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        if r["prev"] != prev or _digest(prev, ts, r["actor"], r["action"], r["object"], r["details"]) != r["hash"]:
            return {"ok": False, "entries": n, "broken_at": r["seq"]}
        prev = r["hash"]
        n += 1
    return {"ok": True, "entries": n, "head": prev}

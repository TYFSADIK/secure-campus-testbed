#!/usr/bin/env python3
"""Wazuh integration: post an alert to campus-ops.
Wazuh runs: custom-campus-ops <alert_file> <api_key> <hook_url>"""
import json
import ssl
import sys
import urllib.request


def main():
    alert_file, hook = sys.argv[1], sys.argv[3]
    with open(alert_file) as f:
        alert = json.load(f)
    token = open("/var/ossec/etc/campus-ops.token").read().strip()
    ctx = ssl.create_default_context(cafile="/var/ossec/etc/campus-ca.crt")
    req = urllib.request.Request(hook, data=json.dumps(alert).encode(), method="POST",
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, context=ctx, timeout=10) as r:
        r.read()


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Run the rehearsal scenarios against the running lab and write results/<run>/.

    ./local/rehearse.sh test                 # everything
    ./local/rehearse.sh test nac physical    # some scenarios
"""
from __future__ import annotations

import json
import sys
import time
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from lab import ROOT, Report  # noqa: E402
import s_facilities  # noqa: E402
import s_network  # noqa: E402
import s_recovery  # noqa: E402
import s_security  # noqa: E402

SCENARIOS = {
    "nac": s_network.nac,
    "segmentation": s_network.segmentation,
    "vpn": s_network.vpn,
    "ids": s_security.ids,
    "physical": s_security.physical,
    "facilities": s_facilities.facilities,
    "recovery": s_recovery.recovery,
    "ansible": s_recovery.ansible_idempotence,
}


def main():
    names = sys.argv[1:] or list(SCENARIOS)
    res_root = ROOT / "results"
    n = 1 + max([int(p.name.split("-")[1]) for p in res_root.glob("run-*")] or [0])
    out = res_root / f"run-{n}"
    (out / "raw").mkdir(parents=True)
    summary = []
    t_all = time.time()
    for name in names:
        print(f"== {name}", flush=True)
        r = Report(name)
        r.raw_dir = out / "raw"
        t0 = time.time()
        try:
            SCENARIOS[name](r)
        except Exception as e:
            r.check(f"scenario ran to the end", False, repr(e))
            (out / "raw" / f"{name}-error.txt").write_text(traceback.format_exc())
            traceback.print_exc()
        r.metric("duration_s", round(time.time() - t0, 1))
        (out / f"{name}.json").write_text(json.dumps(r.to_json(), indent=1, default=str))
        summary.append(r.to_json())
    lines = [f"# Rehearsal run {n}", "", f"Started {time.strftime('%Y-%m-%d %H:%M', time.localtime(t_all))}, "
             f"took {round((time.time() - t_all) / 60, 1)} minutes.", "", "| Scenario | Passed | Checks |", "| --- | --- | --- |"]
    for s in summary:
        lines.append(f"| {s['scenario']} | {s['passed']} | {s['total']} |")
    tp, tt = sum(s["passed"] for s in summary), sum(s["total"] for s in summary)
    lines += ["", f"**{tp} of {tt} checks passed.**", ""]
    for s in summary:
        lines += [f"## {s['scenario']}", ""]
        for c in s["checks"]:
            lines.append(f"- {'PASS' if c['pass'] else 'FAIL'}: {c['check']}" +
                         ("" if c["pass"] else f" ({json.dumps(c['evidence'], default=str)[:300]})"))
        if s["metrics"]:
            lines += ["", "```json", json.dumps(s["metrics"], indent=1, default=str), "```"]
        for note in s["notes"]:
            lines += ["", f"Note: {note}"]
        lines.append("")
    (out / "summary.md").write_text("\n".join(lines))
    print(f"\n{tp}/{tt} checks passed. Results: {out}")
    sys.exit(0 if tp == tt else 1)


if __name__ == "__main__":
    main()

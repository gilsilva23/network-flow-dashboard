#!/usr/bin/env python3
"""Validate the provisioned Grafana dashboard JSON.

Checks structure Grafana needs at provision time, that every panel
targets the provisioned Prometheus datasource, and that the panels
cover the metrics this stack exists to show. Used by CI and runnable
locally with no dependencies.
"""

from __future__ import annotations

import json
import pathlib
import sys

REQUIRED_METRICS = [
    "flows_allowed_total",
    "flows_dropped_total",
    "detections_total",
    "active_bans",
    "node_network_receive_bytes_total",
]


def validate(path: pathlib.Path) -> list[str]:
    errors: list[str] = []
    try:
        dash = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"{path}: unreadable dashboard JSON: {exc}"]

    if not dash.get("uid"):
        errors.append("dashboard missing uid")
    if not dash.get("title"):
        errors.append("dashboard missing title")
    panels = dash.get("panels")
    if not isinstance(panels, list) or not panels:
        return errors + ["dashboard has no panels"]

    seen_ids: set[int] = set()
    all_exprs: list[str] = []
    for panel in panels:
        pid = panel.get("id")
        if pid in seen_ids:
            errors.append(f"duplicate panel id: {pid}")
        seen_ids.add(pid)
        if not panel.get("title"):
            errors.append(f"panel {pid} missing title")
        ds = panel.get("datasource") or {}
        if ds.get("uid") != "prometheus":
            errors.append(f"panel {pid} ({panel.get('title')}) not on prometheus datasource")
        targets = panel.get("targets") or []
        if not targets:
            errors.append(f"panel {pid} ({panel.get('title')}) has no targets")
        for target in targets:
            expr = target.get("expr", "")
            if not expr:
                errors.append(f"panel {pid} has an empty query")
            all_exprs.append(expr)

    joined = "\n".join(all_exprs)
    for metric in REQUIRED_METRICS:
        if metric not in joined:
            errors.append(f"no panel queries required metric: {metric}")
    return errors


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    paths = [pathlib.Path(p) for p in sys.argv[1:]] or sorted(
        (root / "grafana" / "dashboards").glob("*.json")
    )
    if not paths:
        print("no dashboard JSON found", file=sys.stderr)
        return 1
    failed = False
    for path in paths:
        errors = validate(path)
        if errors:
            failed = True
            for error in errors:
                print(f"{path.name}: {error}", file=sys.stderr)
        else:
            print(f"{path.name}: OK")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

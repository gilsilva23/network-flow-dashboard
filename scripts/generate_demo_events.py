#!/usr/bin/env python3
"""Generate synthetic sentinel-net-blocker events (JSON lines).

Useful for exercising events mode without a live sentinel:
    python3 scripts/generate_demo_events.py --count 500 >> data/events.jsonl
then start the stack with EXPORTER_MODE=events. Source IPs come from
TEST-NET-3 (203.0.113.0/24, RFC 5737) — documentation addresses that
never appear on a real network.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from datetime import datetime, timedelta, timezone

ALLOWED = [("tcp", 443), ("tcp", 80), ("udp", 53), ("tcp", 22)]
DROPPED = [("tcp", 23, "banned"), ("tcp", 3389, "policy_drop"), ("tcp", 445, "policy_drop")]
DETECTIONS = ["port_scan", "ssh_bruteforce", "syn_flood"]


def generate(count: int, seed: int) -> list[dict]:
    rng = random.Random(seed)
    now = datetime.now(timezone.utc)
    events: list[dict] = []
    for i in range(count):
        ts = (now + timedelta(seconds=i)).isoformat().replace("+00:00", "Z")
        roll = rng.random()
        src = f"203.0.113.{rng.randint(2, 250)}"
        if roll < 0.80:
            protocol, dst_port = rng.choice(ALLOWED)
            events.append({
                "ts": ts, "event": "flow", "action": "allowed",
                "protocol": protocol, "dst_port": dst_port,
                "reason": "policy_allow", "src_ip": src,
            })
        elif roll < 0.95:
            protocol, dst_port, reason = rng.choice(DROPPED)
            events.append({
                "ts": ts, "event": "flow", "action": "dropped",
                "protocol": protocol, "dst_port": dst_port,
                "reason": reason, "src_ip": src,
            })
        else:
            dtype = rng.choice(DETECTIONS)
            events.append({
                "ts": ts, "event": "detection", "detection_type": dtype,
                "src_ip": src,
            })
            events.append({
                "ts": ts, "event": "ban", "src_ip": src, "ban_ttl_seconds": 3600,
            })
    return events


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=200)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    for event in generate(args.count, args.seed):
        sys.stdout.write(json.dumps(event) + "\n")


if __name__ == "__main__":
    main()

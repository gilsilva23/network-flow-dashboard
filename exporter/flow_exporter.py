#!/usr/bin/env python3
"""Flow exporter: allowed vs. dropped network flows as Prometheus metrics.

Modes (EXPORTER_MODE):
  demo    Synthetic traffic, no root and no host access needed. Default.
  events  Tail a JSON-lines file of sentinel-net-blocker events
          (see docs/event-format.md).
  nft     Poll a JSON file produced by `nft -j list counters`
          (counter naming convention documented in docs/event-format.md).

Metrics:
  flows_allowed_total{protocol,dst_port,reason}
  flows_dropped_total{protocol,dst_port,reason}
  detections_total{type}
  active_bans

There is deliberately no per-source-IP label: source addresses are
unbounded, so labeling by them would explode Prometheus cardinality
(one series per attacker IP, forever). Per-IP detail belongs in the
event log / SIEM; this exporter keeps only bounded dimensions
(protocol x well-known port x reason). See README "Label cardinality".
"""

from __future__ import annotations

import json
import os
import random
import threading
import time
from dataclasses import dataclass

from prometheus_client import CollectorRegistry, Counter, Gauge, start_http_server

ALLOWED = "allowed"
DROPPED = "dropped"
VALID_PROTOCOLS = {"tcp", "udp", "icmp", "other"}


@dataclass(frozen=True)
class FlowEvent:
    action: str  # allowed | dropped
    protocol: str
    dst_port: int
    reason: str


def _clean_port(value: object) -> int:
    try:
        port = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0
    return port if 0 <= port <= 65535 else 0


def _clean_protocol(value: object) -> str:
    proto = str(value or "other").lower()
    return proto if proto in VALID_PROTOCOLS else "other"


def _clean_reason(value: object, default: str) -> str:
    reason = str(value or default).strip().lower().replace(" ", "_")
    # Keep label values bounded and safe: short snake_case tokens only.
    reason = "".join(c for c in reason if c.isalnum() or c == "_")[:48]
    return reason or default


def parse_sentinel_event(raw: dict) -> dict | None:
    """Normalize one sentinel-net-blocker JSON event.

    Returns a dict describing what to record, or None for events this
    exporter does not track. Raises ValueError on malformed input.
    Format: docs/event-format.md.
    """
    if not isinstance(raw, dict):
        raise ValueError("event is not a JSON object")
    kind = str(raw.get("event") or raw.get("kind") or "flow").lower()

    if kind in ("ban", "unban"):
        src = str(raw.get("src_ip") or "").strip()
        if not src:
            raise ValueError(f"{kind} event missing src_ip")
        return {"kind": kind, "src_ip": src}

    if kind == "detection":
        dtype = _clean_reason(raw.get("detection_type") or raw.get("type"), "unknown")
        return {"kind": "detection", "detection_type": dtype}

    if kind == "flow":
        action = str(raw.get("action") or raw.get("verdict") or "").lower()
        if action in ("allow", "accept", "passed"):
            action = ALLOWED
        elif action in ("drop", "deny", "blocked", "reject"):
            action = DROPPED
        if action not in (ALLOWED, DROPPED):
            raise ValueError(f"flow event has unknown action: {action!r}")
        default_reason = "policy_allow" if action == ALLOWED else "policy_drop"
        return {
            "kind": "flow",
            "flow": FlowEvent(
                action=action,
                protocol=_clean_protocol(raw.get("protocol")),
                dst_port=_clean_port(raw.get("dst_port")),
                reason=_clean_reason(raw.get("reason"), default_reason),
            ),
        }

    return None  # heartbeat / unknown kinds are ignored, not errors


def parse_nft_counters(payload: dict) -> list[tuple[FlowEvent, int]]:
    """Parse `nft -j list counters` output.

    Counter names encode the dimensions:
        allowed_<protocol>_<dst_port>[_<reason>]
        dropped_<protocol>_<dst_port>[_<reason>]
    e.g. dropped_tcp_22_banned, allowed_tcp_443. Counters that do not
    follow the convention are skipped. Returns (event, packet_count)
    pairs; packet counts are cumulative, see NftCounterTracker.
    """
    results: list[tuple[FlowEvent, int]] = []
    for entry in payload.get("nftables", []):
        counter = entry.get("counter") if isinstance(entry, dict) else None
        if not counter:
            continue
        parts = str(counter.get("name", "")).split("_", 3)
        if len(parts) < 3 or parts[0] not in (ALLOWED, DROPPED):
            continue
        action, protocol, port = parts[0], parts[1], parts[2]
        reason = parts[3] if len(parts) == 4 else (
            "policy_allow" if action == ALLOWED else "policy_drop"
        )
        try:
            packets = int(counter.get("packets", 0))
        except (TypeError, ValueError):
            continue
        results.append(
            (
                FlowEvent(
                    action=action,
                    protocol=_clean_protocol(protocol),
                    dst_port=_clean_port(port),
                    reason=_clean_reason(reason, "policy_drop"),
                ),
                packets,
            )
        )
    return results


class NftCounterTracker:
    """Turn cumulative nftables counters into per-poll deltas.

    A counter that goes backwards (ruleset reload / reboot) is treated
    as a reset: the new value is the delta since the reset.
    """

    def __init__(self) -> None:
        self._last: dict[FlowEvent, int] = {}

    def deltas(self, payload: dict) -> list[tuple[FlowEvent, int]]:
        out: list[tuple[FlowEvent, int]] = []
        for event, packets in parse_nft_counters(payload):
            previous = self._last.get(event)
            self._last[event] = packets
            if previous is None:
                delta = packets  # first sighting: count what nft reports
            elif packets >= previous:
                delta = packets - previous
            else:
                delta = packets  # counter reset
            if delta > 0:
                out.append((event, delta))
        return out


class FlowMetrics:
    """Prometheus metrics for flow verdicts, detections, and bans."""

    def __init__(self, registry: CollectorRegistry | None = None) -> None:
        self.registry = registry or CollectorRegistry()
        # prometheus_client appends _total to Counter exposition names,
        # so these surface as flows_allowed_total / flows_dropped_total /
        # detections_total.
        self.flows_allowed = Counter(
            "flows_allowed",
            "Allowed network flows by protocol, destination port, and reason.",
            ["protocol", "dst_port", "reason"],
            registry=self.registry,
        )
        self.flows_dropped = Counter(
            "flows_dropped",
            "Dropped network flows by protocol, destination port, and reason.",
            ["protocol", "dst_port", "reason"],
            registry=self.registry,
        )
        self.detections = Counter(
            "detections",
            "Intrusion detections by type (e.g. port_scan, ssh_bruteforce).",
            ["type"],
            registry=self.registry,
        )
        self.active_bans = Gauge(
            "active_bans",
            "Source IPs currently banned by sentinel-net-blocker.",
            registry=self.registry,
        )
        self._banned: set[str] = set()
        self._lock = threading.Lock()

    def record_flow(self, flow: FlowEvent, count: int = 1) -> None:
        counter = self.flows_allowed if flow.action == ALLOWED else self.flows_dropped
        counter.labels(
            protocol=flow.protocol, dst_port=str(flow.dst_port), reason=flow.reason
        ).inc(count)

    def record_detection(self, detection_type: str, count: int = 1) -> None:
        self.detections.labels(type=detection_type).inc(count)

    def record_ban(self, src_ip: str) -> None:
        with self._lock:
            self._banned.add(src_ip)
            self.active_bans.set(len(self._banned))

    def record_unban(self, src_ip: str) -> None:
        with self._lock:
            self._banned.discard(src_ip)
            self.active_bans.set(len(self._banned))

    def apply(self, parsed: dict | None) -> None:
        if not parsed:
            return
        kind = parsed["kind"]
        if kind == "flow":
            self.record_flow(parsed["flow"])
        elif kind == "detection":
            self.record_detection(parsed["detection_type"])
        elif kind == "ban":
            self.record_ban(parsed["src_ip"])
        elif kind == "unban":
            self.record_unban(parsed["src_ip"])


# ---------------------------------------------------------------- demo mode

# (protocol, dst_port, weight) for ordinary allowed traffic.
_DEMO_ALLOWED = [
    ("tcp", 443, 50),
    ("tcp", 80, 15),
    ("udp", 53, 12),
    ("tcp", 22, 3),
    ("udp", 123, 2),
]
_DEMO_DROPPED = [
    ("tcp", 23, "banned"),
    ("tcp", 3389, "policy_drop"),
    ("tcp", 445, "policy_drop"),
    ("udp", 161, "rate_limited"),
]
_DEMO_DETECTIONS = ["port_scan", "ssh_bruteforce", "syn_flood"]


def demo_tick(metrics: FlowMetrics, rng: random.Random) -> None:
    """One synthetic traffic step: mostly allowed, some drops, rare scans."""
    ports = [(p, d) for p, d, _ in _DEMO_ALLOWED]
    weights = [w for _, _, w in _DEMO_ALLOWED]
    for _ in range(rng.randint(8, 30)):
        protocol, dst_port = rng.choices(ports, weights=weights, k=1)[0]
        metrics.record_flow(FlowEvent(ALLOWED, protocol, dst_port, "policy_allow"))
    for _ in range(rng.randint(0, 4)):
        protocol, dst_port, reason = rng.choice(_DEMO_DROPPED)
        metrics.record_flow(FlowEvent(DROPPED, protocol, dst_port, reason))
    if rng.random() < 0.08:  # occasional scan burst -> detection + ban
        metrics.record_detection(rng.choice(_DEMO_DETECTIONS))
        for port in rng.sample(range(1, 1024), k=rng.randint(5, 15)):
            metrics.record_flow(FlowEvent(DROPPED, "tcp", port, "banned"))
        metrics.record_ban(f"203.0.113.{rng.randint(2, 250)}")  # TEST-NET-3
    if rng.random() < 0.03 and metrics._banned:  # bans expire (TTL)
        metrics.record_unban(rng.choice(sorted(metrics._banned)))


def run_demo(metrics: FlowMetrics, interval: float) -> None:
    rng = random.Random(int(os.environ.get("DEMO_SEED", "42")))
    while True:
        demo_tick(metrics, rng)
        time.sleep(interval)


# -------------------------------------------------------------- events mode

def run_events_file(metrics: FlowMetrics, path: str, poll: float = 1.0) -> None:
    """Tail a JSON-lines sentinel event file (handles truncation/rotation)."""
    offset = 0
    while True:
        try:
            size = os.path.getsize(path)
        except OSError:
            time.sleep(poll)
            continue
        if size < offset:
            offset = 0  # file rotated/truncated
        if size > offset:
            with open(path, encoding="utf-8") as fh:
                fh.seek(offset)
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        metrics.apply(parse_sentinel_event(json.loads(line)))
                    except (ValueError, json.JSONDecodeError) as exc:
                        print(f"skipping malformed event: {exc}", flush=True)
                offset = fh.tell()
        time.sleep(poll)


# ----------------------------------------------------------------- nft mode

def run_nft_file(metrics: FlowMetrics, path: str, poll: float = 15.0) -> None:
    """Poll a file refreshed by e.g. cron: `nft -j list counters > file`.

    Reading counters needs CAP_NET_ADMIN on the host, so the exporter
    itself stays unprivileged and only reads the exported JSON.
    """
    tracker = NftCounterTracker()
    while True:
        try:
            with open(path, encoding="utf-8") as fh:
                payload = json.load(fh)
            for event, delta in tracker.deltas(payload):
                metrics.record_flow(event, delta)
        except (OSError, json.JSONDecodeError) as exc:
            print(f"nft counters not readable yet: {exc}", flush=True)
        time.sleep(poll)


def main() -> None:
    mode = os.environ.get("EXPORTER_MODE", "demo").lower()
    port = int(os.environ.get("EXPORTER_PORT", "9109"))
    metrics = FlowMetrics()
    start_http_server(port, registry=metrics.registry)
    print(f"flow exporter listening on :{port}/metrics mode={mode}", flush=True)

    if mode == "demo":
        run_demo(metrics, float(os.environ.get("DEMO_INTERVAL_SECONDS", "2")))
    elif mode == "events":
        run_events_file(metrics, os.environ.get("EVENTS_FILE", "/data/events.jsonl"))
    elif mode == "nft":
        run_nft_file(metrics, os.environ.get("NFT_COUNTERS_FILE", "/data/nft-counters.json"))
    else:
        raise SystemExit(f"unknown EXPORTER_MODE: {mode!r} (demo|events|nft)")


if __name__ == "__main__":
    main()

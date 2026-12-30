import pathlib
import random
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "exporter"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "scripts"))

from prometheus_client import CollectorRegistry, generate_latest  # noqa: E402

from flow_exporter import (  # noqa: E402
    FlowEvent,
    FlowMetrics,
    NftCounterTracker,
    demo_tick,
    parse_nft_counters,
    parse_sentinel_event,
)
from generate_demo_events import generate  # noqa: E402


class TestParseSentinelEvent(unittest.TestCase):
    def test_flow_allowed(self):
        parsed = parse_sentinel_event({
            "event": "flow", "action": "allowed", "protocol": "TCP",
            "dst_port": 443, "reason": "policy_allow", "src_ip": "203.0.113.10",
        })
        self.assertEqual(parsed["flow"], FlowEvent("allowed", "tcp", 443, "policy_allow"))

    def test_flow_aliases_and_defaults(self):
        parsed = parse_sentinel_event({"verdict": "drop", "protocol": "gre", "dst_port": 99999})
        self.assertEqual(parsed["flow"], FlowEvent("dropped", "other", 0, "policy_drop"))

    def test_detection_and_ban(self):
        det = parse_sentinel_event({"event": "detection", "type": "Port Scan"})
        self.assertEqual(det, {"kind": "detection", "detection_type": "port_scan"})
        ban = parse_sentinel_event({"event": "ban", "src_ip": "203.0.113.66"})
        self.assertEqual(ban, {"kind": "ban", "src_ip": "203.0.113.66"})

    def test_unknown_kind_ignored(self):
        self.assertIsNone(parse_sentinel_event({"event": "heartbeat"}))

    def test_malformed_raises(self):
        with self.assertRaises(ValueError):
            parse_sentinel_event({"event": "flow", "action": "maybe"})
        with self.assertRaises(ValueError):
            parse_sentinel_event({"event": "ban"})
        with self.assertRaises(ValueError):
            parse_sentinel_event("not a dict")


class TestNftCounters(unittest.TestCase):
    PAYLOAD = {"nftables": [
        {"metainfo": {"version": "1.0.9"}},
        {"counter": {"name": "allowed_tcp_443", "packets": 100, "bytes": 5000}},
        {"counter": {"name": "dropped_tcp_23_banned", "packets": 7, "bytes": 420}},
        {"counter": {"name": "unrelated_counter", "packets": 999, "bytes": 1}},
    ]}

    def test_parse(self):
        parsed = parse_nft_counters(self.PAYLOAD)
        self.assertEqual(len(parsed), 2)
        self.assertIn((FlowEvent("dropped", "tcp", 23, "banned"), 7), parsed)

    def test_deltas_and_reset(self):
        tracker = NftCounterTracker()
        first = dict(tracker.deltas(self.PAYLOAD))
        self.assertEqual(first[FlowEvent("allowed", "tcp", 443, "policy_allow")], 100)
        bumped = {"nftables": [
            {"counter": {"name": "allowed_tcp_443", "packets": 130, "bytes": 1}},
            {"counter": {"name": "dropped_tcp_23_banned", "packets": 7, "bytes": 1}},
        ]}
        second = dict(tracker.deltas(bumped))
        self.assertEqual(second, {FlowEvent("allowed", "tcp", 443, "policy_allow"): 30})
        reset = {"nftables": [
            {"counter": {"name": "allowed_tcp_443", "packets": 5, "bytes": 1}},
        ]}
        third = dict(tracker.deltas(reset))
        self.assertEqual(third[FlowEvent("allowed", "tcp", 443, "policy_allow")], 5)


class TestMetrics(unittest.TestCase):
    def test_exposition_names_and_labels(self):
        metrics = FlowMetrics(CollectorRegistry())
        metrics.apply(parse_sentinel_event({
            "event": "flow", "action": "allowed", "protocol": "tcp",
            "dst_port": 443, "reason": "policy_allow",
        }))
        metrics.apply(parse_sentinel_event({
            "event": "flow", "action": "dropped", "protocol": "tcp",
            "dst_port": 23, "reason": "banned",
        }))
        metrics.apply(parse_sentinel_event(
            {"event": "detection", "detection_type": "port_scan"}))
        metrics.record_ban("203.0.113.66")
        metrics.record_ban("203.0.113.66")  # duplicate ban: still one active ban
        text = generate_latest(metrics.registry).decode()
        self.assertIn(
            'flows_allowed_total{dst_port="443",protocol="tcp",reason="policy_allow"} 1.0',
            text)
        self.assertIn(
            'flows_dropped_total{dst_port="23",protocol="tcp",reason="banned"} 1.0',
            text)
        self.assertIn('detections_total{type="port_scan"} 1.0', text)
        self.assertIn("active_bans 1.0", text)
        # Source IPs must never become label values (cardinality).
        self.assertNotIn("203.0.113.66", text)
        metrics.record_unban("203.0.113.66")
        self.assertIn("active_bans 0.0", generate_latest(metrics.registry).decode())

    def test_demo_tick_produces_traffic(self):
        metrics = FlowMetrics(CollectorRegistry())
        rng = random.Random(7)
        for _ in range(50):
            demo_tick(metrics, rng)
        text = generate_latest(metrics.registry).decode()
        self.assertIn("flows_allowed_total", text)
        self.assertIn("flows_dropped_total", text)

    def test_demo_event_generator_is_parseable(self):
        metrics = FlowMetrics(CollectorRegistry())
        events = generate(200, seed=42)
        self.assertGreater(len(events), 200)  # detections add ban events
        for event in events:
            metrics.apply(parse_sentinel_event(event))  # must not raise


if __name__ == "__main__":
    unittest.main()

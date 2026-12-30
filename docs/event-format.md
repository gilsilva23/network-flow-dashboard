# Event and counter formats the exporter consumes

The exporter runs standalone in demo mode. When
[sentinel-net-blocker](https://github.com/gilsilva23/sentinel-net-blocker)
is deployed, point the exporter at its output instead — either of the
two formats below. No code changes needed; set `EXPORTER_MODE` and
drop the file in `./data/` (mounted read-only at `/data`).

## 1. Sentinel events — `EXPORTER_MODE=events`

JSON lines, one event per line, appended to `data/events.jsonl`.
The exporter tails the file (rotation/truncation safe) and ignores
unknown event kinds. Malformed lines are logged and skipped.

```json
{"ts": "2026-12-30T15:04:05Z", "event": "flow", "action": "allowed", "protocol": "tcp", "dst_port": 443, "reason": "policy_allow", "src_ip": "203.0.113.10"}
{"ts": "2026-12-30T15:04:06Z", "event": "flow", "action": "dropped", "protocol": "tcp", "dst_port": 23, "reason": "banned", "src_ip": "203.0.113.66"}
{"ts": "2026-12-30T15:04:07Z", "event": "detection", "detection_type": "port_scan", "src_ip": "203.0.113.66", "detail": "18 distinct dst ports in 60s"}
{"ts": "2026-12-30T15:04:07Z", "event": "ban", "src_ip": "203.0.113.66", "ban_ttl_seconds": 3600}
{"ts": "2026-12-30T16:04:07Z", "event": "unban", "src_ip": "203.0.113.66", "reason": "ttl_expired"}
```

| Field | Required for | Notes |
|---|---|---|
| `ts` | — | RFC 3339 UTC. Informational; Prometheus timestamps the scrape. |
| `event` | all | `flow`, `detection`, `ban`, or `unban`. (`kind` also accepted.) |
| `action` | `flow` | `allowed` or `dropped` (`allow`/`accept`, `drop`/`deny`/`blocked` normalized). `verdict` also accepted. |
| `protocol` | `flow` | `tcp`, `udp`, `icmp`; anything else becomes `other`. |
| `dst_port` | `flow` | 0–65535; out-of-range becomes `0`. |
| `reason` | `flow` | Bounded snake_case token, e.g. `policy_allow`, `policy_drop`, `banned`, `rate_limited`. Defaults per action. |
| `detection_type` | `detection` | e.g. `port_scan`, `ssh_bruteforce`, `syn_flood`. (`type` also accepted.) |
| `src_ip` | `ban`, `unban` | Tracked in exporter memory to maintain `active_bans`; **never used as a metric label** (cardinality — see README). |
| `ban_ttl_seconds` | — | Informational. The exporter trusts `unban` events for expiry. |

## 2. nftables counters — `EXPORTER_MODE=nft`

Refresh `data/nft-counters.json` on the host (needs `CAP_NET_ADMIN`,
so it stays outside the unprivileged exporter container), e.g. from
cron or a systemd timer:

```bash
nft -j list counters > data/nft-counters.json.tmp && mv data/nft-counters.json.tmp data/nft-counters.json
```

Counter names encode the dimensions:

```
allowed_<protocol>_<dst_port>[_<reason>]
dropped_<protocol>_<dst_port>[_<reason>]
```

```json
{"nftables": [
  {"counter": {"name": "allowed_tcp_443", "packets": 12044, "bytes": 8122331}},
  {"counter": {"name": "dropped_tcp_23_banned", "packets": 318, "bytes": 19080}}
]}
```

Counters are cumulative; the exporter records per-poll deltas and
treats a backwards counter (ruleset reload/reboot) as a reset.
Counters that don't follow the naming convention are skipped.

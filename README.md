# network-flow-dashboard

A lightweight Prometheus/Grafana stack that visualizes **allowed vs.
dropped network flows** — with a small Python flow exporter, a Grafana
dashboard provisioned as code, Prometheus recording rules and alerts,
and a demo mode with synthetic traffic so anyone can run it in minutes
with no root and no host firewall access.

**Author:** Gil Silva, Cloud Security Engineer, Cybersecurity Consultant and Author

## Architecture

```mermaid
flowchart LR
    subgraph host["Linux host"]
        sentinel["sentinel-net-blocker<br/>(detection + nftables bans)"]
        nft["nftables counters"]
    end
    exporter["flow-exporter<br/>(Python, :9109)"]
    node["node_exporter<br/>(host metrics)"]
    prom["Prometheus<br/>(:9090, alerts + recording rules)"]
    grafana["Grafana<br/>(:3000, provisioned dashboard)"]

    sentinel -- "JSONL events" --> exporter
    nft -- "nft -j list counters" --> exporter
    exporter -- "flows_allowed_total<br/>flows_dropped_total<br/>detections_total, active_bans" --> prom
    node --> prom
    prom --> grafana
```

| Service | Image (pinned) | Bound to |
|---|---|---|
| Grafana | `grafana/grafana:11.4.0` | `127.0.0.1:3000` |
| Prometheus | `prom/prometheus:v3.1.0` | `127.0.0.1:9090` |
| flow-exporter | built from `exporter/Dockerfile` (Python 3.12) | `127.0.0.1:9109` |
| node_exporter | `prom/node-exporter:v1.8.2` | compose-internal only |

All published ports bind to **localhost by default**. This is a
local/lab dashboard; put it behind a reverse proxy with TLS and auth
before exposing it anywhere else.

## Quickstart (demo mode)

Requires Docker with Compose v2.

```bash
cp .env.example .env
# edit .env and set GRAFANA_ADMIN_PASSWORD (Compose refuses to start
# Grafana without it — no default password is committed anywhere)
docker compose up -d --build
```

Then open <http://127.0.0.1:3000> and sign in with the admin user /
password from your `.env`. The **Network Flows — Allowed vs. Dropped**
dashboard is provisioned automatically (datasource + dashboard as
code, nothing to click through) and demo mode starts feeding it
synthetic traffic immediately: mostly allowed HTTPS/DNS, a trickle of
drops, and occasional port-scan bursts that trigger detections and
bans. Within a minute every panel has data.

Prometheus is at <http://127.0.0.1:9090> (check **Status → Targets**
and **Alerts**), and the raw exporter metrics at
<http://127.0.0.1:9109/metrics>.

Stop with `docker compose down` (add `-v` to also drop the
Prometheus/Grafana volumes).

## What the dashboard shows

- **Allowed vs. dropped flow rate** — the headline panel; a widening
  dropped band is the first sign of a scan or a bad policy change.
- **Active bans** and **drop ratio (5m)** — current enforcement state.
- **Drop reasons** — `banned`, `policy_drop`, `rate_limited`, … as a
  share of dropped rate.
- **Detections by type (1h)** and **detections rate** — `port_scan`,
  `ssh_bruteforce`, `syn_flood`.
- **Top destination ports** (allowed and dropped, via recording rules)
  — which services are being hit and which are being probed.
- **Host network throughput** from node_exporter, and **exporter
  health** (`up{job="flow-exporter"}`).

## Metrics

| Metric | Labels | Meaning |
|---|---|---|
| `flows_allowed_total` | `protocol`, `dst_port`, `reason` | Allowed flows |
| `flows_dropped_total` | `protocol`, `dst_port`, `reason` | Dropped flows |
| `detections_total` | `type` | Detections (`port_scan`, `ssh_bruteforce`, `syn_flood`) |
| `active_bans` | — | Source IPs currently banned |

### Label cardinality trade-off

There is deliberately **no per-source-IP label**. Source addresses are
unbounded — labeling by them creates one Prometheus series per
attacker IP, kept forever, which is exactly how small Prometheus
instances fall over during the scan you most want to observe. The
labels kept here are bounded by construction (protocol × port ×
reason), and "top destination ports" is derived with recording rules
instead of new labels. Per-IP detail belongs in the sentinel event log
or a SIEM, where it can be searched without taxing the metrics path;
the exporter only keeps banned IPs in memory to maintain the
`active_bans` gauge, and a test asserts IPs never leak into the
exposition. If you truly need top talkers in Prometheus, cap it
(e.g. top-N with an `other` bucket, short retention) — don't label raw
IPs.

## Pairing with sentinel-net-blocker

[sentinel-net-blocker](https://github.com/gilsilva23/sentinel-net-blocker)
is the enforcement half: it watches traffic for port scans, SYN
floods, and SSH brute-force, and bans offenders in nftables with a
TTL. This stack is the observability half. The exporter runs
standalone in demo mode today; when sentinel is deployed, switch modes
— no code changes:

- **`EXPORTER_MODE=events`** — tail sentinel's JSON-lines event file
  (`data/events.jsonl`). Format: [docs/event-format.md](docs/event-format.md).
  Try it without sentinel:
  `python3 scripts/generate_demo_events.py --count 500 >> data/events.jsonl`
- **`EXPORTER_MODE=nft`** — poll a JSON file refreshed on the host by
  `nft -j list counters`, using the
  `allowed_<protocol>_<port>[_<reason>]` counter naming convention.
  Reading counters needs `CAP_NET_ADMIN`, so that step stays on the
  host and the exporter container stays unprivileged
  (`cap_drop: [ALL]`, read-only rootfs, non-root user).

## Pairing with azure-secure-network-lab

[azure-secure-network-lab](https://github.com/gilsilva23/azure-secure-network-lab)
builds the Azure hub-and-spoke network (NSGs, Azure Firewall forced
tunneling, private endpoints). The same allowed-vs-dropped question
applies there at cloud scale: NSG flow logs and Azure Firewall logs
record the verdict per flow, and the analysis pattern is identical —
rate of allowed vs. denied by destination port and rule/reason,
detection surges, and alerting on drop-ratio spikes. This repo is the
host-level, self-hosted version of that visibility; in Azure the
equivalent pipeline is flow logs → Log Analytics / Microsoft Sentinel
(see also
[cloud-security-detections](https://github.com/gilsilva23/cloud-security-detections)).

## Alerts

Defined in `prometheus/alerts.yml`, evaluated by Prometheus:

| Alert | Fires when |
|---|---|
| `DropRateSpike` | Dropped flows exceed 50% of all flows (5m) for 2m |
| `ScanDetectionSurge` | > 5 port-scan detections in 10m |
| `SshBruteforceSurge` | > 3 SSH brute-force detections in 10m |
| `FlowExporterDown` | `up{job="flow-exporter"} == 0` for 1m |
| `ActiveBansHigh` | > 100 concurrently banned IPs for 5m |

Route them with Alertmanager in a real deployment; the rule
annotations already say what to check first.

## Security notes

- Grafana admin password comes only from `GRAFANA_ADMIN_PASSWORD` in
  your (git-ignored) `.env`; sign-up and anonymous access are disabled.
- Services bind to `127.0.0.1`; node_exporter isn't published at all.
- Image versions are pinned; Dependabot watches Compose, the exporter
  Dockerfile, pip, and GitHub Actions weekly.
- Exporter container: non-root, read-only root filesystem,
  `cap_drop: [ALL]`, `no-new-privileges`. Demo mode needs no host
  access at all.

## Tests and CI

```bash
pip install -r exporter/requirements.txt
python -m unittest discover -s tests -v
python scripts/validate_dashboard.py
```

Unit tests cover sentinel-event parsing (aliases, defaults, malformed
input), nftables counter parsing and delta/reset handling, metric
names/labels, the no-IP-labels guarantee, demo-mode generation,
dashboard structure, and Compose hardening (pinned images, localhost
binds, no default password). CI additionally validates the Prometheus
config with `promtool`, runs `docker compose config`, builds the
exporter image, and smoke-tests demo mode against `/metrics`.

## Repository layout

```
docker-compose.yml            Prometheus + Grafana + node_exporter + exporter
exporter/                     Python flow exporter (demo / events / nft modes)
prometheus/                   scrape config, recording rules, alerts
grafana/provisioning/         datasource + dashboard providers as code
grafana/dashboards/           network-flows.json (10 panels)
scripts/                      demo event generator, dashboard validator
docs/event-format.md          sentinel event + nft counter formats
examples/events.jsonl         sample sentinel events
tests/                        unit tests (stdlib unittest)
```

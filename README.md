# TIB — Threat Intelligence in a Box

**One `docker compose up` to know which CVEs in your running containers are being actively exploited in the wild.**

TIB syncs the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and [EPSS exploitation probability scores](https://www.first.org/epss/), cross-references them against your [VIB](https://github.com/matijazezelj/vib) vulnerability data, and surfaces the answer in Grafana: *"Out of 2,400 CVEs in my environment, 3 are on CISA KEV with active exploitation — fix those first."*

No API keys required. No cloud accounts. Fully self-hosted.

Part of the [in-a-box-tools](https://in-a-box-tools.tech) ecosystem.

![Dashboard preview](docs/dashboard-preview.png)

---

## What you get

| Feed | Description |
|------|-------------|
| **CISA KEV** | ~1,200 CVEs with confirmed exploitation in the wild — the authoritative "fix these now" list |
| **EPSS** | Exploitation probability score (0–1) for every published CVE — prioritise your patching backlog |

Cross-referenced against your VIB environment:
- Which of your running CVEs are on KEV?
- Which have the highest exploitation probability?
- Which are linked to ransomware campaigns?

---

## Quick start

```bash
git clone https://github.com/matijazezelj/tib.git
cd tib
cp .env.example .env
# optional: point VIB_VICTORIAMETRICS_URL to your VIB instance
make up
```

Open **http://localhost:3002** — login `admin` / your `GRAFANA_ADMIN_PASSWORD`.

---

## Requirements

- Docker + Docker Compose v2
- Outbound internet access (to pull CISA KEV and EPSS feeds)
- Optional: a running [VIB](https://github.com/matijazezelj/vib) instance for CVE cross-referencing

---

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `GRAFANA_ADMIN_PASSWORD` | `changeme` | Grafana admin password — set this before exposing Grafana |
| `BIND_ADDR` | `127.0.0.1` | Interface the published ports bind to; `0.0.0.0` to expose on the LAN |
| `GRAFANA_PORT` | `3002` | Host port for Grafana |
| `VICTORIAMETRICS_PORT` | `8430` | Host port for VictoriaMetrics |
| `SYNC_INTERVAL_HOURS` | `6` | Feed sync frequency |
| `SYNC_ON_STARTUP` | `true` | Sync feeds immediately on start |
| `KEV_FEED_URL`, `EPSS_FEED_URL` | the public feeds | Fetch the feeds from an internal mirror instead |
| `VIB_VICTORIAMETRICS_URL` | — | VIB's VictoriaMetrics URL for CVE correlation |
| `GRAFANA_IMAGE` | pinned in `docker-compose.yml` | Full Grafana image reference (`grafana/grafana:<tag>`) |
| `VICTORIAMETRICS_IMAGE` | pinned in `docker-compose.yml` | Full VictoriaMetrics image reference (`victoriametrics/victoria-metrics:<tag>`) |

### Connecting to VIB

If VIB is on the same Docker host:

```env
VIB_VICTORIAMETRICS_URL=http://host-ip:8429
```

Or put both stacks on a shared Docker network and use the container name:

```env
VIB_VICTORIAMETRICS_URL=http://vib-victoriametrics:8428
```

---

### When TIB cannot tell

A failed check is not a clean result. TIB leaves out the `tib_kev_*` environment metrics, and the dashboard shows **Unknown** instead of 0, when:

- VIB's VictoriaMetrics cannot be reached
- VIB has not completed a scan in the last 48 hours, or its last scan covered no images
- the KEV catalog has never been synced

An image that VIB failed to scan, or on a host that was offline, keeps the findings of its last good scan for up to 48 hours. This needs VIB 0.2.0 or newer: older versions do not mark removed images, so those would be counted for up to 48 hours too.

---

## Metrics

| Metric | Labels | Description |
|--------|--------|-------------|
| `tib_kev_distinct_cves` | — | Distinct KEV CVEs present in scanned images (a CVE on three images counts once). **This is the headline number.** |
| `tib_kev_affected_images` | — | Distinct images containing at least one KEV-listed CVE |
| `tib_kev_matches_in_environment` | — | Number of `tib_kev_match` rows (one per CVE x image x severity). Kept for compatibility; prefer the two above |
| `tib_vib_cve_rows_correlated` | — | How many VIB CVE rows the last correlation read. `0` means VIB reported no findings |
| `tib_vib_up` | — | 1 when VIB's findings could be read, 0 when they could not. Absent when VIB is not configured |
| `tib_vib_last_scan_timestamp` | — | When VIB's last completed scan started (Unix seconds) |
| `tib_kev_match` | `cve_id`, `image`, `severity`, `vendor`, `product`, `due_date`, `ransomware` | 1 per active KEV match |
| `tib_cve_epss_score` | `cve_id`, `image`, `severity` | EPSS exploitation probability (0–1) |
| `tib_cve_epss_percentile` | `cve_id`, `image` | EPSS percentile rank |
| `tib_kev_total` | — | Total CVEs in CISA KEV catalog |
| `tib_feed_entries_total` | `feed` | Entries per feed |
| `tib_last_sync_timestamp` | `feed` | Last successful sync timestamp |

---

## Useful commands

```bash
make up          # start the stack
make down        # stop
make logs        # follow all container logs
make sync-now    # trigger an immediate sync
make build       # rebuild collector image
make clean       # stop and delete all volumes
make test        # unit tests
make smoke       # end-to-end test in a throwaway stack (stop TIB first)
```

---

## In-a-box ecosystem

| Tool | What it does |
|------|-------------|
| [VIB](https://github.com/matijazezelj/vib) | Vulnerability in a Box — CVE scanning of running containers |
| [SIB](https://github.com/matijazezelj/sib) | Security Intelligence in a Box — alert triage via LLM |
| [AIB](https://github.com/matijazezelj/aib) | Asset Inventory in a Box — asset graph |
| **TIB** | **Threat Intelligence in a Box** |

---

## License

MIT

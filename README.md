# TIB — Threat Intelligence in a Box

**Find out which of your CVEs are being exploited in the wild.**

TIB syncs the [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and [EPSS exploitation probability scores](https://www.first.org/epss/), checks your CVEs against them, and shows the answer in Grafana: *"Out of 2,400 CVEs in my environment, 3 are known to be exploited in the wild — fix those first."*

Your CVEs come from Trivy reports or plain lists that you drop in a folder, from [VIB](https://github.com/matijazezelj/vib), which scans your running containers, or from both. With neither, TIB still shows what is new in KEV and EPSS and answers questions about any CVE.

No API keys required. No cloud accounts. Fully self-hosted. Your CVEs are not sent anywhere.

Part of the [in-a-box-tools](https://in-a-box-tools.tech) ecosystem.

![What is exploited in your environment](docs/dashboard-preview.png)

A second dashboard shows what is new in the feeds themselves. It needs no findings of your own:

![KEV and EPSS](docs/dashboard-feeds.png)

---

## What you get

| Feed | Description |
|------|-------------|
| **CISA KEV** | ~1,900 CVEs with confirmed exploitation in the wild — the authoritative "fix these now" list |
| **EPSS** | Exploitation probability score (0–1) for every published CVE — prioritise your patching backlog |

Checked against your own CVEs:
- Which of them are on KEV?
- Which have the highest exploitation probability?
- Which are linked to ransomware campaigns?
- Is there a fix?

---

## Quick start

```bash
git clone https://github.com/matijazezelj/tib.git
cd tib
cp .env.example .env    # then set GRAFANA_ADMIN_PASSWORD in it
make up
```

Open **http://localhost:3002** and log in as `admin` with that password. The first numbers appear after about a minute. Then [check your own files](#checking-your-own-files) or [connect VIB](#connecting-to-vib).

### Upgrading

```bash
git pull
make up
```

This rebuilds the collector and upgrades the database. Your data and settings stay. The [changelog](CHANGELOG.md) says what to look at first.

---

## Requirements

- Docker + Docker Compose v2
- Outbound internet access to download the feeds, or an internal mirror of them
- Optional: [Trivy](https://trivy.dev) for reports to import, or a running [VIB](https://github.com/matijazezelj/vib)

---

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `GRAFANA_ADMIN_PASSWORD` | — | **Required.** Used when Grafana starts for the first time. Later, change the password in Grafana |
| `BIND_ADDR` | `127.0.0.1` | Interface the published ports bind to; `0.0.0.0` to expose on the LAN |
| `GRAFANA_PORT` | `3002` | Host port for Grafana |
| `VICTORIAMETRICS_PORT` | `8430` | Host port for VictoriaMetrics |
| `VICTORIAMETRICS_RETENTION` | `90d` | How long the graphs go back |
| `SYNC_INTERVAL_HOURS` | `6` | Feed sync frequency |
| `KEV_INTERVAL_HOURS`, `EPSS_INTERVAL_HOURS` | `SYNC_INTERVAL_HOURS` | Refresh one feed on its own schedule |
| `FEED_MAX_AGE_HOURS` | `48` | Call a feed stale when it has not been confirmed for this long |
| `FEED_MAX_SHRINK_PERCENT` | `10` | Refuse a feed that suddenly lost more than this share of its entries |
| `EPSS_HISTORY_DAYS` | `90` | How long to remember old EPSS scores, up to 3650. KEV changes are kept for good |
| `SYNC_ON_STARTUP` | `true` | Sync feeds immediately on start |
| `KEV_FEED_URL`, `EPSS_FEED_URL` | the public feeds | Fetch the feeds from an internal mirror instead |
| `TIB_API_TOKEN` | — | Token for the [API](docs/api.md), at least 16 characters |
| `API_PORT` | `8431` | Host port for the API, if you publish it |
| `VIB_VICTORIAMETRICS_URL` | — | Address of VIB's VictoriaMetrics, see [below](#connecting-to-vib) |
| `COMPOSE_FILE` | `docker-compose.yml` | Extra parts to start with: `docker-compose.vib.yml` for VIB, `docker-compose.api.yml` to publish the API |
| `GRAFANA_IMAGE` | pinned in `docker-compose.yml` | Full Grafana image reference (`grafana/grafana:<tag>`) |
| `VICTORIAMETRICS_IMAGE` | pinned in `docker-compose.yml` | Full VictoriaMetrics image reference (`victoriametrics/victoria-metrics:<tag>`) |

---

## Using TIB

### Checking your own files

Put a list of CVE IDs or a Trivy JSON report in [`imports/`](imports/README.md), and TIB checks it against KEV and EPSS within a minute:

```bash
trivy image --format json --output imports/nginx.json nginx:1.25.1
```

With VIB connected as well, the dashboard shows both together.

### Connecting to VIB

If VIB runs on the same Docker host, add this to `.env` and run `make up`:

```env
COMPOSE_FILE=docker-compose.yml:docker-compose.vib.yml
```

TIB then joins VIB's Docker network, so start VIB first. For a VIB on another machine, set its address instead. VIB listens on `127.0.0.1` only unless you set `BIND_ADDR` there, and its VictoriaMetrics has no password, so open it to trusted networks only:

```env
VIB_VICTORIAMETRICS_URL=http://vib-host:8429
```

VIB 0.2.0 or newer works best, see [When TIB cannot tell](#when-tib-cannot-tell).

### Looking up CVEs

TIB answers what KEV and EPSS say about one CVE or thousands, with or without VIB:

```bash
make lookup CVE=CVE-2021-44228
```

For programs there is an API. It is not published on the host by default, see [docs/api.md](docs/api.md).

### How feeds are kept safe

A new download replaces the current data only if all of it passes these checks:

- complete: the gzip file is intact, and KEV has as many entries as it says
- at most 1% of the records are invalid, and the file is not older than the current one
- it has not shrunk by more than `FEED_MAX_SHRINK_PERCENT`

Otherwise TIB keeps the last good data, sets `tib_feed_up` to 0 and tries again at the next sync. One broken feed does not hold back the other. A feed that has not changed is not downloaded again.

A feed is **stale** (`tib_feed_fresh` is 0) when it has not been confirmed for `FEED_MAX_AGE_HOURS`, or when the EPSS scores themselves are more than 72 hours old.

### History

TIB remembers what changes from the day you start it: entries added to and removed from KEV, changes to CISA's ransomware flag, and earlier EPSS scores. It does not fill in what happened before that, or while it was off. `make changes` shows the last days, and `make lookup` how a CVE's score moved.

Expect about 15 MB of disk per month of EPSS history. That was measured on December 2026, when most scores were recalculated on one day.

### Backup and restore

`make backup` writes one file to `backups/` while TIB keeps running. It holds the database, with the feeds and their history, and TIB's metrics for the graphs. The metrics name your images, so treat the file as private. Not in it are your `.env`, the files in `imports/` and changes you made in Grafana itself: copy those separately.

To restore, also on another machine, start TIB and run `make restore FILE=...`. It replaces the database, adds the metrics to the ones already there, and then gets the current feeds. A damaged file is refused before anything changes. A backup from an older TIB works, one from a newer TIB does not.

### How the containers are locked down

The collector runs as user 10001, not as root. All containers have a read-only file system, no Linux capabilities and cannot gain privileges. Only their data volumes and a small in-memory `/tmp` are writable.

The exception is `tib-data-owner`. It starts first, gives a data volume from an older TIB to user 10001, and exits. It has no network, and `CHOWN` is its only capability. VictoriaMetrics still runs as root inside its container, as its image does by default, but with the same limits.

### When TIB cannot tell

A failed check is not a clean result. TIB leaves out its totals (`tib_kev_distinct_cves`, `tib_kev_affected_images` and `tib_kev_matches_in_environment`), and the dashboard shows **Unknown** instead of 0, when:

- there is nothing to check: VIB is not configured and the import folder is empty
- VIB's VictoriaMetrics cannot be reached
- VIB has not completed a scan in the last 48 hours, or its last scan covered no images
- a file in the import folder cannot be read
- the KEV catalog has never been synced

The tables still list the matches that are known.

An image that VIB failed to scan, or on a host that was offline, keeps the findings of its last good scan for up to 48 hours. This needs VIB 0.2.0 or newer: older versions do not mark removed images, so those would be counted for up to 48 hours too.

---

## Metrics

| Metric | Labels | Description |
|--------|--------|-------------|
| `tib_kev_distinct_cves` | — | Distinct KEV CVEs among your findings (a CVE in three images counts once). **This is the headline number.** |
| `tib_kev_affected_images` | — | Distinct images, or imported lists, containing at least one KEV-listed CVE |
| `tib_kev_matches_in_environment` | — | Number of `tib_kev_match` rows (one per CVE x image x severity). Kept for compatibility; prefer the two above |
| `tib_vib_cve_rows_correlated` | — | How many VIB CVE rows the last correlation read. `0` means VIB reported no findings |
| `tib_kev_changes_7d` | `change` | KEV entries `added`, `removed` or with a changed `ransomware` flag in the last 7 days |
| `tib_kev_entries` | `ransomware` | KEV entries, by CISA's ransomware flag |
| `tib_kev_added_30d` | — | KEV entries that CISA added in the last 30 days |
| `tib_kev_vendor_entries` | `vendor` | KEV entries of the 10 vendors with the most |
| `tib_kev_newest` | `cve_id`, `vendor`, `product`, `name`, `ransomware` | When CISA added the entry (Unix seconds), for the newest 25 |
| `tib_epss_cves` | `score` | Scored CVEs per range of scores |
| `tib_epss_rise_7d_score`, `tib_epss_rise_7d_before` | `cve_id` | The biggest EPSS rises: the score now, and 7 days ago |
| `tib_exposure_known` | — | 1 when every source could be read, so the totals are complete |
| `tib_import_files` | `result` | Files in the import folder, by `ok` and `failed` |
| `tib_import_oldest_file_timestamp_seconds` | — | When the oldest imported file was last written |
| `tib_vib_up` | — | 1 when VIB's findings could be read, 0 when they could not. Absent when VIB is not configured |
| `tib_vib_last_scan_timestamp` | — | When VIB's last completed scan started (Unix seconds) |
| `tib_kev_match` | `cve_id`, `image`, `severity`, `fix_available`, `vendor`, `product`, `due_date`, `ransomware` | 1 per finding that is on KEV. `fix_available` is `Yes`, `No`, `Partly` (only some of the packages) or `Unknown` |
| `tib_cve_epss_score` | `cve_id`, `image`, `severity` | EPSS exploitation probability (0–1) |
| `tib_cve_epss_percentile` | `cve_id`, `image` | EPSS percentile rank |
| `tib_kev_total` | — | Total CVEs in CISA KEV catalog |
| `tib_feed_entries_total` | `feed` | Entries per feed |
| `tib_last_sync_timestamp` | `feed` | Last successful sync, in Unix **milliseconds** |
| `tib_feed_fresh` | `feed` | 1 while the feed's data is recent enough to rely on |
| `tib_feed_up` | `feed` | 1 if the last refresh worked, 0 if TIB is on the last good data |
| `tib_feed_source_timestamp_seconds` | `feed` | When the source published the current data |
| `tib_feed_refreshes_total` | `feed`, `result` | Refreshes so far, by `success` and `failure` |
| `tib_feed_refresh_duration_seconds` | `feed` | How long the last refresh took |
| `tib_feed_rejected_records`, `tib_feed_duplicate_records` | `feed` | Records left out of the current data |

---

## Useful commands

```bash
make up          # start the stack, or update it after a git pull
make down        # stop
make logs        # follow all container logs
make refresh     # sync now. The dashboard follows about 30 seconds later
make lookup CVE=CVE-2021-44228   # what KEV and EPSS say about a CVE
make changes     # new in KEV and the biggest EPSS rises, last 7 days. Or: make changes DAYS=30
make backup      # save the database and metrics to backups/
make restore FILE=backups/tib-....tar.gz
make status      # how fresh the feeds are, and what was imported
make build       # rebuild collector image
make clean       # stop and delete all data
make test        # unit tests
make smoke       # end-to-end test in a throwaway stack (stop TIB first)
```

---

## In-a-box ecosystem

| Tool | What it does |
|------|-------------|
| **TIB** | **Threat intelligence in a box** |
| [VIB](https://github.com/matijazezelj/vib) | Vulnerabilities in a box: scans your running containers for CVEs |
| [SIB](https://github.com/matijazezelj/sib) | SIEM in a box |
| [NIB](https://github.com/matijazezelj/nib) | NIDS in a box |
| [CIB](https://github.com/matijazezelj/cib) | Compliance in a box |
| [IIB](https://github.com/matijazezelj/iib) | Identity in a box |
| [PIB](https://github.com/matijazezelj/pib) | PKI in a box |
| [AIB](https://github.com/matijazezelj/aib) | Infrastructure asset graph, impact analysis, drift and security audit |
| [In-a-Box Toolbox](https://github.com/matijazezelj/toolbox) (was XIB) | Security in a box: runs VIB, TIB, CIB, IIB and PIB together |

---

## License

MIT, see [LICENSE](LICENSE). The feeds have their own terms: [LICENSING.md](LICENSING.md).

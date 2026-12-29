# Changelog

## [0.2.1] — 2026-12-29

A clearer dashboard. To upgrade, run `git pull` and `make up`. "EPSS Above 50%" can show a lower number than before, see below.

### Added
- The KEV table shows whether a fix is available, from Trivy reports and from VIB. `tib_kev_match` has a new label `fix_available`

### Changed
- The KEV table is now called "Exposure to Known Exploited Vulnerabilities". The old title read as if TIB had detected exploitation in your environment
- A graph of how many of your CVEs have an EPSS score above 50% replaces the one with the highest score and the 90th percentile, which hardly ever moved
- "EPSS Above 50%" counts each CVE once, like the KEV tile. It used to count a CVE once per image
- The graphs show a gap for a time when TIB could not tell

### Fixed
- "Last Sync" and "Total KEV Catalog" said "No data" for a while after a fresh start, with the default range of 7 days
- A unit test failed from 2026-12-29 12:00 UTC on, because it depended on the date. TIB itself was not affected

## [0.2.0] — 2026-12-29

TIB now also works without VIB: import Trivy reports or CVE lists, look up any CVE, and see what is new in KEV and EPSS.

### Before you upgrade
Run `git pull` and `make up`. Your data stays, and the database is upgraded on start.

- `GRAFANA_ADMIN_PASSWORD` must be set in `.env`. There is no default any more. An existing Grafana keeps the password it has: if that is still
  `changeme`, change it in Grafana.
- Grafana and VictoriaMetrics are only reachable from the machine itself. Set `BIND_ADDR` in `.env` to open them to your network.
- `GRAFANA_TAG` and `VICTORIAMETRICS_TAG` are ignored. Use `GRAFANA_IMAGE` and `VICTORIAMETRICS_IMAGE`, which take a full image reference.
- `tib_feed_entries_total{feed="epss"}` is now the size of the whole feed, not the number of your CVEs that have a score.
- VIB should be 0.2.0 or newer. Older versions do not mark removed images, so those are counted for up to 48 hours.
- A container named `tib-data-owner` runs once at every start and then stops. That is normal.

### Added
- Import folder: put a list of CVE IDs or a Trivy JSON report in `imports/` to check it against KEV and EPSS, with or without VIB
- A second dashboard, "KEV and EPSS": new entries, top vendors, EPSS score ranges and rises, and feed health. It needs no findings
- `make lookup`, `make changes`, `make status` and `make refresh`
- `make backup` and `make restore`
- History of what changes in KEV and in EPSS scores, from the day TIB starts. `EPSS_HISTORY_DAYS` sets how long scores are kept, 90 days by default
- Read-only API to look up what KEV and EPSS say about one CVE or a batch, and how fresh that is ([docs/api.md](docs/api.md)). It is not
  published on the host unless you add `docker-compose.api.yml`, which requires a token
- `docker-compose.vib.yml`, to connect to a VIB on the same Docker host. The address in the old instructions did not work with VIB's default settings
- "Feed Status" and "Oldest Import" tiles
- Metrics for feed health, for the feeds' contents and for imports, see the [README](README.md#metrics)
- `KEV_FEED_URL` and `EPSS_FEED_URL`, to fetch the feeds from an internal mirror
- `KEV_INTERVAL_HOURS`, `EPSS_INTERVAL_HOURS`, `FEED_MAX_AGE_HOURS`, `FEED_MAX_SHRINK_PERCENT` and `BIND_ADDR`
- A health check for the collector container
- KEV notes, CWE IDs and the forensic triage field, in the API
- `make smoke`, an end-to-end test with real containers and made-up feeds. It also runs in CI
- Weekly Dependabot updates with a 7-day cooldown

### Changed
- EPSS comes from the published file with all scores, instead of one request per CVE. It no longer depends on VIB
- A feed is checked in full before it replaces the current data, and replaced in one step. An empty KEV file used to count as a good sync
- A feed that has not changed is not downloaded and written again
- The database has a schema version and is upgraded on start
- `make up` and `docker compose up` rebuild the collector when its code changed
- The collector waits for VictoriaMetrics before its first sync, and retries failed downloads
- The headline counts distinct CVEs. It used to count one CVE several times when it was in several images
- Two tiles have shorter names: "Your Known-exploited CVEs" and "EPSS Above 50%"

### Fixed
- TIB reported 0 known-exploited CVEs, on a green tile, when it could not reach VIB, when VIB had not finished a scan, or before the first KEV sync.
  The dashboard now shows "Unknown". `tib_vib_up` and `tib_vib_last_scan_timestamp` say why
- Findings disappeared when VIB failed to scan an image or could not reach its host. They now stay until the image is scanned again, for up to 48 hours
- Findings that VIB no longer reported were still counted until the next scan
- A VIB scan interval above 8 hours made TIB report 0 between scans
- Entries that CISA removed from KEV stayed in TIB forever
- The KEV and EPSS tables showed a single row however many matches there were, and the KEV table did not put CRITICAL first
- Graphs and "Last Sync" were blank most of the time between two syncs
- EPSS panels stayed empty when VIB was not configured
- Metrics with a quote in a label were silently lost
- `docker compose stop` took 10 seconds and could interrupt a sync
- `make clean` left the built image behind

### Security
- The collector no longer runs as root. An existing data volume is handed over at the first start
- All containers have a read-only file system, no Linux capabilities (except `CHOWN` for `tib-data-owner`) and `no-new-privileges`. `curl` is gone from the collector image
- Grafana and VictoriaMetrics were reachable from the whole network. VictoriaMetrics has no password, so anyone there could read and change the data.
  Both now listen on `127.0.0.1` unless `BIND_ADDR` says otherwise
- Grafana no longer has a default admin password

## [0.1.0] — 2026-05-29

### Added
- CISA KEV catalog sync (free, no API key required)
- EPSS score fetch via first.org API for all CVEs in environment
- VIB integration — cross-reference running CVEs against KEV and EPSS
- VictoriaMetrics storage for all threat intelligence metrics
- Grafana dashboard: KEV matches in environment, EPSS scores, exploitability tables with NVD links
- SQLite local cache for KEV and EPSS data

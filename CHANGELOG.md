# Changelog

## [Unreleased]

### Added
- `BIND_ADDR` setting controlling which interface the published ports bind to
- Dependabot version updates for GitHub Actions, Python packages, the collector base image and the Compose images: weekly, with a 7-day cooldown
- `KEV_FEED_URL` and `EPSS_FEED_URL`, to fetch the feeds from an internal mirror
- `make smoke`: an end-to-end test with real containers and made-up feeds, which also runs in CI

- A second dashboard, "KEV and EPSS": new entries, top vendors, EPSS score ranges and rises, and feed health. It needs no findings
- An "Oldest Import" tile, since imported files do not expire
- `make backup` and `make restore`
- History of what changes in KEV and in EPSS scores, from the day TIB starts: `make changes`, `/api/v1/changes`, and earlier scores in `make lookup`
  and the API. `EPSS_HISTORY_DAYS` sets how long EPSS scores are kept, 90 days by default
- Import folder: drop a list of CVE IDs or a Trivy JSON report in `imports/` to check it against KEV and EPSS, with or without VIB
- `make lookup CVE=...`, `make status` and `make refresh`
- Read-only API to look up what KEV and EPSS say about one CVE or a batch, and how fresh that is ([docs/api.md](docs/api.md)). It is not
  published on the host unless you add `docker-compose.api.yml`, which requires a token
- A health check for the collector container
- Metrics for feed health: `tib_feed_fresh`, `tib_feed_up`, `tib_feed_source_timestamp_seconds`, `tib_feed_refreshes_total`,
  `tib_feed_refresh_duration_seconds`, `tib_feed_rejected_records` and `tib_feed_duplicate_records`, and a "Feed Status" tile
- `KEV_INTERVAL_HOURS`, `EPSS_INTERVAL_HOURS`, `FEED_MAX_AGE_HOURS` and `FEED_MAX_SHRINK_PERCENT`
- KEV notes, CWE IDs and the forensic triage field are stored

### Changed
- A feed that has not changed is no longer downloaded and written again
- The database has a schema version and is upgraded on start. An older TIB can still read an upgraded database
- `GRAFANA_TAG` and `VICTORIAMETRICS_TAG` are replaced by `GRAFANA_IMAGE` and `VICTORIAMETRICS_IMAGE`, which take a full image reference. The old
  names are now ignored: remove them from an existing `.env`. Dependabot cannot update an image whose tag alone is a variable.
- EPSS now loads from the published bulk CSV snapshot instead of the per-CVE
  first.org API — one request for the full corpus, and no longer dependent on
  VIB being configured or reachable
- `tib_feed_entries_total{feed="epss"}` now reports the size of the published
  feed rather than the number of environment CVEs that carried a score
- The collector waits for VictoriaMetrics to accept traffic before its first
  sync, and retries transient feed and ingest failures

### Fixed
- The KEV table sorted severity by name, which put CRITICAL below HIGH. It now shows the most severe first.
- A feed is checked in full before it replaces the current data, and replaced in one step. An empty KEV file used to count as a good sync.
- Entries that CISA removed from KEV stayed in TIB forever
- `docker compose stop` waited 10 seconds and then killed the collector. It now stops at once, also in the middle of a sync.
- TIB reported 0 known-exploited CVEs, on a green tile, when it could not reach VIB, when VIB had not finished a scan, or before the first KEV sync.
  It now leaves the exposure metrics out and the dashboard shows "Unknown". New gauges `tib_vib_up` and `tib_vib_last_scan_timestamp` say why.
- Findings disappeared when VIB failed to scan an image or could not reach its host. They now stay until the image is scanned again, for up to 48 h.
- A VIB scan interval above 8 h made TIB report 0 between scans.
- `last_over_time(...[8h])` spans two syncs, so a row the previous sync reported and the latest did not was still counted. The collector read VIB that way and
  correlated 15,123 CVE rows where VIB's latest scan had 10,800, which moved "High EPSS CVEs" from 30 to 46 and affected images from 3 to 5 with nothing new deployed.
  The collector now keeps only rows from VIB's last completed scan or newer, and the per-CVE panels (High EPSS, EPSS distribution, KEV matches, top EPSS) keep only
  series from TIB's latest sync. Both filters use `tlast_over_time`, which needs VictoriaMetrics.
- The "Known-exploited CVEs Over Time" and "EPSS Score Distribution" graphs and the "Last Sync" stat queried the bare series. The collector writes every 6 h, but a bare
  instant selector only looks back 5 minutes, so those panels were blank for 5 h 55 m out of every 6. They now use `last_over_time(...)` like the other panels, so each
  value holds until the next sync.
- The KEV and EPSS tables on the overview dashboard showed a single row however many matches existed (5 KEV matches, 1 row). Grafana returned one frame per
  series and the table displayed only the first; the `merge` transformation joins them. The `Value` column override is now keyed by metric name so the "Active"
  and "EPSS Score" formatting still applies after the merge.
- The KEV headline said "4" while the table beneath it listed two CVEs. It counted `(CVE, image, severity)` rows, so one CVE on three images, or one image with several
  affected packages, inflated it. New gauges `tib_kev_distinct_cves` (headline) and `tib_kev_affected_images` (distinct images) answer the two questions people actually ask, and
  `tib_vib_cve_rows_correlated` shows how much VIB data a correlation used. The dashboard now charts the distinct counts.
- Metric label escaping applied backslash escaping last, re-escaping the
  backslash added for a quote. VictoriaMetrics answered 204 and dropped the
  line, so any metric with a quote in a label silently never arrived
- EPSS never synced at all when VIB was unconfigured, leaving the EPSS panels
  and feed metrics permanently empty
- `tib_kev_matches_in_environment` counted one match per affected package
  rather than per CVE, so the headline stat disagreed with the table beneath it
- The startup sync could push before VictoriaMetrics was listening, discarding
  the entire first sync and leaving the dashboard empty until the next interval
- `make clean` left the built image behind; it removed `tib-collector`, but
  compose builds `tib-tib-collector`
- README documented the Grafana admin password default as auto-generated when
  it is `changeme`

### Security
- The collector no longer runs as root. An existing data volume is handed over at the first start, by the one-off `tib-data-owner` container
- All containers have a read-only file system, no Linux capabilities and `no-new-privileges`. `curl` is gone from the collector image
- Grafana and VictoriaMetrics published their ports with no host IP, binding to
  0.0.0.0 and exposing them to the LAN. VictoriaMetrics has no authentication,
  so the CVE data was readable and its metrics endpoint writable by anything on
  the network. Both now bind to 127.0.0.1 unless `BIND_ADDR` says otherwise

## [0.1.0] — 2026-05-29

### Added
- CISA KEV catalog sync (free, no API key required)
- EPSS score fetch via first.org API for all CVEs in environment
- VIB integration — cross-reference running CVEs against KEV and EPSS
- VictoriaMetrics storage for all threat intelligence metrics
- Grafana dashboard: KEV matches in environment, EPSS scores, exploitability tables with NVD links
- SQLite local cache for KEV and EPSS data

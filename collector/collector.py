"""
TIB Collector — Threat Intelligence in a Box

Syncs CISA KEV + EPSS threat feeds, cross-references against VIB CVE metrics,
and pushes correlation results to VictoriaMetrics.
"""

import logging
import os
import signal
import sqlite3
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import NamedTuple, Optional, Sequence

import requests
import schedule
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

import api
import catalog
import feeds
import history
import imports
import storage

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("tib")

_shutdown = threading.Event()

# ── Config ────────────────────────────────────────────────────────────────────

VICTORIAMETRICS_URL = os.environ.get("VICTORIAMETRICS_URL", "http://tib-victoriametrics:8428")
VIB_VICTORIAMETRICS_URL = os.environ.get("VIB_VICTORIAMETRICS_URL", "")
SYNC_ON_STARTUP = os.environ.get("SYNC_ON_STARTUP", "true").lower() == "true"
DB_PATH = Path(os.environ.get("DB_PATH", "/data/tib.db"))
IMPORT_DIR = Path(os.environ.get("IMPORT_DIR", "/imports"))


def _number(name: str, default: float, maximum: float = 1_000_000) -> float:
    """A number above zero from the environment; unset and empty mean the default."""
    value = os.environ.get(name, "").strip()
    try:
        number = float(value) if value else default
    except ValueError:
        number = 0
    if not 0 < number <= maximum:
        logger.error("FATAL: %s must be a number above 0 and at most %g, got %r", name, maximum, value)
        sys.exit(1)
    return number


SYNC_INTERVAL_HOURS = _number("SYNC_INTERVAL_HOURS", 6)
FEED_MAX_AGE = timedelta(hours=_number("FEED_MAX_AGE_HOURS", 48, 87600))
FEED_MAX_SHRINK = _number("FEED_MAX_SHRINK_PERCENT", 10) / 100
EPSS_HISTORY_DAYS = _number("EPSS_HISTORY_DAYS", 90, 3650)

CISA_KEV_URL = (
    os.environ.get("KEV_FEED_URL")
    or "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
EPSS_FEED_URL = (
    os.environ.get("EPSS_FEED_URL")
    or "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
)

API_TOKEN = os.environ.get("TIB_API_TOKEN", "").strip()
if API_TOKEN and len(API_TOKEN) < 16:
    logger.error("FATAL: TIB_API_TOKEN is shorter than 16 characters")
    sys.exit(1)

# Feed -> (URL, hours between refreshes)
FEEDS = {
    feeds.KEV: (CISA_KEV_URL, _number("KEV_INTERVAL_HOURS", SYNC_INTERVAL_HOURS)),
    feeds.EPSS: (EPSS_FEED_URL, _number("EPSS_INTERVAL_HOURS", SYNC_INTERVAL_HOURS)),
}

# The feeds have their own retries, which also stop at shutdown.
FEED_SESSION = requests.Session()
SESSION = requests.Session()
for _session in (SESSION, FEED_SESSION):
    _session.headers["User-Agent"] = "TIB/0.2 (Threat Intelligence in a Box)"
SESSION.mount(
    "http://",
    HTTPAdapter(max_retries=Retry(total=3, backoff_factor=2, status_forcelist=(429, 500, 502, 503, 504))),
)
SESSION.mount(
    "https://",
    HTTPAdapter(max_retries=Retry(total=3, backoff_factor=2, status_forcelist=(429, 500, 502, 503, 504))),
)


# ── VIB integration ───────────────────────────────────────────────────────────

# How far back to look for VIB's data. VIB itself looks back 48h when it writes 0 for findings
# that are gone, so a longer window here could bring back images that no longer exist.
VIB_LOOKBACK = "48h"


class VibData(NamedTuple):
    """What VIB said. cves is None when its findings are unknown, which is not the same as none."""
    cves: Optional[list[dict]]
    last_scan: Optional[float] = None


def _query_vib(query: str) -> list[dict]:
    r = SESSION.get(f"{VIB_VICTORIAMETRICS_URL}/api/v1/query", params={"query": query}, timeout=15)
    r.raise_for_status()
    body = r.json()
    if body.get("status") != "success" or body.get("isPartial"):
        raise ValueError("VictoriaMetrics returned an error or a partial result")
    return body["data"]["result"]


def fetch_vib_cves() -> VibData:
    """Read the current findings from VIB's VictoriaMetrics."""
    if not VIB_VICTORIAMETRICS_URL:
        return VibData(None)

    # VIB stamps every sample with its scan's start time, and vib_scan_timestamp holds the last
    # successful scan of each image. A finding is current if that scan reported it. An image whose
    # scan failed, or whose host was offline, keeps the findings of its last good scan. VIB writes 0
    # for the findings of an image that is gone.
    query = (
        f"(last_over_time(vib_cve_info[{VIB_LOOKBACK}]) > 0) and "
        f"(tlast_over_time(vib_cve_info[{VIB_LOOKBACK}]) >= on(image, host) group_left() "
        f"(last_over_time(vib_scan_timestamp[{VIB_LOOKBACK}]) - 1))"
    )
    try:
        scans = _query_vib(f"last_over_time(vib_last_scan_timestamp[{VIB_LOOKBACK}])")
        if not scans:
            logger.warning("VIB has not completed a scan in the last %s", VIB_LOOKBACK)
            return VibData(None)
        last_scan = max(float(series["value"][1]) for series in scans)
        result = _query_vib(query)
        if not result:
            # VIB also completes a scan when it found no images at all, e.g. without Docker access.
            images = _query_vib(f"last_over_time(vib_images_scanned_total[{VIB_LOOKBACK}])")
            if not any(float(series["value"][1]) > 0 for series in images):
                logger.warning("VIB's last scan covered no images")
                return VibData(None, last_scan)
    except Exception as e:
        logger.warning("Could not read VIB's VictoriaMetrics: %s", e)
        return VibData(None)

    cves = []
    for series in result:
        if float(series["value"][1]) <= 0:
            continue
        labels = series.get("metric", {})
        cves.append({
            "cve_id": labels.get("cve_id", ""),
            "image": labels.get("image", ""),
            "package": labels.get("package", ""),
            "severity": labels.get("severity", ""),
            "has_fix": labels.get("has_fix", ""),
        })
    return VibData(cves, last_scan)


# ── Metric helpers ────────────────────────────────────────────────────────────

def _safe_label(s: str) -> str:
    return str(s).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _ts_ms() -> int:
    return int(datetime.now(timezone.utc).timestamp() * 1000)


def _feed_lines(conn: sqlite3.Connection, ts: int) -> list[str]:
    lines = []
    now = datetime.now(timezone.utc)
    for feed in FEEDS:
        state = conn.execute("SELECT * FROM feed_meta WHERE feed = ?", (feed.name,)).fetchone()
        if not state:
            continue
        label = f'feed="{_safe_label(feed.name)}"'

        def add(name, value, extra=""):
            lines.append(f"{name}{{{label}{extra}}} {value} {ts}")

        if state["last_synced"]:
            add("tib_feed_entries_total", state["entry_count"] or 0)
            # Milliseconds, unlike the newer timestamps: existing dashboards depend on it.
            add("tib_last_sync_timestamp", int(datetime.fromisoformat(state["last_synced"]).timestamp() * 1000))
        add("tib_feed_fresh", int(feeds.is_fresh(feed, state, FEED_MAX_AGE, now)))
        if state["last_attempt"]:
            add("tib_feed_up", int(state["last_error"] is None))
            add("tib_feed_refresh_duration_seconds", f'{state["duration"]:.3f}')
        if state["source_published"]:
            add("tib_feed_source_timestamp_seconds", datetime.fromisoformat(state["source_published"]).timestamp())
        add("tib_feed_rejected_records", state["rejected"])
        add("tib_feed_duplicate_records", state["duplicates"])
        add("tib_feed_refreshes_total", state["successes"], ',result="success"')
        add("tib_feed_refreshes_total", state["failures"], ',result="failure"')
    return lines


def _import_lines(reports: list[imports.Report], ts: int) -> list[str]:
    failed = sum(1 for r in reports if r.error)
    lines = [f'tib_import_files{{result="ok"}} {len(reports) - failed} {ts}',
             f'tib_import_files{{result="failed"}} {failed} {ts}']
    if len(reports) > failed:
        oldest = min(r.modified for r in reports if not r.error)
        lines.append(f"tib_import_oldest_file_timestamp_seconds {oldest:.0f} {ts}")
    return lines


def push_metrics(conn: sqlite3.Connection, vib: VibData, reports: Sequence[imports.Report] = ()) -> None:
    lines = []
    ts = _ts_ms()
    lines += _feed_lines(conn, ts)
    lines += _import_lines(list(reports), ts)

    kev_total = conn.execute("SELECT COUNT(*) FROM kev").fetchone()[0]
    lines.append(f"tib_kev_total {kev_total} {ts}")

    now = datetime.now(timezone.utc)
    for name, labels, value in catalog.metrics(conn, now):
        inside = ",".join(f'{key}="{_safe_label(text)}"' for key, text in labels.items())
        lines.append(f"{name}{{{inside}}} {value} {ts}")
    if kev_total:
        for change, count in history.count_kev_changes(conn, now - timedelta(days=7)).items():
            lines.append(f'tib_kev_changes_7d{{change="{change}"}} {count} {ts}')

    # 1 when VIB's findings are known, 0 when they are not, absent when VIB is not configured.
    if VIB_VICTORIAMETRICS_URL:
        lines.append(f"tib_vib_up {0 if vib.cves is None else 1} {ts}")
    if vib.last_scan is not None:
        lines.append(f"tib_vib_last_scan_timestamp {vib.last_scan} {ts}")
    if vib.cves is not None:
        # How many CVE rows VIB reported: 0 means it has no findings.
        lines.append(f"tib_vib_cve_rows_correlated {len(vib.cves)} {ts}")

    # The totals need every source: with one missing they would be too low, and a 0 would read as
    # "you are clean". The matches that are known are still reported one by one.
    sources = [vib.cves is not None] if VIB_VICTORIAMETRICS_URL else []
    sources += [not r.error for r in reports]
    known = bool(sources) and all(sources)
    lines.append(f"tib_exposure_known {int(known)} {ts}")

    affected, fixable, unfixable = set(), set(), set()
    for c in vib.cves or ():
        if c["cve_id"]:
            finding = (c["cve_id"], c["image"], c["severity"])
            affected.add(finding)
            if c["has_fix"] in ("true", "false"):
                (fixable if c["has_fix"] == "true" else unfixable).add(finding)
    for report in reports:
        affected |= report.findings
        fixable |= report.fixable
        unfixable |= report.unfixable
    affected = sorted(affected)

    # Cross-reference: which of these CVEs are in KEV?
    kev_matches = 0
    kev_cves: set[str] = set()
    kev_images: set[str] = set()
    for cve_id, image, severity in affected:
        kev_row = conn.execute(
            "SELECT vendor_project, product, due_date, known_ransomware FROM kev WHERE cve_id=?",
            (cve_id,),
        ).fetchone()

        epss_row = conn.execute(
            "SELECT score, percentile FROM epss WHERE cve_id=?", (cve_id,)
        ).fetchone()

        if epss_row:
            score, percentile = epss_row
            lines.append(
                f'tib_cve_epss_score{{cve_id="{_safe_label(cve_id)}",'
                f'image="{_safe_label(image)}",'
                f'severity="{_safe_label(severity)}"}} {score:.6f} {ts}'
            )
            if percentile is not None:
                lines.append(
                    f'tib_cve_epss_percentile{{cve_id="{_safe_label(cve_id)}",'
                    f'image="{_safe_label(image)}"}} {percentile:.6f} {ts}'
                )

        if kev_row:
            vendor, product, due_date, ransomware = kev_row
            kev_matches += 1
            kev_cves.add(cve_id)
            kev_images.add(image)
            finding = (cve_id, image, severity)
            fix = {(True, False): "Yes", (True, True): "Partly", (False, True): "No"}.get(
                (finding in fixable, finding in unfixable), "Unknown")
            lines.append(
                f'tib_kev_match{{cve_id="{_safe_label(cve_id)}",'
                f'image="{_safe_label(image)}",'
                f'severity="{_safe_label(severity)}",'
                f'fix_available="{fix}",'
                f'vendor="{_safe_label(vendor or "")}",'
                f'product="{_safe_label(product or "")}",'
                f'due_date="{_safe_label(due_date or "")}",'
                f'ransomware="{_safe_label(ransomware or "Unknown")}"}} 1 {ts}'
            )

    # The first line counts (CVE, image, severity) rows, which is neither "how many
    # known-exploited CVEs do I have" nor "how many images are affected" -- and the
    # README did not say which. Export both questions explicitly.
    # Before the first KEV sync, "no match" only means there was nothing to compare with.
    if known and kev_total:
        lines.append(f"tib_kev_matches_in_environment {kev_matches} {ts}")
        lines.append(f"tib_kev_distinct_cves {len(kev_cves)} {ts}")
        lines.append(f"tib_kev_affected_images {len(kev_images)} {ts}")
    _push_lines(lines)
    logger.info(
        "Metrics pushed — KEV: %d match rows, %d distinct CVEs, %d affected images (from %d findings)%s",
        kev_matches, len(kev_cves), len(kev_images), len(affected),
        "" if known else " — totals not reported: " + ("a source could not be read" if sources else "nothing to check"),
    )


def _push_lines(lines: list[str]) -> None:
    if not lines:
        return
    payload = "\n".join(lines) + "\n"
    try:
        SESSION.post(
            f"{VICTORIAMETRICS_URL}/api/v1/import/prometheus",
            data=payload,
            headers={"Content-Type": "text/plain"},
            timeout=10,
        ).raise_for_status()
    except Exception as e:
        logger.error("Failed to push metrics: %s", e)


# ── Main sync cycle ───────────────────────────────────────────────────────────

def run_sync(conn: sqlite3.Connection, due: list[feeds.Feed]) -> None:
    logger.info("─── TIB sync starting ───")
    for feed in due:
        feeds.refresh(conn, FEED_SESSION, feed, FEEDS[feed][0], _shutdown, FEED_MAX_SHRINK, EPSS_HISTORY_DAYS)
        if _shutdown.is_set():
            return

    vib = fetch_vib_cves()
    if vib.cves is not None:
        logger.info("Retrieved %d CVEs from VIB", len(vib.cves))
    elif VIB_VICTORIAMETRICS_URL:
        logger.warning("VIB's findings are unknown — exposure is not reported")
    else:
        logger.info("VIB not configured")

    reports = imports.read(IMPORT_DIR)
    for report in reports:
        if report.error:
            logger.error("Import folder: cannot use %r: %s", report.file, report.error)
        else:
            logger.info("Import folder: %r has %d findings, %d entries without a CVE ID left out",
                        report.file, len(report.findings), report.skipped)

    push_metrics(conn, vib, reports)
    logger.info("─── TIB sync complete ───")


def wait_for_victoriametrics(timeout: float = 120.0) -> bool:
    """Block until the local VictoriaMetrics accepts traffic, so a startup sync
    doesn't silently discard its metrics while the container is still booting."""
    deadline = time.monotonic() + timeout
    while not _shutdown.is_set():
        try:
            SESSION.get(f"{VICTORIAMETRICS_URL}/health", timeout=5).raise_for_status()
            return True
        except Exception as e:
            if time.monotonic() >= deadline:
                logger.warning("VictoriaMetrics not ready after %.0fs: %s", timeout, e)
                return False
            _shutdown.wait(3)
    return False


def _guarded_sync(conn: sqlite3.Connection, due: list[feeds.Feed]) -> None:
    """A sync that fails in an unforeseen way (a full disk, say) must not end the service."""
    try:
        run_sync(conn, due)
    except Exception:
        logger.exception("Sync failed")


def sync_plan() -> dict[float, list[feeds.Feed]]:
    """Interval in hours -> the feeds due then. VIB is correlated at SYNC_INTERVAL_HOURS even if no feed is."""
    plan: dict[float, list[feeds.Feed]] = {SYNC_INTERVAL_HOURS: []}
    for feed, (_, hours) in FEEDS.items():
        plan.setdefault(hours, []).append(feed)
    return plan


def main() -> None:
    signal.signal(signal.SIGTERM, lambda *_: _shutdown.set())
    signal.signal(signal.SIGINT, lambda *_: _shutdown.set())
    conn = storage.open_db(DB_PATH)

    if "--once" in sys.argv:
        wait_for_victoriametrics()
        run_sync(conn, list(FEEDS))
        return

    # Before anything that can wait: the API answers from the last good data right away.
    server = api.start(DB_PATH, FEED_MAX_AGE, API_TOKEN)
    wait_for_victoriametrics()

    plan = sync_plan()
    for hours, due in plan.items():
        logger.info("Every %gh: %s", hours, ", ".join([f.name for f in due] + ["exposure"]))
        schedule.every(hours).hours.do(_guarded_sync, conn, due)

    seen = imports.signature(IMPORT_DIR)
    if SYNC_ON_STARTUP and not _shutdown.is_set():
        _guarded_sync(conn, list(FEEDS))

    while not _shutdown.wait(30):
        schedule.run_pending()
        # A file dropped in the import folder should not have to wait for the next sync.
        current = imports.signature(IMPORT_DIR)
        if current != seen:
            logger.info("The import folder changed")
            seen = current
            _guarded_sync(conn, [])
    server.shutdown()
    logger.info("Shutdown signal received, exiting.")


if __name__ == "__main__":
    main()

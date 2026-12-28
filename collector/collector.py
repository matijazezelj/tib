"""
TIB Collector — Threat Intelligence in a Box

Syncs CISA KEV + EPSS threat feeds, cross-references against VIB CVE metrics,
and pushes correlation results to VictoriaMetrics.
"""

import csv
import gzip
import logging
import os
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple, Optional

import requests
import schedule
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("tib")

# ── Config ────────────────────────────────────────────────────────────────────

VICTORIAMETRICS_URL = os.environ.get("VICTORIAMETRICS_URL", "http://tib-victoriametrics:8428")
VIB_VICTORIAMETRICS_URL = os.environ.get("VIB_VICTORIAMETRICS_URL", "")
SYNC_INTERVAL_HOURS = float(os.environ.get("SYNC_INTERVAL_HOURS", "6"))
SYNC_ON_STARTUP = os.environ.get("SYNC_ON_STARTUP", "true").lower() == "true"
DB_PATH = Path(os.environ.get("DB_PATH", "/data/tib.db"))

CISA_KEV_URL = (
    os.environ.get("KEV_FEED_URL")
    or "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
EPSS_FEED_URL = (
    os.environ.get("EPSS_FEED_URL")
    or "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
)

SESSION = requests.Session()
SESSION.headers["User-Agent"] = "TIB/0.1 (Threat Intelligence in a Box)"
SESSION.mount(
    "http://",
    HTTPAdapter(max_retries=Retry(total=3, backoff_factor=2, status_forcelist=(429, 500, 502, 503, 504))),
)
SESSION.mount(
    "https://",
    HTTPAdapter(max_retries=Retry(total=3, backoff_factor=2, status_forcelist=(429, 500, 502, 503, 504))),
)


# ── Database ──────────────────────────────────────────────────────────────────

def init_db() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS kev (
            cve_id TEXT PRIMARY KEY,
            vendor_project TEXT,
            product TEXT,
            vulnerability_name TEXT,
            date_added TEXT,
            short_description TEXT,
            required_action TEXT,
            due_date TEXT,
            known_ransomware TEXT,
            synced_at TEXT
        );

        CREATE TABLE IF NOT EXISTS epss (
            cve_id TEXT PRIMARY KEY,
            score REAL,
            percentile REAL,
            synced_at TEXT
        );

        CREATE TABLE IF NOT EXISTS feed_meta (
            feed TEXT PRIMARY KEY,
            last_synced TEXT,
            entry_count INTEGER
        );
    """)
    conn.commit()
    return conn


# ── CISA KEV sync ─────────────────────────────────────────────────────────────

def sync_kev(conn: sqlite3.Connection) -> int:
    logger.info("Syncing CISA KEV catalog...")
    try:
        r = SESSION.get(CISA_KEV_URL, timeout=30)
        r.raise_for_status()
        data = r.json()
    except Exception as e:
        logger.error("KEV fetch failed: %s", e)
        return 0

    vulns = data.get("vulnerabilities", [])
    now = datetime.now(timezone.utc).isoformat()

    conn.executemany(
        """INSERT OR REPLACE INTO kev
           (cve_id, vendor_project, product, vulnerability_name, date_added,
            short_description, required_action, due_date, known_ransomware, synced_at)
           VALUES (?,?,?,?,?,?,?,?,?,?)""",
        [
            (
                v.get("cveID"),
                v.get("vendorProject"),
                v.get("product"),
                v.get("vulnerabilityName"),
                v.get("dateAdded"),
                v.get("shortDescription"),
                v.get("requiredAction"),
                v.get("dueDate"),
                v.get("knownRansomwareCampaignUse", "Unknown"),
                now,
            )
            for v in vulns
        ],
    )
    conn.execute(
        "INSERT OR REPLACE INTO feed_meta (feed, last_synced, entry_count) VALUES (?,?,?)",
        ("cisa-kev", now, len(vulns)),
    )
    conn.commit()
    logger.info("KEV synced: %d entries", len(vulns))
    return len(vulns)


# ── EPSS sync ─────────────────────────────────────────────────────────────────

def sync_epss(conn: sqlite3.Connection) -> int:
    """Load the full daily EPSS score set from the published CSV snapshot."""
    logger.info("Syncing EPSS scores...")
    try:
        r = SESSION.get(EPSS_FEED_URL, timeout=120)
        r.raise_for_status()
        text = gzip.decompress(r.content).decode("utf-8")
    except Exception as e:
        logger.error("EPSS fetch failed: %s", e)
        return 0

    now = datetime.now(timezone.utc).isoformat()
    # The snapshot opens with a "#model_version:...,score_date:..." comment line.
    reader = csv.DictReader(line for line in text.splitlines() if not line.startswith("#"))

    rows = []
    for row in reader:
        try:
            rows.append((row["cve"], float(row["epss"]), float(row["percentile"]), now))
        except (KeyError, TypeError, ValueError):
            continue

    if not rows:
        logger.error("EPSS feed contained no usable rows — keeping previous scores")
        return 0

    conn.executemany(
        "INSERT OR REPLACE INTO epss (cve_id, score, percentile, synced_at) VALUES (?,?,?,?)",
        rows,
    )
    conn.execute(
        "INSERT OR REPLACE INTO feed_meta (feed, last_synced, entry_count) VALUES (?,?,?)",
        ("epss", now, len(rows)),
    )
    conn.commit()
    logger.info("EPSS synced: %d entries", len(rows))
    return len(rows)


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


def push_metrics(conn: sqlite3.Connection, vib: VibData) -> None:
    lines = []
    ts = _ts_ms()

    # Feed sizes
    for row in conn.execute("SELECT feed, entry_count, last_synced FROM feed_meta"):
        feed, count, last_synced = row
        lines.append(f'tib_feed_entries_total{{feed="{_safe_label(feed)}"}} {count} {ts}')
        try:
            last_ts = int(datetime.fromisoformat(last_synced).timestamp() * 1000)
            lines.append(f'tib_last_sync_timestamp{{feed="{_safe_label(feed)}"}} {last_ts} {ts}')
        except Exception:
            pass

    kev_total = conn.execute("SELECT COUNT(*) FROM kev").fetchone()[0]
    lines.append(f"tib_kev_total {kev_total} {ts}")

    # 1 when VIB's findings are known, 0 when they are not, absent when VIB is not configured.
    if VIB_VICTORIAMETRICS_URL:
        lines.append(f"tib_vib_up {0 if vib.cves is None else 1} {ts}")
    if vib.last_scan is not None:
        lines.append(f"tib_vib_last_scan_timestamp {vib.last_scan} {ts}")

    # Without VIB's findings there is nothing to count, and a 0 would read as "you are clean".
    if vib.cves is None:
        _push_lines(lines)
        return

    vib_cves = vib.cves
    affected = sorted(
        {(c["cve_id"], c["image"], c["severity"]) for c in vib_cves if c["cve_id"]}
    )

    # Cross-reference: which VIB CVEs are in KEV?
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
            lines.append(
                f'tib_cve_epss_percentile{{cve_id="{_safe_label(cve_id)}",'
                f'image="{_safe_label(image)}"}} {percentile:.6f} {ts}'
            )

        if kev_row:
            vendor, product, due_date, ransomware = kev_row
            kev_matches += 1
            kev_cves.add(cve_id)
            kev_images.add(image)
            lines.append(
                f'tib_kev_match{{cve_id="{_safe_label(cve_id)}",'
                f'image="{_safe_label(image)}",'
                f'severity="{_safe_label(severity)}",'
                f'vendor="{_safe_label(vendor or "")}",'
                f'product="{_safe_label(product or "")}",'
                f'due_date="{_safe_label(due_date or "")}",'
                f'ransomware="{_safe_label(ransomware or "Unknown")}"}} 1 {ts}'
            )

    # The first line counts (CVE, image, severity) rows, which is neither "how many
    # known-exploited CVEs do I have" nor "how many images are affected" -- and the
    # README did not say which. Export both questions explicitly.
    # Before the first KEV sync, "no match" only means there was nothing to compare with.
    if kev_total:
        lines.append(f"tib_kev_matches_in_environment {kev_matches} {ts}")
        lines.append(f"tib_kev_distinct_cves {len(kev_cves)} {ts}")
        lines.append(f"tib_kev_affected_images {len(kev_images)} {ts}")
    # How many CVE rows this correlation used: 0 means VIB reported no findings.
    lines.append(f"tib_vib_cve_rows_correlated {len(vib_cves)} {ts}")
    _push_lines(lines)
    logger.info(
        "Metrics pushed — KEV: %d match rows, %d distinct CVEs, %d affected images (from %d VIB CVE rows)",
        kev_matches, len(kev_cves), len(kev_images), len(vib_cves),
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

def run_sync(conn: sqlite3.Connection) -> None:
    logger.info("─── TIB sync starting ───")
    sync_kev(conn)
    sync_epss(conn)

    vib = fetch_vib_cves()
    if vib.cves is not None:
        logger.info("Retrieved %d CVEs from VIB", len(vib.cves))
    elif VIB_VICTORIAMETRICS_URL:
        logger.warning("VIB's findings are unknown — exposure is not reported")
    else:
        logger.info("VIB not configured — skipping correlation")

    push_metrics(conn, vib)
    logger.info("─── TIB sync complete ───")


def wait_for_victoriametrics(timeout: float = 120.0) -> bool:
    """Block until the local VictoriaMetrics accepts traffic, so a startup sync
    doesn't silently discard its metrics while the container is still booting."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            SESSION.get(f"{VICTORIAMETRICS_URL}/health", timeout=5).raise_for_status()
            return True
        except Exception as e:
            if time.monotonic() >= deadline:
                logger.warning("VictoriaMetrics not ready after %.0fs: %s", timeout, e)
                return False
            time.sleep(3)


def main() -> None:
    conn = init_db()
    wait_for_victoriametrics()

    if "--once" in sys.argv:
        run_sync(conn)
        return

    logger.info("TIB collector starting (interval=%.1fh)", SYNC_INTERVAL_HOURS)

    if SYNC_ON_STARTUP:
        run_sync(conn)

    schedule.every(SYNC_INTERVAL_HOURS).hours.do(run_sync, conn)

    while True:
        schedule.run_pending()
        time.sleep(60)


if __name__ == "__main__":
    main()

"""Metrics about the feeds themselves, for the "KEV and EPSS" dashboard. They need no findings."""

import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Iterator

import history

Metric = tuple[str, dict[str, str], float]

NEWEST = 25
VENDORS = 10
# Upper bounds. The last range includes 100%.
RANGES = ((0.01, "0-1%"), (0.1, "1-10%"), (0.5, "10-50%"), (0.9, "50-90%"), (2, "90-100%"))


def metrics(conn: sqlite3.Connection, now: datetime) -> Iterator[Metric]:
    if conn.execute("SELECT EXISTS (SELECT 1 FROM kev)").fetchone()[0]:
        yield from _kev(conn, now)
    if conn.execute("SELECT EXISTS (SELECT 1 FROM epss)").fetchone()[0]:
        yield from _epss(conn, now)


def _kev(conn: sqlite3.Connection, now: datetime) -> Iterator[Metric]:
    known, total = conn.execute("SELECT COALESCE(SUM(known_ransomware = 'Known'), 0), COUNT(*) FROM kev").fetchone()
    yield "tib_kev_entries", {"ransomware": "Known"}, known
    yield "tib_kev_entries", {"ransomware": "Unknown"}, total - known

    # CISA's own dates, so this is right from the first sync on. The history only knows what TIB saw.
    since = (now - timedelta(days=30)).date().isoformat()
    yield "tib_kev_added_30d", {}, conn.execute("SELECT COUNT(*) FROM kev WHERE date_added > ?", (since,)).fetchone()[0]

    for vendor, count in conn.execute(
            "SELECT vendor_project, COUNT(*) AS n FROM kev GROUP BY vendor_project ORDER BY n DESC, vendor_project LIMIT ?",
            (VENDORS,)):
        yield "tib_kev_vendor_entries", {"vendor": vendor or "Unknown"}, count

    for row in conn.execute("SELECT * FROM kev ORDER BY date_added DESC, cve_id DESC LIMIT ?", (NEWEST,)):
        try:
            added = datetime.fromisoformat(row["date_added"] or "").replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        yield "tib_kev_newest", {"cve_id": row["cve_id"], "vendor": row["vendor_project"] or "",
                                 "product": row["product"] or "", "name": row["vulnerability_name"] or "",
                                 "ransomware": row["known_ransomware"] or "Unknown"}, added.timestamp()


def _epss(conn: sqlite3.Connection, now: datetime) -> Iterator[Metric]:
    case = " ".join(f"WHEN score < {bound} THEN {i}" for i, (bound, _) in enumerate(RANGES))
    counts = dict(tuple(row) for row in conn.execute(f"SELECT CASE {case} END AS r, COUNT(*) FROM epss GROUP BY r"))
    for i, (_, name) in enumerate(RANGES):
        yield "tib_epss_cves", {"score": name}, counts.get(i, 0)

    for rise in history.biggest_rises(conn, now - timedelta(days=7)):
        yield "tib_epss_rise_7d_score", {"cve_id": rise["cve"]}, rise["score"]
        if rise["before"] is not None:
            yield "tib_epss_rise_7d_before", {"cve_id": rise["cve"]}, rise["before"]

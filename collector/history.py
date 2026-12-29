"""What changed in the feeds: KEV entries that came and went, and earlier EPSS scores.

Only changes that TIB saw itself are here. Nothing is filled in from elsewhere.
"""

import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Optional

WINDOWS = {"1d": 1, "7d": 7, "30d": 30}
# The scores appear at about the same time every day, but not to the second. "A day ago" must find
# yesterday's scores, not those of the day before.
SLACK = timedelta(hours=6)
# How old the scores that TIB had at some moment may have been. EPSS sometimes skips a day.
MAX_GAP = timedelta(days=2)
MAX_CHANGES = 1000
MAX_RISES = 25
MIN_RISE = 0.05


def _iso(seconds: int) -> str:
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat()


# ── Recording ─────────────────────────────────────────────────────────────────

def record(conn: sqlite3.Connection, table: str, stage: str, since: Optional[str], published: datetime,
           now: datetime, epss_days: float) -> str:
    """Compare a checked download with the current data, just before it replaces that data.

    since is when the history starts, or None if the current data is not known to be what came before.
    Returns the new start."""
    at = int(published.timestamp())
    if table == "kev":
        if since:
            _record_kev(conn, stage, at)
    else:
        if since:
            _record_epss(conn, stage, at)
        else:
            conn.execute("DELETE FROM epss_history")
            conn.execute("DELETE FROM epss_snapshots")
        conn.execute("INSERT OR IGNORE INTO epss_snapshots VALUES (?)", (at,))
        cutoff = now - timedelta(days=epss_days)
        conn.execute("DELETE FROM epss_history WHERE until < ?", (int(cutoff.timestamp()),))
        conn.execute("DELETE FROM epss_snapshots WHERE published < ?", (int(cutoff.timestamp()),))
        if since and datetime.fromisoformat(since) < cutoff:
            since = cutoff.isoformat()
    return since or published.astimezone(timezone.utc).isoformat()


def _record_epss(conn: sqlite3.Connection, stage: str, at: int) -> None:
    # OR IGNORE: if the same day is published twice, what came before that day is already known.
    conn.execute(f"INSERT OR IGNORE INTO epss_history SELECT e.cve_id, ?, e.score FROM epss e "
                 f"LEFT JOIN {stage} s ON s.cve_id = e.cve_id WHERE s.score IS NOT e.score", (at,))
    conn.execute(f"INSERT OR IGNORE INTO epss_history SELECT cve_id, ?, NULL FROM {stage} "
                 "WHERE cve_id NOT IN (SELECT cve_id FROM epss)", (at,))


def _record_kev(conn: sqlite3.Connection, stage: str, at: int) -> None:
    into = "INSERT INTO kev_history (cve_id, at, change, old, new, name) SELECT"
    conn.execute(f"{into} cve_id, ?, 'added', NULL, known_ransomware, vulnerability_name FROM {stage} "
                 "WHERE cve_id NOT IN (SELECT cve_id FROM kev) ORDER BY cve_id", (at,))
    conn.execute(f"{into} cve_id, ?, 'removed', known_ransomware, NULL, vulnerability_name FROM kev "
                 f"WHERE cve_id NOT IN (SELECT cve_id FROM {stage}) ORDER BY cve_id", (at,))
    conn.execute(f"{into} s.cve_id, ?, 'ransomware', k.known_ransomware, s.known_ransomware, s.vulnerability_name "
                 f"FROM {stage} s JOIN kev k ON k.cve_id = s.cve_id "
                 "WHERE k.known_ransomware IS NOT s.known_ransomware ORDER BY s.cve_id", (at,))


# ── Reading ───────────────────────────────────────────────────────────────────

def earlier_scores(conn: sqlite3.Connection, wanted: str, epss: sqlite3.Row) -> dict[str, Optional[dict]]:
    """For each window, the CVEs whose score was different then. None if TIB did not see the scores of that day.

    wanted is a JSON list of CVE IDs."""
    result: dict[str, Optional[dict]] = {}
    now = epss["source_published"] or epss["last_synced"]
    for window, days in WINDOWS.items():
        result[window] = None
        if not now or not epss["history_since"]:
            continue
        then = datetime.fromisoformat(now) - timedelta(days=days) + SLACK
        seen = conn.execute("SELECT MAX(published) FROM epss_snapshots WHERE published <= ?",
                            (int(then.timestamp()),)).fetchone()[0]
        if seen is None or then.timestamp() - seen > MAX_GAP.total_seconds():
            continue
        # SQLite takes the score from the row that has the MIN.
        result[window] = {row["cve_id"]: row["score"] for row in conn.execute(
            "SELECT cve_id, score, MIN(until) FROM epss_history WHERE until > ? "
            "AND cve_id IN (SELECT value FROM json_each(?)) GROUP BY cve_id", (int(then.timestamp()), wanted))}
    return result


def biggest_rises(conn: sqlite3.Connection, since: datetime) -> list[dict]:
    rows = conn.execute(
        "SELECT h.cve_id, h.score AS before, e.score FROM "
        "(SELECT cve_id, score, MIN(until) FROM epss_history WHERE until > ? GROUP BY cve_id) h "
        "JOIN epss e ON e.cve_id = h.cve_id WHERE e.score - COALESCE(h.score, 0) >= ? "
        "ORDER BY e.score - COALESCE(h.score, 0) DESC, h.cve_id LIMIT ?",
        (int(since.timestamp()), MIN_RISE, MAX_RISES))
    return [{"cve": row["cve_id"], "before": row["before"], "score": row["score"]} for row in rows]


def kev_changes(conn: sqlite3.Connection, since: datetime) -> list[dict]:
    """The newest first."""
    rows = conn.execute("SELECT * FROM kev_history WHERE at > ? ORDER BY at DESC, id LIMIT ?",
                        (int(since.timestamp()), MAX_CHANGES))
    return [{"cve": r["cve_id"], "at": _iso(r["at"]), "change": r["change"], "old": r["old"], "new": r["new"],
             "name": r["name"] or None} for r in rows]


def count_kev_changes(conn: sqlite3.Connection, since: datetime) -> dict[str, int]:
    counts = dict.fromkeys(("added", "removed", "ransomware"), 0)
    counts.update(tuple(row) for row in conn.execute(
        "SELECT change, COUNT(*) FROM kev_history WHERE at > ? GROUP BY change", (int(since.timestamp()),)))
    return counts


def kev_removals(conn: sqlite3.Connection, wanted: str) -> dict[str, str]:
    """When CISA took a CVE off the list. Only meaningful for CVEs that are not listed now."""
    return {row["cve_id"]: _iso(row["at"]) for row in conn.execute(
        "SELECT cve_id, MAX(at) AS at FROM kev_history WHERE change = 'removed' "
        "AND cve_id IN (SELECT value FROM json_each(?)) GROUP BY cve_id", (wanted,))}

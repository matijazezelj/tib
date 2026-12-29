"""SQLite storage: opening the database and upgrading its schema."""

import sqlite3
from pathlib import Path


def _baseline(conn: sqlite3.Connection) -> None:
    # The schema from before versioning. IF NOT EXISTS, because those databases report version 0 too.
    conn.execute("""CREATE TABLE IF NOT EXISTS kev (
        cve_id TEXT PRIMARY KEY, vendor_project TEXT, product TEXT, vulnerability_name TEXT,
        date_added TEXT, short_description TEXT, required_action TEXT, due_date TEXT,
        known_ransomware TEXT, synced_at TEXT)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS epss (
        cve_id TEXT PRIMARY KEY, score REAL, percentile REAL, synced_at TEXT)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS feed_meta (
        feed TEXT PRIMARY KEY, last_synced TEXT, entry_count INTEGER)""")


def _feed_state(conn: sqlite3.Connection) -> None:
    for column in ("notes", "cwes", "forensic_triage"):
        conn.execute(f"ALTER TABLE kev ADD COLUMN {column} TEXT")
    # last_synced and entry_count describe the published data; the rest is about getting it.
    for column in ("url TEXT", "etag TEXT", "last_modified TEXT", "source_version TEXT",
                   "source_published TEXT", "last_attempt TEXT", "last_error TEXT",
                   "rejected INTEGER NOT NULL DEFAULT 0", "duplicates INTEGER NOT NULL DEFAULT 0",
                   "duration REAL", "successes INTEGER NOT NULL DEFAULT 0",
                   "failures INTEGER NOT NULL DEFAULT 0"):
        conn.execute(f"ALTER TABLE feed_meta ADD COLUMN {column}")


def _feed_digest(conn: sqlite3.Connection) -> None:
    conn.execute("ALTER TABLE feed_meta ADD COLUMN digest TEXT")
    # Download once more, to have the digest of the current data.
    conn.execute("UPDATE feed_meta SET etag = NULL, last_modified = NULL")


def _history(conn: sqlite3.Connection) -> None:
    # What changed in KEV, kept for good: about 250 rows a year.
    conn.execute("""CREATE TABLE kev_history (
        id INTEGER PRIMARY KEY, cve_id TEXT NOT NULL, at INTEGER NOT NULL, change TEXT NOT NULL,
        old TEXT, new TEXT, name TEXT)""")
    conn.execute("CREATE INDEX kev_history_cve ON kev_history (cve_id)")
    # A score that was replaced, and when. This needs no copy of all current scores to start from:
    # the score at some moment is the row with the first "until" after it, or else the current score.
    # A NULL score means that the CVE had none.
    conn.execute("""CREATE TABLE epss_history (
        cve_id TEXT NOT NULL, until INTEGER NOT NULL, score REAL,
        PRIMARY KEY (cve_id, until)) WITHOUT ROWID""")
    # The days that TIB saw. While it was off, scores changed without leaving a trace.
    conn.execute("CREATE TABLE epss_snapshots (published INTEGER PRIMARY KEY)")
    conn.execute("ALTER TABLE feed_meta ADD COLUMN history_since TEXT")
    # The current data is the starting point. Without a digest it is about to be replaced unseen.
    conn.execute("UPDATE feed_meta SET history_since = source_published WHERE digest IS NOT NULL")
    conn.execute("INSERT INTO epss_snapshots SELECT CAST(strftime('%s', history_since) AS INTEGER) FROM feed_meta "
                 "WHERE feed = 'epss' AND history_since IS NOT NULL")


# Append only: a database records how many of these it has been through.
MIGRATIONS = (_baseline, _feed_state, _feed_digest, _history)


def open_db(path: Path) -> sqlite3.Connection:
    """Open the database, creating or upgrading it. Transactions are explicit (BEGIN ... COMMIT)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    # The timeout covers `--once` running next to the service.
    conn = sqlite3.connect(str(path), timeout=30, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    migrate(conn)
    return conn


def migrate(conn: sqlite3.Connection) -> None:
    conn.execute("BEGIN IMMEDIATE")
    try:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version > len(MIGRATIONS):
            raise RuntimeError(f"the database has schema version {version}, but this TIB only knows "
                               f"{len(MIGRATIONS)}: it was written by a newer version")
        for migration in MIGRATIONS[version:]:
            migration(conn)
        conn.execute(f"PRAGMA user_version = {len(MIGRATIONS)}")
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise

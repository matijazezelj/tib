"""Downloading, checking and publishing the CISA KEV and EPSS feeds.

A feed is published in one transaction, and only after the whole download passed its checks. On any
failure the last good data stays, and the failure is recorded in feed_meta.
"""

import csv
import gzip
import hashlib
import io
import json
import logging
import math
import random
import re
import sqlite3
import threading
import time
import zlib
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from typing import Callable, Iterator, Optional

import requests

import history

logger = logging.getLogger("tib")

ATTEMPTS = 4
FIRST_DELAY = 2.0
DOWNLOAD_SECONDS = 300
TIMEOUT = (10, 60)  # connect, and between two reads
# One bad record should not hold back a day's data, but many mean that the format changed.
MAX_REJECTED = 0.01
CLOCK_SKEW = timedelta(days=1)

CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")


class FeedError(Exception):
    """The feed could not be used. The message is logged and stored, so it must not hold a URL."""


class Stopped(FeedError):
    """TIB is shutting down."""


@dataclass
class Parsed:
    """A feed's contents. Reading rows to the end fills in total, rejected and blanked."""
    version: str = ""
    published: Optional[datetime] = None
    declared: Optional[int] = None
    rows: Iterator[tuple] = iter(())
    total: int = 0
    rejected: int = 0
    blanked: int = 0
    examples: list = field(default_factory=list)

    def reject(self, record) -> None:
        self.rejected += 1
        if len(self.examples) < 3:
            self.examples.append(repr(record)[:120])


@dataclass(frozen=True)
class Feed:
    name: str
    table: str
    columns: tuple
    parse: Callable[[bytes], Parsed]
    max_bytes: int
    # KEV is only published when something changes, so its age says nothing.
    max_source_age: Optional[timedelta] = None


# ── Parsing ───────────────────────────────────────────────────────────────────

def normalise_cve(value) -> Optional[str]:
    cve = value.strip().upper() if isinstance(value, str) else ""
    return cve if CVE_ID.fullmatch(cve) else None


def _timestamp(value) -> Optional[datetime]:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        raise FeedError(f"unreadable publication time {str(value)[:40]!r}") from None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def parse_kev(body: bytes) -> Parsed:
    try:
        data = json.loads(body)
    except ValueError as e:
        raise FeedError(f"not valid JSON: {type(e).__name__}") from None
    entries = data.get("vulnerabilities") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise FeedError("no list of vulnerabilities in the catalog")
    declared = data.get("count")
    parsed = Parsed(version=str(data.get("catalogVersion") or ""), published=_timestamp(data.get("dateReleased")),
                    declared=declared if isinstance(declared, int) else None)

    def rows():
        for entry in entries:
            parsed.total += 1
            cve = normalise_cve(entry.get("cveID")) if isinstance(entry, dict) else None
            if not cve:
                parsed.reject(entry)
                continue

            def text(key):
                value = entry.get(key)
                return value.strip() if isinstance(value, str) else ""

            def day(key):
                value = text(key)
                try:
                    return date.fromisoformat(value).isoformat() if value else ""
                except ValueError:
                    parsed.blanked += 1
                    return ""

            cwes = entry.get("cwes")
            # A listed CVE counts even when its details are damaged: dropping it would look like a fix.
            yield (cve, text("vendorProject"), text("product"), text("vulnerabilityName"), day("dateAdded"),
                   text("shortDescription"), text("requiredAction"), day("dueDate"),
                   text("knownRansomwareCampaignUse") or "Unknown", text("notes"),
                   json.dumps(cwes if isinstance(cwes, list) else []), text("forensicTriage"))

    parsed.rows = rows()
    return parsed


def _probability(value) -> float:
    number = float(value)
    if not math.isfinite(number) or not 0 <= number <= 1:
        raise ValueError(value)
    return number


def _gunzip(body: bytes, limit: int) -> bytes:
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(body)) as f:
            data = f.read(limit + 1)
    except (OSError, EOFError, zlib.error) as e:
        raise FeedError(f"damaged or incomplete gzip file: {type(e).__name__}") from None
    if len(data) > limit:
        raise FeedError(f"unpacks to more than {limit} bytes")
    return data


# The file is 13 MB unpacked at the end of 2026, for 435,000 CVEs.
EPSS_MAX_UNPACKED = 256 * 1024 * 1024


def parse_epss(body: bytes) -> Parsed:
    lines = io.TextIOWrapper(io.BytesIO(_gunzip(body, EPSS_MAX_UNPACKED)), encoding="utf-8", errors="replace")
    header = lines.readline()
    info = {}
    if header.startswith("#"):
        # "#model_version:v2026.06.15,score_date:2026-12-28T12:00:19Z"
        info = dict(part.split(":", 1) for part in header[1:].strip().split(",") if ":" in part)
        header = lines.readline()
    names = header.strip().split(",")
    if not {"cve", "epss", "percentile"} <= set(names):
        raise FeedError("the columns cve, epss and percentile are not all there")
    parsed = Parsed(version=info.get("model_version", ""), published=_timestamp(info.get("score_date")))

    def rows():
        try:
            for row in csv.DictReader(lines, fieldnames=names):
                parsed.total += 1
                cve = normalise_cve(row["cve"])
                try:
                    if not cve:
                        raise ValueError
                    yield cve, _probability(row["epss"]), _probability(row["percentile"]) if row["percentile"] else None
                except (TypeError, ValueError):
                    parsed.reject(list(row.values()))
        except csv.Error as e:
            raise FeedError(f"not valid CSV: {e}") from None

    parsed.rows = rows()
    return parsed


KEV = Feed(
    name="cisa-kev", table="kev", parse=parse_kev, max_bytes=64 * 1024 * 1024,
    columns=("cve_id", "vendor_project", "product", "vulnerability_name", "date_added", "short_description",
             "required_action", "due_date", "known_ransomware", "notes", "cwes", "forensic_triage"),
)
EPSS = Feed(
    name="epss", table="epss", parse=parse_epss, max_bytes=64 * 1024 * 1024,
    columns=("cve_id", "score", "percentile"), max_source_age=timedelta(hours=72),
)


# ── Downloading ───────────────────────────────────────────────────────────────

@dataclass
class Download:
    body: bytes
    etag: Optional[str]
    last_modified: Optional[str]


def _describe(error: requests.RequestException) -> str:
    """The kind of failure, without the URL: a mirror's URL can hold a password."""
    if error.response is not None:
        return f"HTTP {error.response.status_code}"
    reason = getattr(error.args[0], "reason", None) if error.args else None
    return type(error).__name__ + (f" ({type(reason).__name__})" if reason else "")


def _get(session: requests.Session, url: str, headers: dict, max_bytes: int,
         stop: threading.Event) -> Optional[Download]:
    deadline = time.monotonic() + DOWNLOAD_SECONDS
    with session.get(url, headers=headers, timeout=TIMEOUT, stream=True) as r:
        if r.status_code == 304:
            if len(headers) == 1:
                raise FeedError("HTTP 304 to an unconditional request")
            return None
        r.raise_for_status()
        if r.status_code != 200:
            raise FeedError(f"unexpected HTTP {r.status_code}")
        body = bytearray()
        for chunk in r.iter_content(64 * 1024):
            body += chunk
            if len(body) > max_bytes:
                raise FeedError(f"larger than {max_bytes} bytes")
            if stop.is_set():
                raise Stopped("shutting down")
            if time.monotonic() > deadline:
                raise FeedError(f"download took longer than {DOWNLOAD_SECONDS}s")
        return Download(bytes(body), r.headers.get("ETag"), r.headers.get("Last-Modified"))


def download(session: requests.Session, feed: Feed, url: str, state: Optional[sqlite3.Row],
             stop: threading.Event) -> Optional[Download]:
    """Fetch the feed, or return None if it has not changed since the published version."""
    headers = {"Accept-Encoding": "identity"}
    if state and state["entry_count"] and state["url"] == url:
        # Last-Modified first: CISA's server ignores its own ETag.
        if state["last_modified"]:
            headers["If-Modified-Since"] = state["last_modified"]
        elif state["etag"]:
            headers["If-None-Match"] = state["etag"]

    for attempt in range(1, ATTEMPTS + 1):
        try:
            return _get(session, url, headers, feed.max_bytes, stop)
        except requests.RequestException as e:
            status = e.response.status_code if e.response is not None else None
            if attempt == ATTEMPTS or (status is not None and status != 429 and status < 500):
                raise FeedError(_describe(e)) from None
            delay = FIRST_DELAY * 2 ** (attempt - 1) * random.uniform(0.5, 1.5)
            logger.warning("%s: %s, trying again in %.0fs", feed.name, _describe(e), delay)
            if stop.wait(delay):
                raise Stopped("shutting down") from None
    raise AssertionError("unreachable")


# ── Publishing ────────────────────────────────────────────────────────────────

def _state(conn: sqlite3.Connection, feed: Feed) -> Optional[sqlite3.Row]:
    return conn.execute("SELECT * FROM feed_meta WHERE feed = ?", (feed.name,)).fetchone()


def _check(parsed: Parsed, staged: int, state: Optional[sqlite3.Row], max_shrink: float, now: datetime) -> None:
    if not staged:
        raise FeedError("no usable records")
    if parsed.declared is not None and parsed.declared != parsed.total:
        raise FeedError(f"incomplete: {parsed.total} records, but it says it has {parsed.declared}")
    if parsed.rejected > parsed.total * MAX_REJECTED:
        raise FeedError(f"{parsed.rejected} of {parsed.total} records are invalid, e.g. {parsed.examples}")
    if parsed.published and parsed.published > now + CLOCK_SKEW:
        raise FeedError(f"published in the future: {parsed.published.isoformat()}")
    if not state or not state["entry_count"]:
        return
    if parsed.published and state["source_published"]:
        if parsed.published < datetime.fromisoformat(state["source_published"]):
            raise FeedError(f"older than the published data: {parsed.published.isoformat()}")
    if staged < state["entry_count"] * (1 - max_shrink):
        raise FeedError(f"shrank from {state['entry_count']} to {staged} records. If that is right, set "
                        "FEED_MAX_SHRINK_PERCENT=100 for one sync")


def _publish(conn: sqlite3.Connection, feed: Feed, parsed: Parsed, got: Download, url: str,
             state: Optional[sqlite3.Row], max_shrink: float, history_days: float, now: datetime) -> int:
    """Check a download and make it the current data. Caller holds the transaction."""
    columns = ", ".join(feed.columns)
    stage = f"temp.new_{feed.table}"
    conn.execute(f"DROP TABLE IF EXISTS {stage}")
    conn.execute(f"CREATE TEMP TABLE new_{feed.table} "
                 f"({', '.join(f'{c} PRIMARY KEY' if c == 'cve_id' else c for c in feed.columns)}) WITHOUT ROWID")
    # The first record of a duplicated CVE wins.
    conn.executemany(f"INSERT OR IGNORE INTO {stage} VALUES ({', '.join('?' * len(feed.columns))})", parsed.rows)
    staged = conn.execute(f"SELECT COUNT(*) FROM {stage}").fetchone()[0]
    _check(parsed, staged, state, max_shrink, now)

    known = state["history_since"] if state and state["entry_count"] else None
    history_since = history.record(conn, feed.table, stage, known, parsed.published or now, now, history_days)

    conn.execute(f"DELETE FROM {feed.table} WHERE cve_id NOT IN (SELECT cve_id FROM {stage})")
    # Only touch rows that changed: most of the 435,000 EPSS rows are the same from day to day.
    values = feed.columns[1:]
    conn.execute(
        f"INSERT INTO {feed.table} ({columns}, synced_at) SELECT {columns}, ? FROM {stage} WHERE true "
        f"ON CONFLICT (cve_id) DO UPDATE SET synced_at = excluded.synced_at, "
        f"{', '.join(f'{c} = excluded.{c}' for c in values)} "
        f"WHERE {' OR '.join(f'{feed.table}.{c} IS NOT excluded.{c}' for c in values)}", (now.isoformat(),))
    conn.execute(f"DROP TABLE {stage}")
    # In the same transaction as the data. Otherwise a crash in between could leave a Last-Modified
    # for data that was never stored, and every later request would say "not modified".
    conn.execute(
        "UPDATE feed_meta SET entry_count = ?, url = ?, etag = ?, last_modified = ?, source_version = ?, "
        "source_published = ?, rejected = ?, duplicates = ?, digest = ?, history_since = ? WHERE feed = ?",
        (staged, url, got.etag, got.last_modified, parsed.version,
         parsed.published.astimezone(timezone.utc).isoformat() if parsed.published else None,
         parsed.rejected, parsed.total - parsed.rejected - staged,
         hashlib.sha256(got.body).hexdigest(), history_since, feed.name))
    return staged


def refresh(conn: sqlite3.Connection, session: requests.Session, feed: Feed, url: str,
            stop: threading.Event, max_shrink: float = 0.1, history_days: float = 90,
            now: Optional[datetime] = None) -> bool:
    """Bring one feed up to date. Never raises for a bad feed: returns whether it is known good."""
    now = now or datetime.now(timezone.utc)
    started = time.monotonic()
    conn.execute("INSERT OR IGNORE INTO feed_meta (feed) VALUES (?)", (feed.name,))
    try:
        state = _state(conn, feed)
        got = download(session, feed, url, state, stop)
        # Read before the transaction starts, so a bad file never takes the write lock.
        parsed = feed.parse(got.body) if got else None
        conn.execute("BEGIN IMMEDIATE")
        if parsed:
            staged = _publish(conn, feed, parsed, got, url, state, max_shrink, history_days, now)
        conn.execute(
            "UPDATE feed_meta SET last_synced = ?, last_attempt = ?, last_error = NULL, duration = ?, "
            "successes = successes + 1 WHERE feed = ?",
            (now.isoformat(), now.isoformat(), time.monotonic() - started, feed.name))
        conn.execute("COMMIT")
    except Exception as e:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        if isinstance(e, Stopped):
            logger.info("%s: stopped before it was done", feed.name)
            return False
        if not isinstance(e, FeedError):
            logger.exception("%s: unexpected error", feed.name)
        reason = str(e) if isinstance(e, FeedError) else type(e).__name__
        logger.error("%s: refresh failed, keeping the last good data: %s", feed.name, reason)
        conn.execute("UPDATE feed_meta SET last_attempt = ?, last_error = ?, duration = ?, failures = failures + 1 "
                     "WHERE feed = ?", (now.isoformat(), reason, time.monotonic() - started, feed.name))
        return False

    if parsed:
        logger.info("%s: published %d entries (version %s)", feed.name, staged, parsed.version or "unknown")
        if parsed.rejected:
            logger.warning("%s: skipped %d invalid records, e.g. %s", feed.name, parsed.rejected, parsed.examples)
        if parsed.blanked:
            logger.warning("%s: left out %d unreadable dates", feed.name, parsed.blanked)
    else:
        logger.info("%s: not changed since the last sync", feed.name)
    return True


def is_fresh(feed: Feed, state: sqlite3.Row, max_age: timedelta, now: datetime) -> bool:
    """Whether the published data was confirmed recently, and the source itself is not falling behind."""
    if not state["entry_count"] or not state["last_synced"]:
        return False
    if now - datetime.fromisoformat(state["last_synced"]) > max_age:
        return False
    if feed.max_source_age and state["source_published"]:
        return now - datetime.fromisoformat(state["source_published"]) <= feed.max_source_age
    return True

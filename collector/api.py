"""Read-only HTTP API: what KEV and EPSS say about a CVE, and how far that can be trusted.

It serves public feed data only. Nothing about the environment (images, hosts, findings) is here.
The contract is documented in docs/api.md.
"""

import hashlib
import hmac
import json
import logging
import re
import sqlite3
import threading
import urllib.parse
from contextlib import closing
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional

import feeds
import history

logger = logging.getLogger("tib")

SCHEMA_VERSION = 1
MAX_CVES = 10_000
MAX_BODY = 1024 * 1024
MAX_REQUESTS = 16
MAX_DAYS = 3650
FEEDS = {"kev": feeds.KEV, "epss": feeds.EPSS}


class BadRequest(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


# ── Lookups ───────────────────────────────────────────────────────────────────

class Lookup:
    """Answers from one consistent view of the database, even while a feed is being published."""

    def __init__(self, path: Path, max_age: timedelta):
        self.path = path
        self.max_age = max_age

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(f"{self.path.absolute().as_uri()}?mode=ro", uri=True, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN")
        return conn

    def _feeds(self, conn: sqlite3.Connection) -> tuple[str, dict]:
        """The snapshot ID, and the state of each feed."""
        now = datetime.now(timezone.utc)
        digest = hashlib.sha256()
        result = {}
        for key, feed in FEEDS.items():
            row = conn.execute("SELECT * FROM feed_meta WHERE feed = ?", (feed.name,)).fetchone()
            available = bool(row and row["entry_count"])
            # Data loaded by a version before the digest was not checked the way it is now. It is served,
            # but cannot rule a CVE out until the next good refresh.
            checked = available and row["digest"] is not None
            identity = None if not available else row["digest"] or f"unchecked since {row['last_synced']}"
            digest.update(f"{key}:{identity};".encode())
            result[key] = {
                "status": "unavailable" if not available
                          else "fresh" if feeds.is_fresh(feed, row, self.max_age, now) else "stale",
                # A record without a usable CVE ID could be any CVE, so its feed cannot rule one out.
                "complete": checked and row["rejected"] == 0,
                "entries": row["entry_count"] if available else 0,
                "version": (row["source_version"] or None) if available else None,
                "published": row["source_published"] if available else None,
                "last_success": row["last_synced"] if available else None,
                "last_attempt": row["last_attempt"] if row else None,
                "last_error": row["last_error"] if row else None,
                "history_since": row["history_since"] if available else None,
            }
        return digest.hexdigest()[:16], result

    def _envelope(self, conn: sqlite3.Connection) -> dict:
        snapshot, state = self._feeds(conn)
        return {"schema_version": SCHEMA_VERSION, "snapshot_id": snapshot, "feeds": state}

    def status(self) -> dict:
        with closing(self._connect()) as conn:
            return self._envelope(conn)

    def changes(self, days: int) -> dict:
        since = datetime.now(timezone.utc) - timedelta(days=days)
        with closing(self._connect()) as conn:
            return self._envelope(conn) | {
                "since": since.isoformat(timespec="seconds"),
                "kev": history.kev_changes(conn, since),
                "epss": history.biggest_rises(conn, since),
            }

    def enrich(self, cves: list[str]) -> dict:
        with closing(self._connect()) as conn:
            answer = self._envelope(conn)
            wanted = json.dumps(cves)
            found = {}
            for key, feed in FEEDS.items():
                rows = conn.execute(f"SELECT * FROM {feed.table} WHERE cve_id IN (SELECT value FROM json_each(?))",
                                    (wanted,))
                found[key] = {row["cve_id"]: row for row in rows}
            epss = conn.execute("SELECT source_published, last_synced, history_since FROM feed_meta WHERE feed = ?",
                                (feeds.EPSS.name,)).fetchone()
            past = history.earlier_scores(conn, wanted, epss) if epss else {}
            removed = history.kev_removals(conn, wanted)
        # None, not False, when the feed cannot tell: "not listed" has to mean just that.
        absent = {key: False if state["complete"] else None for key, state in answer["feeds"].items()}
        answer["results"] = {
            cve: {"kev": _kev(found["kev"].get(cve), absent["kev"], removed.get(cve)),
                  "epss": _epss(found["epss"].get(cve), absent["epss"], past)}
            for cve in sorted(set(cves))
        }
        return answer


def parse_days(query: str) -> int:
    values = urllib.parse.parse_qs(query, keep_blank_values=True).get("days", ["7"])
    if len(values) != 1 or not re.fullmatch("[0-9]{1,4}", values[0]) or not 1 <= int(values[0]) <= MAX_DAYS:
        raise BadRequest(400, f"days must be a number from 1 to {MAX_DAYS}")
    return int(values[0])


def _kev(row: Optional[sqlite3.Row], absent: Optional[bool], removed: Optional[str]) -> dict:
    if row is None:
        return {"listed": absent, "removed": removed}
    return {
        "listed": True,
        "vendor": row["vendor_project"] or None,
        "product": row["product"] or None,
        "name": row["vulnerability_name"] or None,
        "description": row["short_description"] or None,
        "date_added": row["date_added"] or None,
        "due_date": row["due_date"] or None,
        "required_action": row["required_action"] or None,
        "ransomware": row["known_ransomware"] or "Unknown",
        "forensic_triage": row["forensic_triage"] or None,
        "cwes": json.loads(row["cwes"] or "[]"),
        "notes": row["notes"] or None,
    }


def _epss(row: Optional[sqlite3.Row], absent: Optional[bool], past: dict) -> dict:
    if row is None:
        return {"scored": absent, "score": None, "percentile": None, "earlier": None}
    # A score that did not change since then is not in the history: it is the current one.
    earlier = {window: scores.get(row["cve_id"], row["score"]) if scores is not None else None
               for window, scores in past.items()}
    return {"scored": True, "score": row["score"], "percentile": row["percentile"], "earlier": earlier}


def parse_batch(body: bytes) -> tuple[list[str], list[str]]:
    """The CVE IDs in an enrich request, and the entries that are not CVE IDs."""
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        raise BadRequest(400, "the body is not valid JSON") from None
    cves = data.get("cves") if isinstance(data, dict) else None
    if not isinstance(cves, list) or not all(isinstance(c, str) for c in cves):
        raise BadRequest(400, 'the body must look like {"cves": ["CVE-2021-44228"]}')
    if len(cves) > MAX_CVES:
        raise BadRequest(413, f"more than {MAX_CVES} CVEs in one request")
    valid, invalid = [], set()
    for text in cves:
        cve = feeds.normalise_cve(text)
        valid.append(cve) if cve else invalid.add(text)
    return valid, sorted(invalid)


# ── HTTP ──────────────────────────────────────────────────────────────────────

class Handler(BaseHTTPRequestHandler):
    # Set by make_server().
    lookup: Lookup
    token: str
    slots: threading.BoundedSemaphore

    _unread: Optional[int] = 0  # bytes of the request body not read yet
    timeout = 15  # a client that stops talking must not hold a slot for longer

    def version_string(self):
        return "TIB"

    def log_message(self, format, *args):
        logger.debug("API %s", format % args)

    def do_GET(self):
        self._answer({"/healthz": self._healthz, "/readyz": self._readyz, "/api/v1/status": self._status,
                      "/api/v1/changes": self._changes})

    def do_POST(self):
        self._unread = self._body_size()
        self._answer({"/api/v1/enrich": self._enrich})

    def _body_size(self) -> Optional[int]:
        length = self.headers.get("Content-Length", "")
        return int(length) if length.isascii() and length.isdigit() and len(length) < 10 else None

    def _discard_body(self) -> None:
        """Read what a refused client is still sending. Closing on unread data can lose our answer."""
        left, self._unread = self._unread or 0, 0
        while 0 < left <= MAX_BODY:
            chunk = self.rfile.read(min(left, 64 * 1024))
            if not chunk:
                return
            left -= len(chunk)

    def send_error(self, code, message=None, explain=None):
        """What http.server refuses by itself: bad request lines, unknown methods."""
        self._send(code, {"error": (message or "bad request").lower()}, {"Connection": "close"})

    def _answer(self, routes: dict) -> None:
        if not self.slots.acquire(blocking=False):
            return self._send(503, {"error": "too many requests at once"}, {"Retry-After": "1"})
        try:
            path = self.path.split("?", 1)[0]
            if path.startswith("/api/") and not self._authorised():
                return self._send(401, {"error": "a valid token is required"}, {"WWW-Authenticate": "Bearer"})
            route = routes.get(path)
            if not route and self.command == "GET" and path.startswith("/api/v1/cves/"):
                route = self._cve
            if not route:
                raise BadRequest(404, "not found")
            self._send(*route())
        except BadRequest as e:
            self._send(e.status, {"error": str(e)})
        except OSError:
            logger.debug("API client went away")
        except Exception:
            logger.exception("API request failed")
            self._send(500, {"error": "internal error, see the collector log"})
        finally:
            self.slots.release()

    def _authorised(self) -> bool:
        if not self.token:
            return True
        scheme, _, given = self.headers.get("Authorization", "").partition(" ")
        return scheme.lower() == "bearer" and hmac.compare_digest(given.strip().encode(), self.token.encode())

    def _send(self, status: int, body: dict, headers: Optional[dict] = None) -> None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8", "replace") + b"\n"
        try:
            self._discard_body()
            self.send_response(status)
            for name, value in {"Content-Type": "application/json", "Content-Length": str(len(data)),
                                "Cache-Control": "no-store", **(headers or {})}.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)
        except OSError:
            logger.debug("API client went away")

    def _healthz(self):
        return 200, {"status": "ok"}

    def _readyz(self):
        state = {key: feed["status"] for key, feed in self.lookup.status()["feeds"].items()}
        ready = "unavailable" not in state.values()
        return 200 if ready else 503, {"ready": ready, "feeds": state}

    def _status(self):
        return 200, self.lookup.status()

    def _changes(self):
        return 200, self.lookup.changes(parse_days(self.path.partition("?")[2]))

    def _cve(self):
        cve = feeds.normalise_cve(self.path.split("?", 1)[0].rsplit("/", 1)[1])
        if not cve:
            raise BadRequest(400, "not a CVE ID")
        return 200, self.lookup.enrich([cve])

    def _enrich(self):
        size = self._unread
        if size is None:
            raise BadRequest(411, "a valid Content-Length is required")
        if size > MAX_BODY:
            raise BadRequest(413, f"the body is larger than {MAX_BODY} bytes")
        self._unread = 0
        body = self.rfile.read(size)
        if len(body) != size:
            raise BadRequest(400, "the body ended early")
        valid, invalid = parse_batch(body)
        return 200, self.lookup.enrich(valid) | {"invalid": invalid}


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        logger.debug("API connection failed", exc_info=True)


def make_server(path: Path, max_age: timedelta, token: str = "", address: tuple = ("0.0.0.0", 8080)) -> Server:
    handler = type("BoundHandler", (Handler,), {
        "lookup": Lookup(path, max_age), "token": token, "slots": threading.BoundedSemaphore(MAX_REQUESTS)})
    return Server(address, handler)


def start(path: Path, max_age: timedelta, token: str = "") -> Server:
    server = make_server(path, max_age, token)
    threading.Thread(target=server.serve_forever, name="api", daemon=True).start()
    logger.info("API listening on port %d (%s)", server.server_port, "token required" if token else "no token")
    return server

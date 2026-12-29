import gzip
import http.server
import json
import os
import sqlite3
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import collector  # noqa: E402
import feeds  # noqa: E402
import requests  # noqa: E402
import storage  # noqa: E402

NOW = datetime(2026, 12, 28, 12, tzinfo=timezone.utc)
MODIFIED = "Mon, 28 Dec 2026 10:00:00 GMT"


def entry(cve, **extra):
    return {"cveID": cve, "vendorProject": "V", "product": "P", "dateAdded": "2026-12-01", "dueDate": "2026-12-22",
            "knownRansomwareCampaignUse": "Known", "cwes": ["CWE-78"], "notes": "n"} | extra


def kev(cves, released="2026-12-28T10:00:00.3861Z", **extra):
    entries = [c if isinstance(c, dict) else entry(c) for c in cves]
    return json.dumps({"catalogVersion": "1", "dateReleased": released, "count": len(entries),
                       "vulnerabilities": entries} | extra).encode()


def epss(rows, date="2026-12-28T10:00:00Z", header="cve,epss,percentile"):
    return gzip.compress("\n".join([f"#model_version:v1,score_date:{date}", header, *rows]).encode())


def ids(n, start=1):
    return [f"CVE-2099-{i:04d}" for i in range(start, start + n)]


class Server:
    """Serves the queued responses in order and repeats the last one. Honours If-Modified-Since."""

    def __init__(self):
        outer = self
        self.queue, self.requests = [], []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                outer.requests.append(dict(self.headers))
                status, body, headers = outer.queue.pop(0) if len(outer.queue) > 1 else outer.queue[0]
                if status == 200 and headers.get("Last-Modified") and \
                        self.headers.get("If-Modified-Since") == headers["Last-Modified"]:
                    status, body, headers = 304, b"", {}
                self.send_response(status)
                for k, v in ({"Content-Length": str(len(body))} | headers).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/feed"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()

    def serve(self, *responses):
        self.requests.clear()
        self.queue[:] = [r if isinstance(r, tuple) else (200, r, {}) for r in responses]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class FeedCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "tib.db"
        self.conn = storage.open_db(self.path)
        self.addCleanup(self.conn.close)
        self.server = Server()
        self.addCleanup(self.server.close)
        self.stop = threading.Event()
        self.session = requests.Session()
        self.addCleanup(self.session.close)
        for target, value in ((feeds, {"FIRST_DELAY": 0.001}),):
            patcher = mock.patch.multiple(target, **value)
            patcher.start()
            self.addCleanup(patcher.stop)
        collector.logger.disabled = True
        self.addCleanup(setattr, collector.logger, "disabled", False)

    def refresh(self, *responses, feed=feeds.KEV, now=NOW, **kwargs):
        if responses:
            self.server.serve(*responses)
        return feeds.refresh(self.conn, self.session, feed, self.server.url, self.stop, now=now, **kwargs)

    def state(self, feed=feeds.KEV):
        return self.conn.execute("SELECT * FROM feed_meta WHERE feed = ?", (feed.name,)).fetchone()

    def cves(self, table="kev"):
        return [r[0] for r in self.conn.execute(f"SELECT cve_id FROM {table} ORDER BY cve_id")]

    def assertRefused(self, reason, *responses, feed=feeds.KEV, **kwargs):
        """The refresh fails for this reason, and the published data and its state stay as they were."""
        before = self.conn.execute(f"SELECT * FROM {feed.table}").fetchall(), dict(self.state(feed) or {})
        self.assertFalse(self.refresh(*responses, feed=feed, **kwargs))
        after = self.conn.execute(f"SELECT * FROM {feed.table}").fetchall(), dict(self.state(feed))
        self.assertIn(reason, after[1]["last_error"])
        self.assertEqual(before[0], after[0])
        for key in ("last_synced", "entry_count", "last_modified", "source_published"):
            self.assertEqual(before[1].get(key), after[1][key], key)


class TestKev(FeedCase):
    def test_all_fields_are_stored(self):
        self.assertTrue(self.refresh(kev([entry("cve-2099-0001 ", forensicTriage="Yes", newField=1)])))
        row = self.conn.execute("SELECT * FROM kev").fetchone()
        self.assertEqual((row["cve_id"], row["known_ransomware"], row["cwes"], row["notes"], row["forensic_triage"]),
                         ("CVE-2099-0001", "Known", '["CWE-78"]', "n", "Yes"))
        self.assertEqual(self.state()["source_published"], "2026-12-28T10:00:00.386100+00:00")

    def test_a_listed_cve_with_damaged_details_still_counts(self):
        self.assertTrue(self.refresh(kev([{"cveID": "CVE-2099-0001", "dateAdded": "soon", "cwes": None}])))
        row = self.conn.execute("SELECT * FROM kev").fetchone()
        self.assertEqual((row["date_added"], row["known_ransomware"], row["cwes"]), ("", "Unknown", "[]"))

    def test_removed_and_changed_entries(self):
        self.refresh(kev(ids(20)))
        changed = entry("CVE-2099-0002", knownRansomwareCampaignUse="Unknown")
        self.assertTrue(self.refresh(kev([changed] + ids(18, 3))))
        self.assertEqual(self.cves(), ids(19, 2))
        self.assertEqual(self.conn.execute("SELECT known_ransomware FROM kev").fetchone()[0], "Unknown")

    def test_refused_downloads_keep_the_last_good_data(self):
        self.refresh(kev(ids(20)))
        for reason, body in {
            "not valid JSON": b"<html>",
            "no list of vulnerabilities": b'{"error": "x"}',
            "no usable records": kev([]),
            "incomplete": kev(ids(20), count=21),
            "records are invalid": kev(ids(19) + ["CVE-oops"]),
            "shrank from 20 to 10": kev(ids(10)),
            "older than the published data": kev(ids(20), released="2026-12-27T10:00:00Z"),
            "published in the future": kev(ids(20), released="2027-01-28T10:00:00Z"),
            "unreadable publication time": kev(ids(20), released="yesterday"),
        }.items():
            with self.subTest(reason):
                self.assertRefused(reason, body)

    def test_a_few_bad_or_repeated_records_are_counted(self):
        self.assertTrue(self.refresh(kev(ids(200) + ["CVE-oops", "CVE-2099-0001"])))
        self.assertEqual((self.state()["entry_count"], self.state()["rejected"], self.state()["duplicates"]), (200, 1, 1))

    def test_shrinking_can_be_allowed(self):
        self.refresh(kev(ids(20)))
        self.assertTrue(self.refresh(kev(ids(10)), max_shrink=1.0))
        self.assertEqual(len(self.cves()), 10)


class TestEpss(FeedCase):
    def test_scores(self):
        self.assertTrue(self.refresh(epss(["CVE-2099-0001,0,0.5", "CVE-2099-0002,1.0,"]), feed=feeds.EPSS))
        rows = [tuple(r) for r in self.conn.execute("SELECT cve_id, score, percentile FROM epss ORDER BY cve_id")]
        self.assertEqual(rows, [("CVE-2099-0001", 0.0, 0.5), ("CVE-2099-0002", 1.0, None)])
        self.assertEqual(self.state(feeds.EPSS)["source_version"], "v1")

    def test_invalid_scores_are_not_stored(self):
        good = [f"{c},0.1,0.1" for c in ids(500)]
        bad = ["CVE-2099-9001,1.5,0.1", "CVE-2099-9002,nan,0.1", "CVE-2099-9003,-0.1,0.1", "CVE-2099-9004", "x,0.1,0.1"]
        self.assertTrue(self.refresh(epss(good + bad), feed=feeds.EPSS))
        self.assertEqual((self.state(feeds.EPSS)["entry_count"], self.state(feeds.EPSS)["rejected"]), (500, 5))

    def test_refused_downloads_keep_the_last_good_data(self):
        good = epss([f"{c},0.1,0.1" for c in ids(20)])
        self.refresh(good, feed=feeds.EPSS)
        for reason, body in {
            "damaged or incomplete": good[:-12],
            "BadGzipFile": b"<html>",
            "columns cve, epss": epss(["CVE-2099-0001,1"], header="cve,score"),
            "no usable records": epss([]),
        }.items():
            with self.subTest(reason):
                self.assertRefused(reason, body, feed=feeds.EPSS)

    def test_a_zip_bomb_is_refused(self):
        with mock.patch.object(feeds, "EPSS_MAX_UNPACKED", 1000):
            self.assertRefused("unpacks to more than", gzip.compress(b"0" * 100_000), feed=feeds.EPSS)


class TestDownload(FeedCase):
    def test_unchanged_feed_is_confirmed_but_not_published_again(self):
        self.refresh((200, kev(ids(2)), {"Last-Modified": MODIFIED}))
        later = NOW + timedelta(hours=6)
        self.assertTrue(self.refresh(now=later))
        self.assertEqual(self.server.requests[-1]["If-Modified-Since"], MODIFIED)
        self.assertEqual(self.state()["last_synced"], later.isoformat())
        self.assertEqual((self.state()["entry_count"], self.state()["successes"]), (2, 2))

    def test_etag_is_used_without_last_modified(self):
        self.refresh((200, kev(ids(2)), {"ETag": '"a"'}))
        self.refresh()
        self.assertEqual(self.server.requests[-1]["If-None-Match"], '"a"')

    def test_no_condition_without_data_or_for_another_url(self):
        self.refresh((200, kev(ids(2)), {"Last-Modified": MODIFIED}))
        self.conn.execute("UPDATE feed_meta SET url = 'http://mirror'")
        self.refresh()
        self.assertNotIn("If-Modified-Since", self.server.requests[-1])
        self.assertRefused("304 to an unconditional", (304, b"", {}), feed=feeds.EPSS)

    def test_a_refused_file_is_downloaded_again(self):
        self.refresh((200, b"<html>", {"Last-Modified": MODIFIED}))
        self.assertTrue(self.refresh((200, kev(ids(2)), {"Last-Modified": MODIFIED})))

    def test_retries(self):
        self.assertTrue(self.refresh((503, b"", {}), (429, b"", {}), kev(ids(1))))
        self.assertEqual(len(self.server.requests), 3)
        self.assertRefused("HTTP 503", (503, b"", {}))
        self.assertEqual(len(self.server.requests), feeds.ATTEMPTS)
        self.assertRefused("HTTP 404", (404, b"", {}))
        self.assertEqual(len(self.server.requests), 1)

    def test_cut_off_and_oversized_downloads(self):
        body = kev(ids(5))
        self.assertRefused("ChunkedEncodingError", (200, body, {"Content-Length": str(len(body) + 10)}))
        small = feeds.Feed(**{**feeds.KEV.__dict__, "max_bytes": 100})
        self.assertRefused("larger than 100 bytes", body, feed=small)

    def test_errors_do_not_reveal_the_url(self):
        url = "http://user:hunter2@127.0.0.1:1/secret-path"
        self.assertFalse(feeds.refresh(self.conn, self.session, feeds.KEV, url, self.stop, now=NOW))
        self.assertNotRegex(self.state()["last_error"], "hunter2|secret-path|127")
        self.assertIn("ConnectionError", self.state()["last_error"])

    def test_shutdown_is_not_a_failure(self):
        self.stop.set()
        self.assertFalse(self.refresh(kev(ids(5))))
        self.assertEqual((self.cves(), self.state()["failures"]), ([], 0))


class TestStorage(FeedCase):
    def test_readers_see_the_old_or_the_new_data_never_a_mix(self):
        self.refresh(kev(ids(5)))
        reader = sqlite3.connect(self.path)
        self.addCleanup(reader.close)
        seen = []

        def spy(*args):
            seen.append(reader.execute("SELECT COUNT(*) FROM kev").fetchone()[0])
            return real(*args)

        real = feeds._check
        with mock.patch.object(feeds, "_check", spy):
            self.refresh(kev(ids(9)))
        self.assertEqual(seen + [reader.execute("SELECT COUNT(*) FROM kev").fetchone()[0]], [5, 9])

    def test_a_crash_while_publishing_changes_nothing(self):
        self.refresh((200, kev(ids(5)), {"Last-Modified": MODIFIED}))
        self.conn.execute("CREATE TRIGGER fail BEFORE INSERT ON kev WHEN NEW.cve_id = 'CVE-2099-0007' "
                          "BEGIN SELECT RAISE(ABORT, 'disk full'); END")
        self.assertRefused("IntegrityError", kev(ids(9)))

    def test_upgrade_from_an_unversioned_database(self):
        old = Path(self.tmp.name) / "old.db"
        with sqlite3.connect(old) as conn:
            storage._baseline(conn)
            conn.execute("INSERT INTO kev (cve_id) VALUES ('CVE-2099-0001')")
            conn.execute("INSERT INTO feed_meta VALUES ('cisa-kev', '2026-12-01T00:00:00+00:00', 1)")
        conn.close()
        for _ in range(2):  # the second time there is nothing to do
            conn = storage.open_db(old)
            row = conn.execute("SELECT * FROM feed_meta").fetchone()
            self.assertEqual((row["entry_count"], row["failures"], row["last_modified"]), (1, 0, None))
            conn.close()

    def test_a_database_from_a_newer_version_is_left_alone(self):
        self.conn.execute("PRAGMA user_version = 99")
        with self.assertRaisesRegex(RuntimeError, "newer version"):
            storage.open_db(self.path)


class TestFreshness(FeedCase):
    def fresh(self, feed, now):
        return feeds.is_fresh(feed, self.state(feed), timedelta(hours=48), now)

    def test_freshness(self):
        self.refresh((503, b"", {}))
        self.assertFalse(self.fresh(feeds.KEV, NOW))
        self.refresh(kev(ids(1), released="2026-11-01T00:00:00Z"))
        self.assertTrue(self.fresh(feeds.KEV, NOW + timedelta(hours=47)))
        self.assertFalse(self.fresh(feeds.KEV, NOW + timedelta(hours=49)))
        self.refresh(epss(["CVE-2099-0001,0.1,0.1"], date="2026-12-20T00:00:00Z"), feed=feeds.EPSS)
        self.assertFalse(self.fresh(feeds.EPSS, NOW))

    def test_metrics(self):
        self.refresh(kev(ids(3)))
        self.refresh((503, b"", {}), feed=feeds.EPSS)
        lines = {ln.rsplit(" ", 2)[0]: float(ln.rsplit(" ", 2)[1]) for ln in collector._feed_lines(self.conn, 1)}
        self.assertEqual(lines['tib_feed_entries_total{feed="cisa-kev"}'], 3)
        self.assertEqual(lines['tib_last_sync_timestamp{feed="cisa-kev"}'], NOW.timestamp() * 1000)
        self.assertEqual((lines['tib_feed_up{feed="cisa-kev"}'], lines['tib_feed_up{feed="epss"}']), (1, 0))
        self.assertEqual(lines['tib_feed_fresh{feed="epss"}'], 0)
        self.assertEqual(lines['tib_feed_refreshes_total{feed="epss",result="failure"}'], 1)
        self.assertNotIn('tib_feed_entries_total{feed="epss"}', lines)


class TestSettings(unittest.TestCase):
    def test_numbers(self):
        for value, expected in (("", 90), (" 30 ", 30), ("0", None), ("-1", None), ("nan", None), ("inf", None),
                                ("x", None), ("3651", None)):
            with self.subTest(value), mock.patch.dict(os.environ, {"N": value}), \
                 mock.patch.object(collector.logger, "error"):
                if expected is None:
                    self.assertRaises(SystemExit, collector._number, "N", 90, 3650)
                else:
                    self.assertEqual(collector._number("N", 90, 3650), expected)


class TestSchedule(unittest.TestCase):
    def test_each_feed_has_its_own_interval(self):
        with mock.patch.object(collector, "SYNC_INTERVAL_HOURS", 6), \
             mock.patch.object(collector, "FEEDS", {feeds.KEV: ("", 1), feeds.EPSS: ("", 24)}):
            self.assertEqual(collector.sync_plan(), {6: [], 1: [feeds.KEV], 24: [feeds.EPSS]})


if __name__ == "__main__":
    unittest.main()

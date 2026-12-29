import contextlib
import io
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import api  # noqa: E402
import cli  # noqa: E402
import feeds  # noqa: E402
import storage  # noqa: E402
import test_feeds  # noqa: E402
from test_feeds import entry, epss, kev  # noqa: E402

START = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(days=40)


class HistoryCase(test_feeds.FeedCase):
    def setUp(self):
        super().setUp()
        self.lookup = api.Lookup(self.path, timedelta(days=9999))

    def scores(self, day, *rows, seconds=0, **kwargs):
        when = START + timedelta(days=day, seconds=seconds)
        self.assertTrue(self.refresh(epss([f"{r},0.5" for r in rows], date=when.isoformat()), feed=feeds.EPSS,
                                     now=when + timedelta(hours=1), max_shrink=1.0, **kwargs))

    def catalog(self, day, *entries):
        when = START + timedelta(days=day)
        self.assertTrue(self.refresh(kev(entries, released=when.isoformat()), now=when, max_shrink=1.0))

    def earlier(self, cve="CVE-2099-0001"):
        return self.lookup.enrich([cve])["results"][cve]["epss"]["earlier"]

    def kev_changes(self):
        return [(c["cve"][-1], c["change"], c["old"], c["new"]) for c in self.lookup.changes(3650)["kev"]]


class TestEpss(HistoryCase):
    def test_earlier_scores(self):
        self.scores(0, "CVE-2099-0001,0.1")
        self.assertEqual(self.earlier(), {"1d": None, "7d": None, "30d": None})
        self.scores(22, "CVE-2099-0001,0.1")
        self.scores(25, "CVE-2099-0001,0.2", "CVE-2099-0002,0.7")
        self.scores(29, "CVE-2099-0001,0.3", "CVE-2099-0002,0.7")
        # Published some seconds earlier or later than the day before.
        self.scores(30, "CVE-2099-0001,0.4", "CVE-2099-0002,0.7", seconds=-20)
        self.assertEqual(self.earlier(), {"1d": 0.3, "7d": 0.1, "30d": 0.1})
        # Not scored 7 days ago, and the same score since.
        self.assertEqual(self.earlier("CVE-2099-0002"), {"1d": 0.7, "7d": None, "30d": None})

    def test_days_that_tib_missed_are_unknown(self):
        self.scores(0, "CVE-2099-0001,0.1")
        self.scores(20, "CVE-2099-0001,0.3")
        self.assertEqual(self.earlier(), {"1d": None, "7d": None, "30d": None})
        # One day that the source skipped does not matter.
        self.scores(22, "CVE-2099-0001,0.4")
        self.assertEqual(self.earlier(), {"1d": 0.3, "7d": None, "30d": None})

    def test_going_back_to_an_old_score(self):
        for day, score in ((0, "0.1"), (1, "0.9"), (2, "0.1")):
            self.scores(day, f"CVE-2099-0001,{score}")
        self.assertEqual(self.earlier()["1d"], 0.9)

    def test_the_same_day_published_twice(self):
        self.scores(0, "CVE-2099-0001,0.1")
        self.scores(1, "CVE-2099-0001,0.2")
        self.scores(1, "CVE-2099-0001,0.3")
        self.assertEqual(self.earlier()["1d"], 0.1)

    def test_a_cve_that_lost_its_score_and_got_it_back(self):
        self.scores(0, "CVE-2099-0001,0.1", "CVE-2099-0002,0.1")
        self.scores(1, "CVE-2099-0002,0.1")
        self.assertIsNone(self.earlier())
        self.scores(2, "CVE-2099-0001,0.1", "CVE-2099-0002,0.1")
        self.assertIsNone(self.earlier()["1d"])

    def test_old_scores_are_dropped(self):
        for day in range(0, 40, 5):
            self.scores(day, f"CVE-2099-0001,0.{10 + day}", history_days=10)
        for table in ("epss_history", "epss_snapshots"):
            self.assertEqual(self.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 2, table)

    def test_biggest_rises(self):
        self.scores(35, "CVE-2099-0001,0.1", "CVE-2099-0002,0.1", "CVE-2099-0003,0.9")
        self.scores(39, "CVE-2099-0001,0.2", "CVE-2099-0002,0.14", "CVE-2099-0003,0.1", "CVE-2099-0004,0.8")
        self.assertEqual(self.lookup.changes(7)["epss"], [{"cve": "CVE-2099-0004", "before": None, "score": 0.8},
                                                          {"cve": "CVE-2099-0001", "before": 0.1, "score": 0.2}])


class TestKev(HistoryCase):
    def test_changes(self):
        self.catalog(0, "CVE-2099-0001", "CVE-2099-0002")
        self.assertEqual(self.kev_changes(), [])  # the first catalog is not news
        self.catalog(1, entry("CVE-2099-0001", knownRansomwareCampaignUse="Unknown"), "CVE-2099-0003")
        self.assertEqual(self.kev_changes(), [("3", "added", None, "Known"), ("2", "removed", "Known", None),
                                              ("1", "ransomware", "Known", "Unknown")])
        answer = self.lookup.enrich(["CVE-2099-0001", "CVE-2099-0002"])["results"]
        self.assertEqual(answer["CVE-2099-0002"]["kev"],
                         {"listed": False, "removed": (START + timedelta(days=1)).isoformat()})
        self.assertNotIn("removed", answer["CVE-2099-0001"]["kev"])

    def test_a_refused_catalog_leaves_no_history(self):
        self.catalog(0, *test_feeds.ids(9))
        self.assertFalse(self.refresh(kev(["CVE-2099-0001"], released=START.isoformat()), now=START))
        self.assertEqual(self.kev_changes(), [])


class TestStart(HistoryCase):
    def test_upgrade_starts_from_checked_data_only(self):
        for digest, since in (("abc", "2026-12-01T00:00:00+00:00"), (None, None)):
            path = Path(self.tmp.name) / f"{digest}.db"
            conn = storage.open_db(path)
            for sql in ("DROP TABLE kev_history", "DROP TABLE epss_history", "DROP TABLE epss_snapshots",
                        "ALTER TABLE feed_meta DROP COLUMN history_since", "PRAGMA user_version = 3"):
                conn.execute(sql)
            conn.execute("INSERT INTO feed_meta (feed, entry_count, source_published, digest) "
                         "VALUES ('epss', 1, '2026-12-01T00:00:00+00:00', ?)", (digest,))
            conn.close()
            conn = storage.open_db(path)
            self.assertEqual(conn.execute("SELECT history_since FROM feed_meta").fetchone()[0], since)
            seen = [r[0] for r in conn.execute("SELECT published FROM epss_snapshots")]
            self.assertEqual(seen, [int(datetime.fromisoformat(since).timestamp())] if since else [])
            conn.close()

    def test_a_gap_starts_the_epss_history_again(self):
        self.scores(0, "CVE-2099-0001,0.1")
        self.scores(1, "CVE-2099-0001,0.2")
        # What a version from before the schema had numbers leaves behind.
        self.conn.execute("INSERT OR REPLACE INTO feed_meta (feed, last_synced, entry_count) VALUES ('epss', ?, 1)",
                          (START.isoformat(),))
        self.scores(5, "CVE-2099-0001,0.3")
        self.assertEqual(self.earlier(), {"1d": None, "7d": None, "30d": None})
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM epss_history").fetchone()[0], 0)

    def test_the_commands(self):
        def run(function, *args):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                return function(self.lookup, *args), out.getvalue()
        self.assertIn("since its next sync", run(cli.changes, "7")[1])
        self.catalog(0, "CVE-2099-0001", "CVE-2099-0002")
        self.catalog(1, "CVE-2099-0001")
        self.scores(0, "CVE-2099-0001,0.1", "CVE-2099-0002,0.1")
        self.scores(1, "CVE-2099-0001,0.1", "CVE-2099-0002,0.1")
        self.scores(7, "CVE-2099-0001,0.1", "CVE-2099-0002,0.1")
        self.scores(8, "CVE-2099-0001,0.5", "CVE-2099-0002,0.1")
        code, out = run(cli.changes, "3650")
        self.assertEqual(code, 0)
        self.assertRegex(out, r"CVE-2099-0002 +REMOVED")
        self.assertRegex(out, r"CVE-2099-0001 +10.0% -> 50.0%")
        self.assertIn("TIB has followed KEV since", out)
        out = run(cli.lookup, ["CVE-2099-0001", "CVE-2099-0002"])[1]
        self.assertIn("10.00% yesterday, 10.00% 7 days ago", out)
        self.assertIn("Removed by CISA:", out)
        self.assertEqual(run(cli.changes, "x")[0], 2)


if __name__ == "__main__":
    unittest.main()

import http.client
import json
import os
import sys
import threading
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import api  # noqa: E402
import feeds  # noqa: E402
import requests  # noqa: E402
import test_feeds  # noqa: E402
from test_feeds import entry, epss, ids, kev  # noqa: E402

TOKEN = "a-token-of-enough-length"


class ApiCase(test_feeds.FeedCase):
    token = ""

    def setUp(self):
        super().setUp()
        self.now = datetime.now(timezone.utc)
        self.api = api.make_server(self.path, timedelta(hours=48), self.token, ("127.0.0.1", 0))
        threading.Thread(target=self.api.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.addCleanup(self.api.server_close)
        self.addCleanup(self.api.shutdown)

    def load(self, cves=("CVE-2099-0001",), scores=("CVE-2099-0001,0,0.5",), now=None):
        now = now or self.now
        stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        self.assertTrue(self.refresh(kev(cves, released=stamp), now=now))
        self.assertTrue(self.refresh(epss(scores, date=stamp), feed=feeds.EPSS, now=now))

    def ask(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.api.server_port, timeout=5)
        try:
            conn.request(method, path, body, headers or {})
            response = conn.getresponse()
            return response.status, json.loads(response.read())
        finally:
            conn.close()

    def enrich(self, cves):
        return self.ask("POST", "/api/v1/enrich", json.dumps({"cves": cves}))


class TestLookup(ApiCase):
    def test_batch(self):
        self.load([entry("CVE-2099-0001", dueDate=""), "CVE-2099-0002"])
        status, body = self.enrich(["cve-2099-0003", "CVE-2099-0001", " CVE-2099-0001", "GHSA-1", "GHSA-1"])
        self.assertEqual((status, body["schema_version"], body["invalid"]), (200, 1, ["GHSA-1"]))
        self.assertEqual(list(body["results"]), ["CVE-2099-0001", "CVE-2099-0003"])
        listed = body["results"]["CVE-2099-0001"]
        self.assertEqual((listed["kev"]["listed"], listed["kev"]["due_date"], listed["kev"]["cwes"]), (True, None, ["CWE-78"]))
        # A score of 0 is a score.
        self.assertEqual(listed["epss"], {"scored": True, "score": 0.0, "percentile": 0.5,
                                          "earlier": dict.fromkeys(("1d", "7d", "30d"))})
        self.assertEqual(body["results"]["CVE-2099-0003"],
                         {"kev": {"listed": False, "removed": None},
                          "epss": {"scored": False, "score": None, "percentile": None, "earlier": None}})
        self.assertEqual({k: (f["status"], f["complete"]) for k, f in body["feeds"].items()},
                         {"kev": ("fresh", True), "epss": ("fresh", True)})

    def test_one_cve_matches_the_batch(self):
        self.load()
        single, batch = self.ask("GET", "/api/v1/cves/cve-2099-0001?x=1")[1], self.enrich(["CVE-2099-0001"])[1]
        self.assertEqual(single | {"invalid": []}, batch)

    def test_nothing_is_ruled_out_without_data(self):
        for load, status, listed in ((lambda: None, "unavailable", None),
                                     (lambda: self.load(ids(200) + ["CVE-oops"]), "fresh", None)):
            load()
            body = self.enrich(["CVE-2099-9999", "CVE-2099-0001"])[1]
            self.assertEqual((body["feeds"]["kev"]["status"], body["feeds"]["kev"]["complete"]), (status, False))
            self.assertEqual(body["results"]["CVE-2099-9999"]["kev"], {"listed": listed, "removed": None})
        self.assertTrue(body["results"]["CVE-2099-0001"]["kev"]["listed"])

    def test_data_from_before_an_upgrade_rules_nothing_out(self):
        empty = self.ask("GET", "/api/v1/status")[1]["snapshot_id"]
        self.conn.execute("INSERT INTO kev (cve_id) VALUES ('CVE-2099-0001')")
        self.conn.execute("INSERT INTO feed_meta (feed, last_synced, entry_count) VALUES ('cisa-kev', ?, 1)",
                          (self.now.isoformat(),))
        body = self.enrich(["CVE-2099-0001", "CVE-2099-0002"])[1]
        self.assertEqual([r["kev"]["listed"] for r in body["results"].values()], [True, None])
        self.assertFalse(body["feeds"]["kev"]["complete"])
        self.assertNotEqual(body["snapshot_id"], empty)
        self.load()
        self.assertTrue(self.ask("GET", "/api/v1/status")[1]["feeds"]["kev"]["complete"])

    def test_stale_data_is_served_and_marked(self):
        self.load(now=self.now - timedelta(hours=49))
        self.assertFalse(self.refresh((404, b"", {}), now=self.now))
        body = self.ask("GET", "/api/v1/cves/CVE-2099-0001")[1]
        self.assertTrue(body["results"]["CVE-2099-0001"]["kev"]["listed"])
        self.assertEqual((body["feeds"]["kev"]["status"], body["feeds"]["kev"]["last_error"]), ("stale", "HTTP 404"))
        self.assertEqual(self.ask("GET", "/readyz")[0], 200)

    def test_snapshot_id_follows_the_data(self):
        def snapshot():
            return self.ask("GET", "/api/v1/status")[1]["snapshot_id"]
        empty = snapshot()
        self.load()
        first = snapshot()
        self.load()
        self.assertEqual(snapshot(), first)
        self.load(["CVE-2099-0001", "CVE-2099-0002"])
        self.assertEqual(len({empty, first, snapshot()}), 3)

    def test_an_answer_never_mixes_two_snapshots(self):
        self.load()
        lookup = api.Lookup(self.path, timedelta(hours=48))
        real = lookup._envelope

        def publish_in_between(conn):
            answer = real(conn)
            self.load(["CVE-2099-0002"], ["CVE-2099-0002,0.9,0.9"])
            return answer

        lookup._envelope = publish_in_between
        before = self.ask("GET", "/api/v1/status")[1]["snapshot_id"]
        answer = lookup.enrich(["CVE-2099-0001", "CVE-2099-0002"])
        self.assertEqual(answer["snapshot_id"], before)
        self.assertEqual([r["kev"]["listed"] for r in answer["results"].values()], [True, False])

    def test_ready_only_with_both_feeds(self):
        self.assertEqual(self.ask("GET", "/healthz")[0], 200)
        self.assertEqual(self.ask("GET", "/readyz")[0], 503)
        self.refresh(kev(ids(1), released=self.now.isoformat(timespec="seconds")), now=self.now)
        self.assertEqual(self.ask("GET", "/readyz")[0], 503)
        self.load()
        self.assertEqual(self.ask("GET", "/readyz")[0], 200)


class TestRequests(ApiCase):
    def test_bad_requests(self):
        big = "x" * (api.MAX_BODY + 1)
        for expected, method, path, body in (
            (404, "GET", "/", None),
            (404, "GET", "/api/v1/enrich", None),
            (400, "GET", "/api/v1/changes?days=0", None),
            (400, "GET", "/api/v1/changes?days=1&days=2", None),
            (400, "GET", "/api/v1/changes?days=x", None),
            (404, "POST", "/api/v1/status", "{}"),
            (400, "GET", "/api/v1/cves/../status", None),
            (400, "GET", "/api/v1/cves/CVE-2099-0001'--", None),
            (400, "POST", "/api/v1/enrich", "{"),
            (400, "POST", "/api/v1/enrich", "[" * 100_000),
            (400, "POST", "/api/v1/enrich", '["CVE-2099-0001"]'),
            (400, "POST", "/api/v1/enrich", '{"cves": [1]}'),
            (400, "POST", "/api/v1/enrich", '{"cves": "CVE-2099-0001"}'),
            (413, "POST", "/api/v1/enrich", json.dumps({"cves": ["CVE-2099-0001"] * (api.MAX_CVES + 1)})),
        ):
            with self.subTest(path=path, body=(body or "")[:30]):
                status, answer = self.ask(method, path, body)
                self.assertEqual((status, list(answer)), (expected, ["error"]))
        # Refused by its declared size, before the body is sent.
        self.assertEqual(self.ask("POST", "/api/v1/enrich", None, {"Content-Length": str(len(big))})[0], 413)
        self.assertEqual(self.ask("POST", "/api/v1/enrich", None, {"Content-Length": "-1"})[0], 411)

    def test_unknown_methods_get_json_too(self):
        self.assertEqual(self.ask("DELETE", "/api/v1/status")[0], 501)

    def test_the_largest_batch(self):
        self.load()
        status, body = self.enrich(ids(api.MAX_CVES))
        self.assertEqual((status, len(body["results"])), (200, api.MAX_CVES))
        self.assertEqual(self.enrich([])[1]["results"], {})

    def test_odd_text_is_answered(self):
        self.assertEqual(self.enrich(["\ud800", "é"])[0], 200)

    def test_too_many_requests_at_once(self):
        slots = self.api.RequestHandlerClass.slots
        for _ in range(api.MAX_REQUESTS):
            slots.acquire()
        self.assertEqual(self.ask("GET", "/healthz")[0], 503)
        slots.release()
        self.assertEqual(self.ask("GET", "/healthz")[0], 200)


class TestToken(ApiCase):
    token = TOKEN

    def test_token(self):
        for expected, header in ((401, None), (401, "Bearer"), (401, "Bearer wrong"), (401, f"Basic {TOKEN}"),
                                 (401, "Bearer \xe9"), (200, f"Bearer {TOKEN}"), (200, f"bearer {TOKEN}")):
            with self.subTest(header):
                headers = {"Authorization": header} if header else {}
                self.assertEqual(self.ask("GET", "/api/v1/status", headers=headers)[0], expected)
        self.assertEqual(self.ask("POST", "/api/v1/enrich", '{"cves": []}')[0], 401)
        self.assertEqual(self.ask("GET", "/healthz")[0], 200)

    def test_a_refused_client_that_sends_a_lot_still_gets_the_answer(self):
        url = f"http://127.0.0.1:{self.api.server_port}/api/v1/enrich"
        for _ in range(20):
            self.assertEqual(requests.post(url, b"x" * 500_000, timeout=5).status_code, 401)


if __name__ == "__main__":
    unittest.main()

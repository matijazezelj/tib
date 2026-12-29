import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import collector  # noqa: E402
import imports  # noqa: E402
import requests  # noqa: E402
import storage  # noqa: E402

EXPOSURE = ("tib_kev_matches_in_environment", "tib_kev_distinct_cves", "tib_kev_affected_images")


def make_db(kev_ids):
    conn = storage.open_db(Path(":memory:"))
    for cid in kev_ids:
        conn.execute(
            "INSERT INTO kev (cve_id, vendor_project, product, due_date, known_ransomware) VALUES (?,?,?,?,?)",
            (cid, "Vendor", "Product", "2026-09-16", "Unknown"),
        )
    return conn


def push(conn, vib, url="http://vib", reports=()):
    pushed = []
    with mock.patch.object(collector, "_push_lines", side_effect=lambda ls: pushed.extend(ls)), \
         mock.patch.object(collector, "VIB_VICTORIAMETRICS_URL", url):
        collector.push_metrics(conn, vib, reports)
    return {line.rsplit(" ", 2)[0]: float(line.rsplit(" ", 2)[1]) for line in pushed}


def run(conn, cves):
    return push(conn, collector.VibData(cves, 1000.0))


def row(cve, image, sev="HIGH", pkg="p"):
    return {"cve_id": cve, "image": image, "package": pkg, "severity": sev, "has_fix": "true"}


class TestKevCounts(unittest.TestCase):
    def test_one_cve_on_two_images_is_one_cve_two_images(self):
        conn = make_db(["CVE-1"])
        m = run(conn, [row("CVE-1", "a"), row("CVE-1", "b")])
        self.assertEqual(m["tib_kev_distinct_cves"], 1)
        self.assertEqual(m["tib_kev_affected_images"], 2)
        self.assertEqual(m["tib_kev_matches_in_environment"], 2)

    def test_many_packages_of_one_cve_are_not_multiplied(self):
        conn = make_db(["CVE-1"])
        m = run(conn, [row("CVE-1", "a", pkg=p) for p in ("chromium", "chromium-common", "chromium-driver")])
        self.assertEqual(m["tib_kev_distinct_cves"], 1)
        self.assertEqual(m["tib_kev_affected_images"], 1)

    def test_non_kev_cves_do_not_count(self):
        conn = make_db(["CVE-1"])
        m = run(conn, [row("CVE-1", "a"), row("CVE-2", "a"), row("CVE-3", "b")])
        self.assertEqual(m["tib_kev_distinct_cves"], 1)

    def test_the_two_cves_three_images_case_from_a_real_lab(self):
        """Two exploited CVEs across three images: the headline 'matches' number is
        (cve,image) rows (3), which is why it disagreed with 'two CVEs'."""
        conn = make_db(["CVE-A", "CVE-B"])
        cves = [row("CVE-A", "img1", "MEDIUM"), row("CVE-A", "img2", "MEDIUM"), row("CVE-B", "img3", "HIGH", pkg="x"), row("CVE-B", "img3", "HIGH", pkg="y")]
        m = run(conn, cves)
        self.assertEqual(m["tib_kev_distinct_cves"], 2)
        self.assertEqual(m["tib_kev_affected_images"], 3)  # img1, img2, img3

    def test_one_image_with_several_kev_cves_is_one_affected_image(self):
        conn = make_db(["CVE-1", "CVE-2", "CVE-3"])
        m = run(conn, [row("CVE-1", "a"), row("CVE-2", "a"), row("CVE-3", "a")])
        self.assertEqual(m["tib_kev_distinct_cves"], 3)
        self.assertEqual(m["tib_kev_affected_images"], 1)

    def test_fix_available(self):
        def fixed(cve, fix):
            return row(cve, "a") | {"has_fix": fix}
        report = collector.imports.Report("r.json", frozenset({("CVE-2", "a", "HIGH")}),
                                          unfixable=frozenset({("CVE-2", "a", "HIGH")}))
        conn = make_db([f"CVE-{i}" for i in range(1, 5)])
        m = push(conn, collector.VibData([fixed("CVE-1", "true"), fixed("CVE-2", "true"), fixed("CVE-3", "false"),
                                          fixed("CVE-4", "")], 1000.0), reports=[report])
        found = {k.split('cve_id="')[1][:5]: k.split('fix_available="')[1].split('"')[0]
                 for k in m if k.startswith("tib_kev_match{")}
        self.assertEqual(found, {"CVE-1": "Yes", "CVE-2": "Partly", "CVE-3": "No", "CVE-4": "Unknown"})

    def test_correlation_input_size_is_exported(self):
        conn = make_db(["CVE-1"])
        m = run(conn, [row("CVE-1", "a"), row("CVE-9", "a")])
        self.assertEqual(m["tib_vib_cve_rows_correlated"], 2)

    def test_a_clean_scan_exports_zeros_for_every_gauge(self):
        m = run(make_db(["CVE-1"]), [])
        for k in EXPOSURE + ("tib_vib_cve_rows_correlated",):
            self.assertEqual(m[k], 0, k)
        self.assertEqual(m["tib_vib_up"], 1)

    def test_unknown_findings_are_not_reported_as_zero(self):
        m = push(make_db(["CVE-1"]), collector.VibData(None))
        for k in EXPOSURE + ("tib_vib_cve_rows_correlated", "tib_vib_last_scan_timestamp"):
            self.assertNotIn(k, m)
        self.assertEqual(m["tib_vib_up"], 0)
        self.assertEqual(m["tib_kev_total"], 1)

    def test_vib_not_configured_is_not_a_failure(self):
        m = push(make_db(["CVE-1"]), collector.VibData(None), url="")
        self.assertFalse([k for k in m if k in EXPOSURE or k.startswith("tib_vib_")])

    def test_an_empty_kev_catalog_does_not_clear_anything(self):
        m = run(make_db([]), [row("CVE-1", "a")])
        for k in EXPOSURE:
            self.assertNotIn(k, m)


class TestSources(unittest.TestCase):
    good = imports.Report("a.txt", frozenset({("CVE-1", "a.txt", "UNKNOWN"), ("CVE-2", "a.txt", "UNKNOWN")}), modified=5)
    bad = imports.Report("b.json", error="not valid JSON")

    def test_imports_without_vib(self):
        m = push(make_db(["CVE-1"]), collector.VibData(None), url="", reports=[self.good])
        self.assertEqual((m["tib_kev_distinct_cves"], m["tib_exposure_known"]), (1, 1))
        self.assertEqual(m["tib_import_oldest_file_timestamp_seconds"], 5)

    def test_vib_and_imports_together(self):
        m = push(make_db(["CVE-1"]), collector.VibData([row("CVE-1", "img")], 1.0), reports=[self.good])
        self.assertEqual((m["tib_kev_distinct_cves"], m["tib_kev_affected_images"]), (1, 2))
        self.assertEqual(m["tib_vib_cve_rows_correlated"], 1)

    def test_totals_need_every_source_but_known_matches_are_listed(self):
        for vib, reports in ((collector.VibData(None), [self.good]),
                             (collector.VibData([row("CVE-1", "img")], 1.0), [self.bad])):
            with self.subTest(reports=reports):
                m = push(make_db(["CVE-1"]), vib, reports=reports)
                self.assertFalse([k for k in EXPOSURE if k in m])
                self.assertEqual(m["tib_exposure_known"], 0)
                self.assertEqual(len([k for k in m if k.startswith("tib_kev_match{")]), 1)

    def test_no_source_at_all(self):
        m = push(make_db(["CVE-1"]), collector.VibData(None), url="")
        self.assertEqual(m["tib_exposure_known"], 0)


class FakeVib:
    """Answers the three queries the collector sends, by the metric each one starts with."""

    def __init__(self, scans=(1000,), images=1, findings=(), **body):
        self.answers = {
            "last_over_time(vib_last_scan_timestamp": [{"metric": {}, "value": [0, str(t)]} for t in scans],
            "last_over_time(vib_images_scanned_total": [{"metric": {}, "value": [0, str(images)]}],
            "(last_over_time(vib_cve_info": list(findings),
        }
        self.body = {"status": "success"} | body

    def get(self, url, params, timeout):
        result = next(v for k, v in self.answers.items() if params["query"].startswith(k))
        resp = mock.Mock()
        resp.json.return_value = self.body | {"data": {"result": result}}
        return resp


def finding(cve, value="7.5"):
    return {"metric": {"cve_id": cve, "image": "a", "severity": "HIGH"}, "value": [0, value]}


class TestFetchVibCves(unittest.TestCase):
    def fetch(self, vib, url="http://vib"):
        get = vib.get if isinstance(vib, FakeVib) else vib
        with mock.patch.object(collector, "VIB_VICTORIAMETRICS_URL", url), \
             mock.patch.object(collector.SESSION, "get", side_effect=get):
            return collector.fetch_vib_cves()

    def test_zero_valued_row_is_a_resolved_cve_not_a_live_one(self):
        vib = self.fetch(FakeVib(findings=[finding("CVE-1"), finding("CVE-2", "0")]))
        self.assertEqual([c["cve_id"] for c in vib.cves], ["CVE-1"])
        self.assertEqual(vib.last_scan, 1000)

    def test_a_scan_without_findings_is_clean(self):
        self.assertEqual(self.fetch(FakeVib()).cves, [])

    def test_unknown_states(self):
        for name, vib in {
            "no completed scan": FakeVib(scans=()),
            "scan covered no images": FakeVib(images=0),
            "unreachable": requests.ConnectionError("refused"),
            "query error": FakeVib(status="error"),
            "partial result": FakeVib(isPartial=True),
        }.items():
            with self.subTest(name):
                self.assertIsNone(self.fetch(vib).cves)

    def test_not_configured(self):
        self.assertIsNone(self.fetch(AssertionError("must not be called"), url="").cves)


if __name__ == "__main__":
    unittest.main()

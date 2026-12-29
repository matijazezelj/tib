import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import catalog  # noqa: E402
import feeds  # noqa: E402
import test_feeds  # noqa: E402
from test_feeds import entry, epss, kev  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)


class TestCatalog(test_feeds.FeedCase):
    def metrics(self, name):
        return [(labels, value) for n, labels, value in catalog.metrics(self.conn, NOW) if n == name]

    def test_nothing_before_the_first_sync(self):
        self.assertEqual(list(catalog.metrics(self.conn, NOW)), [])

    def test_kev(self):
        def day(ago):
            return (NOW - timedelta(days=ago)).date().isoformat()
        entries = [entry(f"CVE-2099-{i:04}", dateAdded=day(i), vendorProject=f"V{i % 12}",
                         knownRansomwareCampaignUse="Known" if i < 3 else "Unknown") for i in range(1, 41)]
        self.assertTrue(self.refresh(kev(entries)))
        self.assertEqual(self.metrics("tib_kev_entries"), [({"ransomware": "Known"}, 2), ({"ransomware": "Unknown"}, 38)])
        self.assertEqual(self.metrics("tib_kev_added_30d"), [({}, 29)])
        vendors = self.metrics("tib_kev_vendor_entries")
        self.assertEqual((len(vendors), vendors[0]), (10, ({"vendor": "V1"}, 4)))
        newest = self.metrics("tib_kev_newest")
        self.assertEqual((len(newest), newest[0][0]["cve_id"]), (25, "CVE-2099-0001"))
        self.assertEqual(datetime.fromtimestamp(newest[0][1], timezone.utc).date().isoformat(), day(1))

    def test_epss_ranges(self):
        rows = [f"CVE-2099-{i:04},{score},0.5" for i, score in
                enumerate(("0", "0.00999", "0.01", "0.1", "0.49999", "0.5", "0.9", "1"), 1)]
        self.assertTrue(self.refresh(epss(rows, date=NOW.isoformat()), feed=feeds.EPSS, now=NOW))
        self.assertEqual([(m["score"], n) for m, n in self.metrics("tib_epss_cves")],
                         [("0-1%", 2), ("1-10%", 1), ("10-50%", 2), ("50-90%", 1), ("90-100%", 2)])
        self.assertEqual(self.metrics("tib_epss_rise_7d_score"), [])

    def test_epss_rises(self):
        for ago, rows in ((5, ["CVE-2099-0001,0.1,0.5"]), (0, ["CVE-2099-0001,0.4,0.5", "CVE-2099-0002,0.8,0.5"])):
            when = NOW - timedelta(days=ago)
            self.assertTrue(self.refresh(epss(rows, date=when.isoformat()), feed=feeds.EPSS, now=when))
        self.assertEqual(self.metrics("tib_epss_rise_7d_score"),
                         [({"cve_id": "CVE-2099-0002"}, 0.8), ({"cve_id": "CVE-2099-0001"}, 0.4)])
        self.assertEqual(self.metrics("tib_epss_rise_7d_before"), [({"cve_id": "CVE-2099-0001"}, 0.1)])


if __name__ == "__main__":
    unittest.main()

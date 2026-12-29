import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import api  # noqa: E402
import cli  # noqa: E402
import imports  # noqa: E402
import test_feeds  # noqa: E402


def trivy(*vulnerabilities, **extra):
    return json.dumps({"SchemaVersion": 2, "ArtifactName": "nginx:1", "Results": [
        {"Target": "os", "Class": "os-pkgs"}, {"Target": "lib", "Class": "lang-pkgs", "Vulnerabilities": [
            {"VulnerabilityID": v, "Severity": s, "PkgName": "p"} for v, s in vulnerabilities]}]} | extra)


class ImportCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)

    def write(self, name, content):
        path = self.folder / name
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
        return path

    def read_one(self, name, content):
        path = self.write(name, content)
        [report] = imports.read(self.folder)
        path.unlink()
        return report


class TestRead(ImportCase):
    def test_lists(self):
        text = '# CVE-2099-0009\n\ncve-2099-0001\n"web","CVE-2099-0002; CVE-2099-0003"\nGHSA-x\nXCVE-2099-0004\nCVE-2099-12\n'
        for content in (text, text.replace("\n", "\r\n"), text.encode("utf-16"), text.encode("utf-8-sig")):
            report = self.read_one("a.csv", content)
            self.assertEqual(sorted(report.findings), [(f"CVE-2099-000{i}", "a.csv", "UNKNOWN") for i in (1, 2, 3)])
            self.assertEqual((report.skipped, report.error), (3, None))
            self.assertGreater(report.modified, 0)

    def test_trivy_reports(self):
        report = self.read_one("a.JSON", trivy(("CVE-2099-0001", "HIGH"), ("CVE-2099-0001", "HIGH"),
                                               ("CVE-2099-0002", "NEGLIGIBLE"), ("GHSA-x", "LOW")))
        self.assertEqual(sorted(report.findings), [("CVE-2099-0001", "nginx:1", "HIGH"), ("CVE-2099-0002", "nginx:1", "UNKNOWN")])
        self.assertEqual(report.skipped, 1)

    def test_which_findings_have_a_fix(self):
        rows = [{"VulnerabilityID": f"CVE-2099-000{i}", "Severity": "HIGH"} | ({"FixedVersion": fix} if fix is not None else {})
                for i, fix in ((1, "1.2"), (2, None), (3, ""), (4, "1.2"), (4, None))]
        report = self.read_one("a.json", trivy(Results=[{"Class": "os-pkgs", "Vulnerabilities": rows}]))
        self.assertEqual({cve[-1] for cve, _, _ in report.fixable}, {"1", "4"})
        self.assertEqual({cve[-1] for cve, _, _ in report.unfixable}, {"2", "3", "4"})
        report = self.read_one("a.txt", "CVE-2099-0001")
        self.assertEqual((report.fixable, report.unfixable), (frozenset(), frozenset()))

    def test_a_trivy_report_without_findings_is_clean(self):
        report = self.read_one("a.json", trivy())
        self.assertEqual((report.findings, report.error), (frozenset(), None))

    def test_files_that_cannot_be_used(self):
        for name, content, reason in (
            ("a.txt", "", "no CVE IDs"),
            ("a.txt", "nothing here", "no CVE IDs"),
            ("a.json", "{", "not valid JSON"),
            ("a.json", "[" * 100_000, "not valid JSON"),
            ("a.json", '{"bomFormat": "CycloneDX"}', "not a Trivy"),
            ("a.json", trivy(Results=["x"]), "not a Trivy"),
            ("a.json", trivy(Results=[{"Vulnerabilities": [{}]}]), "not a Trivy"),
            ("a.json", trivy(Results=None), "no packages"),
            ("a.json", trivy(Results=[{"Class": "secret", "Secrets": [{}]}]), "no packages"),
            ("a.sarif", "{}", "not a .txt"),
        ):
            with self.subTest(name=name, content=content[:30]):
                report = self.read_one(name, content)
                self.assertIn(reason, report.error)
                self.assertFalse(report.findings)

    def test_limits(self):
        with mock.patch.object(imports, "MAX_BYTES", 5):
            self.assertIn("larger than", self.read_one("a.txt", "CVE-2099-0001").error)
        self.write("a.txt", "CVE-2099-0001")
        self.write("b.txt", "CVE-2099-0001 CVE-2099-0002")
        self.write("c.txt", "CVE-2099-0003")
        with mock.patch.object(imports, "MAX_FINDINGS", 2):
            self.assertEqual([bool(r.error) for r in imports.read(self.folder)], [False, True, False])
        with mock.patch.object(imports, "MAX_FILES", 2):
            self.assertIn("more than 2 files", imports.read(self.folder)[-1].error)

    def test_what_is_not_an_import(self):
        for name in ("README.md", ".DS_Store"):
            self.write(name, "x")
        (self.folder / "old").mkdir()
        self.assertEqual(imports.read(self.folder), [])
        self.assertEqual(imports.subfolders(self.folder), ["old"])
        self.assertEqual(imports.read(self.folder / "missing"), [])

    def test_a_broken_link_is_reported(self):
        (self.folder / "a.txt").symlink_to("/nowhere")
        self.assertIsNotNone(imports.read(self.folder)[0].error)

    def test_signature_follows_changes(self):
        seen = [imports.signature(self.folder)]
        path = self.write("a.txt", "CVE-2099-0001")
        seen.append(imports.signature(self.folder))
        self.assertEqual(imports.signature(self.folder), seen[-1])
        path.write_text("CVE-2099-0001 CVE-2099-0002")
        seen.append(imports.signature(self.folder))
        self.assertEqual(len(set(seen)), 3)


class TestCli(test_feeds.FeedCase):
    def run_cli(self, function, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = function(api.Lookup(self.path, timedelta(days=36500)), *args)
        return code, out.getvalue()

    def test_lookup(self):
        code, out = self.run_cli(cli.lookup, ["CVE-2099-0001"])
        self.assertIn("(KEV):  unknown", out)
        self.assertIn("not fresh and complete", out)
        self.refresh(test_feeds.kev([test_feeds.entry("CVE-2099-0001", vulnerabilityName="Bad \x1b[31m bug")]))
        code, out = self.run_cli(cli.lookup, ["cve-2099-0001", "CVE-2099-0002"])
        self.assertEqual((code, out.count("(KEV):  yes"), out.count("(KEV):  no")), (0, 1, 1))
        self.assertNotIn("\x1b", out)
        for bad in ([], ["log4shell"]):
            self.assertEqual(self.run_cli(cli.lookup, bad)[0], 2)

    def test_status(self):
        code, out = self.run_cli(cli.status, [imports.Report("a.txt", frozenset({("CVE-1", "a", "LOW")}), 2),
                                              imports.Report("b.json", error="not valid JSON"),
                                              imports.Report("c.json")], ["old"])
        self.assertIn("c.json: no CVEs. Was it", out)
        self.assertIn("old/: not read", out)
        self.assertIn("a.txt: 1 CVEs (2 entries", out)
        self.assertIn("b.json: NOT USED: not valid JSON", out)


if __name__ == "__main__":
    unittest.main()

import gzip
import http.server
import io
import os
import sys
import tarfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import backup  # noqa: E402
import storage  # noqa: E402
import test_feeds  # noqa: E402
from test_feeds import ids, kev  # noqa: E402


class FakeVictoriaMetrics:
    def __init__(self):
        outer = self
        self.status, self.exported, self.imported = 200, b"native \x00 data", []

        class Handler(http.server.BaseHTTPRequestHandler):
            def answer(self, body):
                self.send_response(outer.status)
                # The real one compresses its answer for a client that accepts that.
                if body and "gzip" in self.headers.get("Accept-Encoding", ""):
                    body = gzip.compress(body)
                    self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                self.answer(outer.exported)

            def do_POST(self):
                outer.imported.append(self.rfile.read(int(self.headers["Content-Length"])))
                self.answer(b"")

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()


def archive(**files):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for name, content in files.items():
            info = tarfile.TarInfo(name.replace("__", "."))
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    return out.getvalue()


class TestBackup(test_feeds.FeedCase):
    def setUp(self):
        super().setUp()
        self.vm = FakeVictoriaMetrics()
        self.addCleanup(self.vm.server.server_close)
        self.addCleanup(self.vm.server.shutdown)
        self.refresh(kev(ids(5)))

    def create(self):
        out = io.BytesIO()
        backup.create(self.path, self.vm.url, out)
        return out.getvalue()

    def restore(self, content):
        backup.restore(self.path, self.vm.url, io.BytesIO(content))

    def assertNothingLeft(self):
        self.assertFalse([p.name for p in self.path.parent.iterdir() if p.name.startswith(".backup")])

    def test_round_trip_next_to_a_running_tib(self):
        saved = self.create()
        self.refresh(kev(ids(9)))
        self.restore(saved)
        self.assertEqual(self.cves(), ids(5))  # through the connection that was open all along
        self.assertEqual(self.vm.imported, [self.vm.exported])
        self.assertTrue(self.refresh(kev(ids(9))))
        self.assertNothingLeft()

    def test_bad_files_change_nothing(self):
        saved = self.create()
        self.refresh(kev(ids(9)))
        with open(self.path, "rb") as f:
            good = f.read()
        for name, content in {
            "empty": b"", "not an archive": b"x" * 2000, "cut off": saved[:-200],
            "no metrics": archive(tib__db=good), "not a database": archive(tib__db=b"x" * 5000, metrics__native=b""),
            "another database": archive(tib__db=b"", metrics__native=b""),
            "path": archive(**{"../tib__db": good}), "extra": archive(tib__db=good, metrics__native=b"", other=b""),
        }.items():
            with self.subTest(name):
                self.assertRaises(backup.BackupError, self.restore, content)
                self.assertEqual((self.cves(), self.vm.imported), (ids(9), []))
        self.assertNothingLeft()

    def test_one_at_a_time(self):
        with backup._workspace(self.path) as tmp:
            self.assertRaisesRegex(backup.BackupError, "another", self.create)
            self.assertRaisesRegex(backup.BackupError, "another", self.restore, b"")
            self.assertTrue(os.path.isdir(tmp))
        self.create()

    def test_a_backup_from_a_newer_tib(self):
        self.conn.execute("PRAGMA user_version = 99")
        saved = self.create()
        self.conn.execute(f"PRAGMA user_version = {len(storage.MIGRATIONS)}")
        with self.assertRaisesRegex(backup.BackupError, "newer version"):
            self.restore(saved)

    def test_victoriametrics_is_down(self):
        saved = self.create()
        self.refresh(kev(ids(9)))
        self.vm.status = 503
        self.assertRaises(backup.BackupError, self.create)
        self.assertRaises(backup.BackupError, self.restore, saved)
        self.assertEqual(self.cves(), ids(9))


if __name__ == "__main__":
    unittest.main()

"""Backup and restore: the database, and TIB's metrics from VictoriaMetrics, in one .tar.gz stream."""

import fcntl
import os
import shutil
import sqlite3
import tarfile
import tempfile
from contextlib import closing, contextmanager
from pathlib import Path
from typing import BinaryIO, Iterator

import requests

import storage

DATABASE = "tib.db"
METRICS = "metrics.native"
PREFIX = ".backup-"
LOCK = ".lock"
TIMEOUT = (10, 300)


class BackupError(Exception):
    pass


@contextmanager
def _workspace(database: Path) -> Iterator[str]:
    """On the data volume: /tmp is small, and in memory. One run at a time."""
    with open(database.parent / LOCK, "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise BackupError("another backup or restore is running") from None
        for left in database.parent.glob(f"{PREFIX}*"):  # from a run that was killed
            shutil.rmtree(left, ignore_errors=True)
        with tempfile.TemporaryDirectory(prefix=PREFIX, dir=database.parent) as tmp:
            yield tmp


def _check(path: Path) -> None:
    try:
        with closing(sqlite3.connect(path)) as conn:
            result = conn.execute("PRAGMA integrity_check").fetchone()[0]
            tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    except sqlite3.DatabaseError as e:
        raise BackupError(f"the database in it is not usable: {e}") from None
    if result != "ok" or not {"kev", "epss", "feed_meta"} <= tables:
        raise BackupError("the database in it is damaged, or not TIB's")


def create(database: Path, victoriametrics: str, out: BinaryIO) -> None:
    if not database.exists():
        raise BackupError("there is no database yet")
    with _workspace(database) as tmp:
        copy, metrics = Path(tmp) / DATABASE, Path(tmp) / METRICS
        # SQLite's own backup, so the copy is consistent while TIB keeps running.
        with closing(sqlite3.connect(database, timeout=30)) as source, closing(sqlite3.connect(copy)) as target:
            source.backup(target)
        _check(copy)
        try:
            with requests.get(f"{victoriametrics}/api/v1/export/native", params={"match[]": '{__name__=~"tib_.+"}'},
                              stream=True, timeout=TIMEOUT) as r, open(metrics, "wb") as f:
                r.raise_for_status()
                for chunk in r.iter_content(1 << 20):  # not r.raw, which is still compressed
                    f.write(chunk)
        except requests.RequestException as e:
            raise BackupError(f"could not read the metrics: {type(e).__name__}") from None
        with tarfile.open(fileobj=out, mode="w|gz") as tar:
            for path in (copy, metrics):
                tar.add(path, arcname=path.name)


def restore(database: Path, victoriametrics: str, source: BinaryIO) -> None:
    """Replace the database and add the metrics. Nothing changes unless the whole file is good."""
    with _workspace(database) as tmp:
        found = {}
        try:
            with tarfile.open(fileobj=source, mode="r|gz") as tar:
                for member in tar:
                    if member.name not in (DATABASE, METRICS) or not member.isreg() or member.name in found:
                        raise BackupError(f"unexpected content: {member.name!r}")
                    found[member.name] = Path(tmp) / member.name
                    with open(found[member.name], "wb") as f:
                        shutil.copyfileobj(tar.extractfile(member), f)
        except (tarfile.TarError, EOFError, OSError) as e:
            raise BackupError(f"not a complete TIB backup: {type(e).__name__}") from None
        if len(found) != 2:
            raise BackupError("not a complete TIB backup")
        _check(found[DATABASE])
        try:
            storage.open_db(found[DATABASE]).close()  # brings an older backup up to date
        except RuntimeError as e:
            raise BackupError(str(e)) from None

        # The metrics first: VictoriaMetrics drops exact copies, so a failure here can just be repeated.
        if os.path.getsize(found[METRICS]):
            try:
                with open(found[METRICS], "rb") as f:
                    requests.post(f"{victoriametrics}/api/v1/import/native", data=f, timeout=TIMEOUT).raise_for_status()
            except requests.RequestException as e:
                raise BackupError(f"could not write the metrics: {type(e).__name__}") from None
        # One transaction in the live database: a running TIB sees the old data or the new.
        with closing(sqlite3.connect(found[DATABASE])) as copy, closing(storage.open_db(database)) as live:
            copy.backup(live)

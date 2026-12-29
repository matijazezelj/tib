"""Commands for people: `python cli.py lookup CVE-2021-44228` `python cli.py status`
and `python cli.py changes 7`."""

import logging
import sys
from datetime import datetime, timezone
from typing import Sequence

import api
import backup
import collector
import feeds
import imports

WORDS = {True: "yes", False: "no", None: "unknown"}


def _clean(text) -> str:
    """Feed and report text goes to a terminal, so leave out control characters."""
    return "".join(c if c.isprintable() else " " for c in str(text))


def _ago(iso) -> str:
    if not iso:
        return "never"
    hours = (datetime.now(timezone.utc) - datetime.fromisoformat(iso)).total_seconds() / 3600
    return f"{max(hours, 0) * 60:.0f} min ago" if hours < 1 else f"{hours:.0f} h ago" if hours < 72 else f"{hours / 24:.0f} days ago"


def _feed_lines(state: dict) -> list[str]:
    lines = []
    for key, feed in state.items():
        line = f"{key.upper():5} {feed['status']:<12} {feed['entries']:>7} entries, confirmed {_ago(feed['last_success'])}"
        if feed["last_error"]:
            line += f", last refresh failed: {feed['last_error']}"
        elif feed["entries"] and not feed["complete"]:
            line += ", incomplete"
        lines.append(_clean(line))
    return lines


def lookup(source: api.Lookup, names: list[str]) -> int:
    cves = [feeds.normalise_cve(name) for name in names]
    if not cves or None in cves:
        print("Usage: make lookup CVE=CVE-2021-44228   (several: CVE=\"CVE-2021-44228 CVE-2023-4863\")", file=sys.stderr)
        return 2
    answer = source.enrich(cves)
    for cve, result in answer["results"].items():
        kev, epss = result["kev"], result["epss"]
        print(cve)
        print(f"  Known exploited (KEV):  {WORDS[kev['listed']]}")
        if kev["listed"]:
            for label, value in (("What", kev["name"]), ("Added", kev["date_added"]),
                                 ("Due for US agencies", kev["due_date"]), ("Ransomware use", kev["ransomware"])):
                print(f"    {label + ':':<21} {_clean(value or '-')}")
        elif kev["removed"]:
            print(f"    Removed by CISA:      {kev['removed'][:10]}")
        if epss["scored"]:
            rank = "" if epss["percentile"] is None else f", higher than {epss['percentile'] * 100:.1f}% of CVEs"
            print(f"  Exploitation in the next 30 days (EPSS):  {epss['score'] * 100:.2f}%{rank}")
            earlier = [f"{score * 100:.2f}% {window[:-1]} days ago" if window != "1d" else f"{score * 100:.2f}% yesterday"
                       for window, score in epss["earlier"].items() if score is not None]
            if earlier:
                print(f"    Before:               {', '.join(earlier)}")
        else:
            print(f"  Exploitation in the next 30 days (EPSS):  {'no score' if epss['scored'] is False else 'unknown'}")
        print()
    if any(f["status"] != "fresh" or not f["complete"] for f in answer["feeds"].values()):
        print("Careful, the data is not fresh and complete:")
        print("\n".join("  " + line for line in _feed_lines(answer["feeds"])))
    return 0


def changes(source: api.Lookup, days: str) -> int:
    try:
        answer = source.changes(api.parse_days(f"days={days}"))
    except api.BadRequest as e:
        print(f"{e}. Usage: make changes DAYS=7", file=sys.stderr)
        return 2
    print(f"CISA KEV, last {days} days")
    words = {"added": "added", "removed": "REMOVED", "ransomware": "ransomware use"}
    for item in answer["kev"]:
        detail = f": {item['old']} -> {item['new']}" if item["change"] == "ransomware" else ""
        print(_clean(f"  {item['at'][:10]}  {item['cve']:<17} {words[item['change']]}{detail}  {item['name'] or ''}"))
    if not answer["kev"]:
        print("  no changes")
    print(f"\nBiggest EPSS rises, last {days} days")
    for item in answer["epss"]:
        before = "no score" if item["before"] is None else f"{item['before'] * 100:.1f}%"
        print(f"  {item['cve']:<17} {before:>8} -> {item['score'] * 100:.1f}%")
    if not answer["epss"]:
        print("  none")
    for key, feed in answer["feeds"].items():
        since = feed["history_since"]
        if not since or since > answer["since"]:
            print(f"\nTIB has followed {key.upper()} since {since[:10] if since else 'its next sync'}, so older changes are missing.")
    return 0


def status(source: api.Lookup, reports: list[imports.Report], folders: Sequence[str] = ()) -> int:
    print("Feeds")
    print("\n".join("  " + line for line in _feed_lines(source.status()["feeds"])))
    print("\nImport folder")
    for report in reports:
        cves = len({cve for cve, _, _ in report.findings})
        detail = f"NOT USED: {report.error}" if report.error else f"{cves} CVEs"
        if not report.error and not report.findings:
            detail = "no CVEs. Was it a vulnerability scan, without a severity filter?"
        if report.skipped:
            detail += f" ({report.skipped} entries without a CVE ID left out)"
        print(_clean(f"  {report.file}: {detail}"))
    for name in folders:
        print(_clean(f"  {name}/: not read, only files directly in the import folder are"))
    if not reports and not folders:
        print("  empty")
    print(f"\nVIB\n  {'configured' if collector.VIB_VICTORIAMETRICS_URL else 'not configured'}")
    return 0


def copy_out() -> int:
    if sys.stdout.isatty():
        print("Usage: make backup", file=sys.stderr)
        return 2
    backup.create(collector.DB_PATH, collector.VICTORIAMETRICS_URL, sys.stdout.buffer)
    return 0


def copy_in() -> int:
    backup.restore(collector.DB_PATH, collector.VICTORIAMETRICS_URL, sys.stdin.buffer)
    print("Restored. The graphs can take a minute to show it.")
    return 0


def main(args: list[str]) -> int:
    # A backup goes to standard output, so nothing else may.
    for handler in logging.getLogger().handlers:
        if isinstance(handler, logging.StreamHandler):
            handler.setStream(sys.stderr)
    if args in (["backup"], ["restore"]):
        try:
            return copy_out() if args == ["backup"] else copy_in()
        except (backup.BackupError, OSError) as e:
            print(f"{args[0].capitalize()} failed: {e}", file=sys.stderr)
            return 1
    source = api.Lookup(collector.DB_PATH, collector.FEED_MAX_AGE)
    if args[:1] == ["lookup"]:
        return lookup(source, args[1:])
    if args == ["status"]:
        return status(source, imports.read(collector.IMPORT_DIR), imports.subfolders(collector.IMPORT_DIR))
    if args[:1] == ["changes"] and len(args) <= 2:
        return changes(source, args[1] if len(args) == 2 else "7")
    print("Usage: cli.py lookup CVE... | cli.py status | cli.py changes [DAYS] | cli.py backup | cli.py restore", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

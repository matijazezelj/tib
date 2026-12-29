"""Commands for people: `python cli.py lookup CVE-2021-44228` and `python cli.py status`."""

import sys
from datetime import datetime, timezone
from typing import Sequence

import api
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
        if epss["scored"]:
            rank = "" if epss["percentile"] is None else f", higher than {epss['percentile'] * 100:.1f}% of CVEs"
            print(f"  Exploitation in the next 30 days (EPSS):  {epss['score'] * 100:.2f}%{rank}")
        else:
            print(f"  Exploitation in the next 30 days (EPSS):  {'no score' if epss['scored'] is False else 'unknown'}")
        print()
    if any(f["status"] != "fresh" or not f["complete"] for f in answer["feeds"].values()):
        print("Careful, the data is not fresh and complete:")
        print("\n".join("  " + line for line in _feed_lines(answer["feeds"])))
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


def main(args: list[str]) -> int:
    source = api.Lookup(collector.DB_PATH, collector.FEED_MAX_AGE)
    if args[:1] == ["lookup"]:
        return lookup(source, args[1:])
    if args == ["status"]:
        return status(source, imports.read(collector.IMPORT_DIR), imports.subfolders(collector.IMPORT_DIR))
    print("Usage: cli.py lookup CVE... | cli.py status", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

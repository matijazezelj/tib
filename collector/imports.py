"""Findings from files in the import folder: lists of CVE IDs and Trivy JSON reports."""

import json
import logging
import os
import re
from pathlib import Path
from typing import NamedTuple, Optional

import feeds

logger = logging.getLogger("tib")

MAX_FILES = 1000
MAX_BYTES = 128 * 1024 * 1024
# Each finding with an EPSS score becomes a time series.
MAX_FINDINGS = 100_000
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
CVE_IN_TEXT = re.compile(r"(?<![A-Za-z0-9])CVE-[0-9]{4}-[0-9]{4,19}(?![0-9])", re.IGNORECASE)


class ImportFailed(Exception):
    """Why a file cannot be used, in words for its owner."""


class Report(NamedTuple):
    file: str
    findings: frozenset = frozenset()  # (cve, asset, severity)
    skipped: int = 0  # lines or findings without a CVE ID
    modified: float = 0.0
    error: Optional[str] = None
    # Findings with a fixed package version, and without one. A finding is in both if only some of its
    # packages have a fix, and in neither if the file does not say.
    fixable: frozenset = frozenset()
    unfixable: frozenset = frozenset()


def _files(folder: Path) -> list[os.DirEntry]:
    try:
        with os.scandir(folder) as entries:
            # Not a file: nothing to import. Hidden files are what editors and macOS leave behind.
            return sorted((e for e in entries if not e.name.startswith(".") and not e.is_dir()
                           and Path(e.name).suffix.lower() != ".md"), key=lambda e: e.name)
    except FileNotFoundError:
        return []


def subfolders(folder: Path) -> list[str]:
    """Folders in the import folder. They are not read, which their owner may not expect."""
    try:
        with os.scandir(folder) as entries:
            return sorted(e.name for e in entries if not e.name.startswith(".") and e.is_dir())
    except OSError:
        return []


def signature(folder: Path) -> Optional[tuple]:
    """Changes when a file is added, removed or written to."""
    try:
        return tuple((e.name, e.stat().st_mtime_ns, e.stat().st_size) for e in _files(folder))
    except OSError:
        return None


def read(folder: Path) -> list[Report]:
    """Every file in the folder. One that cannot be used is there too, with its error."""
    try:
        entries = _files(folder)
    except OSError as e:
        return [Report(".", error=f"cannot read the folder: {type(e).__name__}")]
    reports = []
    left = MAX_FINDINGS
    for entry in entries[:MAX_FILES]:
        try:
            report = _read_file(entry)
            if len(report.findings) > left:
                raise ImportFailed(f"more than {MAX_FINDINGS} findings in the import folder")
        except ImportFailed as e:
            report = Report(entry.name, error=str(e))
        except PermissionError:
            report = Report(entry.name, error="no permission to read it, try: chmod a+r")
        except OSError as e:
            report = Report(entry.name, error=f"cannot read it: {type(e).__name__}")
        left -= len(report.findings)
        reports.append(report)
    if len(entries) > MAX_FILES:
        reports.append(Report(".", error=f"more than {MAX_FILES} files, the rest are ignored"))
    return reports


def _read_file(entry: os.DirEntry) -> Report:
    parse = {".txt": _parse_list, ".csv": _parse_list, ".json": _parse_trivy}.get(Path(entry.name).suffix.lower())
    if not parse:
        raise ImportFailed("not a .txt, .csv or .json file")
    if not entry.is_file():
        raise ImportFailed("not a regular file")
    with open(entry.path, "rb") as f:
        body = f.read(MAX_BYTES + 1)
        modified = os.fstat(f.fileno()).st_mtime
    if len(body) > MAX_BYTES:
        raise ImportFailed(f"larger than {MAX_BYTES // 1024 // 1024} MB")
    # PowerShell writes UTF-16 when it redirects a command's output.
    encoding = "utf-16" if body[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    return parse(entry.name, body.decode(encoding, "replace"))._replace(modified=modified)


def _parse_list(name: str, text: str) -> Report:
    findings, skipped = set(), 0
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        cves = CVE_IN_TEXT.findall(line)
        findings.update((cve.upper(), name, "UNKNOWN") for cve in cves)
        skipped += not cves
    if not findings:
        # An empty list is more likely a mistake than good news.
        raise ImportFailed("no CVE IDs in it")
    return Report(name, frozenset(findings), skipped)


def _parse_trivy(name: str, text: str) -> Report:
    try:
        report = json.loads(text)
    except (ValueError, RecursionError):
        raise ImportFailed("not valid JSON") from None
    if not isinstance(report, dict) or "SchemaVersion" not in report or not report.get("ArtifactName"):
        raise ImportFailed("not a Trivy JSON report")
    # Trivy leaves Results out when it found nothing it could check.
    results = report.get("Results") or []
    if not isinstance(results, list) or not all(isinstance(r, dict) for r in results):
        raise ImportFailed("not a Trivy JSON report")
    # Secrets and misconfigurations have results too, but say nothing about CVEs. A report with packages
    # and no vulnerabilities is taken as clean: Trivy does not record that it was not asked to look.
    if not any(r.get("Class") in ("os-pkgs", "lang-pkgs") or r.get("Vulnerabilities") for r in results):
        raise ImportFailed("no packages were checked for vulnerabilities in this report")
    asset = str(report["ArtifactName"])
    fixable, unfixable, skipped = set(), set(), 0
    try:
        for result in results:
            for vulnerability in result.get("Vulnerabilities") or []:
                cve = feeds.normalise_cve(vulnerability["VulnerabilityID"])
                severity = str(vulnerability.get("Severity")).upper()
                if cve:
                    (fixable if vulnerability.get("FixedVersion") else unfixable).add(
                        (cve, asset, severity if severity in SEVERITIES else "UNKNOWN"))
                else:
                    skipped += 1
    except (AttributeError, KeyError, TypeError):
        raise ImportFailed("not a Trivy JSON report") from None
    return Report(name, frozenset(fixable | unfixable), skipped, fixable=frozenset(fixable), unfixable=frozenset(unfixable))

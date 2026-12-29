"""End-to-end check of TIB with real containers, made-up feeds and a pretend VIB.

Uses its own Compose project, volumes and ports, and removes them afterwards. The container and
network names are fixed, so it refuses to run next to a live TIB stack. Needs only the standard
library and Docker.
"""

import base64
import gzip
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
FIXTURES = HERE / "fixtures"
VM = "http://127.0.0.1:18430"
API = "http://127.0.0.1:18431"
TOKEN = "smoke-test-token-0123456789"
GRAFANA = "http://127.0.0.1:13002"
PASSWORD = "smoke-test"
# TIB's own VictoriaMetrics doubles as VIB's: the metric names do not overlap.
VIB_URL = "http://tib-victoriametrics:8428"


class Failed(Exception):
    pass


def http(url, data=None, headers=None):
    request = urllib.request.Request(url, data=data, headers=headers or {})
    with urllib.request.urlopen(request, timeout=15) as response:
        return response.read()


def eventually(what, check, seconds=60):
    """Run check() until it returns without raising; its last error is the failure message."""
    deadline = time.monotonic() + seconds
    while True:
        try:
            return check()
        except (Failed, OSError, ValueError) as e:
            if time.monotonic() >= deadline:
                raise Failed(f"{what}: {e}") from e
            time.sleep(1)


def query(expr, base=VM, headers=None):
    params = urllib.parse.urlencode({"query": expr, "nocache": 1})
    body = json.loads(http(f"{base}/api/v1/query?{params}", headers=headers))
    return body["data"]["result"]


class Stack:
    def __init__(self, feeds: Path):
        self.feeds = feeds
        self.env = os.environ | {
            "COMPOSE_PROJECT_NAME": "tib-smoke",
            "SMOKE_FEEDS_DIR": str(feeds),
            "GRAFANA_ADMIN_PASSWORD": PASSWORD,
            "BIND_ADDR": "127.0.0.1",
            "VICTORIAMETRICS_PORT": "18430",
            "GRAFANA_PORT": "13002",
            "API_PORT": "18431",
            "TIB_API_TOKEN": TOKEN,
            "VICTORIAMETRICS_URL": VIB_URL,
            "VIB_VICTORIAMETRICS_URL": "",
            "SYNC_ON_STARTUP": "false",
            "KEV_FEED_URL": "http://tib-smoke-feeds:8000/kev.json",
            "EPSS_FEED_URL": "http://tib-smoke-feeds:8000/epss.csv.gz",
        }

    def compose(self, *args, **kwargs):
        # --env-file: ignore any local .env, so a run does not depend on the user's own setup.
        command = ["docker", "compose", "--project-directory", str(ROOT), "--env-file", os.devnull,
                   "-f", str(ROOT / "docker-compose.yml"), "-f", str(ROOT / "docker-compose.api.yml"), "-f", str(HERE / "docker-compose.yml"), *args]
        return subprocess.run(command, env=self.env, check=kwargs.pop("check", True), **kwargs)

    def sync(self, vib_url=VIB_URL):
        """One full sync, the way `make sync-now` does it."""
        self.compose("exec", "-T", "-e", f"VIB_VICTORIAMETRICS_URL={vib_url}",
                     "tib-collector", "python", "collector.py", "--once")

    def publish(self, name, content: bytes):
        """Replace a feed file in one step, so the server never serves half of it."""
        tmp = self.feeds / f".{name}.tmp"
        tmp.write_bytes(content)
        tmp.chmod(0o644)
        tmp.replace(self.feeds / name)


def refuse_live_stack():
    names = subprocess.run(["docker", "ps", "-a", "--format", "{{.Names}}"],
                           check=True, capture_output=True, text=True).stdout.split()
    live = sorted({"tib-collector", "tib-victoriametrics", "tib-grafana"} & set(names))
    if live:
        sys.exit(f"TIB containers already exist, run 'make down' first: {', '.join(live)}")


def vib_scan(findings, clean=(), gone=(), images=None, age=60):
    """Write what VIB pushes for a completed scan.

    findings: (cve, image, severity). clean: images scanned without findings. gone: findings of
    images that no longer exist, which VIB sets to 0. images: overrides the scanned image count.
    """
    ts = time.time() - age
    ms = int(ts * 1000)
    lines = [f'vib_cve_info{{image="{image}",cve_id="{cve}",package="p",severity="{severity}",'
             f'has_fix="true",host="local"}} {value} {ms}'
             for value, rows in ((7.5, findings), (0, gone)) for cve, image, severity in rows]
    scanned = {image for _, image, _ in findings} | set(clean)
    lines += [f'vib_scan_timestamp{{image="{image}",host="local"}} {ts} {ms}' for image in scanned]
    lines.append(f"vib_images_scanned_total {len(scanned) if images is None else images} {ms}")
    lines.append(f"vib_last_scan_timestamp {ts} {ms}")
    http(f"{VM}/api/v1/import/prometheus", "\n".join(lines).encode())

    def visible():
        rows = query("last_over_time(vib_last_scan_timestamp[8h])")
        if not rows or abs(float(rows[0]["value"][1]) - ts) > 1:
            raise Failed("the scan is not queryable yet")
    eventually("pretend VIB scan", visible)


def panels():
    """Panel title -> its queries, from the dashboards that ship."""
    boards = [json.loads(path.read_text()) for path in sorted((ROOT / "grafana/dashboards").glob("*.json"))]
    return {p["title"]: [t["expr"] for t in p["targets"]] for board in boards for p in board["panels"]}


def panel(title, index=0):
    """Ask Grafana, through the provisioned datasource, what a panel shows."""
    auth = base64.b64encode(f"admin:{PASSWORD}".encode()).decode()
    return query(panels()[title][index], f"{GRAFANA}/api/datasources/proxy/uid/tib-vm",
                 {"Authorization": f"Basic {auth}"})


def expect_value(title, expected, index=0, seconds=60):
    def check():
        rows = panel(title, index)
        got = [float(r["value"][1]) for r in rows]
        if len(got) != 1 or abs(got[0] - expected) > 1e-6:
            raise Failed(f"expected {expected}, got {got or 'no data'}")
    eventually(f"panel {title!r}", check, seconds)


def expect_cves(title, expected):
    def check():
        got = sorted((r["metric"].get("cve_id"), r["metric"].get("image")) for r in panel(title))
        if got != sorted(expected):
            raise Failed(f"expected {sorted(expected)}, got {got}")
    eventually(f"panel {title!r}", check)


UNKNOWN = -1  # what the tiles map to "Unknown"
HEADLINE = "Your Known-exploited CVEs"
HIGH_EPSS = "EPSS Above 50%"
EPSS_GRAPH = "CVEs With EPSS Above 50% Over Time"
KEV_TABLE = "Exposure to Known Exploited Vulnerabilities"
EPSS_TABLE = "Top CVEs by EPSS Score"


TREND = "Known-exploited CVEs Over Time"
APP1 = [("CVE-2099-0001", "app:1", "HIGH"), ("CVE-2099-0002", "app:1", "LOW"), ("CVE-2099-0004", "app:1", "CRITICAL")]
APP2 = [("CVE-2099-0001", "app:2", "HIGH")]


def expect_unknown():
    expect_value(HEADLINE, UNKNOWN)
    expect_value(HIGH_EPSS, UNKNOWN)
    expect("the graph has a gap", panel(EPSS_GRAPH), [])
    expect_cves(TREND, [])
    expect_cves(KEV_TABLE, [])
    expect_cves(EPSS_TABLE, [])


def ask(path, data=None, token=TOKEN):
    """Status and JSON body of an API request."""
    try:
        return 200, json.loads(http(f"{API}{path}", data, {"Authorization": f"Bearer {token}"}))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def expect(what, got, expected):
    if got != expected:
        raise Failed(f"{what}: expected {expected}, got {got}")


def check_api_before_first_sync(stack):
    print("== The API runs, but has no data yet", flush=True)
    eventually("API", lambda: http(f"{API}/healthz"))
    expect("readiness", ask("/readyz")[0], 503)
    status, body = ask("/api/v1/cves/CVE-2099-0001")
    expect("lookup", (status, body["results"]["CVE-2099-0001"]["kev"]), (200, {"listed": None, "removed": None}))
    without_token = subprocess.run(
        ["docker", "compose", "--project-directory", str(ROOT), "--env-file", os.devnull, "-f",
         str(ROOT / "docker-compose.yml"), "-f", str(ROOT / "docker-compose.api.yml"), "config", "-q"],
        env=stack.env | {"TIB_API_TOKEN": ""}, capture_output=True)
    if without_token.returncode == 0:
        raise Failed("the API can be published without a token")


def check_api(stack):
    print("== The API answers from the synced feeds", flush=True)
    expect("readiness", ask("/readyz")[0], 200)
    expect("a wrong token", ask("/api/v1/status", token="wrong")[0], 401)
    status, body = ask("/api/v1/enrich", b'{"cves": ["cve-2099-0001", "CVE-2099-0005", "GHSA-x"]}')
    expect("status", status, 200)
    results = {cve: (r["kev"]["listed"], r["epss"]["score"]) for cve, r in body["results"].items()}
    expect("results", results, {"CVE-2099-0001": (True, 0.91), "CVE-2099-0005": (False, 0.001)})
    expect("invalid", body["invalid"], ["GHSA-x"])
    expect("feeds", {f: s["status"] for f, s in body["feeds"].items()}, {"kev": "fresh", "epss": "fresh"})


def check_no_scan_yet(stack):
    print("== VIB has never finished a scan", flush=True)
    stack.sync()
    expect_value("Total KEV Catalog", 3)
    expect_unknown()


def check_matches(stack):
    print("== VIB reports exploited CVEs", flush=True)
    vib_scan(APP1 + APP2, age=300)
    stack.sync()
    expect_value(HEADLINE, 2)
    expect_value(TREND, 2)
    expect_value(HIGH_EPSS, 2)  # one of them is in two images
    expect_value(EPSS_GRAPH, 2)
    exploited = [("CVE-2099-0001", "app:1"), ("CVE-2099-0001", "app:2"), ("CVE-2099-0002", "app:1")]
    expect_cves(KEV_TABLE, exploited)
    expect_cves(EPSS_TABLE, exploited + [("CVE-2099-0004", "app:1")])
    # The table sorts by this number, and shows it as the severity's name.
    ranks = {(r["metric"]["severity"], float(r["value"][1])) for r in panel(KEV_TABLE)}
    expect("severity ranks", ranks, {("HIGH", 4), ("LOW", 2)})


def epss(scores=()):
    """The EPSS fixture, scored just now, with some scores replaced."""
    text = (FIXTURES / "epss.csv").read_text().replace(
        "2026-12-01T12:00:00Z", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    for old, new in scores:
        assert old in text
        text = text.replace(old, new)
    return gzip.compress(text.encode())


def expect_feeds(fresh, up):
    def check():
        for name, expected in (("tib_feed_fresh", fresh), ("tib_feed_up", up)):
            got = {r["metric"]["feed"]: int(r["value"][1]) for r in query(f"last_over_time({name}[8h])")}
            if got != expected:
                raise Failed(f"{name}: expected {expected}, got {got}")
    eventually("feed status", check)


def check_broken_feed(stack):
    print("== KEV serves an error page, EPSS raises a score", flush=True)
    expect_feeds({"cisa-kev": 1, "epss": 1}, {"cisa-kev": 1, "epss": 1})
    stack.publish("kev.json", b"<html>Down for maintenance</html>")
    stack.publish("epss.csv.gz", epss([("CVE-2099-0002,0.20000", "CVE-2099-0002,0.70000")]))
    stack.sync()
    expect_feeds({"cisa-kev": 1, "epss": 1}, {"cisa-kev": 0, "epss": 1})
    expect_value("Total KEV Catalog", 3)
    expect_value(HEADLINE, 2)
    expect_value(HIGH_EPSS, 3)
    expect_value(EPSS_GRAPH, 3)
    expect("last try", {r["metric"]["feed"]: r["value"][1] for r in panel("Feed Health", 1)}, {"cisa-kev": "0", "epss": "1"})


def check_new_kev_entry(stack):
    print("== KEV is back and lists a CVE that VIB already found", flush=True)
    catalog = json.loads((FIXTURES / "kev.json").read_text())
    catalog["vulnerabilities"].append(catalog["vulnerabilities"][1] | {"cveID": "CVE-2099-0004"})
    catalog |= {"count": 4, "catalogVersion": "2026.12.02",
                "dateReleased": time.strftime("%Y-%m-%dT%H:%M:%S.0000Z", time.gmtime())}
    stack.publish("kev.json", json.dumps(catalog).encode())
    stack.sync()
    expect_feeds({"cisa-kev": 1, "epss": 1}, {"cisa-kev": 1, "epss": 1})
    expect_value(HEADLINE, 3)
    changes = ask("/api/v1/changes?days=3650")[1]
    expect("KEV changes", [(c["cve"], c["change"]) for c in changes["kev"]], [("CVE-2099-0004", "added")])
    expect("EPSS rises", changes["epss"], [{"cve": "CVE-2099-0002", "before": 0.2, "score": 0.7}])
    if "CVE-2099-0004" not in cli("changes", "3650"):
        raise Failed("make changes does not show the new KEV entry")


def check_feeds_dashboard(stack):
    print("== The dashboard about the feeds themselves", flush=True)
    for title, expected in (("KEV Entries", 4), ("Used in Ransomware", 1), ("CVEs With EPSS Score", 5), ("EPSS of 50% or More", 3)):
        expect_value(title, expected)
    for title, index, label, expected in (
        ("Vendors With the Most KEV Entries", 0, "vendor", {"Example": 3, 'Example "Quoted" Vendor': 1}),
        ("CVEs per EPSS Score Range", 0, "score", {"0-1%": 2}),
        ("CVEs per EPSS Score Range", 3, "score", {"50-90%": 2}),
        ("CVEs per EPSS Score Range", 4, "score", {"90-100%": 1}),
        ("Newest KEV Entries", 0, "cve_id", {f"CVE-2099-000{i}": 1796083200000 for i in (1, 2, 3, 4)}),
        ("Biggest EPSS Rises, Last 7 Days", 0, "cve_id", {"CVE-2099-0002": 0.2}),
        ("Biggest EPSS Rises, Last 7 Days", 1, "cve_id", {"CVE-2099-0002": 0.7}),
        ("KEV Changes, Last 7 Days", 0, "change", {"added": 1, "removed": 0, "ransomware": 0}),
        ("Feed Health", 0, "feed", {"cisa-kev": 1, "epss": 1}),
        ("Feed Health", 1, "feed", {"cisa-kev": 1, "epss": 1}),
    ):
        def check():
            expect(title, {r["metric"][label]: float(r["value"][1]) for r in panel(title, index)}, expected)
        eventually("dashboard", check)


def check_unreachable(stack):
    print("== VIB is unreachable", flush=True)
    stack.sync(vib_url="http://127.0.0.1:1")
    expect_unknown()


def check_failed_image(stack):
    print("== app:1 is fixed, and VIB could not scan app:2", flush=True)
    vib_scan([], clean=["app:1"], age=200)
    stack.sync()
    expect_value(HEADLINE, 1)
    expect_cves(KEV_TABLE, [("CVE-2099-0001", "app:2")])


def check_no_images(stack):
    print("== app:2 is gone, and VIB found no images", flush=True)
    vib_scan([], gone=APP2, images=0, age=100)
    stack.sync()
    expect_unknown()


def check_clean(stack):
    print("== VIB finds nothing", flush=True)
    vib_scan([], clean=["app:1"], age=10)
    stack.sync()
    expect_value(HEADLINE, 0)
    expect_value(HIGH_EPSS, 0)
    expect_value(EPSS_GRAPH, 0)
    expect_cves(KEV_TABLE, [])


def check_imports(stack):
    print("== Without VIB: files in the import folder", flush=True)
    # The service itself has to notice the files, and it has no VIB configured.
    folder = stack.feeds / "imports"
    trivy = {"SchemaVersion": 2, "ArtifactName": "shop:1", "Results": [{"Class": "os-pkgs", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2099-0001", "Severity": "CRITICAL"}, {"VulnerabilityID": "GHSA-x", "Severity": "LOW"}]}]}
    (folder / "shop.json").write_text(json.dumps(trivy))
    (folder / "todo.txt").write_text("# from the audit\nCVE-2099-0002, mail server\n")
    expect_value(HEADLINE, 2, seconds=90)
    expect_value(HIGH_EPSS, 2)
    expect_cves(KEV_TABLE, [("CVE-2099-0001", "shop:1"), ("CVE-2099-0002", "todo.txt")])

    print("== VIB and the import folder together", flush=True)
    vib_scan(APP2, clean=["app:1"], age=5)
    stack.sync()
    expect_value(HEADLINE, 2)
    expect_value(HIGH_EPSS, 2)
    expect_cves(KEV_TABLE, [("CVE-2099-0001", "app:2"), ("CVE-2099-0001", "shop:1"), ("CVE-2099-0002", "todo.txt")])

    expect("fixes", {r["metric"]["image"]: r["metric"]["fix_available"] for r in panel(KEV_TABLE)},
           {"app:2": "Yes", "shop:1": "No", "todo.txt": "Unknown"})

    print("== One of the files is damaged", flush=True)
    (folder / "shop.json").write_text("{")
    stack.sync(vib_url="")
    expect_value(HEADLINE, UNKNOWN)
    expect_value(HIGH_EPSS, UNKNOWN)
    expect("the graph has a gap", panel(EPSS_GRAPH), [])
    expect_cves(KEV_TABLE, [("CVE-2099-0002", "todo.txt")])
    status = cli("status")
    if "shop.json: NOT USED: not valid JSON" not in status or "todo.txt: 1 CVEs" not in status:
        raise Failed(f"unexpected status output:\n{status}")
    found = cli("lookup", "cve-2099-0001")
    if "Known exploited (KEV):  yes" not in found or "91.00%" not in found:
        raise Failed(f"unexpected lookup output:\n{found}")


def cli(*args):
    return subprocess.run(["docker", "exec", "tib-collector", "python", "/app/cli.py", *args],
                          check=True, capture_output=True, text=True).stdout


def check_lockdown(stack):
    print("== The containers are locked down", flush=True)
    for name in ("tib-collector", "tib-victoriametrics", "tib-grafana"):
        host = json.loads(subprocess.run(["docker", "inspect", name], check=True, capture_output=True).stdout)[0]["HostConfig"]
        expect(name, (host["ReadonlyRootfs"], host["CapDrop"], host["CapAdd"], host["SecurityOpt"]),
               (True, ["ALL"], None, ["no-new-privileges:true"]))
    expect("the collector's user", subprocess.run(["docker", "exec", "tib-collector", "id", "-u"], check=True,
                                                  capture_output=True, text=True).stdout.strip(), "10001")


def check_backup(stack):
    print("== Backup, new volumes, restore", flush=True)
    before = ask("/api/v1/changes?days=3650")[1]

    def samples():
        lines = http(f"{VM}/api/v1/export?match[]=tib_kev_total").splitlines()
        found = [pair for line in map(json.loads, lines) for pair in zip(line["timestamps"], line["values"])]
        expect("samples that are there twice", len(found) - len(set(found)), 0)
        return dict(found)
    history = samples()
    if not history:
        raise Failed("no metrics to back up")
    saved = subprocess.run(["docker", "exec", "tib-collector", "python", "/app/cli.py", "backup"],
                           check=True, capture_output=True).stdout
    stack.compose("down", "-v", capture_output=True)
    # What a volume from a TIB that ran as root looks like, plus what a killed backup leaves behind.
    stack.compose("run", "--rm", "--no-deps", "-T", "tib-data-owner", "sh", "-ec",
                  "chown 0:0 /data; touch /data/old; mkdir -m 700 /data/.backup-killed; "
                  "chown 10001:10001 /data/.backup-killed", capture_output=True)
    stack.compose("up", "-d", capture_output=True)
    eventually("VictoriaMetrics", lambda: http(f"{VM}/health"))
    eventually("API", lambda: http(f"{API}/healthz"))
    eventually("Grafana", lambda: http(f"{GRAFANA}/api/health"), 120)
    owners = subprocess.run(["docker", "exec", "tib-collector", "find", "/data", "!", "-user", "10001"],
                            check=True, capture_output=True, text=True).stdout
    expect("files that still belong to root", owners, "")

    def restore(content):
        done = subprocess.run(["docker", "exec", "-i", "tib-collector", "python", "/app/cli.py", "restore"],
                              input=content, capture_output=True)
        print(f"   {(done.stdout + done.stderr).decode().strip()}", flush=True)
        return done.returncode
    expect("restoring half a backup", restore(saved[:len(saved) // 2]), 1)
    expect("readiness", ask("/readyz")[0], 503)
    expect("restoring the backup", restore(saved), 0)
    expect("restoring it again", restore(saved), 0)
    after = ask("/api/v1/changes?days=3650")[1]
    for key in ("snapshot_id", "kev", "epss"):
        expect(key, after[key], before[key])
    expect_value("Total KEV Catalog", 4)

    def metrics_are_back():
        now = samples()
        expect("restored metrics", {t: now.get(t) for t in history}, history)
    eventually("metrics", metrics_are_back)


def check_service(stack):
    print("== The long-running collector stays up", flush=True)
    state = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}} {{.RestartCount}}", "tib-collector"],
                           check=True, capture_output=True, text=True).stdout.strip()
    if state != "true 0":
        raise Failed(f"tib-collector is not staying up: running, restarts = {state}")

    def healthy():
        expect("health check", subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Health.Status}}", "tib-collector"],
            check=True, capture_output=True, text=True).stdout.strip(), "healthy")
    eventually("tib-collector", healthy)
    stack.compose("stop", "tib-collector")
    code = subprocess.run(["docker", "inspect", "-f", "{{.State.ExitCode}}", "tib-collector"],
                          check=True, capture_output=True, text=True).stdout.strip()
    if code != "0":
        raise Failed(f"tib-collector did not stop cleanly: exit code {code}")


def main():
    refuse_live_stack()
    # Inside the repo: Docker may not share the system temp directory.
    feeds = Path(tempfile.mkdtemp(prefix=".smoke-feeds-", dir=ROOT))
    feeds.chmod(0o755)
    (feeds / "imports").mkdir()
    stack = Stack(feeds)
    try:
        stack.publish("kev.json", (FIXTURES / "kev.json").read_bytes())
        stack.publish("epss.csv.gz", epss())
        stack.compose("up", "-d", "--build")
        eventually("VictoriaMetrics", lambda: http(f"{VM}/health"))
        eventually("Grafana", lambda: http(f"{GRAFANA}/api/health"), 120)
        for check in (check_api_before_first_sync, check_no_scan_yet, check_api, check_matches, check_broken_feed, check_new_kev_entry,
                      check_feeds_dashboard, check_unreachable, check_failed_image, check_no_images, check_clean, check_imports,
                      check_lockdown, check_backup):
            check(stack)
        check_service(stack)
    except (Failed, subprocess.CalledProcessError) as e:
        stack.compose("logs", "--tail", "60", check=False)
        sys.exit(f"Smoke test FAILED: {e}")
    finally:
        stack.compose("down", "-v", "--remove-orphans", "--rmi", "local", check=False, capture_output=True)
        shutil.rmtree(feeds, ignore_errors=True)
    print("Smoke test passed")


if __name__ == "__main__":
    main()

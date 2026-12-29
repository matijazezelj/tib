# Imports

Put files here to check them against CISA KEV and EPSS, with or without VIB. Subfolders are not read.

| File | Contents |
|---|---|
| `*.txt`, `*.csv` | CVE IDs, anywhere in the text. Lines starting with `#` are ignored |
| `*.json` | A Trivy report: `trivy image --format json --output imports/nginx.json nginx:1.25.1` |

Scan for vulnerabilities, and without `--severity`: Trivy's report does not say what was left out, so a report without findings counts as clean. `make status` points those out.

TIB notices a change within a minute. In the dashboard, a Trivy report appears under the name of what it scanned, and a list under its file name. `make status` shows how each file was read.

A file stays in the count until you remove or replace it, so an old report keeps reporting old findings. The folder can hold 1,000 files of up to 128 MB, with 100,000 findings in total.

TIB does not run as root, so on Linux TIB needs access to the folder and its files: `chmod a+rx imports` and `chmod a+r imports/*`.

If TIB cannot read a file, the dashboard shows "Unknown" instead of a count that leaves that file out.

Git ignores everything in this folder except this page.

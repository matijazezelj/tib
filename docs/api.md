# TIB API

Ask what CISA KEV and EPSS say about a CVE, and how far you can trust the answer. The API is read-only and holds public feed data only: nothing about your images, hosts or findings.

## Reaching it

The collector listens on port 8080 of TIB's Docker network. **By default it is not published on the host.**

| From | Address | Token |
|---|---|---|
| A container on the `tib` network | `http://tib-collector:8080` | Only if you set `TIB_API_TOKEN` |
| The Docker host | `http://127.0.0.1:8431` | Required |
| Another machine | Your TLS proxy in front of the host port | Required |

To publish it on the host:

```bash
echo "TIB_API_TOKEN=$(openssl rand -hex 32)" >> .env
docker compose -f docker-compose.yml -f docker-compose.api.yml up -d
```

Compose refuses to start this way without a token. `API_PORT` changes the port. The API speaks plain HTTP, so the token is readable on the wire: use a TLS proxy for other machines.

Send the token as `Authorization: Bearer <token>`. `/healthz` and `/readyz` never need one.

## Endpoints

| Endpoint | Answer |
|---|---|
| `GET /healthz` | 200 while the service runs |
| `GET /readyz` | 200 once both feeds have data, 503 before that. Stale data still counts as ready |
| `GET /api/v1/status` | The state of the feeds |
| `GET /api/v1/cves/{cve}` | One CVE |
| `POST /api/v1/enrich` | Up to 10,000 CVEs, in a body of at most 1 MiB |

```bash
curl -H "Authorization: Bearer $TIB_API_TOKEN" -d '{"cves": ["CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q"]}' \
  http://127.0.0.1:8431/api/v1/enrich
```

```json
{
  "schema_version": 1,
  "snapshot_id": "5f0c2a9be1d34c77",
  "feeds": {
    "kev": {
      "status": "fresh", "complete": true, "entries": 1870, "version": "2026.12.28",
      "published": "2026-12-28T18:50:03.386100+00:00", "last_success": "2026-12-28T22:19:46+00:00",
      "last_attempt": "2026-12-28T22:19:46+00:00", "last_error": null
    },
    "epss": { "status": "fresh", "complete": true, "...": "the same fields" }
  },
  "results": {
    "CVE-2021-44228": {
      "kev": {
        "listed": true, "vendor": "Apache", "product": "Log4j2", "name": "...", "description": "...",
        "date_added": "2021-12-10", "due_date": "2021-12-24", "required_action": "...",
        "ransomware": "Known", "forensic_triage": "No", "cwes": ["CWE-20", "CWE-400", "CWE-502"], "notes": "..."
      },
      "epss": { "scored": true, "score": 0.99999, "percentile": 1.0 }
    }
  },
  "invalid": ["GHSA-jfh8-c2jp-5v3q"]
}
```

`GET /api/v1/cves/{cve}` returns the same, without `invalid`. A CVE that neither feed knows is still a 200.

## Reading the answer

**`listed` and `scored` have three values.** `true` and `false` are statements from the feed. `null` means TIB cannot tell, because the feed was never loaded or is not complete. Do not treat `null` as "not exploited".

**Check `status` as well.** An answer from a stale feed is what the feed said back then.

| Field | Meaning |
|---|---|
| `status` | `fresh`, `stale` (not confirmed recently, or the source stopped publishing) or `unavailable` (never loaded) |
| `complete` | False if the feed was never loaded, had records without a usable CVE ID, or was loaded by an older TIB and not refreshed since |
| `published`, `version` | What the source says about its own data |
| `last_success` | When TIB last confirmed the data, also if it had not changed |
| `last_error` | Why the last refresh failed. TIB keeps serving the last good data |
| `snapshot_id` | Changes when the data of either feed changes. All results in one answer come from the same snapshot |
| `score` | EPSS: the estimated probability of exploitation in the next 30 days, from 0 to 1. Not a severity |
| `percentile` | EPSS: the share of all CVEs with the same or a lower score |
| `due_date` | CISA's deadline for US federal agencies |
| `ransomware`, `forensic_triage` | CISA's own wording |
| `invalid` | Entries of the request that are not CVE IDs. The others are still answered |

For more than 10,000 CVEs, send several requests and compare their `snapshot_id`. If it changed in between, ask again for the earlier ones.

IDs are matched regardless of case and returned in upper case.

## Errors

Errors are `{"error": "..."}` with status 400 (malformed), 401 (token), 404, 411 (no `Content-Length`), 413 (too large), 500, 501 (method), or 503 with `Retry-After` when more than 16 requests run at once.

## Compatibility

New fields can appear at any time, so ignore the ones you do not know. A change that would break a client gets a new `schema_version` and path.

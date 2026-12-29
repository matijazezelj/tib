# Contributing

PRs and issues welcome. Ground rules:

1. **One concern per PR.** Collector changes separate from dashboard changes.
2. **No new external API dependencies** without a discussion issue first. TIB's value is zero-account-required feeds.
3. **A failed check is not a clean result.** When TIB cannot tell, it says "Unknown", never 0.
4. **Run the tests.** CI runs both too:

   ```bash
   pip install -r collector/requirements.txt
   make test    # unit tests
   make smoke   # the real containers with made-up feeds. Stop your own TIB first
   ```

5. **Dashboard changes:** export the JSON from Grafana and replace the file in `grafana/dashboards/`. The smoke test finds panels by their title.
6. **Database changes:** add a step to the end of `MIGRATIONS` in `collector/storage.py`. Never change one that was released.

## Dev setup

```bash
cp .env.example .env    # then set GRAFANA_ADMIN_PASSWORD
make up                 # also rebuilds the collector after a change
docker logs -f tib-collector
```

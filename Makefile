.PHONY: up down restart logs build clean sync-now refresh lookup status changes backup restore test smoke

# Also rebuilds the collector if its code changed
up:
	docker compose up -d

down:
	docker compose down

restart:
	docker compose restart

build:
	docker compose build --no-cache

logs:
	docker compose logs -f

sync-now refresh:
	docker exec tib-collector python /app/collector.py --once

# make lookup CVE=CVE-2021-44228, or several: CVE="CVE-2021-44228 CVE-2023-4863"
lookup:
	@docker exec tib-collector python /app/cli.py lookup $(CVE)

# How fresh the feeds are, and what was read from the import folder
status:
	@docker exec tib-collector python /app/cli.py status

# New in KEV and the biggest EPSS rises: make changes, or make changes DAYS=30
changes:
	@docker exec tib-collector python /app/cli.py changes $(DAYS)

# The database (feeds and history) and TIB's metrics. Works while TIB runs.
backup:
	@mkdir -p backups && umask 077 && file=backups/tib-$$(date +%Y%m%d-%H%M%S).tar.gz && \
	  if docker exec tib-collector python /app/cli.py backup > $$file.part; \
	  then mv $$file.part $$file && echo "Saved $$file"; else rm -f $$file.part; exit 1; fi

# make restore FILE=backups/tib-....tar.gz   Replaces the database, and adds the metrics to what is there.
restore:
	@test -f "$(FILE)" || { echo "Usage: make restore FILE=backups/tib-....tar.gz"; exit 2; }
	@docker exec -i tib-collector python /app/cli.py restore < "$(FILE)"
	@echo "Getting the current feeds, since those in a backup can be old:"
	@docker exec tib-collector python /app/collector.py --once

clean:
	docker compose down -v --rmi local

test:
	python3 -m unittest discover -s collector/tests -v

# Real containers, made-up feeds. Needs the normal stack to be down.
smoke:
	python3 tests/smoke/smoke.py

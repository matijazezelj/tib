.PHONY: up down restart logs build clean sync-now refresh lookup status changes test smoke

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

clean:
	docker compose down -v --rmi local

test:
	python3 -m unittest discover -s collector/tests -v

# Real containers, made-up feeds. Needs the normal stack to be down.
smoke:
	python3 tests/smoke/smoke.py

.PHONY: up down restart logs build clean sync-now test smoke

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

sync-now:
	docker exec tib-collector python /app/collector.py --once

clean:
	docker compose down -v --rmi local

test:
	python3 -m unittest discover -s collector/tests -v

# Real containers, made-up feeds. Needs the normal stack to be down.
smoke:
	python3 tests/smoke/smoke.py

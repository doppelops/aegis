#!/usr/bin/env bash
# Runs the event history tests against real databases in throwaway containers (ADR-0014):
# Postgres, MySQL, MariaDB and ClickHouse. Not part of make check. Needs docker.
set -euo pipefail

PG=aegis-test-pg MY=aegis-test-mysql MA=aegis-test-mariadb CH=aegis-test-clickhouse
cleanup() { docker rm -f "$PG" "$MY" "$MA" "$CH" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup

docker run -d --rm --name "$PG" -e POSTGRES_USER=aegis -e POSTGRES_PASSWORD=test -e POSTGRES_DB=aegis \
	-p 127.0.0.1:55432:5432 docker.io/library/postgres:17-alpine >/dev/null
docker run -d --rm --name "$MY" -e MYSQL_ROOT_PASSWORD=root -e MYSQL_USER=aegis -e MYSQL_PASSWORD=test -e MYSQL_DATABASE=aegis \
	-p 127.0.0.1:53306:3306 docker.io/library/mysql:8.4 >/dev/null
docker run -d --rm --name "$MA" -e MARIADB_ROOT_PASSWORD=root -e MARIADB_USER=aegis -e MARIADB_PASSWORD=test -e MARIADB_DATABASE=aegis \
	-p 127.0.0.1:53307:3306 docker.io/library/mariadb:11 >/dev/null
docker run -d --rm --name "$CH" -e CLICKHOUSE_USER=aegis -e CLICKHOUSE_PASSWORD=test -e CLICKHOUSE_DB=aegis \
	-p 127.0.0.1:59000:9000 docker.io/clickhouse/clickhouse-server:latest >/dev/null

# Wait until each accepts TCP logins (the MySQL images run a socket-only server while they set up).
wait_for() {
	local name=$1; shift
	for _ in $(seq 1 120); do
		if docker exec "$name" "$@" >/dev/null 2>&1; then return 0; fi
		sleep 1
	done
	echo "$name did not start" >&2; docker logs "$name" | tail -20 >&2; return 1
}
wait_for "$PG" psql -h 127.0.0.1 -U aegis -d aegis -c 'select 1'
wait_for "$MY" mysql -h127.0.0.1 --protocol=TCP -uaegis -ptest aegis -e 'select 1'
wait_for "$MA" mariadb -h127.0.0.1 --protocol=TCP -uaegis -ptest aegis -e 'select 1'
# ClickHouse restarts once after creating the database: wait for 5 answers in a row.
for _ in 1 2 3 4 5; do wait_for "$CH" clickhouse-client --user aegis --password test --query 'select 1'; sleep 1; done
# a second user whose password holds ? and / (DSN parsing)
docker exec "$MY" mysql -uroot -proot -e "CREATE USER 'odd'@'%' IDENTIFIED BY 'p?ss/w@rd'; GRANT ALL ON aegis.* TO 'odd'@'%';" 2>/dev/null

AEGIS_TEST_POSTGRES_DSN='postgres://aegis:test@127.0.0.1:55432/aegis?sslmode=disable' \
AEGIS_TEST_MYSQL_DSN='aegis:test@tcp(127.0.0.1:53306)/aegis' \
AEGIS_TEST_MARIADB_DSN='aegis:test@tcp(127.0.0.1:53307)/aegis' \
AEGIS_TEST_CLICKHOUSE_DSN='clickhouse://aegis:test@127.0.0.1:59000/aegis' \
AEGIS_TEST_MYSQL_ODD_DSN='odd:p?ss/w@rd@tcp(127.0.0.1:53306)/aegis' \
	go test -race -count=1 -v ./internal/events/sqlhistory/... "$@" | grep -E '^(ok|FAIL|PASS)|--- (PASS|FAIL)|_test.go'

// Package drivers registers the database/sql drivers the SQL event history uses (ADR-0014). It is
// the only package that imports them, so they stay isolated (depguard). Each driver is in its own
// file and a build tag leaves it out of a slim build: aegis_no_sqlite, aegis_no_postgres,
// aegis_no_mysql, aegis_no_clickhouse. Choosing a backend whose driver was left out is an error at
// startup.
package drivers

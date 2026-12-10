# Event history migrations (goose)

One folder per database, one numbered file per change, run in order by
[goose](https://github.com/pressly/goose) when Aegis first connects. `{{prefix}}` is replaced with
`events.history.table_prefix` (default `aegis_`) before goose reads the files.

Rules:
- Never edit a file that has been released; add the next number instead.
- Each change needs a file in every folder, with the same number.
- ClickHouse migrations must be idempotent (`IF NOT EXISTS` on tables, columns and indexes): goose
  has no lock for ClickHouse, so two instances starting together can both run them.
- goose records what ran in `{{prefix}}goose_db_version`. Aegis refuses to write to tables that a
  newer Aegis migrated further than it knows.

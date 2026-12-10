package sqlhistory_test

import (
	"context"
	"database/sql"
	"testing"

	"github.com/doppelops/aegis/pkg/engine"
)

// The network name and datacenter flag come back from queries, and sit in their own columns for
// people who query the tables directly.
func TestNetworkColumns(t *testing.T) {
	for name, o := range backends(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			if name == "sqlite" {
				o.Prefix = "aegis_" // a known table name for the raw query below
			}
			h := open(t, o, &clock{now: t0})
			ev := engine.Event{Kind: engine.EventRequestDenied, Timestamp: t0, Host: "shop.example", ASN: 64500, ASNOrg: "Test Cloud", Datacenter: true}
			if err := h.WriteBatch(ctx, []engine.Event{ev}); err != nil {
				t.Fatal(err)
			}
			got, err := h.QueryEvents(ctx, engine.EventQuery{Limit: 10})
			if err != nil || len(got) != 1 || got[0].ASNOrg != "Test Cloud" || !got[0].Datacenter {
				t.Fatalf("QueryEvents = %+v, %v", got, err)
			}
			if name == "sqlite" {
				checkNetworkColumns(t, o.DSN)
			}
		})
	}
}

func checkNetworkColumns(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var org string
	var datacenter bool
	row := db.QueryRowContext(context.Background(), "SELECT asn_org, datacenter FROM aegis_events")
	if err := row.Scan(&org, &datacenter); err != nil || org != "Test Cloud" || !datacenter {
		t.Fatalf("columns = %q, %v, %v", org, datacenter, err)
	}
}

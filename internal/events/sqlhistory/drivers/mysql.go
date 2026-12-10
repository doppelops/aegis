//go:build !aegis_no_mysql

package drivers

import (
	"time"

	"github.com/go-sql-driver/mysql" // driver "mysql", also MariaDB

	"github.com/doppelops/aegis/internal/events/sqlhistory"
)

func init() {
	sqlhistory.RegisterDSNNormalizer("mysql", mysqlDSN)
}

// mysqlDSN sets parseTime=true (goose's lock reads times) and loc=UTC (stored times are UTC) with the
// driver's own parser, so passwords holding ? or / and unix sockets survive. The parser's error
// never includes the connection string.
func mysqlDSN(dsn string) (string, error) {
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		return "", err
	}
	cfg.ParseTime, cfg.Loc = true, time.UTC
	return cfg.FormatDSN(), nil
}

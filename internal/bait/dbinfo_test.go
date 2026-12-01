package bait

import (
	"database/sql"
	"encoding/binary"
	"os"
	"sort"
	"testing"

	_ "github.com/mattn/go-sqlite3" // SQLite driver (ADR 0012)
)

// dbInfo is what a stealer, or a careful analyst, can see of a SQLite file
// without decrypting anything: the header, the schema and the meta table.
// The Chromium reference test (chromeref) records it for a profile made by
// a real browser; the generator tests compare against it.
type dbInfo struct {
	PageSize     int               `json:"page_size"`
	WriteVersion byte              `json:"write_version"` // header byte 18: 1 legacy (rollback journal), 2 WAL
	ReadVersion  byte              `json:"read_version"`  // header byte 19
	Reserved     byte              `json:"reserved"`      // header byte 20
	AutoVacuum   uint32            `json:"auto_vacuum"`   // header bytes 52–55: largest root page, 0 if off
	Encoding     uint32            `json:"encoding"`      // header bytes 56–59: 1 UTF-8
	UserVersion  uint32            `json:"user_version"`  // header bytes 60–63
	AppID        uint32            `json:"application_id"`
	PageCount    uint32            `json:"page_count"`     // header bytes 28–31
	FreePages    uint32            `json:"freelist_pages"` // header bytes 36–39
	SQLite       uint32            `json:"sqlite_version"` // header bytes 96–99: the library that last wrote it
	Created      []string          `json:"created"`        // tables and indexes in rootpage order
	Schema       []string          `json:"schema"`         // "type name: sql", sorted
	Meta         map[string]string `json:"meta,omitempty"`
	Integrity    string            `json:"integrity"`
	Rows         map[string]int    `json:"rows"`
}

// inspectDB reads path's header and opens it read-only.
func inspectDB(t *testing.T, path string) dbInfo {
	t.Helper()
	f, err := os.Open(path) //nolint:gosec // test input
	if err != nil {
		t.Fatal(err)
	}
	h := make([]byte, 100)
	_, err = f.Read(h)
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if string(h[:16]) != "SQLite format 3\x00" {
		t.Fatalf("%s: not a SQLite 3 file", path)
	}
	info := dbInfo{
		PageSize:     int(binary.BigEndian.Uint16(h[16:18])),
		WriteVersion: h[18],
		ReadVersion:  h[19],
		Reserved:     h[20],
		AutoVacuum:   binary.BigEndian.Uint32(h[52:56]),
		Encoding:     binary.BigEndian.Uint32(h[56:60]),
		UserVersion:  binary.BigEndian.Uint32(h[60:64]),
		AppID:        binary.BigEndian.Uint32(h[68:72]),
		PageCount:    binary.BigEndian.Uint32(h[28:32]),
		FreePages:    binary.BigEndian.Uint32(h[36:40]),
		SQLite:       binary.BigEndian.Uint32(h[96:100]),
		Rows:         map[string]int{},
	}
	if info.PageSize == 1 {
		info.PageSize = 65536
	}
	db, err := sql.Open("sqlite3", "file:"+path+"?mode=ro&immutable=1")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := db.QueryRowContext(t.Context(), "PRAGMA integrity_check").Scan(&info.Integrity); err != nil {
		t.Fatal(err)
	}
	rows, err := db.QueryContext(t.Context(), "SELECT type, name, COALESCE(sql, '') FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'")
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var typ, name, s string
		if err := rows.Scan(&typ, &name, &s); err != nil {
			t.Fatal(err)
		}
		info.Schema = append(info.Schema, typ+" "+name+": "+s)
		if typ == "table" {
			tables = append(tables, name)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	_ = rows.Close()
	sort.Strings(info.Schema)
	order, err := db.QueryContext(t.Context(), "SELECT name FROM sqlite_master WHERE rootpage > 0 ORDER BY rootpage")
	if err != nil {
		t.Fatal(err)
	}
	for order.Next() {
		var name string
		if err := order.Scan(&name); err != nil {
			t.Fatal(err)
		}
		info.Created = append(info.Created, name)
	}
	_ = order.Close()
	for _, tbl := range tables {
		var n int
		if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM "`+tbl+`"`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		info.Rows[tbl] = n
		if tbl == "meta" {
			info.Meta = map[string]string{}
			mr, err := db.QueryContext(t.Context(), "SELECT key, CAST(value AS TEXT) FROM meta")
			if err != nil {
				t.Fatal(err)
			}
			for mr.Next() {
				var k, v string
				if err := mr.Scan(&k, &v); err != nil {
					t.Fatal(err)
				}
				info.Meta[k] = v
			}
			_ = mr.Close()
		}
	}
	return info
}

// TestMattnWritesNoReservedBytes holds the ADR 0012 finding: SQLite written
// through mattn/go-sqlite3 reserves no bytes per page (macOS's own sqlite3
// reserves 12, a tell), and inspectDB reads the header as written.
func TestMattnWritesNoReservedBytes(t *testing.T) {
	p := t.TempDir() + "/x.db"
	db, err := sql.Open("sqlite3", p)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		"PRAGMA user_version = 7",
		"CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR)",
		"INSERT INTO meta VALUES ('version', '43')",
	} {
		if _, err := db.ExecContext(t.Context(), s); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	info := inspectDB(t, p)
	if info.Reserved != 0 || info.PageSize != 4096 || info.UserVersion != 7 || info.Integrity != "ok" {
		t.Errorf("%+v", info)
	}
	if info.Meta["version"] != "43" || info.Rows["meta"] != 1 || len(info.Schema) != 1 {
		t.Errorf("meta %v, rows %v, schema %v", info.Meta, info.Rows, info.Schema)
	}
}

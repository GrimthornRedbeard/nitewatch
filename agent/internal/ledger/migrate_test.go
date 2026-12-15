// Copyright (C) 2026 Threat Tape LLC
// SPDX-License-Identifier: GPL-3.0-or-later

package ledger

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// Contract these tests pin (issue #23): the ordered list of migration steps is
// the package variable `migrations` ([]func(tx *sql.Tx) error). Step N is
// migrations[N-1]; PRAGMA user_version holds the number of steps applied.
// Step 1 is today's schema. Tests that need a hypothetical step 2 append to it
// and restore it afterwards.

func rawDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	h, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h
}

func userVersion(t *testing.T, path string) int {
	t.Helper()
	h := rawDB(t, path)
	var v int
	if err := h.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func hasColumn(t *testing.T, h *sql.DB, table, col string) bool {
	t.Helper()
	var n int
	if err := h.QueryRow(`SELECT count(*) FROM pragma_table_info(?) WHERE name = ?`, table, col).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n > 0
}

func count(t *testing.T, h *sql.DB, table string) int {
	t.Helper()
	var n int
	if err := h.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// withSteps appends extra steps for the duration of the test.
func withSteps(t *testing.T, extra ...func(tx *sql.Tx) error) {
	t.Helper()
	orig := migrations
	t.Cleanup(func() { migrations = orig })
	migrations = append(append([]func(tx *sql.Tx) error{}, orig...), extra...)
}

// A brand-new database is created at version 1 (today's schema).
func TestFreshDatabaseIsVersionOne(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fresh.db")
	d, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	if v := userVersion(t, path); v != 1 {
		t.Fatalf("fresh database user_version = %d, want 1", v)
	}
}

// A database written by release v0.1.9-pre (user_version 0, tables present,
// rows in every table) is adopted as version 1 with every row intact.
func TestReleasedV019DatabaseIsAdoptedAsVersionOne(t *testing.T) {
	sqlText, err := os.ReadFile(filepath.Join("testdata", "v0.1.9-pre.sql"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "old.db")
	h := rawDB(t, path)
	if _, err := h.Exec(string(sqlText)); err != nil {
		t.Fatalf("building fixture: %v", err)
	}
	h.Close()
	if v := userVersion(t, path); v != 0 {
		t.Fatalf("fixture precondition: user_version = %d, want 0", v)
	}

	d, err := Open(path)
	if err != nil {
		t.Fatalf("opening v0.1.9-pre database: %v", err)
	}
	defer d.Close()

	rows, err := d.RecentConnections(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("connections kept = %d, want 2", len(rows))
	}
	var browser *Connection
	for i := range rows {
		if rows[i].Image == "browser.exe" {
			browser = &rows[i]
		}
	}
	if browser == nil || browser.Domain != "cdn.example.net" || browser.Events != 7 ||
		browser.BytesSent != 1234 || browser.BytesRecv != 5678 || browser.ASN != 15133 || browser.Story != "story-text" {
		t.Fatalf("connection row changed by adoption: %+v", browser)
	}
	for table, want := range map[string]int{"connections": 2, "alerts": 1, "allowlist": 1, "actions": 1, "settings": 1} {
		if got := count(t, d.SQL(), table); got != want {
			t.Errorf("%s rows = %d, want %d", table, got, want)
		}
	}
	d.Close()
	if v := userVersion(t, path); v != 1 {
		t.Fatalf("adopted database user_version = %d, want 1", v)
	}
}

// A hypothetical step 2 (defined only here) adds a column; it applies once,
// keeps existing rows, and does not run again on reopen.
func TestStepTwoAppliesOnceAndIsIdempotentOnReopen(t *testing.T) {
	runs := 0
	withSteps(t, func(tx *sql.Tx) error {
		runs++
		_, err := tx.Exec(`ALTER TABLE connections ADD COLUMN note TEXT NOT NULL DEFAULT ''`)
		return err
	})

	sqlText, err := os.ReadFile(filepath.Join("testdata", "v0.1.9-pre.sql"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "step2.db")
	h := rawDB(t, path)
	if _, err := h.Exec(string(sqlText)); err != nil {
		t.Fatal(err)
	}
	h.Close()

	for i := 1; i <= 2; i++ {
		d, err := Open(path)
		if err != nil {
			t.Fatalf("open #%d: %v", i, err)
		}
		if !hasColumn(t, d.SQL(), "connections", "note") {
			t.Fatalf("open #%d: step 2 column missing", i)
		}
		if n := count(t, d.SQL(), "connections"); n != 2 {
			t.Fatalf("open #%d: connections = %d, want 2", i, n)
		}
		d.Close()
	}
	if runs != 1 {
		t.Fatalf("step 2 ran %d times across two opens, want exactly 1", runs)
	}
	if v := userVersion(t, path); v != 2 {
		t.Fatalf("user_version = %d, want 2", v)
	}
}

// A step that fails is rolled back with its version bump: the database stays
// at the prior version with no partial change, and Open reports the error.
func TestFailingStepRollsBackAndKeepsVersion(t *testing.T) {
	boom := errors.New("boom")
	withSteps(t, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`ALTER TABLE connections ADD COLUMN half_done TEXT`); err != nil {
			return err
		}
		return boom
	})
	path := filepath.Join(t.TempDir(), "fail.db")
	if d, err := Open(path); err == nil {
		d.Close()
		t.Fatal("Open succeeded although a migration step failed")
	}
	h := rawDB(t, path)
	if hasColumn(t, h, "connections", "half_done") {
		t.Fatal("failed step left a partial change behind (not transactional)")
	}
	var v int
	if err := h.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	if v != 1 {
		t.Fatalf("user_version after failed step 2 = %d, want 1", v)
	}
}

// A database from a newer build is refused with a clear message, and nothing
// is written to it.
func TestNewerDatabaseIsRefusedUntouched(t *testing.T) {
	path := filepath.Join(t.TempDir(), "future.db")
	h := rawDB(t, path)
	if _, err := h.Exec(`CREATE TABLE marker (x INTEGER); PRAGMA user_version = 99`); err != nil {
		t.Fatal(err)
	}
	h.Close()

	d, err := Open(path)
	if err == nil {
		d.Close()
		t.Fatal("Open accepted a database newer than this build understands")
	}
	msg := err.Error()
	if !strings.Contains(msg, "99") || !strings.Contains(strings.ToLower(msg), "newer") {
		t.Fatalf("error should name the database version and say it is newer, got: %v", err)
	}

	h = rawDB(t, path)
	var n int
	if err := h.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name = 'connections'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatal("Open wrote the schema into a database it refused")
	}
	var v int
	if err := h.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	if v != 99 {
		t.Fatalf("user_version changed to %d on a refused database", v)
	}
}

// The agent and `-export-keystone` can open the same ledger at once. A
// non-idempotent step 2 must run exactly once and no Open may fail.
func TestConcurrentOpensRunNonIdempotentStepOnce(t *testing.T) {
	var runs atomic.Int32
	withSteps(t, func(tx *sql.Tx) error {
		runs.Add(1)
		_, err := tx.Exec(`ALTER TABLE connections ADD COLUMN note TEXT NOT NULL DEFAULT ''`)
		return err
	})

	for round := 0; round < 20; round++ {
		runs.Store(0)
		path := filepath.Join(t.TempDir(), "race.db")
		const n = 6
		var wg sync.WaitGroup
		errs := make(chan error, n)
		start := make(chan struct{})
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				d, err := Open(path)
				if err != nil {
					errs <- err
					return
				}
				d.Close()
			}()
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("round %d: concurrent Open failed: %v", round, err)
		}
		if got := runs.Load(); got != 1 {
			t.Fatalf("round %d: step 2 ran %d times, want exactly 1", round, got)
		}
		if v := userVersion(t, path); v != 2 {
			t.Fatalf("round %d: user_version = %d, want 2", round, v)
		}
	}
}

// TestConcurrentOpensOfOneFreshLedger opens one brand-new ledger from many
// goroutines at once, with the real migration list. The first connection of
// every Open switches the file to WAL, and that switch needs a lock the other
// Opens are contending for; it must be waited out, not surfaced as
// SQLITE_BUSY.
func TestConcurrentOpensOfOneFreshLedger(t *testing.T) {
	for round := 0; round < 30; round++ {
		path := filepath.Join(t.TempDir(), "fresh.db")
		const n = 12
		var wg sync.WaitGroup
		errs := make(chan error, n)
		start := make(chan struct{})
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				d, err := Open(path)
				if err != nil {
					errs <- err
					return
				}
				d.Close()
			}()
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("round %d: concurrent Open failed: %v", round, err)
		}
	}
}

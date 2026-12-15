// Copyright (C) 2026 Threat Tape LLC
// SPDX-License-Identifier: GPL-3.0-or-later

package ledger

import (
	"database/sql"
	"fmt"
)

// migrations is the ordered list of schema steps. Step N is migrations[N-1];
// PRAGMA user_version holds the number of steps applied. Append new steps; never
// edit or reorder an existing one, because databases in the field have already
// run it.
//
// Steps must stay additive or backward-compatible (new tables, new columns with
// defaults). An older agent may still be running against the database when a
// newer build migrates it, and the newer-than-build refusal only applies at
// open time; a non-additive step (table rebuild, column drop or retype) would
// let that older agent write to a schema it does not understand.
//
// Step 1 is the schema of every release so far. It is idempotent, so a database
// written by a build that predates user_version (version 0, tables present) is
// adopted as version 1 without any change to its data.
var migrations = []func(tx *sql.Tx) error{
	migrateV1,
}

func migrateV1(tx *sql.Tx) error {
	for _, s := range []string{schema, actionSchema, allowSchema, alertSchema} {
		if _, err := tx.Exec(s); err != nil {
			return err
		}
	}
	// Ledgers created before records were sealed lack the mac columns. Their
	// existing rows get an empty mac, which never verifies.
	for _, t := range []string{"alerts", "actions"} {
		if err := addColumnIfMissing(tx, t, "mac", `TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	return nil
}

// migrate brings the database at path up to len(migrations), one transaction
// per step, bumping user_version inside the same transaction so a failed step
// leaves the database at its prior version with no partial change. A database
// newer than this build is refused before anything is written.
//
// It runs on its own handle, separate from the long-lived one, for two reasons:
//   - _txlock=immediate makes every Begin take the write lock up front, and each
//     step re-reads user_version inside that transaction. The agent and
//     `-export-keystone` can open the same ledger at once; without this both read
//     the same version and both run the step, and a non-idempotent step (an
//     ALTER TABLE ADD COLUMN) makes the loser's Open fail.
//   - it carries no journal_mode pragma, so a database that is refused as too new
//     is not switched to WAL or given -wal/-shm files on the way out.
func migrate(path string) error {
	h, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_txlock=immediate")
	if err != nil {
		return err
	}
	defer h.Close()
	h.SetMaxOpenConns(1)

	cur, err := readVersion(h)
	if err != nil {
		return err
	}
	if err := checkNotNewer(cur); err != nil {
		return err
	}
	for v := cur + 1; v <= len(migrations); v++ {
		if err := applyStep(h, v); err != nil {
			return fmt.Errorf("ledger: migrating to schema version %d: %w", v, err)
		}
	}
	return nil
}

type queryer interface {
	QueryRow(query string, args ...any) *sql.Row
}

func readVersion(q queryer) (int, error) {
	var cur int
	if err := q.QueryRow(`PRAGMA user_version`).Scan(&cur); err != nil {
		return 0, fmt.Errorf("ledger: reading schema version: %w", err)
	}
	return cur, nil
}

func checkNotNewer(cur int) error {
	if cur > len(migrations) {
		return fmt.Errorf("ledger: database schema version %d is newer than this build understands (%d); upgrade NiteWatch rather than opening it with an older build", cur, len(migrations))
	}
	return nil
}

// applyStep runs step v in an IMMEDIATE transaction (the handle's _txlock), so
// the version re-read below is serialised against every other opener. If another
// process applied the step while this one waited for the lock, it is skipped.
func applyStep(h *sql.DB, v int) error {
	tx, err := h.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	cur, err := readVersion(tx)
	if err != nil {
		return err
	}
	if err := checkNotNewer(cur); err != nil {
		return err
	}
	if cur >= v {
		return nil
	}
	if err := migrations[v-1](tx); err != nil {
		return err
	}
	// PRAGMA takes no bound parameters; v is an int we control.
	if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, v)); err != nil {
		return err
	}
	return tx.Commit()
}

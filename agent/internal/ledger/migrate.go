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

// migrate brings the database up to len(migrations), one transaction per step,
// bumping user_version inside the same transaction so a failed step leaves the
// database at its prior version with no partial change. A database newer than
// this build is refused before anything is written.
func migrate(h *sql.DB) error {
	var cur int
	if err := h.QueryRow(`PRAGMA user_version`).Scan(&cur); err != nil {
		return fmt.Errorf("ledger: reading schema version: %w", err)
	}
	if cur > len(migrations) {
		return fmt.Errorf("ledger: database schema version %d is newer than this build understands (%d); upgrade NiteWatch rather than opening it with an older build", cur, len(migrations))
	}
	for v := cur + 1; v <= len(migrations); v++ {
		if err := applyStep(h, v); err != nil {
			return fmt.Errorf("ledger: migrating to schema version %d: %w", v, err)
		}
	}
	return nil
}

func applyStep(h *sql.DB, v int) error {
	tx, err := h.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	if err := migrations[v-1](tx); err != nil {
		return err
	}
	// PRAGMA takes no bound parameters; v is an int we control.
	if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, v)); err != nil {
		return err
	}
	return tx.Commit()
}

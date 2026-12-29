package osquery_utils

import (
	"database/sql"
	"testing"

	_ "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Runs the question against SQLite tables shaped like osquery's.
func TestCustomUsersQuery(t *testing.T) {
	const (
		windows = `INSERT INTO os_version VALUES ('windows');
			INSERT INTO groups VALUES (544, 'Administradores'), (545, 'Utilizadores'), (546, 'Convidados');`
		mac = `INSERT INTO os_version VALUES ('darwin');
			INSERT INTO groups VALUES (20, 'staff'), (80, 'admin'), (0, 'wheel');`
	)
	open := func(t *testing.T, rows string) *sql.DB {
		db, err := sql.Open("sqlite3", ":memory:")
		require.NoError(t, err)
		db.SetMaxOpenConns(1) // each connection has a memory database of its own
		t.Cleanup(func() { db.Close() })
		_, err = db.Exec(`CREATE TABLE users (uid BIGINT, gid BIGINT, username TEXT, uuid TEXT, type TEXT, shell TEXT, directory TEXT);
			CREATE TABLE groups (gid BIGINT, groupname TEXT);
			CREATE TABLE user_groups (uid BIGINT, gid BIGINT);
			CREATE TABLE os_version (platform TEXT);` + rows)
		require.NoError(t, err)
		return db
	}
	columns := func(t *testing.T, db *sql.DB, query string) []string {
		rows, err := db.Query(query)
		require.NoError(t, err)
		defer rows.Close()
		names, err := rows.Columns()
		require.NoError(t, err)
		require.NoError(t, rows.Err())
		return names
	}
	groupsOf := func(t *testing.T, db *sql.DB, query string) map[string]string {
		rows, err := db.Query(query)
		require.NoError(t, err)
		defer rows.Close()
		got := map[string]string{}
		for rows.Next() {
			var uid int64
			var uuid, username, typ, shell string
			var group sql.NullString // osquery renders NULL as an empty string
			require.NoError(t, rows.Scan(&uid, &uuid, &username, &typ, &group, &shell))
			require.NotContains(t, got, username, "one row per account")
			got[username] = group.String
		}
		require.NoError(t, rows.Err())
		return got
	}

	// The hook is there, and answers what Fleet's own question answers.
	require.Equal(t, customUsersQuery(usersQueryStr), usersQuery.Query)
	db := open(t, windows)
	require.Equal(t, columns(t, db, usersQueryStr), columns(t, db, usersQuery.Query),
		"Fleet's question has other columns now: customUsersQuery has to hand them on")

	for _, tc := range []struct {
		name string
		rows string
		want map[string]string
	}{
		{
			"Windows: who is in the group now counts, not the agent's older list",
			windows + `INSERT INTO users VALUES
				(500, 544, 'Administrator', '', 'local', '', ''),
				(1001, 544, 'taken', '', 'local', '', ''),
				(1002, 545, 'given', '', 'local', '', ''),
				(1003, 545, 'user', '', 'local', '', ''),
				(1004, 544, 'admin', '', 'local', '', ''),
				(1005, 544, 'nowhere', '', 'local', '', ''),
				(501, 546, 'Guest', '', 'local', '', '');
			INSERT INTO user_groups VALUES (500, 544), (1001, 545), (1002, 545), (1002, 544), (1003, 545), (1004, 544), (501, 546);`,
			map[string]string{
				"Administrator": "Administrators", "taken": "Utilizadores", "given": "Administrators", "user": "Utilizadores",
				"admin": "Administrators", "nowhere": "", "Guest": "Convidados",
			},
		},
		{
			"Windows: no answer on the groups leaves Fleet's own",
			windows + `INSERT INTO users VALUES (1001, 544, 'admin', '', 'local', '', ''), (1002, 545, 'user', '', 'local', '', '');`,
			map[string]string{"admin": "Administradores", "user": "Utilizadores"},
		},
		{
			"Mac: administrators are told from the others, system accounts stay out",
			mac + `INSERT INTO users VALUES
				(0, 0, 'root', '', '', '/bin/sh', ''), (501, 20, 'it', '', '', '/bin/zsh', ''), (502, 20, 'ana', '', '', '/bin/zsh', ''),
				(89, 89, '_locationd', '', '', '/usr/bin/false', '');
			INSERT INTO user_groups VALUES (0, 0), (0, 80), (501, 20), (501, 80), (502, 20);`,
			map[string]string{"root": "admin", "it": "admin", "ana": "staff"},
		},
		{
			"Linux: untouched, whatever these numbers mean there",
			`INSERT INTO os_version VALUES ('ubuntu');
			INSERT INTO groups VALUES (80, 'http'), (544, 'other'), (1000, 'ana');
			INSERT INTO users VALUES (1000, 1000, 'ana', '', '', '/bin/bash', ''), (1001, 544, 'bob', '', '', '/bin/bash', '');
			INSERT INTO user_groups VALUES (1000, 1000), (1000, 80), (1000, 544), (1001, 1000);`,
			map[string]string{"ana": "ana", "bob": "other"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, groupsOf(t, open(t, tc.rows), usersQuery.Query))
		})
	}
}

package main

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

// Match HWID resources before generic user action mapping. The explicit
// by-id/by-username aliases retain precedence over dynamic username routes.
func hwidAction(r *http.Request) string {
	parts := strings.Split(r.URL.Path, "/")
	if len(parts) < 5 || parts[1] != "api" || parts[2] != "user" || parts[4] != "hwids" ||
		parts[3] == "by-id" || parts[3] == "by-username" {
		return ""
	}
	if len(parts) == 5 && r.Method == http.MethodGet {
		return "read"
	}
	if len(parts) == 6 && (r.Method == http.MethodDelete || (r.Method == http.MethodPost && parts[5] == "reset")) {
		return "delete"
	}
	return ""
}

func (p *panel) hwidRoutes(m *http.ServeMux) {
	if !p.write {
		return
	}
	// The generic POST pattern avoids ambiguity with /user/by-id/{uid}/reset.
	// Explicit routes take precedence.
	for _, method := range []string{"POST", "DELETE"} {
		m.HandleFunc(method+" /api/user/{uid}/{action}/{format}", p.protected(func(w http.ResponseWriter, r *http.Request) {
			if hwidAction(r) != "delete" {
				fail(w, 404)
				return
			}
			p.hwids(w, r, r.PathValue("uid"))
		}))
	}
}

func hwidUserScope(raw []byte, write bool) (own, allowed bool) {
	var permissions map[string]map[string]json.RawMessage
	if json.Unmarshal(raw, &permissions) != nil {
		return false, false
	}
	read := permissions["users"]["read"]
	scope, scoped := permissionScope(read)
	if (!scoped || scope == 0) && string(read) != "true" {
		return false, false
	}
	own = scoped && scope == 1
	if write {
		if deleteScope, ok := permissionScope(permissions["users"]["delete"]); ok && deleteScope == 1 {
			own = true
		}
	}
	return own, true
}

func (p *panel) hwids(w http.ResponseWriter, r *http.Request, rawID string) {
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil {
		fail(w, 422)
		return
	}
	notFound := func() { reply(w, 404, object{"detail": "User not found"}) }
	write := r.Method != http.MethodGet
	own := false
	ownerID, _ := strconv.ParseInt(r.PathValue("ownerID"), 10, 64)
	if r.PathValue("isOwner") != "true" {
		raw, ok := p.effectiveAdminPermissions(r)
		if !ok {
			notFound()
			return
		}
		own, ok = hwidUserScope(raw, write)
		if !ok || (own && ownerID <= 0) {
			notFound()
			return
		}
	}
	ctx := r.Context()
	var opts *sql.TxOptions
	if !write {
		opts = &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}
	}
	tx, err := p.db.BeginTx(ctx, opts)
	if err != nil {
		fail(w, 503)
		return
	}
	defer tx.Rollback()
	// Serialize changes with subscription HWID registration on the parent row.
	lock := ""
	if write {
		lock = " FOR UPDATE"
	}
	var found int64
	err = tx.QueryRowContext(ctx, "SELECT id FROM users WHERE id=$1 AND (NOT $2::boolean OR admin_id=$3)"+lock, id, own, ownerID).Scan(&found)
	if err == sql.ErrNoRows {
		notFound()
		return
	}
	if err != nil {
		fail(w, 503)
		return
	}
	var out object
	if !write {
		var rows []byte
		var count int64
		err = tx.QueryRowContext(ctx, `SELECT coalesce(jsonb_agg(to_jsonb(h)-'user_id' ORDER BY created_at DESC),'[]'),count(*) FROM user_hwids h WHERE user_id=$1`, id).Scan(&rows, &count)
		out = object{"hwids": json.RawMessage(rows), "count": count}
	} else {
		q := "DELETE FROM user_hwids WHERE user_id=$1"
		args := []any{id}
		if r.Method == http.MethodDelete {
			q += " AND hwid=$2"
			args = append(args, r.PathValue("format"))
		}
		var result sql.Result
		result, err = tx.ExecContext(ctx, q, args...)
		if err == nil {
			var count int64
			count, err = result.RowsAffected()
			if err == nil && r.Method == http.MethodDelete && count == 0 {
				reply(w, 404, object{"detail": "HWID not found"})
				return
			}
			if r.Method == http.MethodDelete {
				out = object{}
			} else {
				out = object{"count": count}
			}
		}
	}
	if err != nil || tx.Commit() != nil {
		fail(w, 503)
		return
	}
	reply(w, 200, out)
}

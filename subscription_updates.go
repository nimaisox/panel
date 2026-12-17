package main

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

func subscriptionReadRoute(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	parts := strings.Split(r.URL.Path, "/")
	if len(parts) < 5 || parts[1] != "api" || parts[2] != "user" {
		return false
	}
	if len(parts) == 5 {
		return parts[3] != "by-id" && parts[3] != "by-username" && parts[4] == "sub_update"
	}
	if len(parts) == 6 {
		return ((parts[3] == "by-id" || parts[3] == "by-username") && parts[5] == "sub_update") || parts[4] == "subscription" && parts[3] != "by-id" && parts[3] != "by-username"
	}
	return false
}

func (p *panel) subscriptionUpdateRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/users/sub_update/chart", p.protected(p.subscriptionUpdateChart))
	m.HandleFunc("GET /api/user/by-id/{id}/sub_update", p.protected(p.userSubscriptionUpdates))
	m.HandleFunc("GET /api/user/by-username/{username}/sub_update", p.protected(p.userSubscriptionUpdates))
}

func (p *panel) userSubscriptionUpdates(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	offset, limit := int64(0), int64(10)
	for name, target := range map[string]*int64{"offset": &offset, "limit": &limit} {
		if q.Has(name) {
			n, err := strconv.ParseInt(q.Get(name), 10, 64)
			if err != nil || n < 0 {
				fail(w, 422)
				return
			}
			*target = n
		}
	}
	field := "username"
	var value any = r.PathValue("username")
	if raw := r.PathValue("id"); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			fail(w, 422)
			return
		}
		field, value = "id", id
	}
	if err := p.flushSubscriptionUpdates(ctx); err != nil {
		fail(w, 503)
		return
	}
	tx, err := p.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		fail(w, 503)
		return
	}
	defer tx.Rollback()
	var id int64
	err = tx.QueryRowContext(ctx, "SELECT id FROM users WHERE "+field+"=$1 AND (NOT $2::boolean OR admin_id=$3)", value, r.PathValue("ownScope") == "true", mustAdminID(r)).Scan(&id)
	if err == sql.ErrNoRows {
		reply(w, 404, object{"detail": "User not found"})
		return
	}
	if err != nil {
		fail(w, 503)
		return
	}
	var count int64
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM user_subscription_updates WHERE user_id=$1", id).Scan(&count); err != nil {
		fail(w, 503)
		return
	}
	var rows []byte
	err = tx.QueryRowContext(ctx, `SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY created_at DESC),'[]') FROM (
 SELECT created_at,user_agent,ip,hwid FROM user_subscription_updates WHERE user_id=$1 ORDER BY created_at DESC,id DESC OFFSET $2 LIMIT NULLIF($3,0)) s`, id, offset, limit).Scan(&rows)
	if err != nil || tx.Commit() != nil {
		fail(w, 503)
		return
	}
	reply(w, 200, object{"count": count, "updates": json.RawMessage(rows)})
}

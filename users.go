package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func (p *panel) userRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/users", p.protected(p.users))
	m.HandleFunc("GET /sub/{token}/info", p.info)
	for _, path := range []string{"/api/user/{username}", "/api/user/by-username/{username}", "/api/user/by-id/{uid}"} {
		m.HandleFunc("GET "+path, p.protected(p.users))
		if p.write {
			for _, op := range []struct{ method, suffix, action string }{{"PUT", "", "update"}, {"DELETE", "", "delete"}, {"PUT", "/disabled", "disabled"}, {"POST", "/reset", "reset"}} {
				if op.action == "disabled" && path == "/api/user/{username}" {
					m.HandleFunc("PUT /api/user/{username}/{rest...}", p.protected(func(w http.ResponseWriter, r *http.Request) {
						if r.PathValue("rest") != "disabled" {
							fail(w, 404)
							return
						}
						p.modify("disabled")(w, r)
					}))
					continue
				}
				m.HandleFunc(op.method+" "+path+op.suffix, p.protected(p.modify(op.action)))
			}
		}
	}
	if p.write {
		m.HandleFunc("POST /api/user", p.protected(p.modify("create")))
		m.HandleFunc("POST /api/group", p.protected(p.groupWrite))
		m.HandleFunc("PUT /api/group/{id}", p.protected(p.groupWrite))
		m.HandleFunc("DELETE /api/group/{id}", p.protected(p.groupWrite))
	}
}

const userQuery = `SELECT u.id,u.username,u.status,u.used_traffic,u.data_limit,u.data_limit_reset_strategy,u.note,
 to_char(u.created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),to_char(u.edit_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
 to_char(u.online_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),to_char(u.expire AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
 u.proxy_settings,a.id,a.username,u.hwid_limit,
 (SELECT coalesce(json_agg(groups_id),'[]') FROM users_groups_association WHERE user_id=u.id),
 coalesce((SELECT sum(used_traffic_at_reset) FROM user_usage_logs WHERE user_id=u.id),0)
 FROM users u LEFT JOIN admins a ON u.admin_id=a.id`

func sign(key []byte, data string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

type scanner interface{ Scan(...any) error }

func userObject(row scanner, key []byte) (object, error) {
	var id, used, old int64
	var username, status, strategy string
	var limit, aid, hwid *int64
	var note, created, edited, online, expire, admin *string
	var proxy, groups []byte
	err := row.Scan(&id, &username, &status, &used, &limit, &strategy, &note, &created, &edited, &online, &expire, &proxy, &aid, &admin, &hwid, &groups, &old)
	if err != nil {
		return nil, err
	}
	data := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("v3,%d,%d", id, time.Now().Unix()+1)))
	result := object{"id": id, "username": username, "status": status, "used_traffic": used, "lifetime_used_traffic": used + old, "data_limit": limit, "data_limit_reset_strategy": strategy, "note": note, "created_at": created, "edit_at": edited, "online_at": online, "expire": expire, "proxy_settings": json.RawMessage(proxy), "hwid_limit": hwid, "group_ids": json.RawMessage(groups), "subscription_url": "/sub/" + data + "." + sign(key, data), "admin": nil}
	if aid != nil {
		result["admin"] = object{"id": aid, "username": admin}
	}
	return result, nil
}

func userFilter(r *http.Request) (string, any) {
	if uid := r.PathValue("uid"); uid != "" {
		return "u.id=$1", uid
	}
	return "u.username=$1", r.PathValue("username")
}

func (p *panel) users(w http.ResponseWriter, r *http.Request) {
	key, err := p.key()
	if err != nil {
		fail(w, 503)
		return
	}
	if r.URL.Path != "/api/users" {
		f, arg := userFilter(r)
		v, e := userObject(p.db.QueryRowContext(r.Context(), userQuery+" WHERE "+f, arg), key)
		if e == sql.ErrNoRows {
			fail(w, 404)
			return
		}
		if e != nil {
			fail(w, 503)
			return
		}
		reply(w, 200, v)
		return
	}
	q := r.URL.Query()
	conditions := []string{"TRUE"}
	args := []any{}
	for param, col := range map[string]string{"ids": "u.id", "username": "u.username", "usernames": "u.username", "status": "u.status", "admin": "a.username", "admin_ids": "u.admin_id"} {
		if vals := q[param]; len(vals) > 0 {
			conditions = append(conditions, col+" IN (?"+strings.Repeat(",?", len(vals)-1)+")")
			for _, s := range vals {
				args = append(args, s)
			}
		}
	}
	if search := q.Get("search"); search != "" {
		conditions = append(conditions, "strpos(lower(u.username),lower(?))>0")
		args = append(args, search)
	}
	if group := q.Get("group"); group != "" {
		conditions = append(conditions, "u.id IN (SELECT user_id FROM users_groups_association WHERE groups_id=?)")
		args = append(args, group)
	}
	where := " WHERE " + strings.Join(conditions, " AND ")
	limit, offset := 2147483647, 0
	for k, n := range map[string]*int{"limit": &limit, "offset": &offset} {
		if q.Has(k) {
			*n, err = strconv.Atoi(q.Get(k))
			if err != nil || *n < 0 {
				fail(w, 422)
				return
			}
		}
	}
	order := []string{}
	for _, s := range q["sort"] {
		col := strings.TrimPrefix(s, "-")
		switch col {
		case "id", "username", "status", "created_at", "edit_at", "online_at", "used_traffic", "expire", "data_limit":
		default:
			fail(w, 422)
			return
		}
		if col != s {
			col += " DESC"
		}
		order = append(order, "u."+col)
	}
	order = append(order, "u.id")
	tx, err := p.db.BeginTx(r.Context(), nil)
	if err != nil {
		fail(w, 503)
		return
	}
	defer tx.Rollback()
	var total int
	if tx.QueryRowContext(r.Context(), bind("SELECT count(*) FROM users u LEFT JOIN admins a ON u.admin_id=a.id"+where), args...).Scan(&total) != nil {
		fail(w, 503)
		return
	}
	rows, err := tx.QueryContext(r.Context(), bind(userQuery+where+" ORDER BY "+strings.Join(order, ",")+" LIMIT ? OFFSET ?"), append(args, limit, offset)...)
	if err != nil {
		fail(w, 503)
		return
	}
	defer rows.Close()
	items := []object{}
	for rows.Next() {
		v, e := userObject(rows, key)
		if e != nil {
			fail(w, 503)
			return
		}
		items = append(items, v)
	}
	if rows.Err() != nil {
		fail(w, 503)
		return
	}
	reply(w, 200, object{"total": total, "users": items})
}

func (p *panel) info(w http.ResponseWriter, r *http.Request) {
	key, err := p.key()
	payload, sig, ok := strings.Cut(r.PathValue("token"), ".")
	if err != nil || !ok || !hmac.Equal([]byte(sig), []byte(sign(key, payload))) {
		fail(w, 404)
		return
	}
	raw, e := base64.RawURLEncoding.DecodeString(payload)
	parts := strings.Split(string(raw), ",")
	if e != nil || len(parts) != 3 || parts[0] != "v3" {
		fail(w, 404)
		return
	}
	issued, e := strconv.ParseInt(parts[2], 10, 64)
	if e != nil || issued > time.Now().Unix()+1 {
		fail(w, 404)
		return
	}
	v, e := userObject(p.db.QueryRowContext(r.Context(), userQuery+` WHERE u.id=$1 AND (u.sub_revoked_at IS NULL OR u.sub_revoked_at<to_timestamp($2)) AND u.created_at<=to_timestamp($2)`, parts[1], issued), key)
	if e != nil {
		fail(w, 404)
		return
	}
	for _, k := range []string{"proxy_settings", "note", "admin", "subscription_url"} {
		delete(v, k)
	}
	reply(w, 200, v)
}

package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"strconv"
	"strings"
)

func subscriptionPath() (string, error) {
	path := os.Getenv("XRAY_SUBSCRIPTION_PATH")
	if path == "" {
		path = os.Getenv("SUBSCRIPTION_PATH")
	}
	if path == "" {
		path = "sub"
	}
	path = strings.Trim(path, "/")
	if !fs.ValidPath(path) || path == "." || strings.ContainsAny(path, "{}%?# \t\n") || strings.Split(path, "/")[0] == "api" {
		return "", errors.New("invalid subscription path")
	}
	return "/" + path + "/", nil
}

func (p *panel) userRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/user/{uid}/{action}/{format}", p.protected(func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("action") != "subscription" {
			fail(w, 404)
			return
		}
		p.download(w, r, r.PathValue("uid"), 0)
	}))
	m.HandleFunc("GET /api/users", p.protected(p.users))
	for _, suffix := range []string{"{token}", "{token}/{$}", "{token}/{format}"} {
		route := "GET " + p.subPath + suffix
		m.HandleFunc(route, p.subscription)
	}
	for _, path := range []string{"/api/user/{username}", "/api/user/by-username/{username}", "/api/user/by-id/{uid}"} {
		m.HandleFunc("GET "+path, p.protected(p.users))
		if p.write {
			for _, op := range []struct{ method, suffix, action string }{{"PUT", "", "update"}, {"DELETE", "", "delete"}, {"PUT", "/disabled", "disabled"}, {"POST", "/reset", "reset"}, {"POST", "/revoke_sub", "revoke"}, {"POST", "/active_next", "active_next"}} {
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

// v3 timestamps are whole seconds. A new token must sort after the most
// recent revocation even when multiple rotations happen within one second.
const tokenEpoch = `greatest(ceil(extract(epoch from statement_timestamp()))::bigint,
 floor(extract(epoch from u.sub_revoked_at))::bigint+1)`
const validSubscription = `u.id=$1 AND (u.sub_revoked_at IS NULL OR u.sub_revoked_at<to_timestamp($2))
 AND u.created_at<=to_timestamp($2) AND $2<=` + tokenEpoch

const userQuery = `SELECT u.id,u.username,u.status,u.used_traffic,u.data_limit,u.data_limit_reset_strategy,u.note,
 to_char(u.created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),to_char(u.edit_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
 to_char(u.online_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),to_char(u.expire AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
 u.proxy_settings,a.id,a.username,u.hwid_limit,
 coalesce(nullif(a.sub_domain,''),(SELECT subscription->>'url_prefix' FROM settings ORDER BY id LIMIT 1),''),
 (SELECT coalesce(json_agg(groups_id),'[]') FROM users_groups_association WHERE user_id=u.id),
 u.auto_delete_in_days,
 (SELECT json_build_object('user_template_id',np.user_template_id,'data_limit',np.data_limit,'expire',np.expire,'add_remaining_traffic',np.add_remaining_traffic) FROM next_plans np WHERE np.user_id=u.id ORDER BY np.id LIMIT 1),
 coalesce((SELECT sum(used_traffic_at_reset) FROM user_usage_logs WHERE user_id=u.id),0),` + tokenEpoch + `
 FROM users u LEFT JOIN admins a ON u.admin_id=a.id`

func sign(key []byte, data string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

type scanner interface{ Scan(...any) error }

func (p *panel) userObject(row scanner, key []byte, listItem ...bool) (object, error) {
	var id, used, old, issued int64
	var username, status, strategy, prefix string
	var limit, aid, hwid *int64
	var note, created, edited, online, expire, admin *string
	var proxy, groups, nextPlan []byte
	var autoDelete *int
	var hwidCount *int64
	dest := []any{&id, &username, &status, &used, &limit, &strategy, &note, &created, &edited, &online, &expire, &proxy, &aid, &admin, &hwid, &prefix, &groups, &autoDelete, &nextPlan, &old, &issued}
	if len(listItem) > 0 && listItem[0] {
		dest = append(dest, &hwidCount)
	}
	err := row.Scan(dest...)
	if err != nil {
		return nil, err
	}
	data := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("v3,%d,%d", id, issued)))
	if strings.Contains(prefix, "*") {
		var salt [8]byte
		rand.Read(salt[:])
		prefix = strings.ReplaceAll(prefix, "*", fmt.Sprintf("%x", salt))
	}
	result := object{"id": id, "username": username, "status": status, "used_traffic": used, "lifetime_used_traffic": used + old, "data_limit": limit, "data_limit_reset_strategy": strategy, "note": note, "created_at": created, "edit_at": edited, "online_at": online, "expire": expire, "proxy_settings": json.RawMessage(proxy), "hwid_limit": hwid, "group_ids": json.RawMessage(groups), "subscription_url": strings.TrimRight(prefix, "/") + p.subPath + data + "." + sign(key, data), "admin": nil}
	result["auto_delete_in_days"] = autoDelete
	result["next_plan"] = json.RawMessage(nextPlan)
	if len(listItem) > 0 && listItem[0] {
		result["hwid_count"] = hwidCount
	}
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
		args := []any{arg}
		if r.PathValue("ownScope") == "true" {
			f += " AND u.admin_id=$2"
			args = append(args, mustAdminID(r))
		}
		v, e := p.userObject(p.db.QueryRowContext(r.Context(), userQuery+" WHERE "+f, args...), key)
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
	if r.PathValue("ownScope") == "true" {
		conditions = append(conditions, "u.admin_id=?")
		args = append(args, mustAdminID(r))
	}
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
	canReadHWIDs := r.PathValue("isOwner") == "true"
	if !canReadHWIDs {
		raw, ok := p.effectiveAdminPermissions(r)
		var grants map[string]map[string]json.RawMessage
		if ok && json.Unmarshal(raw, &grants) == nil {
			grant := grants["hwids"]["read"]
			scope, scoped := permissionScope(grant)
			canReadHWIDs = string(grant) == "true" || (scoped && scope > 0)
		}
	}
	order := []string{}
	for _, s := range q["sort"] {
		col := strings.TrimPrefix(s, "-")
		switch col {
		case "hwid_count":
			if canReadHWIDs {
				if col != s {
					col += " DESC"
				}
				order = append(order, col)
			}
			continue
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
	countExpr := "NULL::bigint"
	if canReadHWIDs {
		countExpr = "(SELECT count(*) FROM user_hwids WHERE user_id=u.id)"
	}
	listQuery := strings.Replace(userQuery, " FROM users u LEFT JOIN", ", "+countExpr+" AS hwid_count FROM users u LEFT JOIN", 1)
	rows, err := tx.QueryContext(r.Context(), bind(listQuery+where+" ORDER BY "+strings.Join(order, ",")+" LIMIT ? OFFSET ?"), append(args, limit, offset)...)
	if err != nil {
		fail(w, 503)
		return
	}
	defer rows.Close()
	items := []object{}
	for rows.Next() {
		v, e := p.userObject(rows, key, true)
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

func (p *panel) subscription(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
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
	if e != nil || issued <= 0 || issued > 253402300799 {
		fail(w, 404)
		return
	}
	if r.PathValue("format") == "usage" {
		var id int64
		if err := p.db.QueryRowContext(r.Context(), "SELECT u.id FROM users u WHERE "+validSubscription, parts[1], issued).Scan(&id); err != nil {
			fail(w, 404)
			return
		}
		p.history(w, r, "subscription", id)
		return
	}
	if r.PathValue("format") != "info" {
		p.download(w, r, parts[1], issued)
		return
	}
	v, e := p.userObject(p.db.QueryRowContext(r.Context(), userQuery+" WHERE "+validSubscription, parts[1], issued), key)
	if e != nil {
		fail(w, 404)
		return
	}
	for _, k := range []string{"proxy_settings", "note", "admin", "subscription_url", "auto_delete_in_days"} {
		delete(v, k)
	}
	v["ip"] = optionalText(subscriptionIP(r), 64)
	reply(w, 200, v)
}

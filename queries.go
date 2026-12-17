package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

func (p *panel) profile(w http.ResponseWriter, r *http.Request) {
	adminID, err := strconv.ParseInt(r.PathValue("ownerID"), 10, 64)
	if err != nil || adminID <= 0 {
		fail(w, http.StatusUnauthorized)
		return
	}
	var raw []byte
	err = p.db.QueryRowContext(r.Context(), `SELECT
		(to_jsonb(a)-'hashed_password') ||
		jsonb_build_object(
			'total_users',(SELECT count(*) FROM users WHERE admin_id=a.id),
			'role',to_jsonb(role),
			'is_owner',role.is_owner,
			'is_disabled',a.status='disabled',
			'is_limited',a.status='limited'
		)
		FROM admins a JOIN admin_roles role ON role.id=a.role_id
		WHERE a.id=$1 AND a.username=$2`,
		adminID, r.PathValue("owner")).Scan(&raw)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	reply(w, http.StatusOK, json.RawMessage(raw))
}

func (p *panel) stats(w http.ResponseWriter, r *http.Request) {
	where := ""
	var traffic int64
	args := []any{}
	if name := r.URL.Query().Get("admin_username"); name != "" {
		var id int64
		if err := p.db.QueryRowContext(r.Context(), "SELECT id,used_traffic FROM admins WHERE username=$1", name).Scan(&id, &traffic); err != nil {
			fail(w, 404)
			return
		}
		where = " WHERE admin_id=$1"
		args = append(args, id)
	}
	var total, online, active, hold, disabled, expired, limited, up, down int64
	err := p.db.QueryRowContext(r.Context(), `SELECT count(*),count(*) FILTER(WHERE online_at>CURRENT_TIMESTAMP-interval '2 minutes'),
 count(*) FILTER(WHERE status='active'),count(*) FILTER(WHERE status='on_hold'),count(*) FILTER(WHERE status='disabled'),
 count(*) FILTER(WHERE status='expired'),count(*) FILTER(WHERE status='limited'),
 coalesce((SELECT uplink FROM system LIMIT 1),0),coalesce((SELECT downlink FROM system LIMIT 1),0) FROM users`+where, args...).Scan(&total, &online, &active, &hold, &disabled, &expired, &limited, &up, &down)
	if err != nil {
		fail(w, 503)
		return
	}
	if where != "" {
		up = 0
		down = traffic
	}
	result := object{"total_user": total, "online_users": online, "active_users": active, "on_hold_users": hold, "disabled_users": disabled, "expired_users": expired, "limited_users": limited, "incoming_bandwidth": up, "outgoing_bandwidth": down}
	if r.URL.Path == "/api/system" {
		for k, v := range resources(r) {
			result[k] = v
		}
	}
	reply(w, 200, result)
}

func (p *panel) inbounds(w http.ResponseWriter, r *http.Request) {
	var tags []byte
	if err := p.db.QueryRowContext(r.Context(), "SELECT coalesce(json_agg(tag),'[]') FROM (SELECT tag FROM inbounds ORDER BY tag) tags").Scan(&tags); err != nil {
		fail(w, 503)
		return
	}
	reply(w, 200, json.RawMessage(tags))
}

// Identifiers are supplied only by the route registry. Bind all filter values.
func (p *panel) simple(table, col string) http.HandlerFunc {
	fields := "'id',id,'" + col + "'," + col
	if table == "nodes" {
		fields += ",'status',status,'core_config_id',core_config_id"
	}
	return func(w http.ResponseWriter, r *http.Request) { p.list(w, r, table, col, fields) }
}

func (p *panel) groups(w http.ResponseWriter, r *http.Request) {
	p.list(w, r, "groups", "name", `'id',id,'name',name,'is_disabled',is_disabled,
 'total_users',(SELECT count(*) FROM users_groups_association WHERE groups_id=groups.id),
 'inbound_tags',((SELECT coalesce(json_agg(i.tag),'[]') FROM inbounds i JOIN inbounds_groups_association g ON g.inbound_id=i.id WHERE g.group_id=groups.id))`)
}

func (p *panel) list(w http.ResponseWriter, r *http.Request, table, col, fields string) {
	q := r.URL.Query()
	conditions := []string{"TRUE"}
	args := []any{}
	if table == "users" && r.PathValue("ownScope") == "true" {
		conditions = append(conditions, "admin_id=?")
		args = append(args, mustAdminID(r))
	}
	if table == "admins" && r.PathValue("ownScope") == "true" {
		conditions = append(conditions, "id=?")
		args = append(args, mustAdminID(r))
	}
	// Python intersects group/template filters with the actor's current role
	// access list even when the action itself is granted for all resources.
	if table == "groups" || table == "user_templates" {
		field := "allowed_group_ids"
		if table == "user_templates" {
			field = "allowed_template_ids"
		}
		conditions = append(conditions, "EXISTS (SELECT 1 FROM admins a JOIN admin_roles ar ON ar.id=a.role_id WHERE a.id=? AND (ar.is_owner OR ar.access->>'"+field+"' IS NULL OR (ar.access->'"+field+"')::jsonb @> jsonb_build_array("+table+".id)))")
		args = append(args, mustAdminID(r))
	}
	item := r.PathValue("id")
	if item != "" {
		q.Set("ids", item)
		q.Del("offset")
		q.Del("limit")
		q.Del("search")
	}
	for _, filter := range []string{"ids", "usernames"} {
		if filter == "usernames" && col != "username" {
			continue
		}
		values := q[filter]
		if len(values) == 0 {
			continue
		}
		for _, v := range values {
			if filter == "ids" {
				if _, err := strconv.ParseInt(v, 10, 64); err != nil {
					fail(w, 422)
					return
				}
			}
			args = append(args, v)
		}
		conditions = append(conditions, strings.TrimSuffix(filter, "s")+" IN (?"+strings.Repeat(",?", len(values)-1)+")")
	}
	if search := q.Get("search"); search != "" {
		conditions = append(conditions, "strpos(lower("+col+"),lower(?))>0")
		args = append(args, search)
	}
	order := []string{}
	if table == "core_configs" && !strings.HasSuffix(r.URL.Path, "/simple") {
		order = append(order, "sort_order")
	}
	for _, s := range q["sort"] {
		field := strings.TrimPrefix(s, "-")
		if field != "id" && field != col {
			fail(w, 422)
			return
		}
		if s != field {
			field += " DESC"
		}
		order = append(order, field)
	}
	order = append(order, "id")
	limit, offset := 2147483647, 0
	if q.Get("all") != "true" {
		for k, dest := range map[string]*int{"offset": &offset, "limit": &limit} {
			if q.Has(k) {
				n, err := strconv.Atoi(q.Get(k))
				if err != nil || n < 0 {
					fail(w, 422)
					return
				}
				*dest = n
			}
		}
	}
	from := " FROM " + table + " WHERE " + strings.Join(conditions, " AND ")
	tx, err := p.db.BeginTx(r.Context(), nil)
	if err != nil {
		fail(w, 503)
		return
	}
	defer tx.Rollback()
	var total int
	if err = tx.QueryRowContext(r.Context(), bind("SELECT count(*)"+from), args...).Scan(&total); err != nil {
		fail(w, 503)
		return
	}
	rows, err := tx.QueryContext(r.Context(), bind("SELECT json_build_object("+fields+")"+from+" ORDER BY "+strings.Join(order, ",")+" LIMIT ? OFFSET ?"), append(args, limit, offset)...)
	if err != nil {
		fail(w, 503)
		return
	}
	defer rows.Close()
	data := []json.RawMessage{}
	for rows.Next() {
		var raw []byte
		if err = rows.Scan(&raw); err != nil {
			fail(w, 503)
			return
		}
		data = append(data, raw)
	}
	if rows.Err() != nil {
		fail(w, 503)
		return
	}
	if item != "" {
		if len(data) == 0 {
			fail(w, 404)
			return
		}
		reply(w, 200, data[0])
		return
	}
	countKey := "total"
	simple := strings.HasSuffix(r.URL.Path, "/simple")
	switch table {
	case "user_templates":
		if !simple {
			reply(w, 200, data)
			return
		}
		table = "templates"
	case "admin_roles":
		table = "roles"
	case "client_templates":
		table = "templates"
		if !simple {
			countKey = "count"
		}
	case "core_configs":
		table = "cores"
		if !simple {
			countKey = "count"
		}
	}
	reply(w, 200, object{table: data, countKey: total})
}

package main

import (
	"database/sql"
	"net/http"
	"strconv"
	"time"
)

func (p *panel) historyRoutes(m *http.ServeMux) {
	register := func(path, scope string) {
		m.HandleFunc("GET /api/"+path, p.protected(func(w http.ResponseWriter, r *http.Request) {
			if scope == "user" && r.PathValue("rest") == "hwids" {
				p.hwids(w, r, r.PathValue("username"))
				return
			}
			if scope == "user" && r.PathValue("rest") == "sub_update" {
				p.userSubscriptionUpdates(w, r)
				return
			}
			if r.PathValue("rest") != "" && r.PathValue("rest") != "usage" {
				fail(w, 404)
				return
			}
			var id int64
			if scope == "user" || scope == "admin" {
				field := "username"
				var value any = r.PathValue("username")
				if raw := r.PathValue("id"); raw != "" {
					n, ok := parseID(raw)
					if !ok {
						fail(w, 422)
						return
					}
					field, value = "id", n
				}
				query := "SELECT id FROM " + scope + "s WHERE " + field + "=$1"
				args := []any{value}
				if r.PathValue("ownScope") == "true" {
					ownerID, parseErr := strconv.ParseInt(r.PathValue("ownerID"), 10, 64)
					if parseErr != nil || ownerID <= 0 {
						fail(w, http.StatusForbidden)
						return
					}
					if scope == "user" {
						query += " AND admin_id=$2"
						args = append(args, ownerID)
					} else if scope == "admin" {
						query += " AND id=$2"
						args = append(args, ownerID)
					}
				}
				err := p.db.QueryRowContext(r.Context(), query, args...).Scan(&id)
				if err == sql.ErrNoRows {
					fail(w, 404)
					return
				}
				if err != nil {
					fail(w, 503)
					return
				}
			}
			p.history(w, r, scope, id)
		}))
	}
	register("node/usage", "node")
	register("node/usage/outbounds", "outbound")
	register("users/usage", "users")
	for _, scope := range []string{"user", "admin"} {
		register(scope+"/by-id/{id}/usage", scope)
		register(scope+"/by-username/{username}/usage", scope)
	}
	register("admin/{username}/usage", "admin")
	// A literal /usage suffix would conflict with /user/by-id/{uid} in ServeMux.
	register("user/{username}/{rest}", "user")
}

func (p *panel) history(w http.ResponseWriter, r *http.Request, scope string, id int64) {
	q := r.URL.Query()
	period := q.Get("period")
	if period == "" {
		period = "hour"
	}
	switch period {
	case "minute", "hour", "day", "month":
	default:
		fail(w, 422)
		return
	}
	end := time.Now().UTC()
	start := end.AddDate(0, 0, -30)
	for key, dst := range map[string]*time.Time{"start": &start, "end": &end} {
		if q.Has(key) {
			v, e := time.Parse(time.RFC3339Nano, q.Get(key))
			if e != nil {
				fail(w, 422)
				return
			}
			*dst = v
		}
	}
	_, offset := start.Zone()
	_, endOffset := end.Zone()
	span := end.Sub(start)
	if offset != endOffset || span < 0 || period == "minute" && span > 5000*10*time.Minute || period == "hour" && span > 5000*time.Hour {
		fail(w, 400)
		return
	}
	var node, core *int64
	var byNode, byAdmin bool
	var owners []string
	if scope == "subscription" || (scope == "admin" && strconv.FormatInt(id, 10) == r.PathValue("ownerID")) {
		q = nil
	}
	if scope == "users" {
		owners = q["admin"]
	} else {
		q.Del("core_id")
		q.Del("group_by_admin")
	}
	if scope == "outbound" {
		q.Del("group_by_node")
	}
	for key, target := range map[string]**int64{"node_id": &node, "core_id": &core} {
		if q.Has(key) {
			n, e := strconv.ParseInt(q.Get(key), 10, 64)
			if e != nil {
				fail(w, 422)
				return
			}
			*target = &n
		}
	}
	for key, target := range map[string]*bool{"group_by_node": &byNode, "group_by_admin": &byAdmin} {
		if q.Has(key) {
			b, e := strconv.ParseBool(q.Get(key))
			if e != nil {
				fail(w, 422)
				return
			}
			*target = b
		}
	}
	if byNode && byAdmin {
		fail(w, 400)
		return
	}
	// Only fixed SQL fragments are selected here. Client values stay in bind parameters.
	source := "node_user_usages h"
	series := "coalesce($5::bigint,-1)::text"
	if byNode {
		series = "coalesce(h.node_id,0)::text"
	}
	measures := "sum(h.used_traffic)::bigint,0::bigint"
	filter := ""
	args := []any{start, end, period, offset, node}
	switch scope {
	case "node", "outbound":
		measures = "sum(h.uplink)::bigint,sum(h.downlink)::bigint"
		source = "node_usages h"
		if scope == "outbound" {
			source = "node_outbound_usages h"
			series = "h.outbound_tag"
		}
	case "user", "subscription":
		filter = " AND h.user_id=$6"
		args = append(args, id)
	case "admin":
		source += " JOIN users u ON h.user_id=u.id"
		filter = " AND u.admin_id=$6"
		args = append(args, id)
	case "users":
		if byAdmin || len(owners) > 0 {
			source += " JOIN users u ON h.user_id=u.id"
		}
		if byAdmin {
			series = "coalesce(u.admin_id,0)::text"
		}
		filter = " AND ($6::bigint IS NULL OR h.node_id IN (SELECT id FROM nodes WHERE core_config_id=$6))"
		args = append(args, core)
		if len(owners) > 0 {
			filter += " AND u.admin_id IN (SELECT id FROM admins WHERE username=ANY($7::text[]))"
			args = append(args, owners)
		}
	default:
		fail(w, 404)
		return
	}
	// Truncate in the requested fixed offset, independently of the PostgreSQL session zone.
	rows, err := p.db.QueryContext(r.Context(), `SELECT date_trunc($3,(h.created_at AT TIME ZONE 'UTC')+make_interval(secs=>$4))
 -make_interval(secs=>$4) AS bucket,`+series+","+measures+" FROM "+source+`
 WHERE h.created_at >= $1 AND h.created_at < $2 AND ($5::bigint IS NULL OR h.node_id=$5)`+filter+" GROUP BY 1,2 ORDER BY 1,2", args...)
	if err != nil {
		fail(w, 503)
		return
	}
	defer rows.Close()
	stats := map[string][]object{}
	for rows.Next() {
		var bucket time.Time
		var key string
		var first, second int64
		if err = rows.Scan(&bucket, &key, &first, &second); err != nil {
			fail(w, 503)
			return
		}
		if bucket.Before(start) {
			continue
		}
		point := object{"period_start": bucket.In(time.FixedZone("", offset))}
		if scope == "node" || scope == "outbound" {
			point["uplink"] = first
			point["downlink"] = second
		} else {
			point["total_traffic"] = first
		}
		stats[key] = append(stats[key], point)
	}
	if rows.Err() != nil {
		fail(w, 503)
		return
	}
	reply(w, 200, object{"period": period, "start": start, "end": end, "stats": stats})
}

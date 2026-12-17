package main

import (
	"database/sql"
	"encoding/json"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

var agentVersion = regexp.MustCompile(`(?i)^v?[0-9]+(?:\.[0-9]+)*$`)

func normalizeSubscriptionAgent(agent string) string {
	for _, token := range strings.FieldsFunc(agent, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune(";/()", r) }) {
		if agentVersion.MatchString(token) {
			continue
		}
		if clean := strings.Trim(token, "-_"); clean != "" {
			return clean
		}
	}
	return "Unknown"
}

func nextChartBucket(t time.Time, period string) time.Time {
	y, m, d := t.Date()
	h, min, _ := t.Clock()
	switch period {
	case "minute":
		start := time.Date(y, m, d, h, min, 0, 0, t.Location())
		if t.After(start) {
			start = start.Add(time.Minute)
		}
		return start
	case "hour":
		start := time.Date(y, m, d, h, 0, 0, 0, t.Location())
		if t.After(start) {
			start = start.Add(time.Hour)
		}
		return start
	case "day":
		start := time.Date(y, m, d, 0, 0, 0, 0, t.Location())
		if t.After(start) {
			start = start.AddDate(0, 0, 1)
		}
		return start
	default:
		start := time.Date(y, m, 1, 0, 0, 0, 0, t.Location())
		if t.After(start) {
			start = start.AddDate(0, 1, 0)
		}
		return start
	}
}

func hasRoleGrant(raw []byte, resource, action string) bool {
	var permissions map[string]map[string]json.RawMessage
	if json.Unmarshal(raw, &permissions) != nil {
		return false
	}
	grant := permissions[resource][action]
	scope, scoped := permissionScope(grant)
	return string(grant) == "true" || (scoped && scope > 0)
}

func (p *panel) subscriptionUpdateChart(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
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
	for name, target := range map[string]*time.Time{"start": &start, "end": &end} {
		if q.Has(name) {
			v, err := time.Parse(time.RFC3339Nano, q.Get(name))
			if err != nil {
				fail(w, 422)
				return
			}
			*target = v
		}
	}
	_, offset := start.Zone()
	_, endOffset := end.Zone()
	span := end.Sub(start)
	if offset != endOffset || span < 0 || (period == "minute" && span > 5000*time.Minute) || (period == "hour" && span > 5000*time.Hour) {
		fail(w, 400)
		return
	}
	fixedZone := time.FixedZone("", offset)
	start, end = start.In(fixedZone), end.In(fixedZone)
	var user, admin *int64
	for key, target := range map[string]**int64{"user_id": &user, "admin_id": &admin} {
		if q.Has(key) {
			n, err := strconv.ParseInt(q.Get(key), 10, 64)
			if err != nil {
				fail(w, 422)
				return
			}
			*target = &n
		}
	}
	principal := mustAdminID(r)
	own := r.PathValue("ownScope") == "true"
	if user == nil && q.Get("username") == "" && admin != nil && *admin != 0 && *admin != principal {
		allowed := r.PathValue("isOwner") == "true"
		if !allowed {
			raw, ok := p.effectiveAdminPermissions(r)
			allowed = ok && hasRoleGrant(raw, "admins", "read")
		}
		if !allowed {
			reply(w, 403, object{"detail": "You're not allowed"})
			return
		}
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
	if user != nil || q.Get("username") != "" {
		field := "id"
		var value any = user
		if user == nil {
			field = "username"
			value = q.Get("username")
		}
		var id int64
		err = tx.QueryRowContext(ctx, "SELECT id FROM users WHERE "+field+"=$1 AND (NOT $2::boolean OR admin_id=$3)", value, own, principal).Scan(&id)
		if err == sql.ErrNoRows {
			reply(w, 404, object{"detail": "User not found"})
			return
		}
		if err != nil {
			fail(w, 503)
			return
		}
		user, admin = &id, nil
	} else if admin != nil && *admin != 0 {
		if *admin != principal {
			var exists bool
			if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM admins WHERE id=$1)", *admin).Scan(&exists); err != nil {
				fail(w, 503)
				return
			}
			if !exists {
				reply(w, 404, object{"detail": "Admin not found"})
				return
			}
		}
	} else if own {
		admin = &principal
	} else {
		admin = nil
	}
	source := "user_subscription_updates h"
	filter := " AND ($5::bigint IS NULL OR h.user_id=$5)"
	args := []any{nextChartBucket(start, period), end, period, offset, user}
	if admin != nil {
		source += " JOIN users u ON u.id=h.user_id"
		filter += " AND u.admin_id=$6"
		args = append(args, *admin)
	}
	rows, err := tx.QueryContext(ctx, `SELECT date_trunc($3,(h.created_at AT TIME ZONE 'UTC')+make_interval(secs=>$4))-make_interval(secs=>$4) AS bucket,h.user_agent,count(*) FROM `+source+
		` WHERE h.created_at >= $1 AND h.created_at < $2`+filter+` GROUP BY 1,2 ORDER BY 1,2`, args...)
	if err != nil {
		fail(w, 503)
		return
	}
	defer rows.Close()
	type key struct {
		bucket time.Time
		agent  string
	}
	totals := map[string]int64{}
	names := map[string]string{}
	order := []string{}
	periodCounts := map[key]int64{}
	statsOrder := []key{}
	var total int64
	for rows.Next() {
		var bucket time.Time
		var raw string
		var count int64
		if err = rows.Scan(&bucket, &raw, &count); err != nil {
			fail(w, 503)
			return
		}
		name := normalizeSubscriptionAgent(raw)
		agent := strings.ToLower(name)
		if _, ok := names[agent]; !ok {
			names[agent] = name
			order = append(order, agent)
		}
		totals[agent] += count
		total += count
		k := key{bucket.In(fixedZone), agent}
		if _, ok := periodCounts[k]; !ok {
			statsOrder = append(statsOrder, k)
		}
		periodCounts[k] += count
	}
	if rows.Err() != nil {
		fail(w, 503)
		return
	}
	rows.Close()
	if tx.Commit() != nil {
		fail(w, 503)
		return
	}
	sort.SliceStable(order, func(i, j int) bool { return totals[order[i]] > totals[order[j]] })
	segments := []object{}
	for _, agent := range order {
		segments = append(segments, object{"name": names[agent], "count": totals[agent], "percentage": math.RoundToEven(float64(totals[agent])*10000/float64(total)) / 100})
	}
	stats := []object{}
	for _, k := range statsOrder {
		stats = append(stats, object{"period_start": k.bucket, "agent": names[k.agent], "count": periodCounts[k]})
	}
	reply(w, 200, object{"period": period, "start": start, "end": end, "total": total, "segments": segments, "stats": stats})
}

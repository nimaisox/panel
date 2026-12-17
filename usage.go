package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"maps"
	"math"
	"strconv"
	"time"

	pb "github.com/nimaisox/panel/internal/nodepb"
	"google.golang.org/grpc"
)

func (p *panel) enableUsage() error {
	if !p.nodeSync {
		return errors.New("-collect-usage requires -write -sync-nodes")
	}
	_, err := p.db.Exec(`CREATE TABLE IF NOT EXISTS panel_counters (
 node_id bigint PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
 counters jsonb NOT NULL)`)
	p.collectUsage = err == nil
	return err
}

type counters struct {
	Users     map[string]int64
	Outbounds map[string]int64
}

// Keep each direction independent so a reset on one does not hide traffic on the other.
func sample(ctx context.Context, c pb.NodeServiceClient, kind pb.StatType) (map[string]int64, error) {
	resp, err := c.GetStats(ctx, &pb.StatRequest{Type: kind}, grpc.MaxCallRecvMsgSize(32<<20))
	if err != nil {
		return nil, err
	}
	values := make(map[string]int64, len(resp.Stats))
	for _, s := range resp.Stats {
		if s.Name == "" || (s.Type != "uplink" && s.Type != "downlink") {
			continue
		}
		if kind == pb.StatType_UsersStat {
			id, ok := parseID(s.Name)
			if !ok || strconv.FormatInt(id, 10) != s.Name {
				continue
			}
		}
		key := s.Type + s.Name
		if _, dup := values[key]; dup || s.Value < 0 {
			return nil, errors.New("invalid traffic counter")
		}
		values[key] = s.Value
	}
	return values, nil
}

func increments(previous, current map[string]int64) map[string]int64 {
	result := map[string]int64{}
	for key, v := range current {
		if base := previous[key]; v >= base {
			v -= base
		}
		if v == 0 {
			continue
		}
		result[key] = v
	}
	return result
}

func (p *panel) collect(ctx context.Context, id int64) error {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var locked bool
	if err = tx.QueryRow("SELECT pg_try_advisory_xact_lock($1)", -id).Scan(&locked); err != nil || !locked {
		return err
	}
	n, err := scanTarget(tx.QueryRow(nodeSelect+" WHERE id=$1 AND status='connected' FOR SHARE", id))
	if err != nil {
		return err
	}
	var next, prev counters
	err = n.connect(ctx, func(ctx context.Context, c pb.NodeServiceClient) error {
		var e error
		next.Users, e = sample(ctx, c, pb.StatType_UsersStat)
		if e != nil {
			return e
		}
		next.Outbounds, e = sample(ctx, c, pb.StatType_Outbounds)
		return e
	})
	if err != nil {
		return err
	}
	var raw []byte
	err = tx.QueryRow("SELECT counters FROM panel_counters WHERE node_id=$1", id).Scan(&raw)
	if err == nil {
		if err = json.Unmarshal(raw, &prev); err != nil {
			return err
		}
		// A partial response must not erase the baseline of a temporarily absent counter.
		if prev.Users == nil || prev.Outbounds == nil {
			return errors.New("invalid stored counters")
		}
		if err = applyTraffic(tx, id, prev, next); err != nil {
			return err
		}
		maps.Copy(prev.Users, next.Users)
		maps.Copy(prev.Outbounds, next.Outbounds)
		next = prev
	} else if err != sql.ErrNoRows {
		return err
	}
	raw, err = json.Marshal(next)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO panel_counters VALUES($1,$2) ON CONFLICT(node_id) DO UPDATE SET counters=excluded.counters`, id, string(raw))
	if err != nil {
		return err
	}
	return tx.Commit()
}

func applyTraffic(tx *sql.Tx, id int64, prev, next counters) error {
	var history, outHistory bool
	err := tx.QueryRow(`SELECT coalesce((SELECT (general::jsonb#>>'{usage,record_node_usage}')::boolean FROM settings LIMIT 1),true),
 coalesce((SELECT (general::jsonb#>>'{usage,record_outbound_usage}')::boolean FROM settings LIMIT 1),false)`).Scan(&history, &outHistory)
	if err != nil {
		return err
	}
	bucket := time.Now().UTC().Truncate(10 * time.Minute)
	users := map[string]int64{}
	for k, v := range increments(prev.Users, next.Users) {
		_, name := direction(k)
		if math.MaxInt64-users[name] < v {
			return errors.New("traffic overflow")
		}
		users[name] += v
	}
	if len(users) > 0 {
		data, err := json.Marshal(users)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(chargeUsers, string(data), id, bucket, history); err != nil {
			return err
		}
	}
	var up, down int64
	for key, v := range increments(prev.Outbounds, next.Outbounds) {
		upload, tag := direction(key)
		var u, d int64
		if upload {
			u = v
		} else {
			d = v
		}
		if math.MaxInt64-up < u || math.MaxInt64-down < d {
			return errors.New("traffic overflow")
		}
		up += u
		down += d
		if outHistory {
			_, err = tx.Exec(`INSERT INTO node_outbound_usages(created_at,node_id,outbound_tag,uplink,downlink) VALUES($1,$2,$3,$4,$5)
 ON CONFLICT(created_at,node_id,outbound_tag) DO UPDATE SET uplink=node_outbound_usages.uplink+excluded.uplink,downlink=node_outbound_usages.downlink+excluded.downlink`, bucket, id, tag, u, d)
			if err != nil {
				return err
			}
		}
	}
	if up == 0 && down == 0 {
		return nil
	}
	if _, err = tx.Exec("UPDATE nodes SET uplink=uplink+$1,downlink=downlink+$2 WHERE id=$3", up, down, id); err != nil {
		return err
	}
	var limited bool
	err = tx.QueryRow("UPDATE nodes SET status='limited',last_status_change=now() WHERE id=$1 AND status='connected' AND data_limit>0 AND uplink+downlink>=data_limit RETURNING true", id).Scan(&limited)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if limited {
		if _, err = tx.Exec("INSERT INTO panel_node_changes(node_id,user_id) SELECT $1,id FROM users ON CONFLICT(node_id,user_id) DO UPDATE SET revision=excluded.revision", id); err != nil {
			return err
		}
	}
	if _, err = tx.Exec("UPDATE system SET uplink=uplink+$1,downlink=downlink+$2", up, down); err != nil {
		return err
	}
	if history {
		_, err = tx.Exec(`INSERT INTO node_usages(created_at,node_id,uplink,downlink) VALUES($1,$2,$3,$4)
 ON CONFLICT(created_at,node_id) DO UPDATE SET uplink=node_usages.uplink+excluded.uplink,downlink=node_usages.downlink+excluded.downlink`, bucket, id, up, down)
	}
	return err
}

func direction(key string) (bool, string) {
	if key[0] == 'u' {
		return true, key[len("uplink"):]
	}
	return false, key[len("downlink"):]
}

const chargeUsers = `WITH delta AS (
 SELECT key::bigint uid,trunc(value::numeric*n.usage_coefficient::numeric)::bigint bytes
 FROM jsonb_each_text($1::jsonb),nodes n WHERE n.id=$2
), charged AS (
 UPDATE users u SET used_traffic=u.used_traffic+d.bytes,online_at=now(),
 status=CASE WHEN u.status='active' AND u.data_limit>0 AND u.used_traffic+d.bytes>=u.data_limit THEN 'limited' ELSE u.status END,
 last_status_change=CASE WHEN u.status='active' AND u.data_limit>0 AND u.used_traffic+d.bytes>=u.data_limit THEN now() ELSE u.last_status_change END
 FROM delta d WHERE u.id=d.uid RETURNING u.id,u.admin_id,d.bytes,u.status,u.last_status_change
), history AS (
 INSERT INTO node_user_usages(created_at,node_id,user_id,used_traffic)
 SELECT $3,$2,id,bytes FROM charged WHERE $4 AND bytes>0
 ON CONFLICT(created_at,user_id,node_id) DO UPDATE SET used_traffic=node_user_usages.used_traffic+excluded.used_traffic
), totals AS (
 SELECT admin_id,sum(bytes)::bigint bytes FROM charged GROUP BY admin_id
), owners AS (
 UPDATE admins a SET used_traffic=a.used_traffic+t.bytes,
 status=CASE WHEN a.status='active' AND a.data_limit>0 AND a.used_traffic+t.bytes>=a.data_limit THEN 'limited' ELSE a.status END,
 last_status_change=CASE WHEN a.status='active' AND a.data_limit>0 AND a.used_traffic+t.bytes>=a.data_limit THEN now() ELSE a.last_status_change END
 FROM totals t WHERE a.id=t.admin_id RETURNING a.id,a.status,a.last_status_change
), changes AS (
 SELECT id FROM charged WHERE status='limited' AND last_status_change=now()
 UNION SELECT u.id FROM users u JOIN owners a ON a.id=u.admin_id WHERE a.status='limited' AND a.last_status_change=now()
)
 INSERT INTO panel_node_changes(node_id,user_id)
 SELECT n.id,c.id FROM nodes n CROSS JOIN changes c WHERE n.connection_type='grpc' ORDER BY n.id,c.id
 ON CONFLICT(node_id,user_id) DO UPDATE SET revision=excluded.revision`

func nodeUsageResetDue(now, last time.Time, strategy string, resetTime int) bool {
	if resetTime == -1 {
		days := map[string]int{"day": 1, "week": 7, "month": 30, "year": 365}[strategy]
		return days > 0 && now.Sub(last) >= time.Duration(days)*24*time.Hour
	}
	seconds := now.Hour()*3600 + now.Minute()*60 + now.Second()
	lastSeconds := last.Hour()*3600 + last.Minute()*60 + last.Second()
	date := func(v time.Time) time.Time { return time.Date(v.Year(), v.Month(), v.Day(), 0, 0, 0, 0, time.UTC) }
	switch strategy {
	case "day":
		return seconds >= resetTime && (date(now).After(date(last)) || lastSeconds < resetTime)
	case "week":
		weekday := func(v time.Time) int { return (int(v.Weekday()) + 6) % 7 }
		currentWeek := weekday(now)*86400 + seconds
		lastWeek := weekday(last)*86400 + lastSeconds
		days := int(date(now).Sub(date(last)).Hours() / 24)
		return days >= 7 && currentWeek >= resetTime && (lastWeek < resetTime || days > 7)
	case "month":
		targetDay := min(resetTime/86400, 28)
		targetSeconds := resetTime % 86400
		lastMonthPassed := now.Year() > last.Year() || now.Year() == last.Year() && (now.Month() > last.Month() ||
			now.Month() == last.Month() && (last.Day() < targetDay || last.Day() == targetDay && lastSeconds < targetSeconds))
		return (now.Day() > targetDay || now.Day() == targetDay && seconds >= targetSeconds) && lastMonthPassed
	case "year":
		targetDay := resetTime / 86400
		targetSeconds := resetTime % 86400
		lastYearPassed := now.Year() > last.Year() || now.Year() == last.Year() && last.YearDay() < targetDay
		return (now.YearDay() > targetDay || now.YearDay() == targetDay && seconds >= targetSeconds) && lastYearPassed
	default:
		return false
	}
}

// resetScheduledNodeUsage applies node quota reset schedules and restores nodes
// that were disconnected after reaching their data limit.
func (p *panel) resetScheduledNodeUsage(ctx context.Context) error {
	rows, err := p.db.QueryContext(ctx, `SELECT n.id,n.status::text,n.data_limit_reset_strategy::text,n.reset_time,
 n.created_at,coalesce(max(l.created_at),n.created_at)
 FROM nodes n LEFT JOIN node_usage_reset_logs l ON l.node_id=n.id
 WHERE n.data_limit_reset_strategy<>'no_reset'
 AND n.status IN ('connected','limited','error','connecting')
 GROUP BY n.id ORDER BY n.id`)
	if err != nil {
		return err
	}
	type candidate struct {
		id               int64
		status, strategy string
		resetTime        int
		last             time.Time
	}
	var candidates []candidate
	now := time.Now().UTC()
	for rows.Next() {
		var c candidate
		var created time.Time
		if err := rows.Scan(&c.id, &c.status, &c.strategy, &c.resetTime, &created, &c.last); err != nil {
			rows.Close()
			return err
		}
		if c.last.IsZero() {
			c.last = created
		}
		if nodeUsageResetDue(now, c.last, c.strategy, c.resetTime) {
			candidates = append(candidates, c)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, c := range candidates {
		tx, err := p.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		var locked bool
		if err = tx.QueryRowContext(ctx, "SELECT pg_try_advisory_xact_lock($1)", -c.id).Scan(&locked); err != nil {
			tx.Rollback()
			return err
		}
		if !locked {
			tx.Rollback()
			continue
		}
		var status string
		var up, down int64
		if err = tx.QueryRowContext(ctx, "SELECT status::text,uplink,downlink FROM nodes WHERE id=$1 FOR UPDATE", c.id).Scan(&status, &up, &down); err != nil {
			tx.Rollback()
			if err == sql.ErrNoRows {
				continue
			}
			return err
		}
		var last time.Time
		err = tx.QueryRowContext(ctx, "SELECT coalesce(max(created_at),(SELECT created_at FROM nodes WHERE id=$1)) FROM node_usage_reset_logs WHERE node_id=$1", c.id).Scan(&last)
		if err != nil {
			tx.Rollback()
			return err
		}
		if !nodeUsageResetDue(time.Now().UTC(), last, c.strategy, c.resetTime) {
			tx.Rollback()
			continue
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO node_usage_reset_logs(created_at,node_id,uplink,downlink) VALUES(now(),$1,$2,$3)", c.id, up, down); err != nil {
			tx.Rollback()
			return err
		}
		if status == "limited" {
			if _, err = tx.ExecContext(ctx, "UPDATE nodes SET uplink=0,downlink=0,status='connected',last_status_change=now() WHERE id=$1", c.id); err != nil {
				tx.Rollback()
				return err
			}
			if _, err = tx.ExecContext(ctx, "INSERT INTO panel_node_changes(node_id,user_id) SELECT $1,id FROM users ON CONFLICT(node_id,user_id) DO UPDATE SET revision=excluded.revision", c.id); err != nil {
				tx.Rollback()
				return err
			}
		} else if _, err = tx.ExecContext(ctx, "UPDATE nodes SET uplink=0,downlink=0 WHERE id=$1", c.id); err != nil {
			tx.Rollback()
			return err
		}
		if err = tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func (p *panel) runUsage(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		if err := p.pollUsage(ctx); err != nil && ctx.Err() == nil {
			log.Print("cannot list traffic sources")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (p *panel) pollUsage(ctx context.Context) error {
	rows, err := p.db.QueryContext(ctx, `SELECT id FROM nodes WHERE status='connected' AND connection_type='grpc' AND coalesce(proxy_url,'')='' ORDER BY id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			return err
		}
		ids = append(ids, id)
	}
	if err = rows.Err(); err != nil {
		return err
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err = p.collect(ctx, id); err != nil && ctx.Err() == nil {
			log.Printf("traffic collection failed for node %d", id)
		}
	}
	return nil
}

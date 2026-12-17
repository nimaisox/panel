package main

import (
	"context"
	"errors"
	"log"
	"os"
	"strconv"
	"time"
)

// Match the Python cleanup job's batch and per-run limits.
func (p *panel) autoDeleteUsers(ctx context.Context) error {
	for total := 0; total < 1000; {
		count, err := p.autoDeleteBatch(ctx)
		if err != nil {
			return err
		}
		total += count
		if count < 100 {
			return nil
		}
	}
	return nil
}

func (p *panel) autoDeleteBatch(ctx context.Context) (int, error) {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	// Do not remove users while their nodes cannot receive removals.
	if _, err := tx.ExecContext(ctx, "LOCK TABLE nodes IN SHARE MODE"); err != nil {
		return 0, err
	}
	var unsupported bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM nodes
 WHERE NOT $1 OR connection_type<>'grpc' OR coalesce(proxy_url,'')<>'')`, p.nodeSync).Scan(&unsupported); err != nil {
		return 0, err
	}
	if unsupported {
		return 0, errors.New("auto-delete requires supported node synchronization")
	}
	rows, err := tx.QueryContext(ctx, `SELECT u.id FROM users u CROSS JOIN
 (SELECT cleanup FROM settings ORDER BY id LIMIT 1) s
 WHERE (u.status='expired' OR (u.status='limited' AND coalesce((s.cleanup->>'include_limited_users')::boolean,false)))
 AND coalesce(u.auto_delete_in_days,(s.cleanup->>'expired_users_retention_days')::integer,-1)>=0
 AND u.last_status_change IS NOT NULL
 AND EXTRACT(EPOCH FROM (now()-u.last_status_change)) >=
 coalesce(u.auto_delete_in_days,(s.cleanup->>'expired_users_retention_days')::integer,-1)::bigint*86400
 -- WireGuard allocations must be released before deleting any such user.
 -- Until the WireGuard pool is ported, preserve these records.
 AND coalesce(u.proxy_settings->'wireguard'->'peer_ips','[]'::json)::jsonb IN ('[]'::jsonb,'null'::jsonb)
 ORDER BY u.id LIMIT 100 FOR UPDATE OF u SKIP LOCKED`)
	if err != nil {
		return 0, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, tx.Commit()
	}
	for _, id := range ids {
		if err := p.enqueue(tx, id, ""); err != nil {
			return 0, err
		}
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM users_groups_association WHERE user_id=ANY($1)", ids); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM users WHERE id=ANY($1)", ids); err != nil {
		return 0, err
	}
	return len(ids), tx.Commit()
}

func (p *panel) runAutoDelete(ctx context.Context) {
	interval := int64(3600)
	if raw := os.Getenv("JOB_REMOVE_EXPIRED_USERS_INTERVAL"); raw != "" {
		if value, err := strconv.ParseInt(raw, 10, 32); err == nil && value > 0 {
			interval = value
		}
	}
	ticker := time.NewTicker(time.Duration(interval) * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := p.autoDeleteUsers(ctx); err != nil && ctx.Err() == nil {
				log.Printf("cannot auto-delete users: %v", err)
			}
		}
	}
}

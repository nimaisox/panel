package main

import (
	"context"
	"log"
	"time"
)

// Queue the removal in the same transaction as the status change.
func (p *panel) expireUsers(ctx context.Context) error {
	_, err := p.db.ExecContext(ctx, `WITH expired AS (
 UPDATE users SET status='expired',last_status_change=now()
 WHERE status='active' AND expire<=now()
 RETURNING id
 )
 INSERT INTO panel_node_changes(node_id,user_id)
 SELECT n.id,u.id FROM nodes n CROSS JOIN expired u
 WHERE n.connection_type='grpc' ORDER BY n.id,u.id
 ON CONFLICT(node_id,user_id) DO UPDATE SET revision=excluded.revision`)
	return err
}

func (p *panel) runExpiry(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		if err := p.activateUsers(ctx); err != nil && ctx.Err() == nil {
			log.Print("cannot activate users")
		}
		// Expiration takes precedence when a user reaches both limits at once.
		if err := p.expireUsers(ctx); err != nil && ctx.Err() == nil {
			log.Print("cannot expire users")
		}
		if err := p.limitUsers(ctx); err != nil && ctx.Err() == nil {
			log.Print("cannot limit users")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (p *panel) activateUsers(ctx context.Context) error {
	_, err := p.db.ExecContext(ctx, `WITH activated AS (
 UPDATE users SET status='active',last_status_change=now(),
 expire=CASE WHEN on_hold_expire_duration>0 THEN now()+make_interval(secs=>least(on_hold_expire_duration,2147483647)) ELSE NULL END,
 on_hold_timeout=NULL,on_hold_expire_duration=NULL
 WHERE status='on_hold' AND
 (online_at>=coalesce(edit_at,created_at) OR
 (on_hold_timeout<=now() AND coalesce((SELECT general->>'on_hold_timeout_action' FROM settings LIMIT 1),'activate')='activate'))
 RETURNING id
 )
 INSERT INTO panel_node_changes(node_id,user_id)
 SELECT n.id,u.id FROM nodes n CROSS JOIN activated u WHERE n.connection_type='grpc' ORDER BY n.id,u.id
 ON CONFLICT(node_id,user_id) DO UPDATE SET revision=excluded.revision`)
	return err
}

 
// Quota enforcement mirrors the Python review job. Expiration is processed first,
// so a user whose time and traffic limits are both exhausted becomes expired.
func (p *panel) limitUsers(ctx context.Context) error {
	_, err := p.db.ExecContext(ctx, `WITH limited AS (
 UPDATE users SET status='limited',last_status_change=now()
 WHERE status='active' AND data_limit IS NOT NULL AND data_limit>0 AND used_traffic>=data_limit
 RETURNING id
 )
 INSERT INTO panel_node_changes(node_id,user_id)
 SELECT n.id,u.id FROM nodes n CROSS JOIN limited u
 WHERE n.connection_type='grpc' ORDER BY n.id,u.id
 ON CONFLICT(node_id,user_id) DO UPDATE SET revision=excluded.revision`)
	return err
}

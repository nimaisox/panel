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
 WHERE status IN ('active','on_hold','limited') AND expire<=now()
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
		if err := p.expireUsers(ctx); err != nil && ctx.Err() == nil {
			log.Print("cannot expire users")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"sync"
	"time"
)

const subscriptionBatchSize = 100
const subscriptionBufferMax = 50000

type subscriptionUpdate struct {
	UserID    int64     `json:"user_id"`
	Created   time.Time `json:"created_at"`
	UserAgent string    `json:"user_agent"`
	IP        any       `json:"ip"`
	HWID      any       `json:"hwid"`
}

type subscriptionBuffer struct {
	mu      sync.Mutex
	drain   sync.Mutex
	pending []subscriptionUpdate
	wake    chan struct{}
}

func (b *subscriptionBuffer) signal() {
	if b.wake != nil {
		select {
		case b.wake <- struct{}{}:
		default:
		}
	}
}

func (b *subscriptionBuffer) trimLocked() {
	if overflow := len(b.pending) - subscriptionBufferMax; overflow > 0 {
		clear(b.pending[:overflow])
		b.pending = b.pending[overflow:]
		log.Printf("dropped %d buffered subscription updates", overflow)
	}
}

func (p *panel) queueSubscriptionUpdate(id int64, hwid string, r *http.Request) {
	b := &p.subUpdates
	record := subscriptionUpdate{
		UserID: id, Created: time.Now().UTC(), UserAgent: truncateRunes(latin1Header(r.UserAgent()), 512),
		IP: optionalText(subscriptionIP(r), 64), HWID: optionalText(hwid, 256),
	}
	b.mu.Lock()
	before := len(b.pending)
	b.pending = append(b.pending, record)
	b.trimLocked()
	ready := before < subscriptionBatchSize && len(b.pending) >= subscriptionBatchSize
	b.mu.Unlock()
	if ready {
		b.signal()
	}
}

// Serialize drainers, not producers. Failed batches are requeued at the head;
// a disappearing user is ignored using a parent key-share lock.
func (p *panel) flushSubscriptionUpdates(ctx context.Context) error {
	if !p.write {
		return nil
	}
	b := &p.subUpdates
	b.drain.Lock()
	defer b.drain.Unlock()
	for {
		b.mu.Lock()
		n := min(len(b.pending), subscriptionBatchSize)
		if n == 0 {
			b.mu.Unlock()
			return nil
		}
		batch := append([]subscriptionUpdate(nil), b.pending[:n]...)
		clear(b.pending[:n])
		b.pending = b.pending[n:]
		if len(b.pending) == 0 {
			b.pending = nil
		}
		b.mu.Unlock()
		raw, err := json.Marshal(batch)
		if err == nil {
			_, err = p.db.ExecContext(ctx, `WITH incoming AS MATERIALIZED(
 SELECT * FROM jsonb_to_recordset($1::jsonb) AS x(user_id bigint,created_at timestamptz,user_agent text,ip text,hwid text)
 ), live AS MATERIALIZED(
 SELECT id FROM users WHERE id IN (SELECT user_id FROM incoming) ORDER BY id FOR KEY SHARE
 )
 INSERT INTO user_subscription_updates(user_id,created_at,user_agent,ip,hwid)
 SELECT x.user_id,x.created_at,x.user_agent,x.ip,x.hwid FROM incoming x JOIN live ON live.id=x.user_id`, raw)
		}
		if err != nil {
			b.mu.Lock()
			b.pending = append(batch, b.pending...)
			b.trimLocked()
			b.mu.Unlock()
			return err
		}
	}
}

func (p *panel) runSubscriptionUpdates(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-p.subUpdates.wake:
		}
		if err := p.flushSubscriptionUpdates(ctx); err != nil && ctx.Err() == nil {
			log.Printf("cannot flush subscription updates: %v", err)
		}
	}
}

package main

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestSubscriptionBufferCap(t *testing.T) {
	p := &panel{subUpdates: subscriptionBuffer{wake: make(chan struct{}, 1)}}
	r := httptest.NewRequest("GET", "/sub/token", nil)
	for i := range subscriptionBufferMax + 1 {
		p.queueSubscriptionUpdate(int64(i), "", r)
	}
	if len(p.subUpdates.pending) != subscriptionBufferMax || p.subUpdates.pending[0].UserID != 1 {
		t.Fatal("buffer did not discard oldest")
	}
	select {
	case <-p.subUpdates.wake:
	default:
		t.Fatal("batch did not signal")
	}
}

func TestSubscriptionBufferFlush(t *testing.T) {
	dsn := testDB(t)
	if err := initialize(dsn, "owner", "sample-pass-1234"); err != nil {
		t.Fatal(err)
	}
	p, err := connectPanel(dsn, true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.db.Close()
	if _, err = p.db.Exec("INSERT INTO users(id,username,admin_id,status,used_traffic) VALUES(100,'subbuffer',1,'active',0),(101,'deletedbuffer',1,'active',0)"); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/sub/token", nil)
	r.Header.Set("User-Agent", strings.Repeat("x", 700))
	r.RemoteAddr = "192.0.2.1:12345"
	p.queueSubscriptionUpdate(101, "deleted", r)
	p.queueSubscriptionUpdate(100, "device", r)
	var count int
	if err = p.db.QueryRow("SELECT count(*) FROM user_subscription_updates").Scan(&count); err != nil || count != 0 {
		t.Fatal(count, err)
	}
	if _, err = p.db.Exec("DELETE FROM users WHERE id=101"); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err = p.flushSubscriptionUpdates(cancelled); err == nil {
		t.Fatal("cancelled flush succeeded")
	}
	p.subUpdates.mu.Lock()
	n := len(p.subUpdates.pending)
	p.subUpdates.mu.Unlock()
	if n != 2 {
		t.Fatal("failed batch lost", n)
	}
	var wg sync.WaitGroup
	for i := range 205 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest("GET", "/sub/token", nil)
			req.Header.Set("User-Agent", fmt.Sprintf("client-%d", i))
			p.queueSubscriptionUpdate(100, "", req)
		}()
	}
	wg.Wait()
	errs := make(chan error, 2)
	for range 2 {
		go func() { errs <- p.flushSubscriptionUpdates(context.Background()) }()
	}
	for range 2 {
		if err = <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if err = p.db.QueryRow("SELECT count(*) FROM user_subscription_updates").Scan(&count); err != nil || count != 206 {
		t.Fatal(count, err)
	}
	var ua, ip, hwid string
	if err = p.db.QueryRow("SELECT user_agent,ip,hwid FROM user_subscription_updates WHERE hwid='device'").Scan(&ua, &ip, &hwid); err != nil || len(ua) != 512 || ip != "192.0.2.1" || hwid != "device" {
		t.Fatal(len(ua), ip, hwid, err)
	}
}

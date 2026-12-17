package main

import (
	"context"
	"testing"
	"time"
)

func TestExpiryAndQuotaEnforcement(t *testing.T) {
	dsn := testDB(t)
	if err := initialize(dsn, "owner", "sample-pass-1234"); err != nil {
		t.Fatal(err)
	}
	p, err := connectPanel(dsn, true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.db.Close()
	if err := p.enableSync(); err != nil {
		t.Fatal(err)
	}

	_, err = p.db.Exec(`
INSERT INTO users(username,status,used_traffic,data_limit,expire)
VALUES
 ('expired-user','active',0,100,now()-interval '1 minute'),
 ('limited-user','active',100,100,NULL),
 ('expired-and-limited','active',100,100,now()-interval '1 minute'),
 ('below-limit','active',99,100,NULL),
 ('unlimited-user','active',100,NULL,NULL),
 ('already-limited','limited',100,100,NULL),
 ('on-hold-user','on_hold',100,100,now()-interval '1 minute')`)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := p.expireUsers(ctx); err != nil {
		t.Fatal(err)
	}
	if err := p.limitUsers(ctx); err != nil {
		t.Fatal(err)
	}

	want := map[string]string{
		"expired-user": "expired",
		"limited-user": "limited",
		"expired-and-limited": "expired",
		"below-limit": "active",
		"unlimited-user": "active",
		"already-limited": "limited",
		"on-hold-user": "on_hold",
	}
	for username, status := range want {
		var got string
		if err := p.db.QueryRow("SELECT status::text FROM users WHERE username=$1", username).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != status {
			t.Errorf("%s: got %s, want %s", username, got, status)
		}
	}
}

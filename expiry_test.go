package main

import (
	"context"
	"database/sql"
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
		"expired-user":        "expired",
		"limited-user":        "limited",
		"expired-and-limited": "expired",
		"below-limit":         "active",
		"unlimited-user":      "active",
		"already-limited":     "limited",
		"on-hold-user":        "on_hold",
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

func TestOnHoldTimeoutDisableAndDelete(t *testing.T) {
	for _, action := range []string{"disable", "delete"} {
		t.Run(action, func(t *testing.T) {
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
			if _, err := p.db.Exec(`UPDATE settings SET general=(jsonb_set(general::jsonb,'{on_hold_timeout_action}',to_jsonb($1::text)))::json`, action); err != nil {
				t.Fatal(err)
			}
			if _, err := p.db.Exec(`INSERT INTO users(username,status,used_traffic,on_hold_timeout)
 VALUES ('timed-out','on_hold',0,now()-interval '1 minute'),
 ('came-online','on_hold',0,now()-interval '1 minute')`); err != nil {
				t.Fatal(err)
			}
			if _, err := p.db.Exec(`UPDATE users SET online_at=now() WHERE username='came-online'`); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := p.activateUsers(ctx); err != nil {
				t.Fatal(err)
			}
			if err := p.processOnHoldTimeouts(ctx); err != nil {
				t.Fatal(err)
			}
			var status string
			err = p.db.QueryRow(`SELECT status::text FROM users WHERE username='timed-out'`).Scan(&status)
			if action == "delete" {
				if err != sql.ErrNoRows {
					t.Fatalf("expected timed-out user to be deleted, got %v (%s)", err, status)
				}
			} else if err != nil || status != "disabled" {
				t.Fatalf("expected disabled user, got %q (%v)", status, err)
			}
			if err := p.db.QueryRow(`SELECT status::text FROM users WHERE username='came-online'`).Scan(&status); err != nil || status != "active" {
				t.Fatalf("online user should activate, got %q (%v)", status, err)
			}
		})
	}
}

func TestPeriodicUsageReset(t *testing.T) {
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
INSERT INTO users(username,status,used_traffic,data_limit,data_limit_reset_strategy,created_at)
VALUES
 ('daily-due','limited',500,1000,'day',now()-interval '2 days'),
 ('weekly-not-due','active',50,1000,'week',now()-interval '2 days'),
 ('weekly-due','limited',700,1000,'week',now()-interval '8 days'),
 ('never-reset','active',10,1000,'no_reset',now()-interval '500 days')`)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := p.resetPeriodicUsage(ctx); err != nil {
		t.Fatal(err)
	}
	want := map[string]struct {
		status string
		usage  int64
		logs   int
	}{
		"daily-due":      {"active", 0, 1},
		"weekly-not-due": {"active", 50, 0},
		"weekly-due":     {"active", 0, 1},
		"never-reset":    {"active", 10, 0},
	}
	for username, expected := range want {
		var status string
		var usage int64
		var logs int
		if err := p.db.QueryRow(`SELECT u.status::text,u.used_traffic,
 (SELECT count(*) FROM user_usage_logs l WHERE l.user_id=u.id)
 FROM users u WHERE u.username=$1`, username).Scan(&status, &usage, &logs); err != nil {
			t.Fatal(err)
		}
		if status != expected.status || usage != expected.usage || logs != expected.logs {
			t.Errorf("%s: got status=%s usage=%d logs=%d, want %+v", username, status, usage, logs, expected)
		}
	}
}

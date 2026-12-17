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

func TestAdminQuotaEnforcement(t *testing.T) {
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
	if _, err := p.db.Exec(`UPDATE admin_roles SET disconnect_users_when_limited=true WHERE id=2`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.db.Exec(`INSERT INTO admins(username,role_id,hashed_password,status,used_traffic,data_limit,created_at)
 SELECT 'quota-admin',2,hashed_password,'active',100,100,now() FROM admins WHERE username='owner'`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := p.limitAdmins(ctx); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := p.db.QueryRow(`SELECT status::text FROM admins WHERE username='quota-admin'`).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "limited" {
		t.Fatalf("admin quota was not enforced: %s", status)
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

func TestNodeUsageResetSchedule(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	last := now.Add(-48 * time.Hour)
	cases := []struct {
		name      string
		strategy  string
		resetTime int
		last      time.Time
		want      bool
	}{
		{"daily interval due", "day", -1, last, true},
		{"weekly interval not due", "week", -1, last, false},
		{"weekly interval due", "week", -1, now.Add(-8 * 24 * time.Hour), true},
		{"no reset", "no_reset", -1, now.Add(-500 * 24 * time.Hour), false},
		{"daily scheduled before target", "day", 13 * 3600, last, false},
		{"daily scheduled due", "day", 11 * 3600, last, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := nodeUsageResetDue(now, tc.last, tc.strategy, tc.resetTime); got != tc.want {
				t.Fatalf("nodeUsageResetDue()=%v want %v", got, tc.want)
			}
		})
	}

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
	if _, err := p.db.Exec(`INSERT INTO users(username,status,used_traffic) VALUES('node-reset-user','active',0)`); err != nil {
		t.Fatal(err)
	}
	var nodeID int64
	if err := p.db.QueryRow(`INSERT INTO nodes(name,address,port,status,created_at,uplink,downlink,data_limit,data_limit_reset_strategy,reset_time)
 VALUES('scheduled-reset','127.0.0.1',62050,'limited',now()-interval '8 days',120,80,100,'week',-1) RETURNING id`).Scan(&nodeID); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := p.resetScheduledNodeUsage(ctx); err != nil {
		t.Fatal(err)
	}
	var status string
	var up, down, logs int64
	if err := p.db.QueryRow(`SELECT status::text,uplink,downlink,
 (SELECT count(*) FROM node_usage_reset_logs WHERE node_id=$1) FROM nodes WHERE id=$1`, nodeID).Scan(&status, &up, &down, &logs); err != nil {
		t.Fatal(err)
	}
	if status != "connected" || up != 0 || down != 0 || logs != 1 {
		t.Fatalf("scheduled reset state: status=%s up=%d down=%d logs=%d", status, up, down, logs)
	}
	var queued int
	if err := p.db.QueryRow("SELECT count(*) FROM panel_node_changes WHERE node_id=$1", nodeID).Scan(&queued); err != nil || queued != 1 {
		t.Fatalf("expected restored user to be queued, got %d (%v)", queued, err)
	}
}

func TestNextPlanActivation(t *testing.T) {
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

	var plainID, templateUserID, oldGroupID, newGroupID, templateID int64
	if err := p.db.QueryRow(`INSERT INTO users(username,status,used_traffic,data_limit,expire)
 VALUES ('plain-renewal','expired',400,1000,now()-interval '1 minute') RETURNING id`).Scan(&plainID); err != nil {
		t.Fatal(err)
	}
	if _, err := p.db.Exec(`INSERT INTO next_plans(user_id,data_limit,expire,add_remaining_traffic)
 VALUES ($1,2000,3600,true)`, plainID); err != nil {
		t.Fatal(err)
	}

	if err := p.db.QueryRow(`INSERT INTO groups(name) VALUES ('old-plan-group') RETURNING id`).Scan(&oldGroupID); err != nil {
		t.Fatal(err)
	}
	if err := p.db.QueryRow(`INSERT INTO groups(name) VALUES ('template-plan-group') RETURNING id`).Scan(&newGroupID); err != nil {
		t.Fatal(err)
	}
	if err := p.db.QueryRow(`INSERT INTO user_templates(name,data_limit,expire_duration,status,on_hold_timeout,data_limit_reset_strategy,extra_settings)
 VALUES ('renewal-template',3000,7200,'on_hold',600,'week','{"method":"aes-128-gcm"}') RETURNING id`).Scan(&templateID); err != nil {
		t.Fatal(err)
	}
	if _, err := p.db.Exec(`INSERT INTO template_group_association(user_template_id,group_id) VALUES ($1,$2)`, templateID, newGroupID); err != nil {
		t.Fatal(err)
	}
	if err := p.db.QueryRow(`INSERT INTO users(username,status,used_traffic,data_limit,proxy_settings)
 VALUES ('template-renewal','limited',500,1000,'{"shadowsocks":{"method":"chacha20-ietf-poly1305"}}') RETURNING id`).Scan(&templateUserID); err != nil {
		t.Fatal(err)
	}
	if _, err := p.db.Exec(`INSERT INTO users_groups_association(user_id,groups_id) VALUES ($1,$2)`, templateUserID, oldGroupID); err != nil {
		t.Fatal(err)
	}
	if _, err := p.db.Exec(`INSERT INTO next_plans(user_id,data_limit,expire,add_remaining_traffic,user_template_id)
 VALUES ($1,0,NULL,false,$2)`, templateUserID, templateID); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := p.processNextPlans(ctx); err != nil {
		t.Fatal(err)
	}

	var status string
	var used, limit int64
	var expire sql.NullTime
	if err := p.db.QueryRow(`SELECT status::text,used_traffic,data_limit,expire FROM users WHERE id=$1`, plainID).Scan(&status, &used, &limit, &expire); err != nil {
		t.Fatal(err)
	}
	if status != "active" || used != 0 || limit != 2600 || !expire.Valid {
		t.Fatalf("plain plan: status=%s used=%d limit=%d expire=%v", status, used, limit, expire)
	}

	var strategy string
	var onHoldTimeout sql.NullTime
	var onHoldDuration sql.NullInt64
	var method string
	var groupCount int
	if err := p.db.QueryRow(`SELECT status::text,used_traffic,data_limit,data_limit_reset_strategy::text,
 on_hold_timeout,on_hold_expire_duration,proxy_settings::jsonb->'shadowsocks'->>'method',
 (SELECT count(*) FROM users_groups_association WHERE user_id=$1 AND groups_id=$2)
 FROM users WHERE id=$1`, templateUserID, newGroupID).Scan(&status, &used, &limit, &strategy, &onHoldTimeout, &onHoldDuration, &method, &groupCount); err != nil {
		t.Fatal(err)
	}
	if status != "on_hold" || used != 0 || limit != 3000 || strategy != "week" || !onHoldTimeout.Valid ||
		!onHoldDuration.Valid || onHoldDuration.Int64 != 7200 || method != "aes-128-gcm" || groupCount != 1 {
		t.Fatalf("template plan: status=%s used=%d limit=%d strategy=%s timeout=%v duration=%v method=%s groups=%d",
			status, used, limit, strategy, onHoldTimeout, onHoldDuration, method, groupCount)
	}
	var plans int
	if err := p.db.QueryRow(`SELECT count(*) FROM next_plans WHERE user_id IN ($1,$2)`, plainID, templateUserID).Scan(&plans); err != nil {
		t.Fatal(err)
	}
	if plans != 0 {
		t.Fatalf("expected activated plans to be consumed, got %d", plans)
	}
}

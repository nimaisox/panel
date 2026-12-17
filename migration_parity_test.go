package main

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNextPlanAPI(t *testing.T) {
	dsn := testDB(t)
	if err := initialize(dsn, "owner", "sample-pass-1234"); err != nil {
		t.Fatal(err)
	}
	p, err := connectPanel(dsn, true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.db.Close()
	h := p.routes(handler(nil, "/dashboard/"))
	token := ""
	call := func(method, path, body string, status int) object {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		if path == "/api/admin/token" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s: %d != %d: %s", method, path, w.Code, status, w.Body.String())
		}
		var v object
		if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	token = call("POST", "/api/admin/token", "username=owner&password=sample-pass-1234", 200)["access_token"].(string)
	call("POST", "/api/group", `{"name":"demo","inbound_tags":["Shadowsocks TCP"]}`, 201)
	user := call("POST", "/api/user", `{"username":"planuser","group_ids":[1],"data_limit":100,"auto_delete_in_days":7,"next_plan":{"data_limit":200,"expire":3600,"add_remaining_traffic":true}}`, 201)
	if user["auto_delete_in_days"] != float64(7) || user["next_plan"].(map[string]any)["data_limit"] != float64(200) {
		t.Fatalf("bad creation: %v", user)
	}
	path := "/api/user/by-username/planuser"
	user = call("PUT", path, `{"next_plan":{"data_limit":300,"expire":7200,"add_remaining_traffic":true},"auto_delete_in_days":10}`, 200)
	if user["auto_delete_in_days"] != float64(7) || user["next_plan"].(map[string]any)["data_limit"] != float64(300) {
		t.Fatalf("bad replacement: %v", user)
	}
	if _, err := p.db.Exec("UPDATE users SET used_traffic=40 WHERE username='planuser'"); err != nil {
		t.Fatal(err)
	}
	user = call("POST", path+"/active_next", "", 200)
	if user["data_limit"] != float64(360) || user["used_traffic"] != float64(0) || user["next_plan"] != nil || user["lifetime_used_traffic"] != float64(40) {
		t.Fatalf("bad activation: %v", user)
	}
	call("POST", path+"/active_next", "", 404)
	call("PUT", path, `{"next_plan":{"data_limit":500,"expire":-1}}`, 422)
	call("PUT", path, `{"next_plan":{"data_limit":500}}`, 200)
	call("PUT", path, `{"note":"preserve"}`, 200)
	user = call("PUT", path, `{"next_plan":null}`, 200)
	if user["next_plan"] != nil {
		t.Fatal("next plan was not removed")
	}
	call("PUT", path, `{"next_plan":{"data_limit":500}}`, 200)
	if _, err := p.db.Exec("UPDATE users SET used_traffic=10 WHERE username='planuser'"); err != nil {
		t.Fatal(err)
	}
	user = call("POST", path+"/reset", "", 200)
	if user["next_plan"] != nil || user["lifetime_used_traffic"] != float64(50) {
		t.Fatalf("selected reset must remove next plan and preserve usage: %v", user)
	}
	if _, err := p.db.Exec("UPDATE users SET used_traffic=5,status='disabled',expire=now()-interval '1 day' WHERE username='planuser'"); err != nil {
		t.Fatal(err)
	}
	call("POST", "/api/user/s/reset", "", 200)
	user = call("GET", path, "", 200)
	if user["lifetime_used_traffic"] != float64(0) || user["status"] != "disabled" {
		t.Fatalf("global reset must clear lifetime history and preserve disabled status: %v", user)
	}
}

func TestAutoDeleteRetention(t *testing.T) {
	dsn := testDB(t)
	if err := initialize(dsn, "owner", "sample-pass-1234"); err != nil {
		t.Fatal(err)
	}
	p, err := connectPanel(dsn, true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.db.Close()
	if _, err := p.db.Exec(`UPDATE settings SET cleanup='{"expired_users_retention_days":2,"include_limited_users":true}'`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.db.Exec(`INSERT INTO users(username,status,used_traffic,auto_delete_in_days,last_status_change)
 VALUES ('fallback','expired',0,NULL,now()-interval '3 days'),
 ('limited','limited',0,0,now()),
 ('keep','expired',0,-1,now()-interval '10 days'),
 ('recent','expired',0,NULL,now()-interval '1 day'),
 ('active','active',0,0,now()),
 ('unknown','expired',0,0,NULL)`); err != nil {
		t.Fatal(err)
	}
	if err := p.autoDeleteUsers(context.Background()); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := p.db.QueryRow("SELECT count(*) FROM users").Scan(&count); err != nil || count != 4 {
		t.Fatalf("expected four retained users, got %d: %v", count, err)
	}
	if err := p.db.QueryRow("SELECT count(*) FROM users WHERE username IN ('fallback','limited')").Scan(&count); err != nil || count != 0 {
		t.Fatalf("eligible users retained: %d: %v", count, err)
	}
}

func TestHistoryCleanupAndRollup(t *testing.T) {
	dsn := testDB(t)
	if err := initialize(dsn, "owner", "sample-pass-1234"); err != nil {
		t.Fatal(err)
	}
	p, err := connectPanel(dsn, true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.db.Close()
	now := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	if _, err := p.db.Exec(`UPDATE settings SET cleanup='{"usage_history_retention_days":5,"usage_rollup_hourly_after_days":1,"usage_rollup_daily_after_days":2}',subscription=jsonb_set(subscription::jsonb,'{clients_limit}','2')::json`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.db.Exec(`INSERT INTO node_usages(created_at,uplink,downlink)
 VALUES ($1,100,100),($2,2,3),($3,5,7),($4,11,13),($5,17,19)`,
		now.AddDate(0, 0, -6), now.AddDate(0, 0, -3), now.AddDate(0, 0, -3).Add(time.Minute), now.AddDate(0, 0, -3).Add(time.Hour), now); err != nil {
		t.Fatal(err)
	}
	if err := p.cleanupRetention(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	var count, up, down int64
	if err := p.db.QueryRow("SELECT count(*),sum(uplink),sum(downlink) FROM node_usages").Scan(&count, &up, &down); err != nil || count != 2 || up != 35 || down != 42 {
		t.Fatalf("unexpected rollup count=%d totals=%d/%d: %v", count, up, down, err)
	}
	if _, err := p.db.Exec(`INSERT INTO users(username,status,used_traffic) VALUES('subscriber','active',0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := p.db.Exec(`INSERT INTO user_subscription_updates(user_id,created_at,user_agent)
 SELECT id,now()-make_interval(mins=>n),n::text FROM users CROSS JOIN generate_series(1,4) n WHERE username='subscriber'`); err != nil {
		t.Fatal(err)
	}
	if err := p.cleanupSubscriptionUpdates(context.Background()); err != nil {
		t.Fatal(err)
	}
	var latest string
	if err := p.db.QueryRow("SELECT string_agg(user_agent,',' ORDER BY created_at DESC) FROM user_subscription_updates").Scan(&latest); err != nil || latest != "1,2" {
		t.Fatalf("unexpected subscription history: %s: %v", latest, err)
	}
}

func TestRoleResourceAccess(t *testing.T) {
	dsn := testDB(t)
	if err := initialize(dsn, "owner", "sample-pass-1234"); err != nil {
		t.Fatal(err)
	}
	p, err := connectPanel(dsn, true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.db.Close()
	for _, stmt := range []string{
		"INSERT INTO admins(username,role_id,hashed_password,created_at) SELECT 'limitedaccess',2,hashed_password,now() FROM admins WHERE username='owner'",
		"INSERT INTO groups(id,name) VALUES(100,'allowed-group'),(101,'hidden-group')",
		"INSERT INTO user_templates(id,name,data_limit,expire_duration) VALUES(100,'allowed-template',100,3600),(101,'hidden-template',100,3600)",
		`UPDATE admin_roles SET access='{"allowed_group_ids":[100],"allowed_template_ids":[100]}' WHERE id=2`,
	} {
		if _, err := p.db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		table, path string
	}{
		{"groups", "/api/groups"},
		{"user_templates", "/api/user_templates"},
	} {
		r := httptest.NewRequest("GET", tc.path, nil)
		r.SetPathValue("ownerID", "2")
		w := httptest.NewRecorder()
		p.list(w, r, tc.table, "name", "'id',id,'name',name")
		if w.Code != 200 || !strings.Contains(w.Body.String(), "allowed-") || strings.Contains(w.Body.String(), "hidden-") {
			t.Fatalf("access not enforced on %s: %d %s", tc.path, w.Code, w.Body.String())
		}
		r.SetPathValue("id", "101")
		w = httptest.NewRecorder()
		p.list(w, r, tc.table, "name", "'id',id,'name',name")
		if w.Code != 404 {
			t.Fatalf("hidden resource returned %d: %s", w.Code, w.Body.String())
		}
	}
	r := httptest.NewRequest("DELETE", "/api/group/101", nil)
	r.SetPathValue("id", "101")
	r.SetPathValue("ownerID", "2")
	w := httptest.NewRecorder()
	p.groupWrite(w, r)
	if w.Code != 404 {
		t.Fatalf("hidden group deletion returned %d: %s", w.Code, w.Body.String())
	}
}

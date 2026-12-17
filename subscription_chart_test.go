package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSubscriptionChartNormalization(t *testing.T) {
	for raw, expected := range map[string]string{"": "Unknown", " v1.2.3 ; (Clash.Meta/1.2)": "Clash.Meta", "__Hiddify__ /2": "Hiddify", "1.2.3": "Unknown", "sing-box/1.2": "sing-box"} {
		if got := normalizeSubscriptionAgent(raw); got != expected {
			t.Fatal(raw, got, expected)
		}
	}
	start, _ := time.Parse(time.RFC3339, "2026-01-01T10:12:34+03:30")
	if got := nextChartBucket(start, "hour").Format(time.RFC3339); got != "2026-01-01T11:00:00+03:30" {
		t.Fatal(got)
	}
}

func TestSubscriptionChartScopes(t *testing.T) {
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
		"INSERT INTO admins(username,role_id,hashed_password,created_at) SELECT 'chartreader',2,hashed_password,now() FROM admins WHERE username='owner'",
		`UPDATE admin_roles SET permissions='{"users":{"read":{"scope":1}}}' WHERE id=2`,
		"INSERT INTO users(id,username,admin_id,status,used_traffic) VALUES(100,'chartown',2,'active',0),(101,'chartother',1,'active',0)",
		`INSERT INTO user_subscription_updates(user_id,created_at,user_agent) VALUES
 (100,'2026-01-01 06:45:00+00','incomplete'),(100,'2026-01-01 07:30:00+00','Clash/1.0'),(100,'2026-01-01 07:40:00+00','clash/2.0'),
 (100,'2026-01-01 08:30:00+00',''),(101,'2026-01-01 07:45:00+00','Other/1.0'),(100,'2026-01-01 09:30:00+00','end')`,
	} {
		if _, err = p.db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	h := p.routes(handler(nil, "/dashboard/"))
	token := ""
	call := func(method, path, body string, status int) object {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var v object
		if w.Code != status || json.Unmarshal(w.Body.Bytes(), &v) != nil {
			t.Fatalf("%s %s: %d != %d: %s", method, path, w.Code, status, w.Body.String())
		}
		return v
	}
	token = call("POST", "/api/admin/token", "username=chartreader&password=sample-pass-1234", 200)["access_token"].(string)
	url := "/api/users/sub_update/chart?period=hour&start=2026-01-01T10:15:00%2B03:30&end=2026-01-01T13:00:00%2B03:30"
	v := call("GET", url, "", 200)
	if v["total"] != float64(3) {
		t.Fatal(v)
	}
	segments := v["segments"].([]any)
	if len(segments) != 2 || segments[0].(map[string]any)["count"] != float64(2) || segments[0].(map[string]any)["percentage"] != 66.67 {
		t.Fatal(v)
	}
	stats := v["stats"].([]any)
	if len(stats) != 2 || stats[0].(map[string]any)["period_start"] != "2026-01-01T11:00:00+03:30" {
		t.Fatal(v)
	}
	call("GET", url+"&user_id=101", "", 404)
	call("GET", url+"&admin_id=1", "", 403)
	if v = call("GET", url+"&admin_id=2", "", 200); v["total"] != float64(3) {
		t.Fatal(v)
	}
	if _, err = p.db.Exec(`UPDATE admin_roles SET permissions='{"users":{"read":{"scope":1}},"admins":{"read":{"scope":2}}}' WHERE id=2`); err != nil {
		t.Fatal(err)
	}
	if v = call("GET", url+"&admin_id=1", "", 200); v["total"] != float64(1) {
		t.Fatal(v)
	}
	token = call("POST", "/api/admin/token", "username=owner&password=sample-pass-1234", 200)["access_token"].(string)
	if v = call("GET", url, "", 200); v["total"] != float64(4) {
		t.Fatal(v)
	}
	call("GET", url+"&admin_id=999", "", 404)
}

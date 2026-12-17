package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSubscriptionHWIDPolicy(t *testing.T) {
	zero, one := int64(0), int64(1)
	for _, tc := range []struct {
		global, role            string
		user                    *int64
		manual, enabled, forced bool
		limit                   int64
	}{
		{`{}`, `{}`, nil, false, true, false, 0},
		{`{"forced":true,"fallback_limit":3}`, `{}`, nil, true, true, false, 3},
		{`{"forced":true,"require_hwid_for_manual_sub":true}`, `{}`, nil, true, true, true, 0},
		{`{"forced":true,"fallback_limit":3}`, `{}`, &zero, false, false, false, 0},
		{`{"enabled":false,"fallback_limit":3}`, `{"mode":"override","forced":true}`, nil, false, true, true, 3},
		{`{"enabled":true,"forced":true}`, `{"mode":"disabled"}`, &one, false, false, false, 0},
		{`{"fallback_limit":3}`, `{"mode":"override","fallback_limit":2}`, &one, false, true, false, 1},
	} {
		enabled, forced, limit, err := subscriptionHWIDPolicy([]byte(tc.global), []byte(tc.role), tc.user, tc.manual)
		if err != nil || enabled != tc.enabled || forced != tc.forced || limit != tc.limit {
			t.Fatal(tc, enabled, forced, limit, err)
		}
	}
	for _, s := range []string{"abc\x7f", "abc\x80", strings.Repeat("x", 257)} {
		r := httptest.NewRequest("GET", "/sub/token", nil)
		r.Header.Set("X-HWID", s)
		if _, ok := subscriptionHWID(r); ok {
			t.Fatalf("invalid HWID accepted: %q", s)
		}
	}
}

func TestSubscriptionHWIDRegistration(t *testing.T) {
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
		"INSERT INTO users(id,username,admin_id,status,used_traffic,created_at) VALUES(100,'device-user',1,'active',0,now()-interval '1 minute')",
		`UPDATE settings SET hwid='{"enabled":true,"forced":true,"fallback_limit":1}'`,
		"INSERT INTO admins(username,role_id,hashed_password,created_at) SELECT 'reader',2,hashed_password,now() FROM admins WHERE username='owner'",
		`UPDATE admin_roles SET permissions='{"users":{"read":{"scope":1}}}' WHERE id=2`,
	} {
		if _, err = p.db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	key, err := p.key()
	if err != nil {
		t.Fatal(err)
	}
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf("v3,100,%d", time.Now().Unix())))
	path := p.subPath + payload + "." + sign(key, payload)
	h := p.routes(handler(nil, "/dashboard/"))
	request := func(method, suffix, hwid string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path+suffix, nil)
		r.Header.Set("User-Agent", "test-client")
		r.Header.Set("X-HWID", hwid)
		r.Header.Set("X-Device-OS", "Android")
		r.Header.Set("X-Ver-OS", "14")
		r.Header.Set("X-Device-Model", "Pixel")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	expect := func(method, suffix, hwid string, status int) {
		t.Helper()
		w := request(method, suffix, hwid)
		if w.Code != status {
			t.Fatalf("%s %s %q: %d != %d: %s", method, suffix, hwid, w.Code, status, w.Body.String())
		}
	}
	expect("GET", "", "", 403)
	expect("HEAD", "", "", 200)
	expect("GET", "/links", "", 200)
	expect("GET", "", strings.Repeat("x", 257), 400)
	// Simultaneous distinct devices: exactly one is accepted at limit 1.
	var wg sync.WaitGroup
	codes := make(chan int, 8)
	for i := range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); codes <- request("GET", "", fmt.Sprintf("device-%d", i)).Code }()
	}
	wg.Wait()
	close(codes)
	accepted := 0
	for code := range codes {
		if code == 200 {
			accepted++
		} else if code != 403 {
			t.Fatalf("unexpected status %d", code)
		}
	}
	if accepted != 1 {
		t.Fatalf("accepted %d devices", accepted)
	}
	var device, os, version, model string
	var last time.Time
	if err = p.db.QueryRow("SELECT hwid,device_os,os_version,device_model,last_used_at FROM user_hwids WHERE user_id=100").Scan(&device, &os, &version, &model, &last); err != nil || os != "Android" || version != "14" || model != "Pixel" {
		t.Fatal(device, os, version, model, err)
	}
	expect("GET", "", device, 200)
	var recent time.Time
	if err = p.db.QueryRow("SELECT last_used_at FROM user_hwids WHERE user_id=100").Scan(&recent); err != nil || !recent.Equal(last) {
		t.Fatal(recent, last, err)
	}
	if _, err = p.db.Exec("UPDATE user_hwids SET last_used_at=now()-interval '6 minutes' WHERE user_id=100"); err != nil {
		t.Fatal(err)
	}
	expect("GET", "", device, 200)
	if err = p.db.QueryRow("SELECT last_used_at FROM user_hwids WHERE user_id=100").Scan(&recent); err != nil || recent.Before(last) {
		t.Fatal(recent, last, err)
	}
	expect("GET", "/links", device, 200)
	// History is recorded only on ordinary, successful client downloads.
	var count int
	if err = p.flushSubscriptionUpdates(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err = p.db.QueryRow("SELECT count(*) FROM user_subscription_updates WHERE user_id=100").Scan(&count); err != nil || count != 3 {
		t.Fatal(count, err)
	}
	login := func(name string) string {
		r := httptest.NewRequest("POST", "/api/admin/token", strings.NewReader("username="+name+"&password=sample-pass-1234"))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var v object
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil {
			t.Fatal(w.Code, w.Body.String())
		}
		return v["access_token"].(string)
	}
	history := func(token, url string, status int) object {
		t.Helper()
		r := httptest.NewRequest("GET", url, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var v object
		if w.Code != status || json.Unmarshal(w.Body.Bytes(), &v) != nil {
			t.Fatal(w.Code, w.Body.String())
		}
		return v
	}
	owner := login("owner")
	reader := login("reader")
	for _, url := range []string{"/api/user/100/sub_update", "/api/user/by-id/100/sub_update", "/api/user/by-username/device-user/sub_update"} {
		// Legacy path takes username, not ID.
		if url == "/api/user/100/sub_update" {
			url = "/api/user/device-user/sub_update"
		}
		v := history(owner, url+"?limit=1&offset=1", 200)
		if v["count"] != float64(3) || len(v["updates"].([]any)) != 1 {
			t.Fatal(v)
		}
		history(reader, url, 404)
	}
	// The user list exposes device counts only with a separate HWID grant.
	if _, err = p.db.Exec("INSERT INTO users(id,username,admin_id,status,used_traffic) VALUES(101,'reader-user',2,'active',0)"); err != nil {
		t.Fatal(err)
	}
	if _, err = p.db.Exec("INSERT INTO user_hwids(user_id,hwid,created_at,last_used_at) VALUES(101,'reader-device',now(),now())"); err != nil {
		t.Fatal(err)
	}
	v := history(reader, "/api/users?sort=-hwid_count", 200)
	if len(v["users"].([]any)) != 1 || v["users"].([]any)[0].(map[string]any)["hwid_count"] != nil {
		t.Fatal(v)
	}
	if _, err = p.db.Exec(`UPDATE admin_roles SET permissions='{"users":{"read":{"scope":1}},"hwids":{"read":true}}' WHERE id=2`); err != nil {
		t.Fatal(err)
	}
	v = history(reader, "/api/users?sort=-hwid_count", 200)
	if v["users"].([]any)[0].(map[string]any)["hwid_count"] != float64(1) {
		t.Fatal(v)
	}
	history(reader, "/api/user/100/subscription/links", 404)
	// Explicit zero overrides even a forced global policy.
	if _, err = p.db.Exec("UPDATE users SET hwid_limit=0 WHERE id=100"); err != nil {
		t.Fatal(err)
	}
	expect("GET", "", "", 200)
	expect("GET", "", "not-registered", 200)
	if err = p.db.QueryRow("SELECT count(*) FROM user_hwids WHERE user_id=100").Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
}

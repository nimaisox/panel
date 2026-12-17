package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHWIDPermissions(t *testing.T) {
	for _, tc := range []struct{ method, path, action string }{
		{"GET", "/api/user/123/hwids", "read"},
		{"POST", "/api/user/123/hwids/reset", "delete"},
		{"DELETE", "/api/user/123/hwids/logs", "delete"},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		perm, ok := apiRoutePermission(r)
		if !ok || perm.Resource != "hwids" || perm.Action != tc.action {
			t.Fatal(perm)
		}
		if !apiKeyAllows(r, []byte(fmt.Sprintf(`{"hwids":{"%s":true}}`, tc.action))) {
			t.Fatal("missing HWID grant")
		}
		if apiKeyAllows(r, []byte(`{"users":{"read":true,"delete":true,"reset_usage":true}}`)) {
			t.Fatal("users grant alone authorizes HWIDs")
		}
	}
	for _, tc := range []struct {
		raw                 string
		write, own, allowed bool
	}{
		{`{"users":{"read":{"scope":1}}}`, false, true, true},
		{`{"users":{"read":{"scope":2},"delete":{"scope":1}}}`, true, true, true},
		{`{"users":{"read":{"scope":2}}}`, true, false, true},
		{`{"users":{"delete":{"scope":2}}}`, true, false, false},
		{`{"users":{"read":{"scope":0}}}`, false, false, false},
	} {
		own, allowed := hwidUserScope([]byte(tc.raw), tc.write)
		if own != tc.own || allowed != tc.allowed {
			t.Fatal(tc, own, allowed)
		}
	}
	// Construct complete router even without a database to detect pattern conflicts.
	p := &panel{write: true, subPath: "/sub/"}
	_ = p.routes(handler(nil, "/dashboard/"))
}

func TestHWIDLifecycle(t *testing.T) {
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
		"INSERT INTO admins(username,role_id,hashed_password,created_at) SELECT 'hwidtester',2,hashed_password,now() FROM admins WHERE username='owner'",
		`UPDATE admin_roles SET permissions='{"hwids":{"read":true,"delete":true},"users":{"read":{"scope":1}}}' WHERE id=2`,
		"INSERT INTO users(id,username,status,used_traffic,admin_id) VALUES(100,'owned','active',0,2),(101,'other','active',0,1)",
		"INSERT INTO user_hwids(user_id,hwid,device_os,created_at,last_used_at) VALUES(100,'one','Android',now()-interval '1 day',now()),(100,'logs',NULL,now(),now()),(101,'other','iOS',now(),now())",
	} {
		if _, err := p.db.Exec(stmt); err != nil {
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
		if w.Code != status {
			t.Fatalf("%s %s: %d != %d: %s", method, path, w.Code, status, w.Body.String())
		}
		var v object
		if json.Unmarshal(w.Body.Bytes(), &v) != nil {
			t.Fatal(w.Body.String())
		}
		return v
	}
	token = call("POST", "/api/admin/token", "username=hwidtester&password=sample-pass-1234", 200)["access_token"].(string)
	v := call("GET", "/api/user/100/hwids", "", 200)
	if v["count"] != float64(2) || v["hwids"].([]any)[0].(map[string]any)["hwid"] != "logs" {
		t.Fatal(v)
	}
	call("GET", "/api/user/101/hwids", "", 404)
	call("POST", "/api/user/101/hwids/reset", "", 404)
	call("DELETE", "/api/user/100/hwids/logs", "", 200)
	call("DELETE", "/api/user/100/hwids/logs", "", 404)
	if v = call("POST", "/api/user/100/hwids/reset", "", 200); v["count"] != float64(1) {
		t.Fatal(v)
	}
	if _, err := p.db.Exec(`UPDATE admin_roles SET permissions='{"hwids":{"read":true,"delete":true},"users":{"read":{"scope":2},"delete":{"scope":1}}}' WHERE id=2`); err != nil {
		t.Fatal(err)
	}
	call("GET", "/api/user/101/hwids", "", 200)
	call("POST", "/api/user/101/hwids/reset", "", 404)
	if _, err := p.db.Exec(`UPDATE admin_roles SET permissions='{"hwids":{"read":true,"delete":true}}' WHERE id=2`); err != nil {
		t.Fatal(err)
	}
	call("GET", "/api/user/101/hwids", "", 404)
	token = call("POST", "/api/admin/token", "username=owner&password=sample-pass-1234", 200)["access_token"].(string)
	if v = call("POST", "/api/user/101/hwids/reset", "", 200); v["count"] != float64(1) {
		t.Fatal(v)
	}
}

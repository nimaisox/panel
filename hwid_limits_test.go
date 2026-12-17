package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHWIDWriteLimits(t *testing.T) {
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
		"INSERT INTO admins(username,role_id,hashed_password,created_at) SELECT 'hwidwriter',2,hashed_password,now() FROM admins WHERE username='owner'",
		`UPDATE admin_roles SET permissions='{"users":{"read":{"scope":1},"update":{"scope":1}}}',limits='{"max_hwid_per_user":3}',hwid='{"mode":"override","fallback_limit":2,"min_limit":1,"max_limit":3}' WHERE id=2`,
		`UPDATE settings SET hwid='{"enabled":true,"fallback_limit":1}'`,
		"INSERT INTO users(id,username,admin_id,status,used_traffic,hwid_limit) VALUES(100,'ownerdevice',1,'active',0,3),(101,'admindevice',2,'active',0,3)",
		"INSERT INTO user_hwids(user_id,hwid,created_at,last_used_at) VALUES(100,'first',now(),now()),(100,'second',now(),now())",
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
		r.Header.Set("Content-Type", "application/json")
		if path == "/api/admin/token" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var v object
		if w.Code != status || json.Unmarshal(w.Body.Bytes(), &v) != nil {
			t.Fatalf("%s %s: %d != %d: %s", method, path, w.Code, status, w.Body.String())
		}
		return v
	}
	token = call("POST", "/api/admin/token", "username=owner&password=sample-pass-1234", 200)["access_token"].(string)
	url := "/api/user/by-id/100"
	v := call("PUT", url, `{"hwid_limit":1}`, 400)
	if !strings.Contains(v["detail"].(string), "current device count (2)") {
		t.Fatal(v)
	}
	call("PUT", url, `{"hwid_limit":null}`, 400)
	if v = call("GET", url, "", 200); v["hwid_limit"] != float64(3) {
		t.Fatal(v)
	}
	if v = call("PUT", url, `{"hwid_limit":0}`, 200); v["hwid_limit"] != float64(0) {
		t.Fatal(v)
	}
	token = call("POST", "/api/admin/token", "username=hwidwriter&password=sample-pass-1234", 200)["access_token"].(string)
	url = "/api/user/by-id/101"
	if v = call("PUT", url, `{"hwid_limit":null}`, 200); v["hwid_limit"] != nil {
		t.Fatal(v)
	}
	call("PUT", url, `{"hwid_limit":0}`, 400)
	call("PUT", url, `{"hwid_limit":4}`, 400)
	call("PUT", url, `{"note":"unrelated edit"}`, 200)
}

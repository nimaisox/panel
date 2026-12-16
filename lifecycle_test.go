package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestLifecycle(t *testing.T) {
	file := testDB(t)
	if err := initialize(file, "owner", "sample-pass-1234"); err != nil {
		t.Fatal(err)
	}
	if initialize(file, "admin", "sample-pass-2345") == nil {
		t.Fatal("overwritten database")
	}
	p, e := connectPanel(file, true)
	if e != nil {
		t.Fatal(e)
	}
	defer p.db.Close()
	h := p.routes(handler(nil, "/dashboard/"))
	token := ""
	call := func(method, path, body string, status int) object {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if strings.HasPrefix(path, "/api/") {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		r.Header.Set("Content-Type", "application/json")
		if path == "/api/admin/token" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s got %d expected %d: %s", method, path, w.Code, status, w.Body.String())
		}
		var v object
		if status != 204 && json.Unmarshal(w.Body.Bytes(), &v) != nil {
			t.Fatalf("invalid response %s", w.Body)
		}
		return v
	}
	token = call("POST", "/api/admin/token", "username=owner&password=sample-pass-1234", 200)["access_token"].(string)
	call("POST", "/api/group", `{"name":"demo","inbound_tags":["entry"]}`, 201)
	call("PUT", "/api/group/1", `{"name":"test","is_disabled":false}`, 200)
	create := `{"username":"example","group_ids":[1],"note":"private","data_limit":100,"hwid_limit":null,"data_limit_reset_strategy":"no_reset","next_plan":null,"proxy_settings":{"vless":{"id":"a23ac42c-420b-4e31-b207-b8f53bacce78"}}}`
	user := call("POST", "/api/user", create, 201)
	call("POST", "/api/user", create, 409)
	url := user["subscription_url"].(string) + "/info"
	info := call("GET", url, "", 200)
	for _, k := range []string{"proxy_settings", "admin", "note", "subscription_url"} {
		if _, ok := info[k]; ok {
			t.Fatal(k)
		}
	}
	call("GET", strings.Replace(url, "/sub/", "/sub/x", 1), "", 404)
	path := fmt.Sprintf("/api/user/by-id/%.0f", user["id"])
	call("PUT", path, `{"note":"changed","group_ids":[999]}`, 422)
	if call("GET", "/api/user/by-username/example", "", 200)["note"] != "private" {
		t.Fatal("failed rollback")
	}
	call("PUT", path, `{"username":"example","note":"updated","expire":1850000000}`, 200)
	call("PUT", "/api/user/example/disabled", `{"disabled":true}`, 200)
	if call("GET", "/api/users?status=disabled", "", 200)["total"] != float64(1) {
		t.Fatal("status filter")
	}
	if _, err := p.db.Exec("UPDATE users SET used_traffic=42"); err != nil {
		t.Fatal(err)
	}
	reset := call("POST", path+"/reset", "", 200)
	if reset["lifetime_used_traffic"] != float64(42) || reset["used_traffic"] != float64(0) {
		t.Fatal("usage")
	}
	call("DELETE", "/api/group/1", "", 409)
	call("DELETE", path, "", 204)
	call("GET", url, "", 404)
	call("DELETE", "/api/group/1", "", 204)
	if _, err := p.db.Exec("INSERT INTO nodes(name,address,port,status,created_at,uplink,downlink) VALUES('sample','localhost',80,'disabled',CURRENT_TIMESTAMP,0,0)"); err != nil {
		t.Fatal(err)
	}
	call("POST", "/api/group", `{"name":"new","inbound_tags":["entry"]}`, 409)
}

func testDB(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("PANEL_TEST_DSN")
	if dsn == "" {
		t.Skip("set PANEL_TEST_DSN to run PostgreSQL integration tests")
	}
	db, err := database(dsn, true)
	if err != nil {
		t.Fatal(err)
	}
	var suffix [8]byte
	rand.Read(suffix[:])
	name := "panel_test_" + hex.EncodeToString(suffix[:])
	if _, err = db.Exec("CREATE DATABASE " + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		defer db.Close()
		if _, err := db.Exec("DROP DATABASE " + name); err != nil {
			t.Error(err)
		}
	})
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}

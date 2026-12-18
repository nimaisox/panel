package main

import (
	"crypto/rand"
	"encoding/base64"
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
	t.Setenv("SUBSCRIPTION_PATH", "/sub/")
	t.Setenv("XRAY_SUBSCRIPTION_PATH", "")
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
	call("GET", "/api/node/usage", "", 401)
	call("GET", "/api/users/usage", "", 401)
	token = call("POST", "/api/admin/token", "username=owner&password=sample-pass-1234", 200)["access_token"].(string)
	call("POST", "/api/group", `{"name":"demo","inbound_tags":["Shadowsocks TCP"]}`, 201)
	call("PUT", "/api/group/1", `{"name":"test","is_disabled":false}`, 200)
	create := `{"username":"example","group_ids":[1],"note":"private","data_limit":100,"hwid_limit":null,"data_limit_reset_strategy":"no_reset","next_plan":null,"proxy_settings":{"vless":{"id":"a23ac42c-420b-4e31-b207-b8f53bacce78"}}}`
	user := call("POST", "/api/user", create, 201)
	call("POST", "/api/user", create, 409)
	url := user["subscription_url"].(string) + "/info"
	hostData := `{"inbound_tag":"Shadowsocks TCP","remark":"Demo {USERNAME}","address":["server.example"],"priority":1}`
	call("POST", "/api/host/", hostData, 201)
	call("GET", "/api/host/1", "", 200)
	call("PUT", "/api/host/1", hostData, 200)
	sub := user["subscription_url"].(string)
	fetch := func(method, path, agent string, code int) string {
		t.Helper()
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("User-Agent", agent)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != code || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("download status %d expected %d", w.Code, code)
		}
		if code == 200 && w.Header().Get("Subscription-Userinfo") == "" {
			t.Fatal("missing quota")
		}
		return w.Body.String()
	}
	for _, client := range []string{"Clash", "Clash.Meta", "SFA", "sing-box", "InHive"} {
		raw := fetch("GET", sub, client, 200)
		if !json.Valid([]byte(raw)) || !strings.Contains(raw, "server.example") {
			t.Fatalf("invalid %s subscription", client)
		}
	}
	call("POST", "/api/hosts/bulk/disable", `{"ids":[1,888]}`, 404)
	call("POST", "/api/hosts/bulk/disable", `{"ids":[1,1]}`, 200)
	if fetch("GET", sub+"/links", "", 200) != "" {
		t.Fatal("disabled host exposed")
	}
	call("POST", "/api/hosts/bulk/enable", `{"ids":[1]}`, 200)
	for _, path := range []string{"/api/hosts", "/api/hosts?ids=1"} {
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "server.example") {
			t.Fatal("host list", w.Code)
		}
	}
	batch := "[" + strings.Replace(hostData, "{", `{"id":1,`, 1) + "," + hostData + "]"
	req := httptest.NewRequest("PUT", "/api/hosts", strings.NewReader(batch))
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 || strings.Count(w.Body.String(), "server.example") != 2 {
		t.Fatal("batch hosts", w.Code)
	}
	call("POST", "/api/hosts/bulk/delete", `{"ids":[2]}`, 200)
	browser := httptest.NewRequest("GET", sub, nil)
	browser.Header.Set("Accept", "text/html")
	bw := httptest.NewRecorder()
	h.ServeHTTP(bw, browser)
	if bw.Code != 200 || !strings.Contains(bw.Body.String(), "server.example") || !strings.Contains(bw.Body.String(), "example - Subscription") {
		t.Fatal("subscription HTML", bw.Code)
	}
	rawView := call("GET", sub+"/raw", "", 200)["body"].(map[string]any)
	if len(rawView["links"].([]any)) != 1 || rawView["user"].(map[string]any)["proxy_settings"] != nil {
		t.Fatal("raw metadata")
	}
	apps := httptest.NewRecorder()
	h.ServeHTTP(apps, httptest.NewRequest("GET", sub+"/apps", nil))
	if apps.Code != 200 || strings.TrimSpace(apps.Body.String()) != "[]" {
		t.Fatal("subscription apps", apps.Code)
	}
	plain := fetch("GET", sub+"/links", "", 200)
	if !strings.HasPrefix(plain, "ss://") || !strings.HasSuffix(plain, "@server.example:1080#Demo%20example") {
		t.Fatal("invalid link")
	}
	if b, e := base64.StdEncoding.DecodeString(fetch("GET", sub+"/", "", 200)); e != nil || string(b) != plain {
		t.Fatal("invalid base64")
	}
	if fetch("HEAD", sub, "", 200) != "" {
		t.Fatal("HEAD returned body")
	}
	if !strings.Contains(fetch("GET", sub, "Outline", 200), "server.example") {
		t.Fatal("outline")
	}
	fetch("GET", sub+"bad", "", 404)
	for _, check := range []struct{ change, restore string }{
		{"UPDATE users SET used_traffic=100", "UPDATE users SET used_traffic=0"},
		{"UPDATE users SET expire=now()-interval '1 minute'", "UPDATE users SET expire=NULL"},
		{"UPDATE settings SET hwid='{\"forced\":true}'", "UPDATE settings SET hwid='{}'"},
		{"UPDATE admins SET status='disabled'", "UPDATE admins SET status='active'"},
	} {
		if _, e := p.db.Exec(check.change); e != nil {
			t.Fatal(e)
		}
		fetch("GET", sub, "", 403)
		if _, e := p.db.Exec(check.restore); e != nil {
			t.Fatal(e)
		}
	}

	call("PUT", "/api/group/1", `{"name":"test","is_disabled":true}`, 200)
	if fetch("GET", sub+"/links", "", 200) != "" {
		t.Fatal("disabled group")
	}
	call("PUT", "/api/group/1", `{"name":"test","is_disabled":false}`, 200)
	info := call("GET", url, "", 200)
	for _, k := range []string{"proxy_settings", "admin", "note", "subscription_url"} {
		if _, ok := info[k]; ok {
			t.Fatal(k)
		}
	}
	call("GET", strings.Replace(url, "/sub/", "/sub/x", 1), "", 404)
	path := fmt.Sprintf("/api/user/by-id/%.0f", user["id"])
	preview := httptest.NewRequest("GET", fmt.Sprintf("/api/user/%.0f/subscription/links", user["id"]), nil)
	preview.Header.Set("Authorization", "Bearer "+token)
	recorder := httptest.NewRecorder()
	h.ServeHTTP(recorder, preview)
	if recorder.Code != 200 || recorder.Body.String() != plain {
		t.Fatal("admin preview")
	}
	for range 2 {
		call("GET", sub+"/usage", "", 200)
		rotated := call("POST", path+"/revoke_sub", "", 200)
		call("GET", sub+"/usage", "", 404)
		fetch("GET", sub, "", 404)
		call("GET", url, "", 404)
		sub = rotated["subscription_url"].(string)
		url = sub + "/info"
		next := fetch("GET", sub+"/links", "", 200)
		if next == "" || next == plain {
			t.Fatal("credentials not rotated")
		}
		plain = next
	}
	call("PUT", path, `{"note":"changed","group_ids":[999]}`, 422)
	if call("GET", "/api/user/by-username/example", "", 200)["note"] != "private" {
		t.Fatal("failed rollback")
	}
	call("PUT", path, `{"username":"example","note":"updated","expire":1850000000}`, 200)
	call("PUT", "/api/user/example/disabled", `{"disabled":true}`, 200)
	fetch("GET", sub, "", 403)
	call("DELETE", "/api/host/1", "", 204)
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
	call("DELETE", "/api/group/1", "", 204)
	if v := call("GET", path, "", 200); len(v["group_ids"].([]any)) != 0 {
		t.Fatal("deleted group still assigned", v)
	}
	call("DELETE", path, "", 204)
	call("GET", url, "", 404)
	call("DELETE", "/api/group/1", "", 404)
	if _, err := p.db.Exec("INSERT INTO nodes(name,address,port,status,created_at,uplink,downlink) VALUES('sample','localhost',80,'disabled',CURRENT_TIMESTAMP,0,0)"); err != nil {
		t.Fatal(err)
	}
	call("POST", "/api/group", `{"name":"new","inbound_tags":["Shadowsocks TCP"]}`, 409)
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

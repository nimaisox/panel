package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBulkGroupLifecycle(t *testing.T) {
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
		if status != 204 && json.Unmarshal(w.Body.Bytes(), &v) != nil {
			t.Fatal(w.Body.String())
		}
		return v
	}
	token = call("POST", "/api/admin/token", "username=owner&password=sample-pass-1234", 200)["access_token"].(string)
	a := int64(call("POST", "/api/group", `{"name":"first","inbound_tags":["Shadowsocks TCP"]}`, 201)["id"].(float64))
	b := int64(call("POST", "/api/group", `{"name":"second","inbound_tags":["Shadowsocks TCP"]}`, 201)["id"].(float64))
	user := int64(call("POST", "/api/user", fmt.Sprintf(`{"username":"bulkgroupuser","group_ids":[%d]}`, a), 201)["id"].(float64))
	call("POST", "/api/user", fmt.Sprintf(`{"username":"otheruser","group_ids":[%d]}`, a), 201)
	root := "/api/groups/bulk/"
	req := fmt.Sprintf(`{"group_ids":[%d],"users":[%d],"dry_run":true}`, b, user)
	if v := call("POST", root+"add", req, 200); v["affected_users"] != float64(1) {
		t.Fatal(v)
	}
	req = fmt.Sprintf(`{"group_ids":[%d],"users":[%d]}`, b, user)
	call("POST", root+"add", req, 200)
	call("POST", root+"add", req, 200)
	var count int
	if err := p.db.QueryRow("SELECT count(*) FROM users_groups_association WHERE groups_id=$1", b).Scan(&count); err != nil || count != 1 {
		t.Fatalf("membership %d: %v", count, err)
	}
	if v := call("POST", root+"remove", fmt.Sprintf(`{"group_ids":[%d],"has_group_ids":[%d],"dry_run":true}`, b, a), 200); v["affected_users"] != float64(2) {
		t.Fatal(v)
	}
	call("POST", root+"remove", req, 200)
	selection := fmt.Sprintf(`{"ids":[%d,%d]}`, a, a)
	if v := call("POST", root+"disable", selection, 200); v["count"] != float64(1) {
		t.Fatal(v)
	}
	if v := call("POST", root+"disable", selection, 200); v["count"] != float64(0) {
		t.Fatal(v)
	}
	call("POST", root+"enable", selection, 200)
	call("POST", root+"delete", fmt.Sprintf(`{"ids":[%d,99999]}`, a), 404)
	call("GET", fmt.Sprintf("/api/group/%d", a), "", 200)
	call("POST", root+"delete", selection, 200)
	if err := p.db.QueryRow("SELECT count(*) FROM users_groups_association WHERE groups_id=$1", a).Scan(&count); err != nil || count != 0 {
		t.Fatalf("orphaned memberships %d: %v", count, err)
	}
}

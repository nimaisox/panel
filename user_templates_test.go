package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUserTemplateLifecycle(t *testing.T) {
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
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		if path == "/api/admin/token" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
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
	g := call("POST", "/api/group", `{"name":"demo","inbound_tags":["Shadowsocks TCP"]}`, 201)
	group := int64(g["id"].(float64))
	body := fmt.Sprintf(`{"name":"monthly","group_ids":[%d],"data_limit":10737418240,"expire_duration":3600,"hwid_limit":3,"status":"on_hold","extra_settings":{}}`, group)
	v := call("POST", "/api/user_template", body, 201)
	id := int64(v["id"].(float64))
	path := fmt.Sprintf("/api/user_template/%d", id)
	if v["data_limit"] != float64(10737418240) || v["status"] != "on_hold" || v["extra_settings"].(map[string]any)["method"] != "chacha20-ietf-poly1305" {
		t.Fatal(v)
	}
	call("POST", "/api/user_template", body, 409)
	call("POST", "/api/user_template", `{"name":"bad","group_ids":[99999]}`, 404)
	v = call("PUT", path, `{"hwid_limit":null,"data_limit":2000,"group_ids":[]}`, 200)
	if v["hwid_limit"] != nil || v["data_limit"] != float64(2000) || len(v["group_ids"].([]any)) != 1 {
		t.Fatal(v)
	}
	selection := fmt.Sprintf(`{"ids":[%d,%d]}`, id, id)
	if v = call("POST", "/api/user_templates/bulk/disable", selection, 200); v["count"] != float64(1) {
		t.Fatal(v)
	}
	if v = call("POST", "/api/user_templates/bulk/disable", selection, 200); v["count"] != float64(0) {
		t.Fatal(v)
	}
	call("POST", "/api/user_templates/bulk/enable", selection, 200)
	user := call("POST", "/api/user", fmt.Sprintf(`{"username":"templtest","group_ids":[%d],"next_plan":{"user_template_id":%d}}`, group, id), 201)
	if user["next_plan"] == nil {
		t.Fatal(user)
	}
	if _, err := p.db.Exec("UPDATE admin_roles SET access=jsonb_build_object('allowed_template_ids',jsonb_build_array($1::bigint)) WHERE id=2", id); err != nil {
		t.Fatal(err)
	}
	call("POST", "/api/user_templates/bulk/delete", fmt.Sprintf(`{"ids":[%d,99999]}`, id), 404)
	call("GET", path, "", 200)
	call("DELETE", path, "", 204)
	call("GET", path, "", 404)
	var count int
	if err := p.db.QueryRow("SELECT count(*) FROM next_plans WHERE user_id=$1", int64(user["id"].(float64))).Scan(&count); err != nil || count != 0 {
		t.Fatalf("next plan count %d, %v", count, err)
	}
	var raw []byte
	if err := p.db.QueryRow("SELECT access->'allowed_template_ids' FROM admin_roles WHERE id=2").Scan(&raw); err != nil || string(raw) != "[]" {
		t.Fatalf("allowlist %s: %v", raw, err)
	}
}

func TestTemplatePermissionMapping(t *testing.T) {
	for path, resource := range map[string]string{"/api/user_template": "templates", "/api/client_template": "client_templates"} {
		req := httptest.NewRequest("POST", path, nil)
		perm, ok := apiRoutePermission(req)
		if !ok || perm.Resource != resource || perm.Action != "create" {
			t.Fatalf("%s: %+v", path, perm)
		}
	}
}

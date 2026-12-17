package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTemplateUsersLifecycle(t *testing.T) {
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
		"INSERT INTO admins(username,role_id,hashed_password,created_at) SELECT 'templatewriter',2,hashed_password,now() FROM admins WHERE username='owner'",
		`UPDATE admin_roles SET permissions='{"users":{"create":{"scope":1},"read":{"scope":1},"update":{"scope":1},"reset_usage":{"scope":1}}}',limits='{"max_users":4,"data_limit_max":100}',access='{"require_template":true,"allowed_template_ids":[101,102],"allowed_group_ids":[101]}' WHERE id=2`,
		"INSERT INTO groups(id,name) VALUES(101,'group101'),(102,'group102')",
		`INSERT INTO user_templates(id,name,data_limit,expire_duration,status,hwid_limit,username_prefix,username_suffix,extra_settings,reset_usages,on_hold_timeout)
 VALUES(101,'template101',1000,3600,'active',3,'pre-','-end','{"method":"aes-256-gcm"}',false,NULL),
 (102,'template102',2000,7200,'on_hold',1,NULL,NULL,'{"method":"aes-128-gcm"}',true,3600),
 (103,'hidden',1000,3600,'active',NULL,NULL,NULL,NULL,false,NULL)`,
		"INSERT INTO template_group_association(user_template_id,group_id) VALUES(101,101),(102,101),(103,102)",
		"INSERT INTO users(id,username,admin_id,status,used_traffic) VALUES(100,'otheruser',1,'active',0)",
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
	token = call("POST", "/api/admin/token", "username=templatewriter&password=sample-pass-1234", 200)["access_token"].(string)
	call("POST", "/api/user/from_template", `{"username":"hiddenuser","user_template_id":103}`, 404)
	v := call("POST", "/api/user/from_template", `{"username":"sample","user_template_id":101,"note":"initial"}`, 201)
	if v["username"] != "pre-sample-end" || v["data_limit"] != float64(1000) || v["status"] != "active" || v["expire"] == nil || v["proxy_settings"].(map[string]any)["shadowsocks"].(map[string]any)["method"] != "aes-256-gcm" {
		t.Fatal(v)
	}
	id := int64(v["id"].(float64))
	url := fmt.Sprintf("/api/user/from_template/by-id/%d", id)
	call("POST", "/api/user/from_template", `{"username":"sample","user_template_id":101}`, 409)
	if _, err = p.db.Exec("UPDATE users SET used_traffic=77 WHERE id=$1", id); err != nil {
		t.Fatal(err)
	}
	if _, err = p.db.Exec("INSERT INTO user_hwids(user_id,hwid,created_at,last_used_at) VALUES($1,'a',now(),now()),($1,'b',now(),now())", id); err != nil {
		t.Fatal(err)
	}
	call("PUT", url, `{"user_template_id":102}`, 400)
	var used int64
	if err = p.db.QueryRow("SELECT used_traffic FROM users WHERE id=$1", id).Scan(&used); err != nil || used != 77 {
		t.Fatal(used, err)
	}
	if _, err = p.db.Exec("DELETE FROM user_hwids WHERE user_id=$1 AND hwid='b'", id); err != nil {
		t.Fatal(err)
	}
	v = call("PUT", url, `{"user_template_id":102}`, 200)
	if v["status"] != "on_hold" || v["expire"] != nil || v["used_traffic"] != float64(0) || v["lifetime_used_traffic"] != float64(77) || v["note"] != "initial" {
		t.Fatal(v)
	}
	call("PUT", "/api/user/from_template/by-id/100", `{"user_template_id":101}`, 404)
	v = call("POST", "/api/users/bulk/from_template", `{"username":"series","strategy":"sequence","count":2,"start_number":8,"user_template_id":101}`, 201)
	if v["created"] != float64(2) || len(v["subscription_urls"].([]any)) != 2 {
		t.Fatal(v)
	}
	call("POST", "/api/users/bulk/from_template", `{"username":"over","strategy":"sequence","count":2,"user_template_id":101}`, 400)
	var second int64
	if err = p.db.QueryRow("SELECT id FROM users WHERE username='pre-series-end8'").Scan(&second); err != nil {
		t.Fatal(err)
	}
	call("POST", "/api/users/bulk/apply_template", fmt.Sprintf(`{"ids":[%d,100],"user_template_id":101}`, second), 404)
	v = call("POST", "/api/users/bulk/apply_template", fmt.Sprintf(`{"ids":[%d,%d,%d],"user_template_id":101}`, id, second, second), 200)
	if v["count"] != float64(2) {
		t.Fatal(v)
	}
	call("POST", "/api/users/bulk/reset", fmt.Sprintf(`{"ids":[%d]}`, id), 200)
	call("POST", "/api/users/bulk/from_template", `{"count":1,"user_template_id":101}`, 201)
	if _, err = p.db.Exec("UPDATE user_templates SET is_disabled=true WHERE id=101"); err != nil {
		t.Fatal(err)
	}
	call("PUT", url, `{"user_template_id":101}`, 403)
}

package main

import (
	"encoding/json"
	"golang.org/x/crypto/bcrypt"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStandalone(t *testing.T) {
	file := testDB(t)
	if e := initialize(file, "admin", "sample-pass-1234"); e != nil {
		t.Fatal(e)
	}
	db, err := database(file, true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, e := db.Exec(query, args...); e != nil {
			t.Fatal(e)
		}
	}
	hash, err := bcrypt.GenerateFromPassword([]byte("example"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	exec("UPDATE admins SET hashed_password=$1", string(hash))
	exec("INSERT INTO admins(username,role_id,created_at,hashed_password) VALUES('limited',2,now(),$1)", string(hash))
	exec(`INSERT INTO users(id,username,admin_id,status,online_at,used_traffic) VALUES(1,'alice',1,'active',now(),0),(2,'bob',1,'expired',NULL,0);
 UPDATE system SET uplink=42,downlink=23;
 INSERT INTO groups(id,name,is_disabled) VALUES(3,'trial',false);
 INSERT INTO inbounds(id,tag) VALUES(4,'test');
 INSERT INTO users_groups_association(user_id,groups_id) VALUES(1,3);
 INSERT INTO inbounds_groups_association(inbound_id,group_id) VALUES(4,3);
 INSERT INTO nodes(name,address,port,status,created_at,uplink,downlink) VALUES('abc','localhost',80,'connected',now(),0,0);
 INSERT INTO user_templates(id,name,data_limit,expire_duration) VALUES(8,'basic',0,0);`)
	p, err := connectPanel(file, false)
	if err != nil {
		t.Fatal(err)
	}
	defer p.db.Close()
	if _, e := p.db.Exec("DELETE FROM users"); e == nil {
		t.Fatal("write allowed")
	}
	h := p.routes(handler(nil, "/dashboard/"))
	token := ""
	request := func(path, body string, status int) string {
		t.Helper()
		method := "GET"
		if body != "" {
			method = "POST"
		}
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s got %d expected %d", path, w.Code, status)
		}
		return w.Body.String()
	}
	request("/api/groups", "", 401)
	request("/api/admin/token", "username=limited&password=example", 401)
	request("/api/admin/token", "username=admin&password=wrong", 401)
	var login struct {
		Token string `json:"access_token"`
	}
	if err := json.Unmarshal([]byte(request("/api/admin/token", "username=admin&password=example", 200)), &login); err != nil || login.Token == "" {
		t.Fatal("login")
	}
	token = login.Token
	for path, match := range map[string]string{
		"/api/admin":                               `"is_owner":true`,
		"/api/admin-roles/simple":                  `"roles":[`,
		"/api/admin-role/1":                        `"is_owner":true`,
		"/api/user_templates":                      `"basic"`,
		"/api/client_templates":                    `"count":5`,
		"/api/client_template/1":                   `"content":`,
		"/api/cores":                               `"count":1`,
		"/api/cores/simple":                        `"total":1`,
		"/api/settings/general":                    `"default_method":`,
		"/api/system/users":                        `"online_users":1`,
		"/api/system":                              `"incoming_bandwidth":42`,
		"/api/system/resources":                    `"cpu_cores":`,
		"/api/system/users?admin_username=admin":   `"incoming_bandwidth":0`,
		"/api/inbounds":                            `["test"]`,
		"/api/groups":                              `"total_users":1`,
		"/api/group/3":                             `"inbound_tags":["test"]`,
		"/api/groups/simple?ids=3":                 `"trial"`,
		"/api/admins/simple?usernames=admin":       `"total":1`,
		"/api/users/simple?sort=-username&limit=1": `"bob"`,
		"/api/users/simple?search=AL&offset=1":     `"users":[]`,
		"/api/user_templates/simple":               `"templates":[`,
		"/api/nodes/simple":                        `"core_config_id":null`,
	} {
		res := request(path, "", 200)
		if !strings.Contains(res, match) || strings.Contains(res, string(hash)) {
			t.Errorf("%s %s", path, res)
		}
	}
	request("/api/group/42", "", 404)
	request("/api/users/simple?sort=bad", "", 422)
	request("/api/unknown", "", 501)
	request("/sub/invalid", "", 404)
	exec("UPDATE admins SET password_reset_at=now()+interval '1 minute'")
	request("/api/admin", "", 401)
	exec("UPDATE admins SET password_reset_at=NULL,status='disabled'")
	request("/api/admin", "", 401)
	exec("UPDATE admins SET status='active',hashed_password='changed'")
	request("/api/admin", "", 401)
}

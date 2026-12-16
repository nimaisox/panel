package main

import (
	"database/sql"
	"encoding/json"
	"golang.org/x/crypto/bcrypt"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStandalone(t *testing.T) {
	file := t.TempDir() + "/panel.db"
	db, err := sql.Open("sqlite3", file)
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
	exec(`CREATE TABLE jwt(id,secret_key);INSERT INTO jwt VALUES(1,hex(randomblob(32)));
 CREATE TABLE admin_roles(id,name,is_owner);INSERT INTO admin_roles VALUES(1,'owner',1),(2,'operator',0);
 CREATE TABLE admins(id INTEGER,username,role_id,status,hashed_password,password_reset_at,used_traffic,data_limit);
 CREATE TABLE users(id INTEGER,username,admin_id,status,online_at);
 INSERT INTO users VALUES(1,'alice',1,'active',datetime('now')),(2,'bob',1,'expired',NULL);
 CREATE TABLE system(uplink,downlink);INSERT INTO system VALUES(42,23);
 CREATE TABLE groups(id INTEGER,name,is_disabled);INSERT INTO groups VALUES(3,'trial',0);
 CREATE TABLE inbounds(id,tag);INSERT INTO inbounds VALUES(4,'test');
 CREATE TABLE users_groups_association(user_id,groups_id); INSERT INTO users_groups_association VALUES(1,3);
 CREATE TABLE inbounds_groups_association(inbound_id,group_id);INSERT INTO inbounds_groups_association VALUES(4,3);
 CREATE TABLE nodes(id,name,status,core_config_id);INSERT INTO nodes VALUES(7,'abc','connected',NULL);
 CREATE TABLE user_templates(id,name);INSERT INTO user_templates VALUES(8,'basic');`)
	hash, err := bcrypt.GenerateFromPassword([]byte("example"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	exec("INSERT INTO admins VALUES(1,'admin',1,'active',?,NULL,10,NULL),(2,'limited',2,'active',?,NULL,0,NULL)", string(hash), string(hash))
	p, err := openPanel(file)
	if err != nil {
		t.Fatal(err)
	}
	defer p.db.Close()
	if _, e := p.db.Exec("DELETE FROM users"); e == nil {
		t.Fatal("write allowed")
	}
	h := p.routes(handler(nil, nil, "/dashboard/"))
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
	exec("UPDATE admins SET password_reset_at=datetime('now','+1 minute')")
	request("/api/admin", "", 401)
	exec("UPDATE admins SET password_reset_at=NULL,status='disabled'")
	request("/api/admin", "", 401)
	exec("UPDATE admins SET status='active',hashed_password='changed'")
	request("/api/admin", "", 401)
}

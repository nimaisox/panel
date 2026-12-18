package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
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
	exec("INSERT INTO admins(username,role_id,created_at,hashed_password) VALUES('limited',2,now(),$1),('operator',3,now(),$1)", string(hash))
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
	var limitedLogin struct {
		Token string `json:"access_token"`
	}
	if err := json.Unmarshal([]byte(request("/api/admin/token", "username=limited&password=example", 200)), &limitedLogin); err != nil || limitedLogin.Token == "" {
		t.Fatal("limited admin login")
	}
	token = limitedLogin.Token
	request("/api/groups", "", 200)
	request("/api/admin/token", "username=operator&password=example", 200)
	var operatorLogin struct {
		Token string `json:"access_token"`
	}
	if err := json.Unmarshal([]byte(request("/api/admin/token", "username=operator&password=example", 200)), &operatorLogin); err != nil || operatorLogin.Token == "" {
		t.Fatal("operator admin login")
	}
	token = operatorLogin.Token
	request("/api/groups", "", 403)
	request("/api/users", "", 200)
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
		"/api/settings":                            `"notification_enable":`,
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
	request("/api/admin", "", 403)
	exec("UPDATE admins SET status='active',hashed_password='changed'")
	request("/api/admin", "", 401)
}

func TestAdminOwnScopeFilters(t *testing.T) {
	dsn := testDB(t)
	if err := initialize(dsn, "scopeowner", "sample-pass-1234"); err != nil {
		t.Fatal(err)
	}
	db, err := database(dsn, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO admins(username,role_id,created_at,hashed_password) SELECT 'scopechild',2,CURRENT_TIMESTAMP,hashed_password FROM admins WHERE username='scopeowner'"); err != nil {
		db.Close()
		t.Fatal(err)
	}
	db.Close()

	p, err := connectPanel(dsn, false)
	if err != nil {
		t.Fatal(err)
	}
	defer p.db.Close()

	for _, tc := range []struct {
		path string
		h    http.HandlerFunc
	}{
		{path: "/api/admins", h: p.listAdmins},
		{path: "/api/admins/simple", h: p.listAdminsSimple},
	} {
		r := httptest.NewRequest(http.MethodGet, tc.path, nil)
		r.SetPathValue("ownScope", "true")
		r.SetPathValue("ownerID", "2")
		r.SetPathValue("isOwner", "false")
		w := httptest.NewRecorder()
		tc.h(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("%s got %d: %s", tc.path, w.Code, w.Body.String())
		}
		body := w.Body.String()
		if !strings.Contains(body, "scopechild") || strings.Contains(body, "scopeowner") {
			t.Fatalf("%s did not enforce admin own scope: %s", tc.path, body)
		}
	}
}

func TestOwnerAPIKeyAuthenticationAndRequestLimit(t *testing.T) {
	dsn := testDB(t)
	if err := initialize(dsn, "ownerkey", "sample-pass-1234"); err != nil {
		t.Fatal(err)
	}
	raw := "pg_key_123e4567-e89b-42d3-a456-426614174000"
	hash, ok := apiKeyHash(raw)
	if !ok {
		t.Fatal("test API key is invalid")
	}
	db, err := database(dsn, true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(`INSERT INTO api_keys(admin_id,name,key_hash,api_key_trimmed,permissions,created_at,inherit_permissions,max_requests,delete_on_limit)
		VALUES(1,'test-key',$1,'pg_key_123***000', '{}'::json,now(),true,1,false)`, hash); err != nil {
		t.Fatal(err)
	}
	p, err := connectPanel(dsn, true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.db.Close()
	h := p.routes(handler(nil, "/dashboard/"))
	request := func(key string, status int) {
		t.Helper()
		r := httptest.NewRequest("GET", "/api/admin", nil)
		r.Header.Set("X-Api-Key", key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("API key request got %d, want %d: %s", w.Code, status, w.Body.String())
		}
	}
	request("invalid", 401)
	request(raw, 200)
	request(raw, 401)
	var count int
	if err := db.QueryRow("SELECT request_count FROM api_keys WHERE name='test-key'").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("request_count=%d, want 1", count)
	}
}

func TestCustomAPIKeyPermissions(t *testing.T) {
	dsn := testDB(t)
	if err := initialize(dsn, "customkey", "sample-pass-1234"); err != nil {
		t.Fatal(err)
	}
	raw := "pg_key_123e4567-e89b-42d3-a456-426614174001"
	hash, ok := apiKeyHash(raw)
	if !ok {
		t.Fatal("test API key is invalid")
	}
	db, err := database(dsn, true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(`INSERT INTO api_keys(admin_id,name,key_hash,api_key_trimmed,permissions,created_at,inherit_permissions)
		VALUES(1,'restricted-key',$1,'pg_key_123***001','{"users":{"read_simple":true}}'::json,now(),false)`, hash); err != nil {
		t.Fatal(err)
	}
	p, err := connectPanel(dsn, true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.db.Close()
	h := p.routes(handler(nil, "/dashboard/"))
	request := func(path string, want int) {
		t.Helper()
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("X-Api-Key", raw)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s got %d want %d: %s", path, w.Code, want, w.Body.String())
		}
	}
	request("/api/users/simple", 200)
	request("/api/groups", 403)
}

func TestAPIKeyPermissionEvaluation(t *testing.T) {
	cases := []struct {
		name        string
		path        string
		method      string
		permissions string
		want        bool
	}{
		{"allowed simple read", "/api/users/simple", "GET", `{"users":{"read_simple":true}}`, true},
		{"group create singular route", "/api/group", "POST", `{"groups":{"create":true}}`, true},
		{"group update singular route", "/api/group/3", "PUT", `{"groups":{"update":true}}`, true},
		{"node create singular route", "/api/node", "POST", `{"nodes":{"create":true}}`, true},
		{"host create singular route", "/api/host", "POST", `{"hosts":{"create":true}}`, true},
		{"core create singular route", "/api/core", "POST", `{"cores":{"create":true}}`, true},
		{"bulk user disable uses user permission", "/api/admins/bulk/users/disable", "POST", `{"users":{"update":true}}`, true},
		{"bulk user activate uses user permission", "/api/admins/bulk/users/activate", "POST", `{"users":{"update":true}}`, true},
		{"bulk user delete uses user permission", "/api/admins/bulk/users", "DELETE", `{"users":{"delete":true}}`, true},
		{"bulk user disable not granted by admin permission", "/api/admins/bulk/users/disable", "POST", `{"admins":{"update":true}}`, false},
		{"general cannot read secrets", "/api/settings", "GET", `{"settings":{"read_general":true}}`, false},
		{"settings reader", "/api/settings", "GET", `{"settings":{"read":true}}`, true},
		{"reader cannot edit settings", "/api/settings", "PUT", `{"settings":{"read":true}}`, false},
		{"settings update", "/api/settings", "PUT", `{"settings":{"update":true}}`, true},
		{"settings general uses dedicated read permission", "/api/settings/general", "GET", `{"settings":{"read_general":true}}`, true},
		{"node usage history requires stats", "/api/node/usage", "GET", `{"nodes":{"stats":{"scope":2}}}`, true},
		{"node outbound history requires stats", "/api/node/usage/outbounds", "GET", `{"nodes":{"stats":true}}`, true},
		{"node realtime stats requires stats", "/api/node/7/realtime_stats", "GET", `{"nodes":{"stats":true}}`, true},
		{"node latency requires stats", "/api/node/7/outbounds_latency", "GET", `{"nodes":{"stats":true}}`, true},
		{"node online stats requires stats", "/api/node/7/online_stats/42", "GET", `{"nodes":{"stats":true}}`, true},
		{"node stats not granted by read", "/api/node/7/realtime_stats", "GET", `{"nodes":{"read":true}}`, false},
		{"user aggregate history requires read", "/api/users/usage", "GET", `{"users":{"read":true}}`, true},
		{"user usage detail requires read", "/api/user/by-id/42/usage", "GET", `{"users":{"read":true}}`, true},
		{"admin usage detail requires read", "/api/admin/by-id/42/usage", "GET", `{"admins":{"read":true}}`, true},
		{"core restart uses node update core permission", "/api/core/2/restart", "POST", `{"nodes":{"update_core":true}}`, true},
		{"core restart not granted by core create", "/api/core/2/restart", "POST", `{"cores":{"create":true}}`, false},
		{"node reset uses node update permission", "/api/node/7/reset", "POST", `{"nodes":{"update":true}}`, true},
		{"node reset not granted by node stats", "/api/node/7/reset", "POST", `{"nodes":{"stats":true}}`, false},
		{"denied missing permission", "/api/groups", "GET", `{"users":{"read":true}}`, false},
		{"allowed own scope with row filtering", "/api/users", "GET", `{"users":{"read":{"scope":1}}}`, true},
		{"admin own scope list", "/api/admins", "GET", `{"admins":{"read":{"scope":1}}}`, true},
		{"admin own scope simple list", "/api/admins/simple", "GET", `{"admins":{"read_simple":{"scope":1}}}`, true},
		{"admin own scope self update by username", "/api/admin/alice", "PUT", `{"admins":{"update":{"scope":1}}}`, true},
		{"admin own scope self update by id", "/api/admin/by-id/42", "PUT", `{"admins":{"update":{"scope":1}}}`, true},
		{"admin own scope other update denied", "/api/admin/bob", "PUT", `{"admins":{"update":{"scope":1}}}`, false},
		{"admin own scope self reset", "/api/admin/by-id/42/reset", "POST", `{"admins":{"reset_usage":{"scope":1}}}`, true},
		{"admin own scope other reset denied", "/api/admin/by-id/43/reset", "POST", `{"admins":{"reset_usage":{"scope":1}}}`, false},
		{"admin own scope delete denied", "/api/admin/by-id/42", "DELETE", `{"admins":{"delete":{"scope":1}}}`, false},
		{"group own scope uses access list", "/api/groups", "GET", `{"groups":{"read":{"scope":1}}}`, true},
		{"node own scope non-owned resource", "/api/nodes", "GET", `{"nodes":{"read":{"scope":1}}}`, true},
		{"host own scope non-owned resource", "/api/hosts", "GET", `{"hosts":{"read":{"scope":1}}}`, true},
		{"own scope by-id detail", "/api/user/by-id/42", "GET", `{"users":{"read":{"scope":1}}}`, true},
		{"own scope by-username update", "/api/user/by-username/alice", "PUT", `{"users":{"update":{"scope":1}}}`, true},
		{"own scope by-id delete", "/api/user/by-id/42", "DELETE", `{"users":{"delete":{"scope":1}}}`, true},
		{"own scope by-id reset", "/api/user/by-id/42/reset", "POST", `{"users":{"reset_usage":{"scope":1}}}`, true},
		{"own scope by-id next plan", "/api/user/by-id/42/active_next", "POST", `{"users":{"activate_next_plan":{"scope":1}}}`, true},
		{"own scope next plan requires action", "/api/user/by-id/42/active_next", "POST", `{"users":{"update":{"scope":1}}}`, false},
		{"own scope by-id revoke", "/api/user/by-id/42/revoke_sub", "POST", `{"users":{"revoke_sub":{"scope":1}}}`, true},
		{"own scope disabled by-id", "/api/user/by-id/42/disabled", "PUT", `{"users":{"update":{"scope":1}}}`, true},
		{"own scope group action allowed", "/api/groups", "GET", `{"groups":{"read":{"scope":1}}}`, true},
		{"allowed all scope", "/api/users", "GET", `{"users":{"read":{"scope":2}}}`, true},
		{"invalid scope denied", "/api/users", "GET", `{"users":{"read":{"scope":3}}}`, false},
		{"unknown scope field denied", "/api/users", "GET", `{"users":{"read":{"scope":2,"extra":true}}}`, false},
		{"unknown route denied", "/api/not-migrated", "GET", `{"users":{"read":true}}`, false},
		{"identity endpoint", "/api/admin", "GET", `{}`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, nil)
			patterns := map[string]string{
				"allowed own scope with row filtering":    "GET /api/users",
				"admin own scope list":                    "GET /api/admins",
				"admin own scope simple list":             "GET /api/admins/simple",
				"admin own scope self update by username": "PUT /api/admin/{username}",
				"admin own scope self update by id":       "PUT /api/admin/by-id/{id}",
				"admin own scope other update denied":     "PUT /api/admin/{username}",
				"admin own scope self reset":              "POST /api/admin/by-id/{id}/reset",
				"admin own scope other reset denied":      "POST /api/admin/by-id/{id}/reset",
				"admin own scope delete denied":           "DELETE /api/admin/by-id/{id}",
				"group own scope uses access list":        "GET /api/groups",
				"node own scope non-owned resource":       "GET /api/nodes",
				"host own scope non-owned resource":       "GET /api/hosts",
				"own scope by-id detail":                  "GET /api/user/by-id/{uid}",
				"own scope by-username update":            "PUT /api/user/by-username/{username}",
				"own scope by-id delete":                  "DELETE /api/user/by-id/{uid}",
				"own scope by-id reset":                   "POST /api/user/by-id/{uid}/reset",
				"own scope by-id next plan":               "POST /api/user/by-id/{uid}/active_next",
				"own scope next plan requires action":     "POST /api/user/by-id/{uid}/active_next",
				"own scope by-id revoke":                  "POST /api/user/by-id/{uid}/revoke_sub",
				"own scope disabled by-id":                "PUT /api/user/by-id/{uid}/disabled",
			}
			r.SetPathValue("owner", "alice")
			r.SetPathValue("ownerID", "42")
			r.Pattern = patterns[tc.name]
			if strings.Contains(tc.path, "/by-id/") {
				parts := strings.Split(tc.path, "/")
				id := parts[len(parts)-1]
				if id == "reset" {
					id = parts[len(parts)-2]
				}
				r.SetPathValue("id", id)
			}
			if strings.HasPrefix(tc.path, "/api/admin/") && !strings.Contains(tc.path, "/by-id/") {
				parts := strings.Split(tc.path, "/")
				if len(parts) > 3 {
					r.SetPathValue("username", parts[3])
				}
			}
			if got := apiKeyAllows(r, []byte(tc.permissions)); got != tc.want {
				t.Fatalf("apiKeyAllows()=%v want %v", got, tc.want)
			}
		})
	}
}

func TestCustomAPIKeyPermissionsAreIntersectedWithCurrentRole(t *testing.T) {
	requested := []byte(`{"users":{"read":{"scope":2},"update":true,"delete":true}}`)
	ceiling := []byte(`{"users":{"read":{"scope":1},"update":{"scope":1}}}`)
	got, ok := intersectAPIKeyPermissions(requested, ceiling)
	if !ok {
		t.Fatal("intersection failed")
	}
	var permissions map[string]map[string]json.RawMessage
	if err := json.Unmarshal(got, &permissions); err != nil {
		t.Fatal(err)
	}
	if scope, ok := permissionScope(permissions["users"]["read"]); !ok || scope != 1 {
		t.Fatalf("read scope=%d ok=%v", scope, ok)
	}
	if scope, ok := permissionScope(permissions["users"]["update"]); !ok || scope != 1 {
		t.Fatalf("update scope=%d ok=%v", scope, ok)
	}
	if _, exists := permissions["users"]["delete"]; exists {
		t.Fatal("permission removed from role must not survive custom-key intersection")
	}
}

func TestRoleUserLimits(t *testing.T) {
	dsn := testDB(t)
	if err := initialize(dsn, "limitsowner", "sample-pass-1234"); err != nil {
		t.Fatal(err)
	}
	p, err := connectPanel(dsn, true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.db.Close()
	var adminID int64
	if err = p.db.QueryRow(`INSERT INTO admins(username,role_id,created_at,hashed_password)
 SELECT 'limited-child',2,now(),hashed_password FROM admins WHERE username='limitsowner' RETURNING id`).Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	if _, err = p.db.Exec(`UPDATE admin_roles SET limits='{"max_users":1,"data_limit_min":100,"data_limit_max":500}'::jsonb WHERE id=2`); err != nil {
		t.Fatal(err)
	}
	tx, err := p.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	bad := int64(50)
	code, limitErr := enforceUserRoleLimits(tx, adminID, false, 0, &bad, nil, nil, nil, false, nil, nil)
	tx.Rollback()
	if code != 400 || limitErr == nil {
		t.Fatalf("expected data limit minimum rejection, got code=%d err=%v", code, limitErr)
	}
	good := int64(150)
	tx, err = p.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	code, limitErr = enforceUserRoleLimits(tx, adminID, true, 0, &good, nil, nil, nil, false, nil, nil)
	tx.Rollback()
	if code != 0 || limitErr != nil {
		t.Fatalf("valid role limits rejected: code=%d err=%v", code, limitErr)
	}
	if _, err = p.db.Exec(`INSERT INTO users(username,status,used_traffic,admin_id) VALUES('quota-child-user','active',0,$1)`, adminID); err != nil {
		t.Fatal(err)
	}
	tx, err = p.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	code, limitErr = enforceUserRoleLimits(tx, adminID, true, 0, &good, nil, nil, nil, false, nil, nil)
	tx.Rollback()
	if code != 400 || limitErr == nil {
		t.Fatalf("expected max_users rejection, got code=%d err=%v", code, limitErr)
	}
}

func TestBulkUserResetAndDelete(t *testing.T) {
	dsn := testDB(t)
	if err := initialize(dsn, "bulkowner", "sample-pass-1234"); err != nil {
		t.Fatal(err)
	}
	p, err := connectPanel(dsn, true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.db.Close()
	if err = p.enableSync(); err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for _, name := range []string{"bulk-one", "bulk-two"} {
		var id int64
		if err = p.db.QueryRow(`INSERT INTO users(username,status,used_traffic,admin_id) VALUES($1,'active',100,1) RETURNING id`, name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	loginReq := httptest.NewRequest("POST", "/api/admin/token", strings.NewReader("username=bulkowner&password=sample-pass-1234"))
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginRes := httptest.NewRecorder()
	h := p.routes(handler(nil, "/dashboard/"))
	h.ServeHTTP(loginRes, loginReq)
	if loginRes.Code != 200 {
		t.Fatalf("login got %d: %s", loginRes.Code, loginRes.Body.String())
	}
	var token struct {
		Token string `json:"access_token"`
	}
	if err = json.Unmarshal(loginRes.Body.Bytes(), &token); err != nil || token.Token == "" {
		t.Fatal("missing token")
	}
	call := func(method, path, body string, want int) {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token.Token)
		req.Header.Set("Content-Type", "application/json")
		res := httptest.NewRecorder()
		h.ServeHTTP(res, req)
		if res.Code != want {
			t.Fatalf("%s got %d want %d: %s", path, res.Code, want, res.Body.String())
		}
	}
	raw, _ := json.Marshal(object{"ids": ids})
	call("POST", "/api/user/s/bulk/reset", string(raw), 200)
	var used int64
	if err = p.db.QueryRow("SELECT sum(used_traffic) FROM users WHERE id=ANY($1)", ids).Scan(&used); err != nil || used != 0 {
		t.Fatalf("bulk reset used=%d err=%v", used, err)
	}
	if err = p.db.QueryRow("SELECT count(*) FROM user_usage_logs WHERE user_id=ANY($1)", ids).Scan(&used); err != nil || used != 2 {
		t.Fatalf("bulk reset logs=%d err=%v", used, err)
	}
	call("POST", "/api/user/s/bulk/delete", string(raw), 200)
	if err = p.db.QueryRow("SELECT count(*) FROM users WHERE id=ANY($1)", ids).Scan(&used); err != nil || used != 0 {
		t.Fatalf("bulk delete left %d users: %v", used, err)
	}
}

func TestAdminRoleManagement(t *testing.T) {
	dsn := testDB(t)
	if err := initialize(dsn, "roleowner", "sample-pass-1234"); err != nil {
		t.Fatal(err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte("example"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	db, err := database(dsn, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("UPDATE admins SET hashed_password=$1", string(hash)); err != nil {
		t.Fatal(err)
	}
	db.Close()
	p, err := connectPanel(dsn, true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.db.Close()
	h := p.routes(handler(nil, "/dashboard/"))
	request := func(method, path, body, token string, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		contentType := "application/json"
		if path == "/api/admin/token" {
			contentType = "application/x-www-form-urlencoded"
		}
		r.Header.Set("Content-Type", contentType)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s got %d want %d: %s", method, path, w.Code, want, w.Body.String())
		}
		return w.Body.String()
	}
	loginReq := httptest.NewRequest("POST", "/api/admin/token", strings.NewReader("username=roleowner&password=example"))
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginRes := httptest.NewRecorder()
	h.ServeHTTP(loginRes, loginReq)
	if loginRes.Code != http.StatusOK {
		t.Fatalf("login got %d: %s", loginRes.Code, loginRes.Body.String())
	}
	var login struct {
		Token string `json:"access_token"`
	}
	if err := json.Unmarshal(loginRes.Body.Bytes(), &login); err != nil || login.Token == "" {
		t.Fatal("missing owner token")
	}
	created := request("POST", "/api/admin-role", `{"name":"custom-role"}`, login.Token, http.StatusCreated)
	var role struct {
		ID      int64  `json:"id"`
		Name    string `json:"name"`
		IsOwner bool   `json:"is_owner"`
	}
	if err := json.Unmarshal([]byte(created), &role); err != nil || role.ID <= 3 || role.Name != "custom-role" || role.IsOwner {
		t.Fatalf("unexpected created role: %s", created)
	}
	request("PUT", "/api/admin-role/"+strconv.FormatInt(role.ID, 10), `{"name":"updated-role","permissions":{"users":{"read":true}}}`, login.Token, http.StatusOK)
	request("GET", "/api/admin-role/"+strconv.FormatInt(role.ID, 10), "", login.Token, http.StatusOK)
	request("DELETE", "/api/admin-role/"+strconv.FormatInt(role.ID, 10), "", login.Token, http.StatusNoContent)
	request("PUT", "/api/admin-role/1", `{"name":"not-owner"}`, login.Token, http.StatusForbidden)
	request("DELETE", "/api/admin-role/2", "", login.Token, http.StatusForbidden)

	assigned := request("POST", "/api/admin-role", `{"name":"assigned-role"}`, login.Token, http.StatusCreated)
	if err := json.Unmarshal([]byte(assigned), &role); err != nil {
		t.Fatal(err)
	}
	if _, err := p.db.Exec("INSERT INTO admins(username,role_id,created_at,hashed_password) VALUES('rolechild',$1,now(),$2)", role.ID, string(hash)); err != nil {
		t.Fatal(err)
	}
	request("DELETE", "/api/admin-role/"+strconv.FormatInt(role.ID, 10), "", login.Token, http.StatusConflict)
}

func TestAPIKeyManagementEndpoints(t *testing.T) {
	dsn := testDB(t)
	if err := initialize(dsn, "keyowner", "sample-pass-1234"); err != nil {
		t.Fatal(err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte("example"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	db, err := database(dsn, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("UPDATE admins SET hashed_password=$1", string(hash)); err != nil {
		t.Fatal(err)
	}
	db.Close()
	p, err := connectPanel(dsn, true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.db.Close()
	h := p.routes(handler(nil, "/dashboard/"))
	loginReq := httptest.NewRequest("POST", "/api/admin/token", strings.NewReader("username=keyowner&password=example"))
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginRes := httptest.NewRecorder()
	h.ServeHTTP(loginRes, loginReq)
	if loginRes.Code != http.StatusOK {
		t.Fatalf("login got %d: %s", loginRes.Code, loginRes.Body.String())
	}
	var login struct {
		Token string `json:"access_token"`
	}
	if err := json.Unmarshal(loginRes.Body.Bytes(), &login); err != nil || login.Token == "" {
		t.Fatal("missing token")
	}
	request := func(method, path, body, token string, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s got %d want %d: %s", method, path, w.Code, want, w.Body.String())
		}
		return w.Body.String()
	}
	requestAPIKey := func(method, path, body, apiKey string, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Api-Key", apiKey)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s with API key got %d want %d: %s", method, path, w.Code, want, w.Body.String())
		}
		return w.Body.String()
	}
	created := request("POST", "/api/api_key", `{"name":"integration-key","inherit_permissions":false,"permissions":{"users":{"read_simple":true}},"max_requests":3}`, login.Token, http.StatusCreated)
	var key struct {
		ID      int64  `json:"id"`
		Secret  string `json:"api_key"`
		Trimmed string `json:"api_key_trimmed"`
	}
	if err := json.Unmarshal([]byte(created), &key); err != nil || key.ID <= 0 ||
		!strings.HasPrefix(key.Secret, "pg_key_") || key.Trimmed == "" {
		t.Fatalf("bad create response: %s", created)
	}
	request("GET", "/api/api_keys", "", "", http.StatusUnauthorized)
	request("GET", "/api/api_keys", "", login.Token, http.StatusOK)
	roleBody := `{"name":"key-manager-role","permissions":{"api_keys":{"create":true,"read":true,"update":true,"delete":true},"users":{"create":true,"read":{"scope":1},"read_simple":{"scope":1},"update":{"scope":1},"delete":{"scope":1}}}}`
	roleJSON := request("POST", "/api/admin-role", roleBody, login.Token, http.StatusCreated)
	var role struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(roleJSON), &role); err != nil || role.ID <= 0 {
		t.Fatalf("bad role create response: %s", roleJSON)
	}
	managerBody := `{"username":"keymanager","password":"ExamplePass12!","role_id":` + strconv.FormatInt(role.ID, 10) + `}`
	managerJSON := request("POST", "/api/admin", managerBody, login.Token, http.StatusCreated)
	var managerRecord struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(managerJSON), &managerRecord); err != nil || managerRecord.ID <= 0 {
		t.Fatalf("bad manager create response: %s", managerJSON)
	}
	managerLogin := httptest.NewRequest("POST", "/api/admin/token", strings.NewReader("username=keymanager&password=ExamplePass12!"))
	managerLogin.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	managerLoginResponse := httptest.NewRecorder()
	h.ServeHTTP(managerLoginResponse, managerLogin)
	if managerLoginResponse.Code != http.StatusOK {
		t.Fatalf("manager login got %d: %s", managerLoginResponse.Code, managerLoginResponse.Body.String())
	}
	var managerAuth struct {
		Token string `json:"access_token"`
	}
	if err := json.Unmarshal(managerLoginResponse.Body.Bytes(), &managerAuth); err != nil || managerAuth.Token == "" {
		t.Fatalf("missing manager token: %s", managerLoginResponse.Body.String())
	}
	managerCreated := request("POST", "/api/api_key", `{"name":"manager-key","inherit_permissions":false,"permissions":{"api_keys":{"create":true},"users":{"read_simple":{"scope":1}}}}`, managerAuth.Token, http.StatusCreated)
	var managerKey struct {
		ID     int64  `json:"id"`
		Secret string `json:"api_key"`
	}
	if err := json.Unmarshal([]byte(managerCreated), &managerKey); err != nil || managerKey.ID <= 0 || !strings.HasPrefix(managerKey.Secret, "pg_key_") {
		t.Fatalf("bad manager API key response: %s", managerCreated)
	}
	managerList := request("GET", "/api/api_keys", "", managerAuth.Token, http.StatusOK)
	if !strings.Contains(managerList, `"total":1`) || strings.Contains(managerList, `"name":"integration-key"`) {
		t.Fatalf("manager API key list was not scoped: %s", managerList)
	}
	request("GET", "/api/api_key/"+strconv.FormatInt(key.ID, 10), "", managerAuth.Token, http.StatusNotFound)
	request("GET", "/api/users/simple", "", managerAuth.Token, http.StatusOK)
	var groupID int64
	if err := p.db.QueryRow("INSERT INTO groups(name,is_disabled) VALUES('scope-own-group',false) RETURNING id").Scan(&groupID); err != nil {
		t.Fatal(err)
	}
	if _, err := p.db.Exec("INSERT INTO users(username,admin_id,proxy_settings,status,used_traffic) VALUES('owner-only-user',1,$1,'active',0)", credentials()); err != nil {
		t.Fatal(err)
	}
	managerUser := request("POST", "/api/user", `{"username":"manager-owned-user","group_ids":[`+strconv.FormatInt(groupID, 10)+`]}`, managerAuth.Token, http.StatusCreated)
	if !strings.Contains(managerUser, `"username":"manager-owned-user"`) {
		t.Fatalf("manager create did not return its user: %s", managerUser)
	}
	managerUsers := request("GET", "/api/users", "", managerAuth.Token, http.StatusOK)
	if !strings.Contains(managerUsers, `"total":1`) || !strings.Contains(managerUsers, `"manager-owned-user"`) || strings.Contains(managerUsers, `"owner-only-user"`) {
		t.Fatalf("own-scope user list leaked or omitted rows: %s", managerUsers)
	}
	request("GET", "/api/user/owner-only-user", "", managerAuth.Token, http.StatusNotFound)
	request("PUT", "/api/user/owner-only-user", `{"note":"forbidden"}`, managerAuth.Token, http.StatusNotFound)
	request("PUT", "/api/user/manager-owned-user", `{"note":"updated by owner"}`, managerAuth.Token, http.StatusOK)
	request("DELETE", "/api/user/owner-only-user", "", managerAuth.Token, http.StatusNotFound)
	bulkIDs := `{"ids":[` + strconv.FormatInt(managerRecord.ID, 10) + `]}`
	request("POST", "/api/admins/bulk/users/disable", bulkIDs, login.Token, http.StatusOK)
	disabledUser := request("GET", "/api/user/manager-owned-user", "", managerAuth.Token, http.StatusOK)
	if !strings.Contains(disabledUser, `"status":"disabled"`) {
		t.Fatalf("bulk disable did not disable owned user: %s", disabledUser)
	}
	request("POST", "/api/admins/bulk/users/activate", bulkIDs, login.Token, http.StatusOK)
	activeUser := request("GET", "/api/user/manager-owned-user", "", managerAuth.Token, http.StatusOK)
	if !strings.Contains(activeUser, `"status":"active"`) {
		t.Fatalf("bulk activate did not activate owned user: %s", activeUser)
	}
	request("DELETE", "/api/admins/bulk/users", bulkIDs, login.Token, http.StatusOK)
	emptyManagerUsers := request("GET", "/api/users", "", managerAuth.Token, http.StatusOK)
	if !strings.Contains(emptyManagerUsers, `"total":0`) {
		t.Fatalf("bulk user delete left users behind: %s", emptyManagerUsers)
	}
	requestAPIKey("GET", "/api/users/simple", "", managerKey.Secret, http.StatusOK)
	requestAPIKey("GET", "/api/api_keys", "", managerKey.Secret, http.StatusForbidden)
	requestAPIKey("POST", "/api/api_key", `{"name":"inherited-from-key","inherit_permissions":true}`, managerKey.Secret, http.StatusForbidden)
	requestAPIKey("POST", "/api/api_key", `{"name":"escalated-from-key","inherit_permissions":false,"permissions":{"users":{"delete":true}}}`, managerKey.Secret, http.StatusForbidden)
	request("GET", "/api/api_key/"+strconv.FormatInt(key.ID, 10), "", login.Token, http.StatusOK)
	request("PATCH", "/api/api_key/"+strconv.FormatInt(key.ID, 10), `{"note":"updated","status":"disabled"}`, login.Token, http.StatusOK)
	rotated := request("POST", "/api/api_key/"+strconv.FormatInt(key.ID, 10)+"/revoke", "", login.Token, http.StatusOK)
	if !strings.Contains(rotated, `"api_key":"pg_key_`) {
		t.Fatalf("revoke did not return a new secret: %s", rotated)
	}
	request("DELETE", "/api/api_key/"+strconv.FormatInt(key.ID, 10), "", login.Token, http.StatusNoContent)
	request("GET", "/api/api_key/"+strconv.FormatInt(key.ID, 10), "", login.Token, http.StatusNotFound)
	request("POST", "/api/admins/bulk/disable", bulkIDs, login.Token, http.StatusOK)
	request("POST", "/api/admins/bulk/enable", bulkIDs, login.Token, http.StatusOK)
	request("POST", "/api/admins/bulk/reset", bulkIDs, login.Token, http.StatusOK)
	request("POST", "/api/admins/bulk/delete", bulkIDs, login.Token, http.StatusOK)
	remainingAdmins := request("GET", "/api/admins?ids="+strconv.FormatInt(managerRecord.ID, 10), "", login.Token, http.StatusOK)
	if !strings.Contains(remainingAdmins, `"total":0`) {
		t.Fatalf("bulk deleted admin still appears: %s", remainingAdmins)
	}
}

func TestCoreCRUDAndOrdering(t *testing.T) {
	dsn := testDB(t)
	if err := initialize(dsn, "coreowner", "sample-pass-1234"); err != nil {
		t.Fatal(err)
	}
	p, err := connectPanel(dsn, true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.db.Close()
	h := p.routes(handler(nil, "/dashboard/"))
	request := func(method, path, body, token string, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		contentType := "application/json"
		if path == "/api/admin/token" {
			contentType = "application/x-www-form-urlencoded"
		}
		r.Header.Set("Content-Type", contentType)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s: got %d want %d body=%s", method, path, w.Code, want, w.Body.String())
		}
		return w.Body.String()
	}
	login := request("POST", "/api/admin/token", "username=coreowner&password=sample-pass-1234", "", http.StatusOK)
	var auth map[string]string
	if err := json.Unmarshal([]byte(login), &auth); err != nil || auth["access_token"] == "" {
		t.Fatalf("owner login failed: %s", login)
	}
	token := auth["access_token"]
	config := `{"inbounds":[],"outbounds":[]} `
	created := request("POST", "/api/core", `{"name":"test-core-a","config":`+config+`,"type":"xray","exclude_inbound_tags":["a"],"fallbacks_inbound_tags":["b"]}`, token, http.StatusCreated)
	var first map[string]json.RawMessage
	if err := json.Unmarshal([]byte(created), &first); err != nil {
		t.Fatalf("invalid create response: %s", created)
	}
	var firstID int64
	var firstName string
	_ = json.Unmarshal(first["id"], &firstID)
	_ = json.Unmarshal(first["name"], &firstName)
	if firstID <= 1 || firstName != "test-core-a" {
		t.Fatalf("invalid create response: %s", created)
	}
	second := request("POST", "/api/core", `{"name":"test-core-b","config":`+config+`}`, token, http.StatusCreated)
	var next map[string]json.RawMessage
	if err := json.Unmarshal([]byte(second), &next); err != nil {
		t.Fatalf("invalid second create response: %s", second)
	}
	var nextID int64
	_ = json.Unmarshal(next["id"], &nextID)
	if nextID <= 1 {
		t.Fatalf("invalid second create response: %s", second)
	}
	updated := request("PUT", "/api/core/"+strconv.FormatInt(firstID, 10), `{"name":"renamed-core","config":`+config+`,"exclude_inbound_tags":[]} `, token, http.StatusOK)
	if !strings.Contains(updated, `"name":"renamed-core"`) || !strings.Contains(updated, `"exclude_inbound_tags":[]`) {
		t.Fatalf("core update was not applied: %s", updated)
	}
	orderBody := `{"ordered_ids":[` + strconv.FormatInt(nextID, 10) + "," + strconv.FormatInt(firstID, 10) + `]}`
	request("PUT", "/api/cores/order", orderBody, token, http.StatusNoContent)
	ordered := request("GET", "/api/cores", "", token, http.StatusOK)
	if strings.Index(ordered, "test-core-b") > strings.Index(ordered, "renamed-core") {
		t.Fatalf("core order was not applied: %s", ordered)
	}
	request("DELETE", "/api/core/1", "", token, http.StatusForbidden)
	bulkBody := `{"ids":[` + strconv.FormatInt(firstID, 10) + "," + strconv.FormatInt(nextID, 10) + `]}`
	request("POST", "/api/cores/bulk/delete", bulkBody, token, http.StatusOK)
	remaining := request("GET", "/api/cores", "", token, http.StatusOK)
	if !strings.Contains(remaining, `"count":1`) || strings.Contains(remaining, "renamed-core") || strings.Contains(remaining, "test-core-b") {
		t.Fatalf("bulk core deletion failed: %s", remaining)
	}
	request("POST", "/api/core", `{"name":"bad","config":{}}`, token, http.StatusUnprocessableEntity)
}

func TestValidateAPIKeyPermissions(t *testing.T) {
	cases := []struct {
		name        string
		permissions string
		want        bool
	}{
		{"known grant", `{"users":{"read_simple":true}}`, true},
		{"known scoped grant", `{"users":{"read":{"scope":1}}}`, true},
		{"invalid scope", `{"users":{"read":{"scope":3}}}`, false},
		{"unknown resource", `{"unknown":{"read":true}}`, false},
		{"unknown action", `{"users":{"unknown":true}}`, false},
		{"unknown scope key", `{"users":{"read":{"scope":2,"extra":true}}}`, false},
		{"invalid value", `{"users":{"read":"yes"}}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := validateAPIKeyPermissions(json.RawMessage(tc.permissions)); got != tc.want {
				t.Fatalf("validateAPIKeyPermissions()=%v want %v", got, tc.want)
			}
		})
	}
}

func TestAdminManagementEndpoints(t *testing.T) {
	dsn := testDB(t)
	if err := initialize(dsn, "adminowner", "sample-pass-1234"); err != nil {
		t.Fatal(err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte("example"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	db, err := database(dsn, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE admins SET hashed_password=$1", string(hash)); err != nil {
		t.Fatal(err)
	}
	db.Close()
	p, err := connectPanel(dsn, true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.db.Close()
	h := p.routes(handler(nil, "/dashboard/"))
	request := func(method, path, body, token string, want int) string {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s got %d want %d: %s", method, path, w.Code, want, w.Body.String())
		}
		return w.Body.String()
	}
	login := func(username, password string) string {
		t.Helper()
		r := httptest.NewRequest("POST", "/api/admin/token", strings.NewReader("username="+username+"&password="+password))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("login %s got %d: %s", username, w.Code, w.Body.String())
		}
		var payload struct {
			Token string `json:"access_token"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil || payload.Token == "" {
			t.Fatalf("missing token for %s", username)
		}
		return payload.Token
	}
	ownerToken := login("adminowner", "example")
	created := request("POST", "/api/admin", `{"username":"manager","password":"ExamplePass12!","role_id":2,"note":"created by test"}`, ownerToken, http.StatusCreated)
	var admin struct {
		ID       int64  `json:"id"`
		Username string `json:"username"`
		Role     struct {
			IsOwner bool `json:"is_owner"`
		} `json:"role"`
	}
	if err := json.Unmarshal([]byte(created), &admin); err != nil || admin.ID <= 0 || admin.Username != "manager" || admin.Role.IsOwner {
		t.Fatalf("unexpected admin create response: %s", created)
	}
	request("POST", "/api/admin", `{"username":"owner-copy","password":"ExamplePass12!","role_id":1}`, ownerToken, http.StatusForbidden)
	if _, err := p.db.Exec("UPDATE admins SET used_traffic=50,status='limited' WHERE id=$1", admin.ID); err != nil {
		t.Fatal(err)
	}
	reset := request("POST", "/api/admin/by-id/"+strconv.FormatInt(admin.ID, 10)+"/reset", "", ownerToken, http.StatusOK)
	if !strings.Contains(reset, `"used_traffic":0`) || !strings.Contains(reset, `"lifetime_used_traffic":50`) || !strings.Contains(reset, `"status":"active"`) {
		t.Fatalf("unexpected admin reset response: %s", reset)
	}
	request("GET", "/api/admins", "", ownerToken, http.StatusOK)
	request("GET", "/api/admins/simple", "", ownerToken, http.StatusOK)
	request("PUT", "/api/admin/adminowner", `{"role_id":2}`, ownerToken, http.StatusForbidden)
	managerToken := login("manager", "ExamplePass12!")
	request("GET", "/api/admins", "", managerToken, http.StatusOK)
	request("PUT", "/api/admin/manager", `{"note":"self updated"}`, managerToken, http.StatusOK)
	request("PUT", "/api/admin/adminowner", `{"note":"no access to owner"}`, managerToken, http.StatusForbidden)
	request("PUT", "/api/admin/manager", `{"status":"disabled"}`, managerToken, http.StatusForbidden)
	request("DELETE", "/api/admin/by-id/"+strconv.FormatInt(admin.ID, 10), "", managerToken, http.StatusForbidden)
	request("DELETE", "/api/admin/by-id/"+strconv.FormatInt(admin.ID, 10), "", ownerToken, http.StatusNoContent)
	request("GET", "/api/admins", "", managerToken, http.StatusUnauthorized)
}

func TestAPIKeyPermissionSubset(t *testing.T) {
	cases := []struct {
		name      string
		requested string
		ceiling   string
		owner     bool
		want      bool
	}{
		{"scope within grant", `{"users":{"read":{"scope":1}}}`, `{"users":{"read":{"scope":2}}}`, false, true},
		{"scope exceeds grant", `{"users":{"read":{"scope":2}}}`, `{"users":{"read":{"scope":1}}}`, false, false},
		{"unrestricted exceeds scoped", `{"users":{"read":true}}`, `{"users":{"read":{"scope":2}}}`, false, false},
		{"boolean within grant", `{"users":{"read_simple":true}}`, `{"users":{"read_simple":true}}`, false, true},
		{"missing action", `{"users":{"delete":true}}`, `{"users":{"read":true}}`, false, false},
		{"owner grant", `{"users":{"delete":true}}`, `{}`, true, true},
		{"invalid scope", `{"users":{"read":{"scope":3}}}`, `{"users":{"read":{"scope":3}}}`, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := apiKeyPermissionSubset([]byte(tc.requested), []byte(tc.ceiling), tc.owner)
			if got != tc.want {
				t.Fatalf("apiKeyPermissionSubset()=%v want %v", got, tc.want)
			}
		})
	}
}

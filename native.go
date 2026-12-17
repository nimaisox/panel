package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

type object = map[string]any
type panel struct {
	subPath      string
	db           *sql.DB
	slots        chan struct{}
	write        bool
	nodeSync     bool
	collectUsage bool
	subUpdates   subscriptionBuffer
}
type identity struct {
	jwt.RegisteredClaims
	ID      int64  `json:"aid"`
	Access  string `json:"access"`
	Binding string `json:"binding"`
}

func (p *panel) key() ([]byte, error) {
	var key []byte
	err := p.db.QueryRow("SELECT secret_key FROM jwt ORDER BY id LIMIT 1").Scan(&key)
	if err == nil && len(key) < 32 {
		err = errors.New("invalid JWT key")
	}
	return key, err
}

func binding(key []byte, hash string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("admin-token-binding:" + hash))
	return hex.EncodeToString(mac.Sum(nil))
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, code int) {
	if code == 401 {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	reply(w, code, object{"detail": http.StatusText(code)})
}

func (p *panel) login(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	if r.ParseForm() != nil || r.PostForm.Get("username") == "" || r.PostForm.Get("password") == "" {
		fail(w, 422)
		return
	}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		fail(w, 429)
		return
	}
	username := r.PostForm.Get("username")
	var hash, adminStatus string
	var id int64
	err := p.db.QueryRowContext(r.Context(), `SELECT a.id,a.hashed_password,a.status::text
		FROM admins a JOIN admin_roles role ON role.id=a.role_id WHERE a.username=$1`, username).Scan(&id, &hash, &adminStatus)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	password := []byte(r.PostForm.Get("password"))
	if err != nil || len(password) > 72 || bcrypt.CompareHashAndPassword([]byte(hash), password) != nil {
		fail(w, http.StatusUnauthorized)
		return
	}
	if adminStatus == "disabled" {
		fail(w, http.StatusForbidden)
		return
	}
	key, err := p.key()
	if err != nil {
		fail(w, 503)
		return
	}
	now := time.Now()
	claims := identity{jwt.RegisteredClaims{Subject: username, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour))}, id, "admin", binding(key, hash)}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
	if err != nil {
		fail(w, 500)
		return
	}
	reply(w, 200, object{"access_token": token, "token_type": "bearer"})
}

func apiKeyHash(raw string) (string, bool) {
	if !strings.HasPrefix(raw, "pg_key_") || len(raw) != 43 || !keyPattern.MatchString(raw[7:]) {
		return "", false
	}
	uuid := raw[7:]
	if uuid[14] != '4' || !strings.ContainsRune("89ab", rune(uuid[19])) {
		return "", false
	}
	digest := sha256.Sum256([]byte(raw))
	lookup := base64.RawURLEncoding.EncodeToString(digest[:16])
	return "v1$" + lookup + "$sha256$" + hex.EncodeToString(digest[:]), true
}

// API keys inherit the owning admin's role or use a bounded custom permission
// set. Non-owner key management is restricted to keys owned by that admin.
func (p *panel) authenticateAPIKey(w http.ResponseWriter, r *http.Request, raw string) bool {
	if !p.write {
		fail(w, 503)
		return false
	}
	hash, ok := apiKeyHash(strings.TrimSpace(raw))
	if !ok {
		fail(w, 401)
		return false
	}
	tx, err := p.db.BeginTx(r.Context(), nil)
	if err != nil {
		fail(w, 503)
		return false
	}
	defer tx.Rollback()
	var keyID, adminID int64
	var username string
	var maxRequests sql.NullInt64
	var deleteOnLimit, inheritPermissions, isOwner, disabledWhenLimited bool
	var adminStatus string
	var rolePermissions, keyPermissions []byte
	err = tx.QueryRowContext(r.Context(), `SELECT k.id,a.id,a.username,k.max_requests,k.delete_on_limit,
		k.inherit_permissions,role.is_owner,role.disabled_when_limited,a.status::text,role.permissions::text,k.permissions::text
		FROM api_keys k
		JOIN admins a ON a.id=k.admin_id
		JOIN admin_roles role ON role.id=a.role_id
		WHERE k.key_hash=$1 AND k.status='active'
		AND a.status<>'disabled'
		AND (k.expire_date IS NULL OR k.expire_date>CURRENT_TIMESTAMP)
		AND (k.max_requests IS NULL OR k.request_count<k.max_requests)
		FOR UPDATE OF k`, hash).Scan(&keyID, &adminID, &username, &maxRequests, &deleteOnLimit,
		&inheritPermissions, &isOwner, &disabledWhenLimited, &adminStatus, &rolePermissions, &keyPermissions)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 401)
		return false
	}
	if err != nil {
		fail(w, 503)
		return false
	}
	permissions := rolePermissions
	if !inheritPermissions {
		var ok bool
		permissions, ok = intersectAPIKeyPermissions(keyPermissions, rolePermissions)
		if !ok {
			fail(w, http.StatusForbidden)
			return false
		}
		isOwner = false
	}
	// Make the authenticated principal available to scope checks before
	// evaluating the requested route.
	r.SetPathValue("owner", username)
	r.SetPathValue("ownerID", strconv.FormatInt(adminID, 10))
	r.SetPathValue("isOwner", strconv.FormatBool(isOwner))
	if !apiKeyAllows(r, permissions) {
		fail(w, 403)
		return false
	}
	if !isOwner && adminStatus == "limited" {
		permission, mapped := apiRoutePermission(r)
		readOnly := (r.URL.Path == "/api/admin" && r.Method == http.MethodGet) || (mapped && (permission.Action == "read" || permission.Action == "read_simple" || permission.Action == "read_general" || permission.Action == "logs" || permission.Action == "stats"))
		if disabledWhenLimited || !readOnly {
			fail(w, http.StatusForbidden)
			return false
		}
	}
	r.SetPathValue("apiKeyID", strconv.FormatInt(keyID, 10))
	var requestCount int64
	if err = tx.QueryRowContext(r.Context(), "UPDATE api_keys SET request_count=request_count+1 WHERE id=$1 RETURNING request_count", keyID).Scan(&requestCount); err != nil {
		fail(w, 503)
		return false
	}
	if deleteOnLimit && maxRequests.Valid && requestCount >= maxRequests.Int64 {
		if _, err = tx.ExecContext(r.Context(), "DELETE FROM api_keys WHERE id=$1", keyID); err != nil {
			fail(w, 503)
			return false
		}
	}
	if err = tx.Commit(); err != nil {
		fail(w, 503)
		return false
	}
	r.SetPathValue("owner", username)
	r.SetPathValue("ownerID", strconv.FormatInt(adminID, 10))
	r.SetPathValue("isOwner", strconv.FormatBool(isOwner))
	r.SetPathValue("apiKeyID", strconv.FormatInt(keyID, 10))
	r.SetPathValue("apiKeyInherit", strconv.FormatBool(inheritPermissions))
	r.SetPathValue("apiKeyPermissions", string(permissions))
	return true
}

func permissionScope(raw json.RawMessage) (int, bool) {
	var scoped map[string]json.RawMessage
	if json.Unmarshal(raw, &scoped) != nil || len(scoped) != 1 {
		return 0, false
	}
	var scope int
	if json.Unmarshal(scoped["scope"], &scope) != nil || scope < 0 || scope > 2 {
		return 0, false
	}
	return scope, true
}

// Custom keys are intersected with the current role on every request.
func intersectAPIKeyPermissions(requestedRaw, ceilingRaw []byte) ([]byte, bool) {
	var requested, ceiling map[string]map[string]json.RawMessage
	if json.Unmarshal(requestedRaw, &requested) != nil || json.Unmarshal(ceilingRaw, &ceiling) != nil {
		return nil, false
	}
	effective := make(map[string]map[string]any)
	for resource, actions := range requested {
		for action, value := range actions {
			if len(value) == 0 || string(value) == "null" {
				continue
			}
			granted, exists := ceiling[resource][action]
			if !exists || len(granted) == 0 || string(granted) == "null" {
				continue
			}
			var wantBool, haveBool bool
			wantIsBool := json.Unmarshal(value, &wantBool) == nil
			haveIsBool := json.Unmarshal(granted, &haveBool) == nil
			if wantIsBool && !wantBool || haveIsBool && !haveBool {
				continue
			}
			wantScope, wantScoped := permissionScope(value)
			haveScope, haveScoped := permissionScope(granted)
			if wantIsBool && haveIsBool {
				if wantBool && haveBool {
					if effective[resource] == nil {
						effective[resource] = map[string]any{}
					}
					effective[resource][action] = true
				}
				continue
			}
			if wantIsBool && wantBool {
				wantScope, wantScoped = 2, true
			}
			if haveIsBool && haveBool {
				haveScope, haveScoped = 2, true
			}
			if !wantScoped || !haveScoped {
				continue
			}
			if effective[resource] == nil {
				effective[resource] = map[string]any{}
			}
			effective[resource][action] = map[string]int{"scope": min(wantScope, haveScope)}
		}
	}
	raw, err := json.Marshal(effective)
	return raw, err == nil
}

type apiPermission struct {
	Resource string
	Action   string
}

// apiRoutePermission maps API routes to the resource/action vocabulary stored
// in admin_roles.permissions and api_keys.permissions. Unknown routes are
// denied to custom API keys rather than implicitly inheriting owner access.
func apiRoutePermission(r *http.Request) (apiPermission, bool) {
	path := r.URL.Path
	if action := templateUserAction(r); action != "" {
		return apiPermission{Resource: "users", Action: action}, true
	}
	if action := hwidAction(r); action != "" {
		return apiPermission{Resource: "hwids", Action: action}, true
	}
	if subscriptionReadRoute(r) {
		return apiPermission{Resource: "users", Action: "read"}, true
	}
	resource := ""
	switch {
	case path == "/api/admin" && r.Method == http.MethodGet:
		return apiPermission{}, false
	case path == "/api/admin":
		resource = "admins"
	case strings.HasPrefix(path, "/api/users"), strings.HasPrefix(path, "/api/user/"), path == "/api/user":
		resource = "users"
	// These bulk user operations share the /admins route prefix but must be
	// authorized against user permissions, not administrator permissions.
	case path == "/api/admins/bulk/users" || strings.HasPrefix(path, "/api/admins/bulk/users/"):
		resource = "users"
	case strings.HasPrefix(path, "/api/admins"), strings.HasPrefix(path, "/api/admin/"):
		resource = "admins"
	case strings.HasPrefix(path, "/api/groups"), strings.HasPrefix(path, "/api/group/"), path == "/api/group":
		resource = "groups"
	case strings.HasPrefix(path, "/api/nodes"), strings.HasPrefix(path, "/api/node/"), path == "/api/node":
		resource = "nodes"
	case strings.HasPrefix(path, "/api/hosts"), strings.HasPrefix(path, "/api/host/"), path == "/api/host":
		resource = "hosts"
	case strings.HasPrefix(path, "/api/core/") && strings.HasSuffix(path, "/restart"):
		// Restarting a core is a node operation, not a core-config CRUD action.
		resource = "nodes"
	case strings.HasPrefix(path, "/api/cores"), strings.HasPrefix(path, "/api/core/"), path == "/api/core":
		resource = "cores"
	case strings.HasPrefix(path, "/api/user_templates"), strings.HasPrefix(path, "/api/user_template/"), path == "/api/user_template":
		resource = "templates"
	case strings.HasPrefix(path, "/api/client_templates"), strings.HasPrefix(path, "/api/client_template/"), path == "/api/client_template":
		resource = "client_templates"
	case strings.HasPrefix(path, "/api/admin-role"):
		resource = "admin_roles"
	case strings.HasPrefix(path, "/api/api-keys"), strings.HasPrefix(path, "/api/api_key"):
		resource = "api_keys"
	case strings.HasPrefix(path, "/api/settings"):
		resource = "settings"
	case strings.HasPrefix(path, "/api/system"), path == "/api/inbounds":
		resource = "system"
	default:
		return apiPermission{}, false
	}
	action := "read"
	if path == "/api/settings/general" {
		action = "read_general"
	} else if strings.HasSuffix(path, "/simple") {
		action = "read_simple"
	} else {
		switch r.Method {
		case http.MethodPost:
			action = "create"
		case http.MethodPut, http.MethodPatch:
			action = "update"
		case http.MethodDelete:
			action = "delete"
		}
	}
	if resource == "nodes" && (strings.Contains(path, "/usage") ||
		strings.Contains(path, "stats") || strings.Contains(path, "latency")) {
		action = "stats"
	}
	if resource == "nodes" && strings.HasSuffix(path, "/restart") {
		action = "update_core"
	}
	if strings.Contains(path, "/reset") {
		if resource == "nodes" {
			action = "update"
		} else {
			action = "reset_usage"
		}
	}
	if resource == "groups" && (path == "/api/groups/bulk/add" || path == "/api/groups/bulk/remove") {
		action = "update"
	}
	if strings.Contains(path, "/bulk/disable") || strings.Contains(path, "/bulk/enable") ||
		strings.Contains(path, "/bulk/users/disable") || strings.Contains(path, "/bulk/users/activate") {
		action = "update"
	}
	if strings.Contains(path, "revoke") {
		if resource == "api_keys" {
			action = "delete"
		} else {
			action = "revoke_sub"
		}
	}
	if strings.Contains(path, "/bulk/delete") {
		action = "delete"
	}
	if strings.Contains(path, "active_next") {
		action = "activate_next_plan"
	}
	if strings.Contains(path, "/set_owner") {
		action = "set_owner"
	}
	if strings.Contains(path, "reconnect") {
		action = "reconnect"
	}
	if strings.Contains(path, "logs") {
		action = "logs"
	}
	if strings.Contains(path, "stats") {
		action = "stats"
	}
	if strings.Contains(path, "update_core") {
		action = "update_core"
	}
	return apiPermission{Resource: resource, Action: action}, true
}

func apiKeyAllows(r *http.Request, raw []byte) bool {
	r.SetPathValue("ownScope", "")
	permission, mapped := apiRoutePermission(r)
	if !mapped {
		return r.URL.Path == "/api/admin"
	}
	var permissions map[string]map[string]json.RawMessage
	if json.Unmarshal(raw, &permissions) != nil {
		return false
	}
	value := permissions[permission.Resource][permission.Action]
	if len(value) == 0 || string(value) == "null" {
		return false
	}
	var allowed bool
	if json.Unmarshal(value, &allowed) == nil {
		return allowed
	}
	var scoped map[string]json.RawMessage
	if json.Unmarshal(value, &scoped) != nil || len(scoped) != 1 {
		return false
	}
	rawScope, exists := scoped["scope"]
	if !exists {
		return false
	}
	var scope int
	if json.Unmarshal(rawScope, &scope) != nil {
		return false
	}
	if scope == 2 {
		return true
	}
	// Python's require_permission accepts OWN on resources without owner rows;
	// their individual handlers apply resource-specific access rules (notably
	// group/template allowlists and API-key ownership). Users/admins are scoped
	// separately below. A missing grant or scope=NONE still denies access.
	if scope == 1 {
		switch permission.Resource {
		case "groups", "templates", "client_templates", "nodes", "hosts", "cores", "settings", "system", "admin_roles", "api_keys", "hwids":
			return true
		}
	}
	// Admin own scope is limited to listing the current admin and self-targeted
	// updates/resets. Other admin records are never treated as owned resources.
	if scope == 1 && permission.Resource == "admins" {
		pattern := r.Pattern
		switch {
		case r.Method == http.MethodGet && (pattern == "GET /api/admins" || pattern == "GET /api/admins/simple" ||
			pattern == "GET /api/admin/{username}/usage" || pattern == "GET /api/admin/by-username/{username}/usage" ||
			pattern == "GET /api/admin/by-id/{id}/usage"):
			r.SetPathValue("ownScope", "true")
			return true
		case r.Method == http.MethodPut && (pattern == "PUT /api/admin/{username}" ||
			pattern == "PUT /api/admin/by-username/{username}" || pattern == "PUT /api/admin/by-id/{id}"):
			if (r.PathValue("username") != "" && r.PathValue("username") == r.PathValue("owner")) ||
				(r.PathValue("id") != "" && r.PathValue("id") == r.PathValue("ownerID")) {
				return true
			}
		case r.Method == http.MethodPost && (pattern == "POST /api/admin/{username}/reset" ||
			pattern == "POST /api/admin/by-username/{username}/reset" || pattern == "POST /api/admin/by-id/{id}/reset"):
			if (r.PathValue("username") != "" && r.PathValue("username") == r.PathValue("owner")) ||
				(r.PathValue("id") != "" && r.PathValue("id") == r.PathValue("ownerID")) {
				return true
			}
		}
	}
	// Enable own scope only for handlers with SQL-level ownership filters.
	if scope == 1 && permission.Resource == "users" {
		pattern := r.Pattern
		ownRoute := false
		switch {
		case templateUserAction(r) != "":
			ownRoute = true
		case strings.HasPrefix(pattern, "POST /api/users/bulk/") && (permission.Action == "delete" || permission.Action == "reset_usage" || permission.Action == "update" || permission.Action == "revoke_sub"):
			ownRoute = true
		case pattern == "PUT /api/users/bulk/set_owner":
			ownRoute = true
		case r.Method == http.MethodGet && (pattern == "GET /api/users" || pattern == "GET /api/users/simple" || pattern == "GET /api/users/sub_update/chart" ||
			pattern == "GET /api/user/{username}" || pattern == "GET /api/user/by-username/{username}" ||
			pattern == "GET /api/user/by-id/{uid}" || pattern == "GET /api/user/{username}/{rest}" ||
			pattern == "GET /api/user/by-username/{username}/usage" || pattern == "GET /api/user/by-id/{id}/usage" || subscriptionReadRoute(r)):
			ownRoute = true
		case r.Method == http.MethodPost && pattern == "POST /api/user":
			ownRoute = true
		case (r.Method == http.MethodPut || r.Method == http.MethodDelete) &&
			(pattern == "PUT /api/user/{username}" || pattern == "DELETE /api/user/{username}" ||
				pattern == "PUT /api/user/{username}/{rest...}" ||
				pattern == "PUT /api/user/by-username/{username}" || pattern == "DELETE /api/user/by-username/{username}" ||
				pattern == "PUT /api/user/by-id/{uid}" || pattern == "DELETE /api/user/by-id/{uid}" ||
				pattern == "PUT /api/user/by-username/{username}/disabled" || pattern == "PUT /api/user/by-id/{uid}/disabled"):
			ownRoute = true
		case r.Method == http.MethodPost &&
			(pattern == "POST /api/user/{username}/reset" || pattern == "POST /api/user/{username}/revoke_sub" ||
				pattern == "POST /api/user/by-username/{username}/reset" || pattern == "POST /api/user/by-username/{username}/revoke_sub" ||
				pattern == "POST /api/user/{username}/active_next" ||
				pattern == "POST /api/user/by-username/{username}/active_next" ||
				pattern == "POST /api/user/by-id/{uid}/active_next" ||
				pattern == "POST /api/user/by-id/{uid}/reset" || pattern == "POST /api/user/by-id/{uid}/revoke_sub" ||
				pattern == "POST /api/user/s/bulk/delete" || pattern == "POST /api/user/s/bulk/reset" ||
				pattern == "POST /api/user/s/bulk/disable" || pattern == "POST /api/user/s/bulk/enable" ||
				pattern == "POST /api/user/s/bulk/revoke_sub"):
			ownRoute = true
		case r.Method == http.MethodPut && pattern == "PUT /api/user/s/bulk/set_owner":
			ownRoute = true
		}
		if ownRoute {
			r.SetPathValue("ownScope", "true")
			return true
		}
	}
	return false
}

func (p *panel) protected(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		apiKey := strings.TrimSpace(r.Header.Get("X-Api-Key"))
		if apiKey == "" {
			auth := strings.Fields(r.Header.Get("Authorization"))
			if len(auth) == 2 && strings.EqualFold(auth[0], "ApiKey") {
				apiKey = auth[1]
			}
		}
		if apiKey != "" {
			if p.authenticateAPIKey(w, r, apiKey) {
				next(w, r)
			}
			return
		}
		auth := strings.Fields(r.Header.Get("Authorization"))
		if len(auth) != 2 || !strings.EqualFold(auth[0], "Bearer") {
			fail(w, 401)
			return
		}
		key, err := p.key()
		if err != nil {
			fail(w, 503)
			return
		}
		var c identity
		_, err = jwt.ParseWithClaims(auth[1], &c, func(*jwt.Token) (any, error) { return key, nil }, jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
		if err != nil || c.Access != "admin" || c.IssuedAt == nil || c.ID <= 0 {
			fail(w, 401)
			return
		}
		var hash, adminStatus string
		var valid, isOwner, disabledWhenLimited bool
		var permissions []byte
		err = p.db.QueryRowContext(r.Context(), `SELECT a.hashed_password,
			a.password_reset_at IS NULL OR a.password_reset_at<=to_timestamp($2),
			a.status::text,role.is_owner,role.disabled_when_limited,role.permissions::text
			FROM admins a JOIN admin_roles role ON role.id=a.role_id
			WHERE a.username=$1 AND a.id=$3`, c.Subject, c.IssuedAt.Unix(), c.ID).
			Scan(&hash, &valid, &adminStatus, &isOwner, &disabledWhenLimited, &permissions)
		if err != nil || !valid || !hmac.Equal([]byte(binding(key, hash)), []byte(c.Binding)) {
			fail(w, http.StatusUnauthorized)
			return
		}
		if adminStatus == "disabled" {
			fail(w, http.StatusForbidden)
			return
		}
		if !isOwner && adminStatus == "limited" {
			permission, mapped := apiRoutePermission(r)
			readOnly := (r.URL.Path == "/api/admin" && r.Method == http.MethodGet) || (mapped && (permission.Action == "read" || permission.Action == "read_simple" || permission.Action == "read_general" || permission.Action == "logs" || permission.Action == "stats"))
			if disabledWhenLimited || !readOnly {
				fail(w, http.StatusForbidden)
				return
			}
		}
		r.SetPathValue("owner", c.Subject)
		r.SetPathValue("ownerID", strconv.FormatInt(c.ID, 10))
		r.SetPathValue("isOwner", strconv.FormatBool(isOwner))
		if !isOwner && !apiKeyAllows(r, permissions) {
			fail(w, http.StatusForbidden)
			return
		}
		r.SetPathValue("owner", c.Subject)
		r.SetPathValue("ownerID", strconv.FormatInt(c.ID, 10))
		r.SetPathValue("isOwner", strconv.FormatBool(isOwner))
		next(w, r)
	}
}

func (p *panel) routes(public http.Handler) http.Handler {
	mux := http.NewServeMux()
	p.userRoutes(mux)
	p.bulkUserRoutes(mux)
	p.historyRoutes(mux)
	p.hwidRoutes(mux)
	p.subscriptionUpdateRoutes(mux)
	p.hostRoutes(mux)
	p.nodeRoutes(mux)
	p.adminRoleRoutes(mux)
	p.apiKeyRoutes(mux)
	p.adminManagementRoutes(mux)
	p.catalog(mux)
	p.userTemplateRoutes(mux)
	p.userFromTemplateRoutes(mux)
	p.groupBulkRoutes(mux)
	mux.HandleFunc("POST /api/admin/token", p.login)
	mux.HandleFunc("GET /api/admin", p.protected(p.profile))
	mux.HandleFunc("GET /api/system", p.protected(p.stats))
	mux.HandleFunc("GET /api/system/resources", p.protected(func(w http.ResponseWriter, r *http.Request) { reply(w, 200, resources(r)) }))
	mux.HandleFunc("GET /api/system/users", p.protected(p.stats))
	mux.HandleFunc("GET /api/groups", p.protected(p.groups))
	mux.HandleFunc("GET /api/group/{id}", p.protected(p.groups))
	mux.HandleFunc("GET /api/inbounds", p.protected(p.inbounds))
	for table, col := range map[string]string{"users": "username", "groups": "name", "nodes": "name"} {
		mux.HandleFunc("GET /api/"+table+"/simple", p.protected(p.simple(table, col)))
	}
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { fail(w, 501) })
	mux.Handle("/", public)
	return mux
}

package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type apiKeyInput struct {
	AdminID       *int64          `json:"admin_id"`
	Name          *string         `json:"name"`
	Note          *string         `json:"note"`
	Permissions   json.RawMessage `json:"permissions"`
	Inherit       *bool           `json:"inherit_permissions"`
	ExpireDate    *time.Time      `json:"expire_date"`
	MaxRequests   *int64          `json:"max_requests"`
	DeleteOnLimit *bool           `json:"delete_on_limit"`
	Status        *string         `json:"status"`
}

func decodeAPIKeyInput(w http.ResponseWriter, r *http.Request) (apiKeyInput, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var input apiKeyInput
	decoder := json.NewDecoder(r.Body)
	if decoder.Decode(&input) != nil {
		fail(w, http.StatusBadRequest)
		return input, false
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		fail(w, http.StatusBadRequest)
		return input, false
	}
	if input.Name != nil && (len(*input.Name) == 0 || len(*input.Name) > 128) {
		fail(w, http.StatusUnprocessableEntity)
		return input, false
	}
	if input.Note != nil && len(*input.Note) > 512 {
		fail(w, http.StatusUnprocessableEntity)
		return input, false
	}
	if input.MaxRequests != nil && *input.MaxRequests < 1 {
		fail(w, http.StatusUnprocessableEntity)
		return input, false
	}
	if input.ExpireDate != nil && !input.ExpireDate.After(time.Now()) {
		fail(w, http.StatusUnprocessableEntity)
		return input, false
	}
	if input.Status != nil && *input.Status != "active" && *input.Status != "disabled" {
		fail(w, http.StatusUnprocessableEntity)
		return input, false
	}
	if len(input.Permissions) > 0 && !validateAPIKeyPermissions(input.Permissions) {
		fail(w, http.StatusUnprocessableEntity)
		return input, false
	}
	return input, true
}

func validateAPIKeyPermissions(raw json.RawMessage) bool {
	var permissions map[string]json.RawMessage
	if json.Unmarshal(raw, &permissions) != nil || permissions == nil {
		return false
	}
	allowed := map[string]map[string]bool{
		"users":            {"create": true, "read": true, "read_simple": true, "update": true, "delete": true, "reset_usage": true, "revoke_sub": true, "set_owner": true, "activate_next_plan": true},
		"admins":           {"create": true, "read": true, "read_simple": true, "update": true, "delete": true, "reset_usage": true, "passkeys": true},
		"nodes":            {"create": true, "read": true, "read_simple": true, "update": true, "delete": true, "reconnect": true, "update_core": true, "logs": true, "stats": true},
		"groups":           {"create": true, "read": true, "read_simple": true, "update": true, "delete": true},
		"hosts":            {"create": true, "read": true, "update": true},
		"templates":        {"create": true, "read": true, "read_simple": true, "update": true, "delete": true},
		"client_templates": {"create": true, "read": true, "read_simple": true, "update": true, "delete": true},
		"cores":            {"create": true, "read": true, "read_simple": true, "update": true, "delete": true},
		"settings":         {"read": true, "read_general": true, "update": true},
		"system":           {"read": true},
		"hwids":            {"read": true, "delete": true},
		"admin_roles":      {"create": true, "read": true, "read_simple": true, "update": true, "delete": true},
		"api_keys":         {"create": true, "read": true, "read_simple": true, "update": true, "delete": true},
	}
	for resource, rawActions := range permissions {
		if rawActions == nil || string(rawActions) == "null" {
			continue
		}
		actions := allowed[resource]
		if actions == nil {
			return false
		}
		var values map[string]json.RawMessage
		if json.Unmarshal(rawActions, &values) != nil || values == nil {
			return false
		}
		for action, value := range values {
			if !actions[action] {
				return false
			}
			if resource == "api_keys" && action == "create" {
				var boolean bool
				if json.Unmarshal(value, &boolean) != nil {
					return false
				}
				continue
			}
			if string(value) == "null" {
				continue
			}
			var boolean bool
			if json.Unmarshal(value, &boolean) == nil {
				continue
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
			if json.Unmarshal(rawScope, &scope) != nil || scope < 0 || scope > 2 {
				return false
			}
		}
	}
	return true
}

func newAPIKey() (string, string, bool) {
	rawUUID := make([]byte, 16)
	if _, err := rand.Read(rawUUID); err != nil {
		return "", "", false
	}
	rawUUID[6] = (rawUUID[6] & 0x0f) | 0x40
	rawUUID[8] = (rawUUID[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(rawUUID)
	uuid := encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:]
	raw := "pg_key_" + uuid
	hash, ok := apiKeyHash(raw)
	return raw, hash, ok
}

func (p *panel) apiKeyRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /api/api_key", p.protected(p.createAPIKey))
	m.HandleFunc("GET /api/api_keys", p.protected(p.listAPIKeys))
	m.HandleFunc("GET /api/api_key/{id}", p.protected(p.getAPIKey))
	m.HandleFunc("PATCH /api/api_key/{id}", p.protected(p.modifyAPIKey))
	m.HandleFunc("POST /api/api_key/{id}/revoke", p.protected(p.revokeAPIKey))
	m.HandleFunc("DELETE /api/api_key/{id}", p.protected(p.deleteAPIKey))
	m.HandleFunc("POST /api/api_keys/bulk/delete", p.protected(p.bulkDeleteAPIKeys))
}

func apiKeyPermissionSubset(requestedRaw, ceilingRaw []byte, owner bool) bool {
	if !validateAPIKeyPermissions(json.RawMessage(requestedRaw)) {
		return false
	}
	if owner {
		return true
	}
	var requested, ceiling map[string]map[string]json.RawMessage
	if json.Unmarshal(requestedRaw, &requested) != nil || json.Unmarshal(ceilingRaw, &ceiling) != nil {
		return false
	}
	for resource, actions := range requested {
		for action, requestedValue := range actions {
			if len(requestedValue) == 0 || string(requestedValue) == "null" {
				continue
			}
			grantedValue, exists := ceiling[resource][action]
			if !exists || len(grantedValue) == 0 || string(grantedValue) == "null" {
				return false
			}
			var requestedBool bool
			if json.Unmarshal(requestedValue, &requestedBool) == nil {
				if requestedBool {
					var grantedBool bool
					if json.Unmarshal(grantedValue, &grantedBool) != nil || !grantedBool {
						return false
					}
				}
				continue
			}
			var requestedScope, grantedScope map[string]json.RawMessage
			if json.Unmarshal(requestedValue, &requestedScope) != nil {
				return false
			}
			var grantedBool bool
			if json.Unmarshal(grantedValue, &grantedBool) == nil {
				if grantedBool {
					continue
				}
				return false
			}
			if json.Unmarshal(grantedValue, &grantedScope) != nil {
				return false
			}
			var want, have int
			if json.Unmarshal(requestedScope["scope"], &want) != nil ||
				json.Unmarshal(grantedScope["scope"], &have) != nil || want > have {
				return false
			}
		}
	}
	return true
}

func (p *panel) effectiveAdminPermissions(r *http.Request) ([]byte, bool) {
	if raw := r.PathValue("apiKeyPermissions"); raw != "" {
		return []byte(raw), true
	}
	id, err := strconv.ParseInt(r.PathValue("ownerID"), 10, 64)
	if err != nil || id <= 0 {
		return nil, false
	}
	var permissions []byte
	if err := p.db.QueryRowContext(r.Context(), "SELECT role.permissions::text FROM admins a JOIN admin_roles role ON role.id=a.role_id WHERE a.id=$1", id).Scan(&permissions); err != nil {
		return nil, false
	}
	return permissions, true
}

func (p *panel) adminPermissions(ctx context.Context, id int64) ([]byte, bool, error) {
	var permissions []byte
	var isOwner bool
	err := p.db.QueryRowContext(ctx, "SELECT role.permissions::text,role.is_owner FROM admins a JOIN admin_roles role ON role.id=a.role_id WHERE a.id=$1", id).Scan(&permissions, &isOwner)
	return permissions, isOwner, err
}

const apiKeyResponseSQL = `(to_jsonb(k)-'key_hash') || jsonb_build_object('is_expired',k.expire_date IS NOT NULL AND k.expire_date<=CURRENT_TIMESTAMP)`

func (p *panel) createAPIKey(w http.ResponseWriter, r *http.Request) {
	if !p.write {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	input, ok := decodeAPIKeyInput(w, r)
	if !ok {
		return
	}
	if input.Name == nil {
		fail(w, http.StatusUnprocessableEntity)
		return
	}
	adminID, err := strconv.ParseInt(r.PathValue("ownerID"), 10, 64)
	if err != nil || adminID <= 0 {
		fail(w, http.StatusForbidden)
		return
	}
	isOwner := r.PathValue("isOwner") == "true"
	if input.AdminID != nil {
		if !isOwner && *input.AdminID != adminID {
			fail(w, http.StatusForbidden)
			return
		}
		adminID = *input.AdminID
	}
	var exists bool
	if err := p.db.QueryRowContext(r.Context(), "SELECT EXISTS(SELECT 1 FROM admins WHERE id=$1)", adminID).Scan(&exists); err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	if !exists {
		fail(w, http.StatusNotFound)
		return
	}
	inherit := true
	if input.Inherit != nil {
		inherit = *input.Inherit
	}
	if r.PathValue("apiKeyID") != "" && inherit {
		reply(w, http.StatusForbidden, object{"detail": "API keys cannot create inheriting API keys"})
		return
	}
	if !inherit {
		requestedPermissions := input.Permissions
		if len(requestedPermissions) == 0 {
			requestedPermissions = json.RawMessage("{}")
		}
		creatorPermissions, ok := p.effectiveAdminPermissions(r)
		if !ok || !apiKeyPermissionSubset(requestedPermissions, creatorPermissions, isOwner) {
			fail(w, http.StatusForbidden)
			return
		}
		targetPermissions, targetIsOwner, err := p.adminPermissions(r.Context(), adminID)
		if err != nil {
			fail(w, http.StatusNotFound)
			return
		}
		if !apiKeyPermissionSubset(requestedPermissions, targetPermissions, targetIsOwner) {
			fail(w, http.StatusForbidden)
			return
		}
	}
	raw, hash, ok := newAPIKey()
	if !ok {
		fail(w, http.StatusInternalServerError)
		return
	}
	permissions := "{}"
	if !inherit && len(input.Permissions) > 0 {
		permissions = string(input.Permissions)
	}
	var note, expire, maxRequests any
	if input.Note != nil {
		note = *input.Note
	}
	if input.ExpireDate != nil {
		expire = *input.ExpireDate
	}
	if input.MaxRequests != nil {
		maxRequests = *input.MaxRequests
	}
	deleteOnLimit := false
	if input.DeleteOnLimit != nil {
		deleteOnLimit = *input.DeleteOnLimit
	}
	trimmed := "pg_key_" + raw[7:10] + "***" + raw[len(raw)-3:]
	var id int64
	err = p.db.QueryRowContext(r.Context(), `INSERT INTO api_keys
		(admin_id,name,note,key_hash,api_key_trimmed,permissions,inherit_permissions,expire_date,max_requests,delete_on_limit,status,request_count,created_at)
		VALUES($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9,$10,'active',0,CURRENT_TIMESTAMP)
		RETURNING id`,
		adminID, *input.Name, note, hash, trimmed, permissions, inherit, expire, maxRequests, deleteOnLimit).Scan(&id)
	if err != nil {
		if strings.Contains(err.Error(), "unique") {
			fail(w, http.StatusConflict)
		} else {
			fail(w, http.StatusServiceUnavailable)
		}
		return
	}
	var result []byte
	if err := p.db.QueryRowContext(r.Context(), "SELECT "+apiKeyResponseSQL+" FROM api_keys k WHERE k.id=$1", id).Scan(&result); err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	var payload map[string]json.RawMessage
	if json.Unmarshal(result, &payload) != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	secret, _ := json.Marshal(raw)
	payload["api_key"] = secret
	reply(w, http.StatusCreated, payload)
}

func (p *panel) listAPIKeys(w http.ResponseWriter, r *http.Request) {
	offset, limit := 0, 50
	if r.URL.Query().Has("offset") {
		n, err := strconv.Atoi(r.URL.Query().Get("offset"))
		if err != nil || n < 0 {
			fail(w, http.StatusUnprocessableEntity)
			return
		}
		offset = n
	}
	if r.URL.Query().Has("limit") {
		n, err := strconv.Atoi(r.URL.Query().Get("limit"))
		if err != nil || n < 1 || n > 200 {
			fail(w, http.StatusUnprocessableEntity)
			return
		}
		limit = n
	}
	conditions := []string{"TRUE"}
	args := []any{}
	if r.PathValue("isOwner") != "true" {
		adminID, err := strconv.ParseInt(r.PathValue("ownerID"), 10, 64)
		if err != nil || adminID <= 0 {
			fail(w, http.StatusUnauthorized)
			return
		}
		conditions = append(conditions, "admin_id=$1")
		args = append(args, adminID)
	}
	if value := r.URL.Query().Get("key_id"); value != "" {
		id, err := strconv.ParseInt(value, 10, 64)
		if err != nil || id < 1 {
			fail(w, http.StatusUnprocessableEntity)
			return
		}
		conditions = append(conditions, "id=$"+strconv.Itoa(len(args)+1))
		args = append(args, id)
	}
	if value := r.URL.Query().Get("name"); value != "" {
		conditions = append(conditions, "name=$"+strconv.Itoa(len(args)+1))
		args = append(args, value)
	}
	if value := r.URL.Query().Get("status"); value != "" {
		if value != "active" && value != "disabled" {
			fail(w, http.StatusUnprocessableEntity)
			return
		}
		if value == "active" {
			conditions = append(conditions, "status='active' AND (expire_date IS NULL OR expire_date>CURRENT_TIMESTAMP)")
		} else {
			conditions = append(conditions, "status='disabled'")
		}
	}
	where := strings.Join(conditions, " AND ")
	var total int
	if err := p.db.QueryRowContext(r.Context(), "SELECT count(*) FROM api_keys WHERE "+where, args...).Scan(&total); err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	args = append(args, limit, offset)
	query := "SELECT " + apiKeyResponseSQL + " FROM api_keys k WHERE " + where +
		" ORDER BY k.created_at DESC LIMIT $" + strconv.Itoa(len(args)-1) + " OFFSET $" + strconv.Itoa(len(args))
	rows, err := p.db.QueryContext(r.Context(), query, args...)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	defer rows.Close()
	keys := []json.RawMessage{}
	for rows.Next() {
		var raw []byte
		if rows.Scan(&raw) != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
		keys = append(keys, raw)
	}
	if rows.Err() != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	reply(w, http.StatusOK, object{"api_keys": keys, "total": total})
}

func (p *panel) getAPIKey(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		fail(w, http.StatusUnprocessableEntity)
		return
	}
	var raw []byte
	query := "SELECT " + apiKeyResponseSQL + " FROM api_keys k WHERE k.id=$1"
	args := []any{id}
	if r.PathValue("isOwner") != "true" {
		ownerID, parseErr := strconv.ParseInt(r.PathValue("ownerID"), 10, 64)
		if parseErr != nil || ownerID <= 0 {
			fail(w, http.StatusUnauthorized)
			return
		}
		query += " AND k.admin_id=$2"
		args = append(args, ownerID)
	}
	err = p.db.QueryRowContext(r.Context(), query, args...).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, http.StatusNotFound)
		return
	}
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	reply(w, http.StatusOK, json.RawMessage(raw))
}

func (p *panel) modifyAPIKey(w http.ResponseWriter, r *http.Request) {
	if !p.write {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		fail(w, http.StatusUnprocessableEntity)
		return
	}
	input, ok := decodeAPIKeyInput(w, r)
	if !ok {
		return
	}
	ownerID, err := strconv.ParseInt(r.PathValue("ownerID"), 10, 64)
	if err != nil || ownerID <= 0 {
		fail(w, http.StatusForbidden)
		return
	}
	var currentAdminID int64
	var currentInherit bool
	var currentPermissions []byte
	err = p.db.QueryRowContext(r.Context(), "SELECT admin_id,inherit_permissions,permissions::text FROM api_keys WHERE id=$1", id).
		Scan(&currentAdminID, &currentInherit, &currentPermissions)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, http.StatusNotFound)
		return
	}
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	isOwner := r.PathValue("isOwner") == "true"
	if !isOwner && currentAdminID != ownerID {
		fail(w, http.StatusNotFound)
		return
	}
	if input.AdminID != nil {
		if !isOwner && *input.AdminID != ownerID {
			fail(w, http.StatusForbidden)
			return
		}
		currentAdminID = *input.AdminID
	}
	if input.Name == nil && input.Note == nil && input.Permissions == nil && input.Inherit == nil &&
		input.ExpireDate == nil && input.MaxRequests == nil && input.DeleteOnLimit == nil && input.Status == nil && input.AdminID == nil {
		fail(w, http.StatusUnprocessableEntity)
		return
	}
	inherit := currentInherit
	if input.Inherit != nil {
		inherit = *input.Inherit
	}
	if r.PathValue("apiKeyID") != "" && inherit {
		reply(w, http.StatusForbidden, object{"detail": "API keys cannot manage inheriting API keys"})
		return
	}
	if !inherit && (input.Permissions != nil || input.Inherit != nil || (input.AdminID != nil && *input.AdminID != ownerID)) {
		requested := currentPermissions
		if input.Permissions != nil {
			requested = input.Permissions
		}
		creatorPermissions, ok := p.effectiveAdminPermissions(r)
		if !ok || !apiKeyPermissionSubset(requested, creatorPermissions, isOwner) {
			fail(w, http.StatusForbidden)
			return
		}
		targetPermissions, targetIsOwner, err := p.adminPermissions(r.Context(), currentAdminID)
		if err != nil {
			fail(w, http.StatusNotFound)
			return
		}
		if !apiKeyPermissionSubset(requested, targetPermissions, targetIsOwner) {
			fail(w, http.StatusForbidden)
			return
		}
	}
	if input.Name != nil {
		var duplicate bool
		err = p.db.QueryRowContext(r.Context(), "SELECT EXISTS(SELECT 1 FROM api_keys WHERE admin_id=$1 AND name=$2 AND id<>$3)",
			currentAdminID, *input.Name, id).Scan(&duplicate)
		if err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
		if duplicate {
			fail(w, http.StatusConflict)
			return
		}
	}
	var permissions any
	if input.Permissions != nil {
		if inherit {
			permissions = "{}"
		} else {
			permissions = string(input.Permissions)
		}
	} else if input.Inherit != nil && inherit {
		permissions = "{}"
	}
	var name, note, expire, maxRequests, deleteOnLimit, statusValue any
	if input.Name != nil {
		name = *input.Name
	}
	if input.Note != nil {
		note = *input.Note
	}
	if input.ExpireDate != nil {
		expire = *input.ExpireDate
	}
	if input.MaxRequests != nil {
		maxRequests = *input.MaxRequests
	}
	if input.DeleteOnLimit != nil {
		deleteOnLimit = *input.DeleteOnLimit
	}
	if input.Status != nil {
		statusValue = *input.Status
	}
	var raw []byte
	err = p.db.QueryRowContext(r.Context(), `UPDATE api_keys SET
		admin_id=COALESCE(NULLIF($2,0),admin_id),
		name=COALESCE($3,name),
		note=COALESCE($4,note),
		permissions=COALESCE($5::json,permissions),
		inherit_permissions=COALESCE($6,inherit_permissions),
		expire_date=COALESCE($7,expire_date),
		max_requests=COALESCE($8,max_requests),
		delete_on_limit=COALESCE($9,delete_on_limit),
		status=COALESCE($10::apikeystatus,status)
		WHERE id=$1
		RETURNING (to_jsonb(api_keys)-'key_hash')||jsonb_build_object('is_expired',expire_date IS NOT NULL AND expire_date<=CURRENT_TIMESTAMP)`,
		id, currentAdminID, name, note, permissions, input.Inherit, expire, maxRequests, deleteOnLimit, statusValue).Scan(&raw)
	if err != nil {
		if strings.Contains(err.Error(), "unique") {
			fail(w, http.StatusConflict)
		} else {
			fail(w, http.StatusServiceUnavailable)
		}
		return
	}
	reply(w, http.StatusOK, json.RawMessage(raw))
}

func (p *panel) apiKeyManagementTargetAllowed(r *http.Request, id int64) bool {
	if r.PathValue("isOwner") == "true" {
		return true
	}
	var adminID int64
	err := p.db.QueryRowContext(r.Context(), "SELECT admin_id FROM api_keys WHERE id=$1", id).Scan(&adminID)
	return err == nil && adminID == mustAdminID(r)
}

func mustAdminID(r *http.Request) int64 {
	id, _ := strconv.ParseInt(r.PathValue("ownerID"), 10, 64)
	return id
}

func (p *panel) revokeAPIKey(w http.ResponseWriter, r *http.Request) {
	if !p.write {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		fail(w, http.StatusUnprocessableEntity)
		return
	}
	if !p.apiKeyManagementTargetAllowed(r, id) {
		fail(w, http.StatusForbidden)
		return
	}
	if r.PathValue("apiKeyID") != "" {
		var inherit bool
		var targetPermissions []byte
		if err := p.db.QueryRowContext(r.Context(), "SELECT inherit_permissions,permissions::text FROM api_keys WHERE id=$1", id).
			Scan(&inherit, &targetPermissions); err != nil || inherit {
			fail(w, http.StatusForbidden)
			return
		}
		creatorPermissions, ok := p.effectiveAdminPermissions(r)
		if !ok || !apiKeyPermissionSubset(targetPermissions, creatorPermissions, false) {
			fail(w, http.StatusForbidden)
			return
		}
	}
	rawKey, hash, ok := newAPIKey()
	if !ok {
		fail(w, http.StatusInternalServerError)
		return
	}
	trimmed := "pg_key_" + rawKey[7:10] + "***" + rawKey[len(rawKey)-3:]
	var raw []byte
	err = p.db.QueryRowContext(r.Context(), `UPDATE api_keys
		SET key_hash=$2,api_key_trimmed=$3,revoked_at=CURRENT_TIMESTAMP,status='active',request_count=0
		WHERE id=$1
		RETURNING (to_jsonb(api_keys)-'key_hash')||jsonb_build_object('is_expired',expire_date IS NOT NULL AND expire_date<=CURRENT_TIMESTAMP)`,
		id, hash, trimmed).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, http.StatusNotFound)
		return
	}
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	var payload map[string]json.RawMessage
	if json.Unmarshal(raw, &payload) != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	secret, _ := json.Marshal(rawKey)
	payload["api_key"] = secret
	reply(w, http.StatusOK, payload)
}

func (p *panel) deleteAPIKey(w http.ResponseWriter, r *http.Request) {
	if !p.write {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		fail(w, http.StatusUnprocessableEntity)
		return
	}
	if !p.apiKeyManagementTargetAllowed(r, id) {
		fail(w, http.StatusForbidden)
		return
	}
	query := "DELETE FROM api_keys WHERE id=$1"
	args := []any{id}
	if r.PathValue("isOwner") != "true" {
		query += " AND admin_id=$2"
		args = append(args, mustAdminID(r))
	}
	res, err := p.db.ExecContext(r.Context(), query, args...)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		fail(w, http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (p *panel) bulkDeleteAPIKeys(w http.ResponseWriter, r *http.Request) {
	if !p.write {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var input struct {
		IDs []int64 `json:"ids"`
	}
	if json.NewDecoder(r.Body).Decode(&input) != nil {
		fail(w, http.StatusBadRequest)
		return
	}
	if len(input.IDs) == 0 {
		fail(w, http.StatusUnprocessableEntity)
		return
	}
	seen := map[int64]bool{}
	for _, id := range input.IDs {
		if id <= 0 || seen[id] {
			fail(w, http.StatusUnprocessableEntity)
			return
		}
		seen[id] = true
	}
	tx, err := p.db.BeginTx(r.Context(), nil)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	defer tx.Rollback()
	names := []string{}
	for _, id := range input.IDs {
		var name string
		query := "DELETE FROM api_keys WHERE id=$1"
		args := []any{id}
		if r.PathValue("isOwner") != "true" {
			query += " AND admin_id=$2"
			args = append(args, mustAdminID(r))
		}
		err = tx.QueryRowContext(r.Context(), query+" RETURNING name", args...).Scan(&name)
		if errors.Is(err, sql.ErrNoRows) {
			fail(w, http.StatusNotFound)
			return
		}
		if err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
		names = append(names, name)
	}
	if err = tx.Commit(); err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	reply(w, http.StatusOK, object{"api_keys": names, "count": len(names)})
}

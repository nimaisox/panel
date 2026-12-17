package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

const defaultRoleFeatures = `{"can_use_reset_strategy":true,"can_use_next_plan":true}`
const defaultRoleAccess = `{"require_template":false,"allowed_template_ids":null,"allowed_group_ids":null}`
const defaultRoleHWID = `{"mode":"use_global","enabled":true,"forced":false,"require_hwid_for_manual_sub":false,"fallback_limit":null,"min_limit":null,"max_limit":null}`

type roleInput struct {
	Name                        string          `json:"name"`
	Permissions                 json.RawMessage `json:"permissions"`
	Limits                      json.RawMessage `json:"limits"`
	Features                    json.RawMessage `json:"features"`
	Access                      json.RawMessage `json:"access"`
	HWID                        json.RawMessage `json:"hwid"`
	DisabledWhenLimited         *bool           `json:"disabled_when_limited"`
	DisconnectUsersWhenLimited  *bool           `json:"disconnect_users_when_limited"`
	DisconnectUsersWhenDisabled *bool           `json:"disconnect_users_when_disabled"`
}

func roleJSON(raw json.RawMessage, fallback string) (string, bool) {
	if len(raw) == 0 {
		return fallback, true
	}
	var value map[string]json.RawMessage
	if json.Unmarshal(raw, &value) != nil || value == nil {
		return "", false
	}
	return string(raw), true
}

func decodeRoleInput(w http.ResponseWriter, r *http.Request) (roleInput, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var input roleInput
	decoder := json.NewDecoder(r.Body)
	if decoder.Decode(&input) != nil {
		fail(w, http.StatusBadRequest)
		return input, false
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		fail(w, http.StatusBadRequest)
		return input, false
	}
	if input.Name != "" && (len(input.Name) > 64 || strings.TrimSpace(input.Name) != input.Name) {
		fail(w, http.StatusUnprocessableEntity)
		return input, false
	}
	return input, true
}

func roleJSONFields(input roleInput, defaults bool) (permissions, limits, features, access, hwid string, ok bool) {
	p, ok := roleJSON(input.Permissions, `{}`)
	if !ok || (len(input.Permissions) > 0 && !validateAPIKeyPermissions(input.Permissions)) {
		return
	}
	l, ok := roleJSON(input.Limits, `{"max_users":null,"data_limit_min":null,"data_limit_max":null,"expire_min":null,"expire_max":null,"min_hwid_per_user":null,"max_hwid_per_user":null,"on_hold_timeout_min":null,"on_hold_timeout_max":null}`)
	if !ok {
		return
	}
	fallbackFeatures := `{}`
	fallbackAccess := `{}`
	fallbackHWID := `{}`
	if defaults {
		fallbackFeatures, fallbackAccess, fallbackHWID = defaultRoleFeatures, defaultRoleAccess, defaultRoleHWID
	}
	f, ok := roleJSON(input.Features, fallbackFeatures)
	if !ok {
		return
	}
	a, ok := roleJSON(input.Access, fallbackAccess)
	if !ok {
		return
	}
	h, ok := roleJSON(input.HWID, fallbackHWID)
	if !ok {
		return
	}
	return p, l, f, a, h, true
}

func roleConflict(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func (p *panel) adminRoleRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /api/admin-role", p.protected(p.createRole))
	m.HandleFunc("PUT /api/admin-role/{id}", p.protected(p.modifyRole))
	m.HandleFunc("DELETE /api/admin-role/{id}", p.protected(p.deleteRole))
}

func (p *panel) createRole(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("isOwner") != "true" {
		fail(w, http.StatusForbidden)
		return
	}
	if !p.write {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	input, ok := decodeRoleInput(w, r)
	if !ok {
		return
	}
	if input.Name == "" {
		fail(w, http.StatusUnprocessableEntity)
		return
	}
	permissions, limits, features, access, hwid, ok := roleJSONFields(input, true)
	if !ok {
		fail(w, http.StatusUnprocessableEntity)
		return
	}
	disabled, disconnectLimited, disconnectDisabled := false, true, true
	if input.DisabledWhenLimited != nil {
		disabled = *input.DisabledWhenLimited
	}
	if input.DisconnectUsersWhenLimited != nil {
		disconnectLimited = *input.DisconnectUsersWhenLimited
	}
	if input.DisconnectUsersWhenDisabled != nil {
		disconnectDisabled = *input.DisconnectUsersWhenDisabled
	}
	var raw []byte
	err := p.db.QueryRowContext(r.Context(), `INSERT INTO admin_roles
		(name,is_owner,permissions,limits,features,access,hwid,disabled_when_limited,disconnect_users_when_limited,disconnect_users_when_disabled,created_at)
		VALUES($1,false,$2::jsonb,$3::jsonb,$4::jsonb,$5::jsonb,$6::json,$7,$8,$9,CURRENT_TIMESTAMP)
		RETURNING to_jsonb(admin_roles)`,
		input.Name, permissions, limits, features, access, hwid, disabled, disconnectLimited, disconnectDisabled).Scan(&raw)
	if err != nil {
		if roleConflict(err) {
			fail(w, http.StatusConflict)
		} else {
			fail(w, http.StatusServiceUnavailable)
		}
		return
	}
	reply(w, http.StatusCreated, json.RawMessage(raw))
}

func (p *panel) modifyRole(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("isOwner") != "true" {
		fail(w, http.StatusForbidden)
		return
	}
	if !p.write {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		fail(w, http.StatusUnprocessableEntity)
		return
	}
	input, ok := decodeRoleInput(w, r)
	if !ok {
		return
	}
	if input.Name == "" && input.Permissions == nil && input.Limits == nil && input.Features == nil && input.Access == nil && input.HWID == nil &&
		input.DisabledWhenLimited == nil && input.DisconnectUsersWhenLimited == nil && input.DisconnectUsersWhenDisabled == nil {
		fail(w, http.StatusUnprocessableEntity)
		return
	}
	var isOwner bool
	if err := p.db.QueryRowContext(r.Context(), "SELECT is_owner FROM admin_roles WHERE id=$1", id).Scan(&isOwner); errors.Is(err, sql.ErrNoRows) {
		fail(w, http.StatusNotFound)
		return
	} else if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	if isOwner {
		reply(w, http.StatusForbidden, object{"detail": "Cannot modify the owner role"})
		return
	}
	if input.Name != "" && (len(input.Name) > 64 || strings.TrimSpace(input.Name) != input.Name) {
		fail(w, http.StatusUnprocessableEntity)
		return
	}
	if len(input.Permissions) > 0 && !validateAPIKeyPermissions(input.Permissions) {
		fail(w, http.StatusUnprocessableEntity)
		return
	}
	for _, rawField := range []json.RawMessage{input.Limits, input.Features, input.Access, input.HWID} {
		if len(rawField) > 0 {
			if _, ok := roleJSON(rawField, "{}"); !ok {
				fail(w, http.StatusUnprocessableEntity)
				return
			}
		}
	}
	var raw []byte
	err = p.db.QueryRowContext(r.Context(), `UPDATE admin_roles SET
		name=COALESCE(NULLIF($2,''),name),
		permissions=COALESCE($3::jsonb,permissions),
		limits=COALESCE($4::jsonb,limits),
		features=COALESCE($5::jsonb,features),
		access=COALESCE($6::jsonb,access),
		hwid=COALESCE($7::json,hwid),
		disabled_when_limited=COALESCE($8,disabled_when_limited),
		disconnect_users_when_limited=COALESCE($9,disconnect_users_when_limited),
		disconnect_users_when_disabled=COALESCE($10,disconnect_users_when_disabled)
		WHERE id=$1 RETURNING to_jsonb(admin_roles)`,
		id, input.Name, nullableJSON(input.Permissions), nullableJSON(input.Limits), nullableJSON(input.Features),
		nullableJSON(input.Access), nullableJSON(input.HWID), input.DisabledWhenLimited,
		input.DisconnectUsersWhenLimited, input.DisconnectUsersWhenDisabled).Scan(&raw)
	if err != nil {
		if roleConflict(err) {
			fail(w, http.StatusConflict)
		} else {
			fail(w, http.StatusServiceUnavailable)
		}
		return
	}
	reply(w, http.StatusOK, json.RawMessage(raw))
}

func nullableJSON(raw json.RawMessage) any {
	if len(raw) == 0 {
		return nil
	}
	var value map[string]json.RawMessage
	if json.Unmarshal(raw, &value) != nil || value == nil {
		return nil
	}
	return string(raw)
}

func (p *panel) deleteRole(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("isOwner") != "true" {
		fail(w, http.StatusForbidden)
		return
	}
	if !p.write {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		fail(w, http.StatusUnprocessableEntity)
		return
	}
	var name string
	if err := p.db.QueryRowContext(r.Context(), "SELECT name FROM admin_roles WHERE id=$1", id).Scan(&name); errors.Is(err, sql.ErrNoRows) {
		fail(w, http.StatusNotFound)
		return
	} else if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	if id <= 3 {
		reply(w, http.StatusForbidden, object{"detail": "Cannot delete a built-in role"})
		return
	}
	var assigned int64
	if err := p.db.QueryRowContext(r.Context(), "SELECT count(*) FROM admins WHERE role_id=$1", id).Scan(&assigned); err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	if assigned > 0 {
		reply(w, http.StatusConflict, object{"detail": "Role is assigned to one or more admins"})
		return
	}
	if _, err := p.db.ExecContext(r.Context(), "DELETE FROM admin_roles WHERE id=$1", id); err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

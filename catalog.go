package main

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
)

// Only expose the listed fields, even when a later migration adds columns.
func (p *panel) catalog(m *http.ServeMux) {
	for _, spec := range []struct{ path, table, simple, detail string }{
		{"admin-role", "admin_roles", `'is_owner',is_owner`, `'created_at',created_at,'permissions',permissions,'limits',limits,'features',features,'access',access,'hwid',hwid,'disabled_when_limited',disabled_when_limited,'disconnect_users_when_limited',disconnect_users_when_limited,'disconnect_users_when_disabled',disconnect_users_when_disabled`},
		{"client_template", "client_templates", `'template_type',template_type,'is_default',is_default`, `'content',content,'is_system',is_system`},
		{"core", "core_configs", `'type',type`, `'config',config,'created_at',created_at,'sort_order',sort_order,'exclude_inbound_tags',coalesce(string_to_array(exclude_inbound_tags,','),'{}'),'fallbacks_inbound_tags',coalesce(string_to_array(fallbacks_inbound_tags,','),'{}')`},
		{"user_template", "user_templates", "", `'data_limit',data_limit,'hwid_limit',hwid_limit,'expire_duration',expire_duration,'username_prefix',username_prefix,'username_suffix',username_suffix,'status',status,'data_limit_reset_strategy',data_limit_reset_strategy,'is_disabled',is_disabled,'reset_usages',reset_usages,'on_hold_timeout',on_hold_timeout,'extra_settings',extra_settings,'group_ids',(SELECT coalesce(json_agg(group_id),'[]') FROM template_group_association WHERE user_template_id=user_templates.id)`},
	} {
		base := "GET /api/" + spec.path
		fields := "'id',id,'name',name"
		if spec.simple != "" {
			fields += "," + spec.simple
		}
		list := func(w http.ResponseWriter, r *http.Request) { p.list(w, r, spec.table, "name", fields+","+spec.detail) }
		m.HandleFunc(base+"s", p.protected(list))
		m.HandleFunc(base+"/{id}", p.protected(list))
		m.HandleFunc(base+"s/simple", p.protected(func(w http.ResponseWriter, r *http.Request) { p.list(w, r, spec.table, "name", fields) }))
	}
	m.HandleFunc("POST /api/core", p.protected(p.coreWrite))
	m.HandleFunc("PUT /api/core/{id}", p.protected(p.coreWrite))
	m.HandleFunc("DELETE /api/core/{id}", p.protected(p.coreWrite))
	m.HandleFunc("PUT /api/cores/order", p.protected(p.coreOrder))
	m.HandleFunc("POST /api/cores/bulk/delete", p.protected(p.coreBulkDelete))
	m.HandleFunc("POST /api/core/{id}/restart", p.protected(func(w http.ResponseWriter, r *http.Request) {
		fail(w, http.StatusNotImplemented)
	}))
	m.HandleFunc("GET /api/settings/general", p.protected(func(w http.ResponseWriter, r *http.Request) {
		var raw []byte
		if p.db.QueryRowContext(r.Context(), "SELECT general FROM settings ORDER BY id LIMIT 1").Scan(&raw) != nil {
			fail(w, 503)
			return
		}
		reply(w, 200, json.RawMessage(raw))
	}))
}

type coreWriteRequest struct {
	Name                *string         `json:"name"`
	Config              json.RawMessage `json:"config"`
	Type                *string         `json:"type"`
	ExcludeInboundTags  *[]string       `json:"exclude_inbound_tags"`
	FallbackInboundTags *[]string       `json:"fallbacks_inbound_tags"`
}

func validCoreConfig(raw json.RawMessage) bool {
	var value map[string]any
	return len(raw) > 0 && json.Unmarshal(raw, &value) == nil && len(value) > 0
}

func validCoreTags(tags *[]string) bool {
	if tags == nil {
		return true
	}
	total := 0
	for _, tag := range *tags {
		if tag == "" || strings.Contains(tag, ",") {
			return false
		}
		total += len(tag)
	}
	return total+max(0, len(*tags)-1) <= 2048
}

func (p *panel) coreWrite(w http.ResponseWriter, r *http.Request) {
	if !p.write {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	idText := r.PathValue("id")
	if r.Method == http.MethodDelete {
		id, ok := parseID(idText)
		if !ok {
			fail(w, http.StatusUnprocessableEntity)
			return
		}
		if id == 1 {
			fail(w, http.StatusForbidden)
			return
		}
		if r.URL.Query().Get("restart_nodes") == "true" {
			fail(w, http.StatusNotImplemented)
			return
		}
		tx, err := p.db.BeginTx(r.Context(), nil)
		if err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
		defer tx.Rollback()
		var exists bool
		var coreType string
		if err = tx.QueryRowContext(r.Context(), "SELECT type::text FROM core_configs WHERE id=$1", id).Scan(&coreType); err == sql.ErrNoRows {
			fail(w, http.StatusNotFound)
			return
		} else if err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
		if coreType == "wireguard" {
			fail(w, http.StatusNotImplemented)
			return
		}
		if err = tx.QueryRowContext(r.Context(), "SELECT EXISTS(SELECT 1 FROM core_configs WHERE id=$1)", id).Scan(&exists); err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
		if !exists {
			fail(w, http.StatusNotFound)
			return
		}
		if _, err = tx.ExecContext(r.Context(), "UPDATE nodes SET core_config_id=NULL WHERE core_config_id=$1", id); err == nil {
			_, err = tx.ExecContext(r.Context(), "DELETE FROM core_configs WHERE id=$1", id)
		}
		if err != nil || tx.Commit() != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}

	var input coreWriteRequest
	if !decode(w, r, &input) || !validCoreConfig(input.Config) || !validCoreTags(input.ExcludeInboundTags) || !validCoreTags(input.FallbackInboundTags) {
		fail(w, http.StatusUnprocessableEntity)
		return
	}
	if input.Type != nil && *input.Type != "xray" && *input.Type != "wireguard" {
		fail(w, http.StatusUnprocessableEntity)
		return
	}
	if input.Type != nil && *input.Type == "wireguard" {
		fail(w, http.StatusNotImplemented)
		return
	}
	if r.Method == http.MethodPost {
		if input.Name == nil || strings.TrimSpace(*input.Name) == "" || len(*input.Name) > 256 {
			fail(w, http.StatusUnprocessableEntity)
			return
		}
		kind := "xray"
		if input.Type != nil {
			kind = *input.Type
		}
		exclude, fallback := "", ""
		if input.ExcludeInboundTags != nil {
			exclude = strings.Join(*input.ExcludeInboundTags, ",")
		}
		if input.FallbackInboundTags != nil {
			fallback = strings.Join(*input.FallbackInboundTags, ",")
		}
		var raw []byte
		err := p.db.QueryRowContext(r.Context(), "INSERT INTO core_configs(created_at,name,config,type,exclude_inbound_tags,fallbacks_inbound_tags,sort_order) "+
			"VALUES(CURRENT_TIMESTAMP,$1,$2::json,$3::coretype,$4,$5,(SELECT coalesce(max(sort_order),-1)+1 FROM core_configs)) "+
			"RETURNING json_build_object('id',id,'name',name,'config',config,'type',type,'exclude_inbound_tags',coalesce(string_to_array(exclude_inbound_tags,','),'{}'),"+
			"'fallbacks_inbound_tags',coalesce(string_to_array(fallbacks_inbound_tags,','),'{}'),'sort_order',sort_order,'created_at',created_at)",
			*input.Name, []byte(input.Config), kind, exclude, fallback).Scan(&raw)
		if err != nil {
			fail(w, http.StatusConflict)
			return
		}
		reply(w, http.StatusCreated, json.RawMessage(raw))
		return
	}

	id, ok := parseID(idText)
	if !ok {
		fail(w, http.StatusUnprocessableEntity)
		return
	}
	var existingType string
	if err := p.db.QueryRowContext(r.Context(), "SELECT type::text FROM core_configs WHERE id=$1", id).Scan(&existingType); err == sql.ErrNoRows {
		fail(w, http.StatusNotFound)
		return
	} else if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	if existingType == "wireguard" {
		fail(w, http.StatusNotImplemented)
		return
	}
	if r.URL.Query().Get("restart_nodes") == "true" {
		fail(w, http.StatusNotImplemented)
		return
	}
	var raw []byte
	var exclude, fallback any
	if input.ExcludeInboundTags != nil {
		exclude = strings.Join(*input.ExcludeInboundTags, ",")
	}
	if input.FallbackInboundTags != nil {
		fallback = strings.Join(*input.FallbackInboundTags, ",")
	}
	err := p.db.QueryRowContext(r.Context(), "UPDATE core_configs SET name=coalesce($1,name),config=$2::json,type=coalesce($3::coretype,type),"+
		"exclude_inbound_tags=coalesce($4,exclude_inbound_tags),fallbacks_inbound_tags=coalesce($5,fallbacks_inbound_tags) "+
		"WHERE id=$6 RETURNING json_build_object('id',id,'name',name,'config',config,'type',type,'exclude_inbound_tags',coalesce(string_to_array(exclude_inbound_tags,','),'{}'),"+
		"'fallbacks_inbound_tags',coalesce(string_to_array(fallbacks_inbound_tags,','),'{}'),'sort_order',sort_order,'created_at',created_at)",
		input.Name, []byte(input.Config), input.Type, exclude, fallback, id).Scan(&raw)
	if err == sql.ErrNoRows {
		fail(w, http.StatusNotFound)
		return
	}
	if err != nil {
		fail(w, http.StatusConflict)
		return
	}
	reply(w, http.StatusOK, json.RawMessage(raw))
}

func (p *panel) coreOrder(w http.ResponseWriter, r *http.Request) {
	if !p.write {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	var input struct {
		OrderedIDs []int64 `json:"ordered_ids"`
	}
	if !decode(w, r, &input) || len(input.OrderedIDs) == 0 || len(input.OrderedIDs) > 1000 {
		fail(w, http.StatusUnprocessableEntity)
		return
	}
	seen := make(map[int64]bool, len(input.OrderedIDs))
	for _, id := range input.OrderedIDs {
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
	rows, err := tx.QueryContext(r.Context(), "SELECT id,sort_order FROM core_configs WHERE id=ANY($1) ORDER BY sort_order,id FOR UPDATE", input.OrderedIDs)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	type orderSlot struct {
		id    int64
		order int
	}
	slots := make([]orderSlot, 0, len(input.OrderedIDs))
	for rows.Next() {
		var slot orderSlot
		if err = rows.Scan(&slot.id, &slot.order); err != nil {
			rows.Close()
			fail(w, http.StatusServiceUnavailable)
			return
		}
		slots = append(slots, slot)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		fail(w, http.StatusServiceUnavailable)
		return
	}
	rows.Close()
	if len(slots) != len(input.OrderedIDs) {
		fail(w, http.StatusNotFound)
		return
	}
	for i, id := range input.OrderedIDs {
		if _, err = tx.ExecContext(r.Context(), "UPDATE core_configs SET sort_order=$1 WHERE id=$2", slots[i].order, id); err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
	}
	if tx.Commit() != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (p *panel) coreBulkDelete(w http.ResponseWriter, r *http.Request) {
	if !p.write {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	var input struct {
		IDs []int64 `json:"ids"`
	}
	if !decode(w, r, &input) || len(input.IDs) == 0 || len(input.IDs) > 500 {
		fail(w, http.StatusUnprocessableEntity)
		return
	}
	seen := make(map[int64]bool, len(input.IDs))
	for _, id := range input.IDs {
		if id <= 0 || seen[id] || id == 1 {
			fail(w, http.StatusForbidden)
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
	rows, err := tx.QueryContext(r.Context(), "SELECT id,name,type::text FROM core_configs WHERE id=ANY($1) ORDER BY id FOR UPDATE", input.IDs)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	type coreName struct {
		id       int64
		name     string
		typeName string
	}
	cores := make([]coreName, 0, len(input.IDs))
	for rows.Next() {
		var core coreName
		if err = rows.Scan(&core.id, &core.name, &core.typeName); err != nil {
			rows.Close()
			fail(w, http.StatusServiceUnavailable)
			return
		}
		if core.typeName == "wireguard" {
			rows.Close()
			fail(w, http.StatusNotImplemented)
			return
		}
		cores = append(cores, core)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		fail(w, http.StatusServiceUnavailable)
		return
	}
	rows.Close()
	if len(cores) != len(input.IDs) {
		fail(w, http.StatusNotFound)
		return
	}
	var assigned bool
	if err = tx.QueryRowContext(r.Context(), "SELECT EXISTS(SELECT 1 FROM nodes WHERE core_config_id=ANY($1))", input.IDs).Scan(&assigned); err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	if assigned {
		fail(w, http.StatusNotImplemented)
		return
	}
	if _, err = tx.ExecContext(r.Context(), "UPDATE nodes SET core_config_id=NULL WHERE core_config_id=ANY($1)", input.IDs); err == nil {
		_, err = tx.ExecContext(r.Context(), "DELETE FROM core_configs WHERE id=ANY($1)", input.IDs)
	}
	if err != nil || tx.Commit() != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	names := make([]string, 0, len(cores))
	for _, core := range cores {
		names = append(names, core.name)
	}
	reply(w, http.StatusOK, object{"cores": names, "count": len(names)})
}

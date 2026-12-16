package main

import (
	"encoding/json"
	"net/http"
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
	m.HandleFunc("GET /api/settings/general", p.protected(func(w http.ResponseWriter, r *http.Request) {
		var raw []byte
		if p.db.QueryRowContext(r.Context(), "SELECT general FROM settings ORDER BY id LIMIT 1").Scan(&raw) != nil {
			fail(w, 503)
			return
		}
		reply(w, 200, json.RawMessage(raw))
	}))
}

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"unicode/utf8"
)

const templateFields = "'id',id,'name',name,'data_limit',data_limit,'hwid_limit',hwid_limit,'expire_duration',expire_duration,'username_prefix',username_prefix,'username_suffix',username_suffix,'status',status,'data_limit_reset_strategy',data_limit_reset_strategy,'is_disabled',is_disabled,'reset_usages',reset_usages,'on_hold_timeout',on_hold_timeout,'extra_settings',extra_settings,'group_ids',(SELECT coalesce(json_agg(group_id ORDER BY group_id),'[]') FROM template_group_association WHERE user_template_id=user_templates.id)"
const templateAccess = `EXISTS (SELECT 1 FROM admins a JOIN admin_roles ar ON ar.id=a.role_id WHERE a.id=$2 AND (ar.is_owner OR ar.access->>'allowed_template_ids' IS NULL OR (ar.access->'allowed_template_ids')::jsonb @> jsonb_build_array(user_templates.id)))`

type userTemplateInput struct {
	Name           *string
	DataLimit      *int64                            `json:"data_limit"`
	HWIDLimit      json.RawMessage                   `json:"hwid_limit"`
	ExpireDuration *int64                            `json:"expire_duration"`
	UsernamePrefix *string                           `json:"username_prefix"`
	UsernameSuffix *string                           `json:"username_suffix"`
	GroupIDs       []int64                           `json:"group_ids"`
	ExtraSettings  *struct{ Method json.RawMessage } `json:"extra_settings"`
	Status         *string
	ResetUsages    *bool   `json:"reset_usages"`
	OnHoldTimeout  *int64  `json:"on_hold_timeout"`
	ResetStrategy  *string `json:"data_limit_reset_strategy"`
	IsDisabled     *bool   `json:"is_disabled"`
}

var templateUsername = regexp.MustCompile(`^[a-zA-Z0-9_@.-]*$`)
var consecutiveSpecial = regexp.MustCompile(`[-_@.]{2,}`)

func (v userTemplateInput) valid(create bool) bool {
	if create && (v.Name == nil || len(v.GroupIDs) == 0) || v.Name != nil && (*v.Name == "" || utf8.RuneCountInString(*v.Name) > 64) {
		return false
	}
	for _, part := range []*string{v.UsernamePrefix, v.UsernameSuffix} {
		if part != nil && (utf8.RuneCountInString(*part) > 20 || !templateUsername.MatchString(*part) || consecutiveSpecial.MatchString(*part)) {
			return false
		}
	}
	if v.DataLimit != nil && *v.DataLimit < 0 {
		return false
	}
	for _, duration := range []*int64{v.ExpireDuration, v.OnHoldTimeout} {
		if duration != nil && (*duration < 0 || *duration > 2147483647) {
			return false
		}
	}
	if v.Status != nil && (*v.Status != "active" && *v.Status != "on_hold" || *v.Status == "on_hold" && (v.ExpireDuration == nil || *v.ExpireDuration == 0)) {
		return false
	}
	if v.ResetStrategy != nil {
		switch *v.ResetStrategy {
		case "no_reset", "day", "week", "month", "year":
		default:
			return false
		}
	}
	var hwid *int64
	if v.HWIDLimit != nil && json.Unmarshal(v.HWIDLimit, &hwid) != nil {
		return false
	}
	if v.ExtraSettings != nil && v.ExtraSettings.Method != nil && string(v.ExtraSettings.Method) != "null" {
		var method string
		if json.Unmarshal(v.ExtraSettings.Method, &method) != nil {
			return false
		}
		switch method {
		case "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-poly1305":
		default:
			return false
		}
	}
	return true
}

func (p *panel) userTemplateRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /api/user_template", p.protected(p.userTemplateWrite))
	m.HandleFunc("PUT /api/user_template/{id}", p.protected(p.userTemplateWrite))
	m.HandleFunc("DELETE /api/user_template/{id}", p.protected(p.userTemplateWrite))
	for _, action := range []string{"delete", "enable", "disable"} {
		m.HandleFunc("POST /api/user_templates/bulk/"+action, p.protected(p.userTemplateBulk(action)))
	}
}

func templateError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, sql.ErrNoRows):
		reply(w, 404, object{"detail": "User Template not found"})
	case roleConflict(err):
		reply(w, 409, object{"detail": "Template by this name already exists"})
	default:
		fail(w, 503)
	}
}

// Every existing group may be retained, even if its role allowlist subsequently changed.
func validateTemplateGroups(ctx context.Context, tx *sql.Tx, actor, id int64, groups []int64) (bool, error) {
	var count int
	err := tx.QueryRowContext(ctx, `SELECT count(DISTINCT g.id) FROM groups g, admins a JOIN admin_roles r ON r.id=a.role_id
 WHERE a.id=$1 AND g.id=ANY($2) AND (r.is_owner OR r.access->>'allowed_group_ids' IS NULL
 OR (r.access->'allowed_group_ids')::jsonb @> jsonb_build_array(g.id)
 OR EXISTS(SELECT 1 FROM template_group_association t WHERE t.user_template_id=$3 AND t.group_id=g.id))`, actor, groups, id).Scan(&count)
	return count == len(groups), err
}

func uniqueTemplateIDs(ids []int64) []int64 {
	seen := map[int64]bool{}
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if !seen[id] {
			out = append(out, id)
			seen[id] = true
		}
	}
	return out
}

func (p *panel) userTemplateWrite(w http.ResponseWriter, r *http.Request) {
	if !p.write {
		fail(w, 503)
		return
	}
	ctx := r.Context()
	create := r.Method == "POST"
	var v userTemplateInput
	if r.Method != "DELETE" && (!decode(w, r, &v) || !v.valid(create)) {
		fail(w, 422)
		return
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		fail(w, 503)
		return
	}
	defer tx.Rollback()
	var id int64
	if !create {
		var ok bool
		id, ok = parseID(r.PathValue("id"))
		if !ok {
			fail(w, 422)
			return
		}
		if err := tx.QueryRowContext(ctx, "SELECT id FROM user_templates WHERE id=$1 AND "+templateAccess+" FOR UPDATE", id, mustAdminID(r)).Scan(&id); err != nil {
			templateError(w, err)
			return
		}
	}
	if r.Method == "DELETE" {
		if err := deleteUserTemplates(ctx, tx, []int64{id}); err != nil {
			templateError(w, err)
			return
		}
		if err := tx.Commit(); err != nil {
			fail(w, 503)
			return
		}
		w.WriteHeader(204)
		return
	}
	groups := uniqueTemplateIDs(v.GroupIDs)
	if len(v.GroupIDs) > 0 {
		allowed, err := validateTemplateGroups(ctx, tx, mustAdminID(r), id, groups)
		if err != nil {
			fail(w, 503)
			return
		}
		if !allowed {
			reply(w, 404, object{"detail": "Group not found"})
			return
		}
	}
	var hwid *int64
	if v.HWIDLimit != nil {
		_ = json.Unmarshal(v.HWIDLimit, &hwid)
	}
	var extra any
	if v.ExtraSettings != nil {
		method := v.ExtraSettings.Method
		if method == nil {
			method = json.RawMessage(`"chacha20-ietf-poly1305"`)
		}
		raw, _ := json.Marshal(map[string]json.RawMessage{"method": method})
		extra = string(raw)
	}
	if create {
		err = tx.QueryRowContext(ctx, `INSERT INTO user_templates(name,data_limit,hwid_limit,expire_duration,username_prefix,username_suffix,extra_settings,status,reset_usages,on_hold_timeout,data_limit_reset_strategy,is_disabled)
 VALUES($1,coalesce($2::bigint,0),$3,coalesce($4::bigint,0),$5,$6,$7::json,coalesce($8::userstatuscreate,'active'),coalesce($9,false),$10,coalesce($11::datalimitresetstrategy,'no_reset'),coalesce($12,false)) RETURNING id`,
			v.Name, v.DataLimit, hwid, v.ExpireDuration, v.UsernamePrefix, v.UsernameSuffix, extra, v.Status, v.ResetUsages, v.OnHoldTimeout, v.ResetStrategy, v.IsDisabled).Scan(&id)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE user_templates SET name=coalesce($1,name),data_limit=coalesce($2,data_limit),hwid_limit=CASE WHEN $3 THEN $4 ELSE hwid_limit END,expire_duration=coalesce($5,expire_duration),username_prefix=coalesce($6,username_prefix),username_suffix=coalesce($7,username_suffix),extra_settings=coalesce($8::json,extra_settings),status=coalesce($9::userstatuscreate,status),reset_usages=coalesce($10,reset_usages),on_hold_timeout=coalesce($11,on_hold_timeout),data_limit_reset_strategy=coalesce($12::datalimitresetstrategy,data_limit_reset_strategy),is_disabled=coalesce($13,is_disabled) WHERE id=$14`,
			v.Name, v.DataLimit, v.HWIDLimit != nil, hwid, v.ExpireDuration, v.UsernamePrefix, v.UsernameSuffix, extra, v.Status, v.ResetUsages, v.OnHoldTimeout, v.ResetStrategy, v.IsDisabled, id)
	}
	if err != nil {
		templateError(w, err)
		return
	}
	if len(v.GroupIDs) > 0 {
		if _, err = tx.ExecContext(ctx, "DELETE FROM template_group_association WHERE user_template_id=$1", id); err == nil {
			_, err = tx.ExecContext(ctx, "INSERT INTO template_group_association(user_template_id,group_id) SELECT $1,unnest($2::bigint[])", id, groups)
		}
		if err != nil {
			templateError(w, err)
			return
		}
	}
	var raw []byte
	if err = tx.QueryRowContext(ctx, "SELECT json_build_object("+templateFields+") FROM user_templates WHERE id=$1", id).Scan(&raw); err != nil || tx.Commit() != nil {
		fail(w, 503)
		return
	}
	code := 200
	if create {
		code = 201
	}
	reply(w, code, json.RawMessage(raw))
}

// Drop dependencies before the FK's SET NULL could turn a queued template plan
// into an unlimited ordinary plan. Preserve empty role allowlists as empty.
func deleteUserTemplates(ctx context.Context, tx *sql.Tx, ids []int64) error {
	for _, q := range []string{
		"DELETE FROM next_plans WHERE user_template_id=ANY($1)",
		"DELETE FROM template_group_association WHERE user_template_id=ANY($1)",
		"DELETE FROM user_templates WHERE id=ANY($1)",
	} {
		if _, err := tx.ExecContext(ctx, q, ids); err != nil {
			return err
		}
	}
	return removeRoleAccessIDs(ctx, tx, "allowed_template_ids", ids)
}

func removeRoleAccessIDs(ctx context.Context, tx *sql.Tx, field string, ids []int64) error {
	if field != "allowed_template_ids" && field != "allowed_group_ids" {
		return errors.New("invalid access field")
	}
	// The UPDATE holds row locks, and its expression is evaluated on the current
	// row, so concurrent removals cannot restore a previous allowlist.
	_, err := tx.ExecContext(ctx, `UPDATE admin_roles SET access=jsonb_set(access,ARRAY[$1::text],
 (SELECT coalesce(jsonb_agg(elem ORDER BY ord),'[]'::jsonb) FROM jsonb_array_elements(access->($1::text)) WITH ORDINALITY AS e(elem,ord)
 WHERE NOT ((elem #>> '{}')::bigint=ANY($2)))) WHERE jsonb_typeof(access->($1::text))='array'`, field, ids)
	return err
}

func (p *panel) userTemplateBulk(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !p.write {
			fail(w, 503)
			return
		}
		var input struct{ IDs []int64 }
		if !decode(w, r, &input) || len(input.IDs) == 0 {
			fail(w, 422)
			return
		}
		ids := uniqueTemplateIDs(input.IDs)
		ctx := r.Context()
		tx, err := p.db.BeginTx(ctx, nil)
		if err != nil {
			fail(w, 503)
			return
		}
		defer tx.Rollback()
		rows, err := tx.QueryContext(ctx, "SELECT id,name,is_disabled FROM user_templates WHERE id=ANY($1) AND "+templateAccess+" ORDER BY id FOR UPDATE", ids, mustAdminID(r))
		if err != nil {
			templateError(w, err)
			return
		}
		names := []string{}
		changed := []int64{}
		total := 0
		for rows.Next() {
			var id int64
			var name string
			var disabled bool
			if err = rows.Scan(&id, &name, &disabled); err != nil {
				rows.Close()
				fail(w, 503)
				return
			}
			total++
			if action == "delete" || disabled != (action == "disable") {
				names = append(names, name)
				changed = append(changed, id)
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			fail(w, 503)
			return
		}
		if total != len(ids) {
			templateError(w, sql.ErrNoRows)
			return
		}
		if action == "delete" {
			err = deleteUserTemplates(ctx, tx, changed)
		} else if len(changed) > 0 {
			_, err = tx.ExecContext(ctx, "UPDATE user_templates SET is_disabled=$1 WHERE id=ANY($2)", action == "disable", changed)
		}
		if err != nil {
			templateError(w, err)
			return
		}
		if tx.Commit() != nil {
			fail(w, 503)
			return
		}
		reply(w, 200, object{"templates": names, "count": len(names)})
	}
}

package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"unicode/utf8"
)

type templateUserInput struct {
	TemplateID  int64   `json:"user_template_id"`
	Username    *string `json:"username"`
	Note        *string `json:"note"`
	IDs         []int64 `json:"ids"`
	Count       int     `json:"count"`
	Strategy    string  `json:"strategy"`
	StartNumber *int64  `json:"start_number"`
}

type userTemplatePlan struct {
	limit, duration                  int64
	hwid                             *int
	timeout                          *int64
	prefix, suffix, status, strategy string
	method                           *string
	reset, disabled                  bool
	groups                           []int64
}

func loadUserTemplatePlan(ctx context.Context, tx *sql.Tx, id, actor int64) (t userTemplatePlan, err error) {
	var extra, groups []byte
	err = tx.QueryRowContext(ctx, `SELECT data_limit,expire_duration,hwid_limit,on_hold_timeout,
 coalesce(username_prefix,''),coalesce(username_suffix,''),status::text,data_limit_reset_strategy::text,
 reset_usages,is_disabled,extra_settings,(SELECT coalesce(json_agg(group_id ORDER BY group_id),'[]') FROM template_group_association WHERE user_template_id=user_templates.id)
 FROM user_templates WHERE id=$1 AND `+templateAccess+" FOR SHARE", id, actor).Scan(
		&t.limit, &t.duration, &t.hwid, &t.timeout, &t.prefix, &t.suffix, &t.status, &t.strategy, &t.reset, &t.disabled, &extra, &groups)
	if err != nil {
		return
	}
	var settings struct {
		Method *string `json:"method"`
	}
	if len(extra) > 0 {
		err = json.Unmarshal(extra, &settings)
		if err != nil {
			return
		}
	}
	t.method = settings.Method
	err = json.Unmarshal(groups, &t.groups)
	return
}

func validTemplateUserName(s string) bool {
	return validUsername.MatchString(s) && !consecutiveSpecial.MatchString(s)
}

func templateUserNames(v templateUserInput, t userTemplatePlan, bulk bool) ([]string, int) {
	if !bulk {
		if v.Username == nil || !validTemplateUserName(*v.Username) {
			return nil, 422
		}
		name := t.prefix + *v.Username + t.suffix
		if !validTemplateUserName(name) {
			return nil, 400
		}
		return []string{name}, 0
	}
	if v.Count <= 0 || v.Count > 500 {
		return nil, 422
	}
	strategy := v.Strategy
	if strategy == "" {
		strategy = "random"
	}
	names := make([]string, 0, v.Count)
	seen := map[string]bool{}
	switch strategy {
	case "sequence":
		if v.Username == nil || *v.Username == "" || !templateUsername.MatchString(*v.Username) || consecutiveSpecial.MatchString(*v.Username) {
			return nil, 422
		}
		base := t.prefix + *v.Username + t.suffix
		if len(base) < 3 || len(base) > 128 {
			return nil, 400
		}
		start := int64(1)
		if v.StartNumber != nil {
			start = *v.StartNumber
		}
		if start < 0 || start > math.MaxInt64-int64(v.Count) {
			return nil, 422
		}
		for i := range v.Count {
			name := base + strconv.FormatInt(start+int64(i), 10)
			if validTemplateUserName(name) {
				names = append(names, name)
			}
		}
	case "random":
		if v.Username != nil && *v.Username != "" || v.StartNumber != nil {
			return nil, 422
		}
		for i := 0; i < v.Count; {
			var raw [6]byte
			if _, err := rand.Read(raw[:]); err != nil {
				return nil, 503
			}
			name := t.prefix + hex.EncodeToString(raw[:]) + t.suffix
			if seen[name] {
				continue
			}
			seen[name] = true
			i++
			if validTemplateUserName(name) {
				names = append(names, name)
			}
		}
	default:
		return nil, 422
	}
	return names, 0
}

func templateUserAction(r *http.Request) string {
	switch r.Pattern {
	case "POST /api/user/from_template", "POST /api/users/bulk/from_template":
		return "create"
	case "PUT /api/user/from_template/{username}", "PUT /api/user/from_template/by-username/{username}", "PUT /api/user/from_template/by-id/{uid}", "POST /api/users/bulk/apply_template":
		return "update"
	}
	return ""
}

func (p *panel) userFromTemplateRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /api/user/from_template", p.protected(p.userFromTemplate("create")))
	m.HandleFunc("POST /api/users/bulk/from_template", p.protected(p.userFromTemplate("bulk_create")))
	m.HandleFunc("POST /api/users/bulk/apply_template", p.protected(p.userFromTemplate("bulk_apply")))
	for _, suffix := range []string{"{username}", "by-username/{username}", "by-id/{uid}"} {
		m.HandleFunc("PUT /api/user/from_template/"+suffix, p.protected(p.userFromTemplate("modify")))
	}
}

func checkTemplateUserQuota(ctx context.Context, tx *sql.Tx, actor int64, count int) (int, error) {
	var owner bool
	var maxUsers *int64
	err := tx.QueryRowContext(ctx, `SELECT ar.is_owner,coalesce((a.permission_overrides->>'max_users')::bigint,(ar.limits->>'max_users')::bigint) FROM admins a JOIN admin_roles ar ON ar.id=a.role_id WHERE a.id=$1 FOR UPDATE OF a`, actor).Scan(&owner, &maxUsers)
	if err != nil {
		return 503, err
	}
	if !owner && maxUsers != nil {
		var current int64
		if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM users WHERE admin_id=$1", actor).Scan(&current); err != nil {
			return 503, err
		}
		if int64(count) > *maxUsers-current {
			return 400, fmt.Errorf("Bulk create would exceed user limit (%d)", *maxUsers)
		}
	}
	return 0, nil
}

func templateUserGroups(ctx context.Context, tx *sql.Tx, actor, userID int64, groups []int64) (bool, error) {
	var count int
	err := tx.QueryRowContext(ctx, `SELECT count(DISTINCT g.id) FROM groups g,admins a JOIN admin_roles ar ON ar.id=a.role_id
 WHERE a.id=$1 AND g.id=ANY($2) AND (ar.is_owner OR ar.access->>'allowed_group_ids' IS NULL OR (ar.access->'allowed_group_ids')::jsonb @> jsonb_build_array(g.id)
 OR EXISTS(SELECT 1 FROM users_groups_association ug WHERE ug.user_id=$3 AND ug.groups_id=g.id))`, actor, groups, userID).Scan(&count)
	return count == len(groups), err
}

func (p *panel) userFromTemplate(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !p.write {
			fail(w, 503)
			return
		}
		var v templateUserInput
		if !decode(w, r, &v) || v.TemplateID == 0 || v.Note != nil && utf8.RuneCountInString(*v.Note) > 500 {
			fail(w, 422)
			return
		}
		ctx := r.Context()
		actor := mustAdminID(r)
		key, err := p.key()
		if err != nil {
			fail(w, 503)
			return
		}
		tx := p.offline(w, r)
		if tx == nil {
			return
		}
		defer tx.Rollback()
		// The allocator is not yet ported; never silently corrupt existing WG peers.
		if !p.groupWireGuardSupported(w, tx) {
			return
		}
		t, err := loadUserTemplatePlan(ctx, tx, v.TemplateID, actor)
		if err != nil {
			templateError(w, err)
			return
		}
		if t.disabled {
			reply(w, 403, object{"detail": "this template is disabled"})
			return
		}
		if t.limit < 0 || t.duration < 0 || t.duration > 2147483647 || t.status == "on_hold" && t.duration == 0 || t.timeout != nil && (*t.timeout < 0 || *t.timeout > 2147483647) {
			reply(w, 400, object{"detail": "Invalid user template"})
			return
		}
		creating := action == "create" || action == "bulk_create"
		ids := []int64{}
		names := []string{}
		if creating {
			var code int
			names, code = templateUserNames(v, t, action == "bulk_create")
			if code != 0 {
				fail(w, code)
				return
			}
			if len(t.groups) == 0 {
				reply(w, 400, object{"detail": "group_ids cannot be empty"})
				return
			}
			ok, err := templateUserGroups(ctx, tx, actor, 0, t.groups)
			if err != nil {
				fail(w, 503)
				return
			}
			if !ok {
				reply(w, 404, object{"detail": "Group not found"})
				return
			}
			if code, err := checkTemplateUserQuota(ctx, tx, actor, len(names)); err != nil {
				if code == 400 {
					reply(w, code, object{"detail": err.Error()})
				} else {
					fail(w, code)
				}
				return
			}
			if action == "create" {
				if _, code, err := validateUserHWIDWrite(tx, actor, 0, true, t.hwid); err != nil {
					if code == 400 {
						reply(w, code, object{"detail": err.Error()})
					} else {
						fail(w, code)
					}
					return
				}
			}
			for _, name := range names {
				var id int64
				err = tx.QueryRowContext(ctx, `INSERT INTO users(username,admin_id,proxy_settings,status,used_traffic,data_limit,hwid_limit,data_limit_reset_strategy,note,expire,on_hold_expire_duration,on_hold_timeout,last_status_change)
 VALUES($1,$2,$3,$4,0,$5,$6,$7,$8,CASE WHEN $4::userstatus='active' AND $9::bigint>0 THEN now()+make_interval(secs=>($9::bigint)::double precision) END,
 CASE WHEN $4::userstatus='on_hold' THEN $9::bigint END,CASE WHEN $4::userstatus='on_hold' AND $10::bigint>0 THEN now()+make_interval(secs=>($10::bigint)::double precision) END,now()) RETURNING id`,
					name, actor, credentials(), t.status, t.limit, t.hwid, t.strategy, v.Note, t.duration, t.timeout).Scan(&id)
				if err != nil {
					if roleConflict(err) {
						reply(w, 409, object{"detail": "User already exists"})
					} else {
						fail(w, 503)
					}
					return
				}
				ids = append(ids, id)
			}
		} else {
			if action == "bulk_apply" {
				ids = uniqueTemplateIDs(v.IDs)
				if len(ids) == 0 {
					fail(w, 422)
					return
				}
				rows, err := tx.QueryContext(ctx, "SELECT id,username FROM users WHERE id=ANY($1) AND ($2::bigint IS NULL OR admin_id=$2) ORDER BY id FOR UPDATE", ids, nullableAdminScope(r))
				if err != nil {
					fail(w, 503)
					return
				}
				idsFound := []int64{}
				for rows.Next() {
					var id int64
					var name string
					if err = rows.Scan(&id, &name); err != nil {
						rows.Close()
						fail(w, 503)
						return
					}
					idsFound = append(idsFound, id)
					names = append(names, name)
				}
				rows.Close()
				if rows.Err() != nil {
					fail(w, 503)
					return
				}
				if len(idsFound) != len(ids) {
					reply(w, 404, object{"detail": "User not found"})
					return
				}
				ids = idsFound
			} else {
				filter, arg := userFilter(r)
				var id int64
				var name string
				err = tx.QueryRowContext(ctx, "SELECT u.id,u.username FROM users u WHERE "+filter+" AND ($2::bigint IS NULL OR u.admin_id=$2) FOR UPDATE", arg, nullableAdminScope(r)).Scan(&id, &name)
				if err == sql.ErrNoRows {
					reply(w, 404, object{"detail": "User not found"})
					return
				}
				if err != nil {
					fail(w, 503)
					return
				}
				ids, names = []int64{id}, []string{name}
			}
			for _, id := range ids {
				ok, err := templateUserGroups(ctx, tx, actor, id, t.groups)
				if err != nil {
					fail(w, 503)
					return
				}
				if !ok {
					reply(w, 404, object{"detail": "Group not found"})
					return
				}
				if _, code, err := validateUserHWIDWrite(tx, actor, id, false, t.hwid); err != nil {
					if code == 400 {
						reply(w, code, object{"detail": err.Error()})
					} else {
						fail(w, code)
					}
					return
				}
			}
			if t.reset {
				if err = resetSelectedUserUsage(ctx, tx, ids); err != nil {
					fail(w, 503)
					return
				}
			}
			// Active templates set a fresh expiry; on-hold templates retain the
			// duration until activation. Existing traffic may make either limited.
			_, err = tx.ExecContext(ctx, `UPDATE users SET
 status=CASE WHEN $1::bigint>0 AND used_traffic >= $1 THEN 'limited'::userstatus ELSE $2::userstatus END,
 last_status_change=CASE WHEN status<>CASE WHEN $1::bigint>0 AND used_traffic >= $1 THEN 'limited'::userstatus ELSE $2::userstatus END THEN now() ELSE last_status_change END,
 data_limit=NULLIF($1::bigint,0),hwid_limit=$3,data_limit_reset_strategy=$4,
 note=CASE WHEN $5::text IS NULL THEN note ELSE NULLIF($5,'') END,
 expire=CASE WHEN $2::userstatus='active' AND $6::bigint>0 THEN now()+make_interval(secs=>($6::bigint)::double precision) END,
 on_hold_expire_duration=CASE WHEN $2::userstatus='on_hold' THEN $6::bigint ELSE on_hold_expire_duration END,
 on_hold_timeout=CASE WHEN $2::userstatus='on_hold' AND $7::bigint>0 THEN now()+make_interval(secs=>($7::bigint)::double precision) ELSE on_hold_timeout END,edit_at=now()
 WHERE id=ANY($8)`, t.limit, t.status, t.hwid, t.strategy, v.Note, t.duration, t.timeout, ids)
			if err != nil {
				fail(w, 503)
				return
			}
			for _, q := range []string{
				"DELETE FROM next_plans WHERE user_id=ANY($1)",
				"DELETE FROM users_groups_association WHERE user_id=ANY($1)",
				`DELETE FROM notification_reminders n USING users u WHERE n.user_id=u.id AND u.id=ANY($1) AND ((n.type='data_usage' AND (u.data_limit IS NULL OR u.used_traffic<u.data_limit) AND n.threshold>CASE WHEN u.data_limit>0 THEN u.used_traffic::numeric*100/u.data_limit ELSE 0 END) OR (n.type='expiration_date' AND n.threshold<greatest(coalesce(floor(extract(epoch from (u.expire-now()))/86400),0),0)))`,
			} {
				if _, err = tx.ExecContext(ctx, q, ids); err != nil {
					fail(w, 503)
					return
				}
			}
		}
		urls := []string{}
		var result object
		for _, id := range ids {
			if t.method != nil {
				if _, err = tx.ExecContext(ctx, `UPDATE users SET proxy_settings=jsonb_set(proxy_settings::jsonb,'{shadowsocks}',coalesce(proxy_settings::jsonb->'shadowsocks','{}'::jsonb)||jsonb_build_object('method',$1::text),true)::json WHERE id=$2`, *t.method, id); err != nil {
					fail(w, 503)
					return
				}
			}
			if _, err = tx.ExecContext(ctx, "INSERT INTO users_groups_association(user_id,groups_id) SELECT $1,id FROM unnest($2::bigint[]) AS g(id)", id, t.groups); err != nil {
				fail(w, 503)
				return
			}
			if err = p.enqueue(tx, id, ""); err != nil {
				fail(w, 503)
				return
			}
			result, err = p.userObject(tx.QueryRowContext(ctx, userQuery+" WHERE u.id=$1", id), key)
			if err != nil {
				fail(w, 503)
				return
			}
			urls = append(urls, result["subscription_url"].(string))
		}
		if tx.Commit() != nil {
			fail(w, 503)
			return
		}
		switch action {
		case "bulk_create":
			reply(w, 201, object{"created": len(urls), "subscription_urls": urls})
		case "bulk_apply":
			reply(w, 200, object{"count": len(names), "users": names})
		case "create":
			reply(w, 201, result)
		default:
			reply(w, 200, result)
		}
	}
}

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
)

type bulkUserInput struct {
	IDs           []int64 `json:"ids"`
	AdminUsername string  `json:"admin_username"`
}

func (p *panel) bulkUserRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /api/user/s/bulk/delete", p.protected(p.bulkUsers("delete")))
	m.HandleFunc("POST /api/user/s/bulk/reset", p.protected(p.bulkUsers("reset")))
	m.HandleFunc("POST /api/user/s/bulk/disable", p.protected(p.bulkUsers("disable")))
	m.HandleFunc("POST /api/user/s/bulk/enable", p.protected(p.bulkUsers("enable")))
	m.HandleFunc("POST /api/user/s/bulk/revoke_sub", p.protected(p.bulkUsers("revoke")))
	m.HandleFunc("PUT /api/user/s/bulk/set_owner", p.protected(p.bulkUsers("set_owner")))
	m.HandleFunc("POST /api/user/s/reset", p.protected(p.resetAllUserUsage))
}

func (p *panel) bulkUsers(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !p.write {
			fail(w, http.StatusServiceUnavailable)
			return
		}
		var input bulkUserInput
		if !decode(w, r, &input) {
			fail(w, http.StatusBadRequest)
			return
		}
		if len(input.IDs) == 0 {
			fail(w, http.StatusUnprocessableEntity)
			return
		}
		seen := map[int64]bool{}
		unique := make([]int64, 0, len(input.IDs))
		for _, id := range input.IDs {
			if !seen[id] {
				unique = append(unique, id)
				seen[id] = true
			}
		}
		input.IDs = unique
		if action == "set_owner" && input.AdminUsername == "" {
			fail(w, http.StatusUnprocessableEntity)
			return
		}
		tx, err := p.db.BeginTx(r.Context(), nil)
		if err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
		defer tx.Rollback()
		rows, err := tx.QueryContext(r.Context(), "SELECT id,username,admin_id,status::text,used_traffic FROM users WHERE id=ANY($1) AND ($2::bigint IS NULL OR admin_id=$2) ORDER BY id FOR UPDATE", input.IDs, nullableAdminScope(r))
		if err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
		type target struct {
			id       int64
			username string
			adminID  sql.NullInt64
			status   string
			used     int64
		}
		targets := make([]target, 0, len(input.IDs))
		for rows.Next() {
			var v target
			if err = rows.Scan(&v.id, &v.username, &v.adminID, &v.status, &v.used); err != nil {
				rows.Close()
				fail(w, 503)
				return
			}
			targets = append(targets, v)
		}
		if err = rows.Err(); err != nil {
			rows.Close()
			fail(w, 503)
			return
		}
		rows.Close()
		if len(targets) != len(input.IDs) {
			fail(w, http.StatusNotFound)
			return
		}
		ids := make([]int64, 0, len(targets))
		names := make([]string, 0, len(targets))
		for _, v := range targets {
			if action == "disable" && v.status == "disabled" || action == "enable" && v.status != "disabled" {
				continue
			}
			ids = append(ids, v.id)
			names = append(names, v.username)
		}
		if action == "set_owner" {
			var newAdminID int64
			var owner bool
			var maxUsers sql.NullInt64
			err = tx.QueryRowContext(r.Context(), "SELECT a.id,role.is_owner,coalesce((a.permission_overrides->>'max_users')::bigint,(role.limits->>'max_users')::bigint) FROM admins a JOIN admin_roles role ON role.id=a.role_id WHERE a.username=$1", input.AdminUsername).Scan(&newAdminID, &owner, &maxUsers)
			if errors.Is(err, sql.ErrNoRows) {
				fail(w, 404)
				return
			}
			if err != nil {
				fail(w, 503)
				return
			}
			if owner && r.PathValue("isOwner") != "true" {
				fail(w, 403)
				return
			}
			if maxUsers.Valid && !owner {
				var existing int64
				if err = tx.QueryRowContext(r.Context(), "SELECT count(*) FROM users WHERE admin_id=$1 AND NOT(id=ANY($2))", newAdminID, ids).Scan(&existing); err != nil {
					fail(w, 503)
					return
				}
				if existing+int64(len(ids)) > maxUsers.Int64 {
					reply(w, 400, object{"detail": "User limit reached"})
					return
				}
			}
			_, err = tx.ExecContext(r.Context(), "UPDATE users SET admin_id=$1,edit_at=now() WHERE id=ANY($2)", newAdminID, ids)
		} else if action == "delete" {
			for _, id := range ids {
				if err = p.enqueue(tx, id, ""); err != nil {
					fail(w, 503)
					return
				}
			}
			_, err = tx.ExecContext(r.Context(), "DELETE FROM users_groups_association WHERE user_id=ANY($1)", ids)
			if err == nil {
				_, err = tx.ExecContext(r.Context(), "DELETE FROM users WHERE id=ANY($1)", ids)
			}
		} else if action == "reset" {
			err = resetSelectedUserUsage(r.Context(), tx, ids)
		} else if action == "disable" {
			_, err = tx.ExecContext(r.Context(), "UPDATE users SET status='disabled'::userstatus,last_status_change=now() WHERE id=ANY($1) AND status<>'disabled'", ids)
		} else if action == "enable" {
			_, err = tx.ExecContext(r.Context(), "UPDATE users SET status=CASE WHEN expire IS NOT NULL AND expire<=now() THEN 'expired'::userstatus WHEN data_limit>0 AND used_traffic>=data_limit THEN 'limited'::userstatus WHEN on_hold_expire_duration IS NOT NULL THEN 'on_hold'::userstatus ELSE 'active'::userstatus END,edit_at=CASE WHEN (expire IS NULL OR expire>now()) AND (data_limit IS NULL OR data_limit<=0 OR used_traffic<data_limit) AND on_hold_expire_duration IS NOT NULL THEN now() ELSE edit_at END,last_status_change=now() WHERE id=ANY($1) AND status='disabled'", ids)
		} else if action == "revoke" {
			for _, id := range ids {
				_, err = tx.ExecContext(r.Context(), "UPDATE users AS u SET sub_revoked_at=to_timestamp("+tokenEpoch+")+interval '1 millisecond',proxy_settings=$1 WHERE id=$2", credentials(), id)
				if err != nil {
					break
				}
			}
		}
		if err != nil {
			fail(w, 503)
			return
		}
		if action != "delete" {
			for _, id := range ids {
				if err = p.enqueue(tx, id, ""); err != nil {
					fail(w, 503)
					return
				}
			}
		}
		if err = tx.Commit(); err != nil {
			fail(w, 503)
			return
		}
		reply(w, 200, object{"users": names, "count": len(names)})
	}
}

func nullableAdminScope(r *http.Request) any {
	if r.PathValue("ownScope") != "true" {
		return nil
	}
	id, err := strconv.ParseInt(r.PathValue("ownerID"), 10, 64)
	if err != nil || id <= 0 {
		return int64(-1)
	}
	return id
}

func (p *panel) resetAllUserUsage(w http.ResponseWriter, r *http.Request) {
	if !p.write {
		fail(w, 503)
		return
	}
	if r.PathValue("isOwner") != "true" {
		raw, ok := p.effectiveAdminPermissions(r)
		if !ok || !isPermissionScopeAll(raw, "users", "reset_usage") {
			fail(w, 403)
			return
		}
	}
	tx, err := p.db.BeginTx(r.Context(), nil)
	if err != nil {
		fail(w, 503)
		return
	}
	defer tx.Rollback()
	// Python's global reset deliberately clears lifetime reset history;
	// selected-user resets instead append a reset log.
	_, err = tx.ExecContext(r.Context(), "UPDATE users SET used_traffic=0,status=CASE WHEN status='limited' THEN 'active'::userstatus ELSE status END")
	if err == nil {
		_, err = tx.ExecContext(r.Context(), "DELETE FROM user_usage_logs")
	}
	if err == nil {
		_, err = tx.ExecContext(r.Context(), "DELETE FROM next_plans")
	}
	if err == nil {
		var clean bool
		err = tx.QueryRowContext(r.Context(), "SELECT coalesce((general->'usage'->>'reset_usage_clean_chart_data')::boolean,false) FROM settings ORDER BY id LIMIT 1").Scan(&clean)
		if err == nil && clean {
			_, err = tx.ExecContext(r.Context(), "DELETE FROM node_user_usages")
		}
	}
	if err == nil && p.nodeSync {
		_, err = tx.ExecContext(r.Context(), "INSERT INTO panel_node_changes(node_id,user_id) SELECT n.id,u.id FROM nodes n CROSS JOIN users u WHERE n.connection_type='grpc' ON CONFLICT(node_id,user_id) DO UPDATE SET revision=excluded.revision")
	}
	if err != nil {
		fail(w, 503)
		return
	}
	if err = tx.Commit(); err != nil {
		fail(w, 503)
		return
	}
	reply(w, 200, object{})
}

func isPermissionScopeAll(raw []byte, resource, action string) bool {
	var permissions map[string]map[string]json.RawMessage
	if json.Unmarshal(raw, &permissions) != nil {
		return false
	}
	value := permissions[resource][action]
	var allowed bool
	if json.Unmarshal(value, &allowed) == nil {
		return allowed
	}
	scope, ok := permissionScope(value)
	return ok && scope == 2
}

// resetSelectedUserUsage follows Python's _reset_users_traffic_and_log.
// Callers hold row locks on the selection before invoking it.
func resetSelectedUserUsage(ctx context.Context, tx *sql.Tx, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	for _, query := range []string{
		"INSERT INTO user_usage_logs(user_id,used_traffic_at_reset,reset_at) SELECT id,used_traffic,now() FROM users WHERE id=ANY($1)",
		"UPDATE users SET used_traffic=0,status=CASE WHEN status='limited' THEN 'active'::userstatus ELSE status END WHERE id=ANY($1)",
		"DELETE FROM next_plans WHERE user_id=ANY($1)",
		"DELETE FROM notification_reminders WHERE user_id=ANY($1) AND type='data_usage' AND threshold>0",
	} {
		if _, err := tx.ExecContext(ctx, query, ids); err != nil {
			return err
		}
	}
	var clean bool
	if err := tx.QueryRowContext(ctx, "SELECT coalesce((general->'usage'->>'reset_usage_clean_chart_data')::boolean,false) FROM settings ORDER BY id LIMIT 1").Scan(&clean); err != nil {
		return err
	}
	if clean {
		_, err := tx.ExecContext(ctx, "DELETE FROM node_user_usages WHERE user_id=ANY($1)", ids)
		return err
	}
	return nil
}

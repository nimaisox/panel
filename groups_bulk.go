package main

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

const groupAccess = `EXISTS (SELECT 1 FROM admins a JOIN admin_roles r ON r.id=a.role_id WHERE a.id=$2 AND (r.is_owner OR r.access->>'allowed_group_ids' IS NULL OR (r.access->'allowed_group_ids')::jsonb @> jsonb_build_array(groups.id)))`

func (p *panel) groupBulkRoutes(m *http.ServeMux) {
	for _, action := range []string{"delete", "enable", "disable"} {
		m.HandleFunc("POST /api/groups/bulk/"+action, p.protected(p.groupBulk(action)))
	}
	for _, action := range []string{"add", "remove"} {
		m.HandleFunc("POST /api/groups/bulk/"+action, p.protected(p.groupMembershipBulk(action)))
	}
}

func deleteGroups(ctx context.Context, tx *sql.Tx, ids []int64) error {
	for _, q := range []string{
		"DELETE FROM users_groups_association WHERE groups_id=ANY($1)",
		"DELETE FROM template_group_association WHERE group_id=ANY($1)",
		"DELETE FROM inbounds_groups_association WHERE group_id=ANY($1)",
		"DELETE FROM groups WHERE id=ANY($1)",
	} {
		if _, err := tx.ExecContext(ctx, q, ids); err != nil {
			return err
		}
	}
	return removeRoleAccessIDs(ctx, tx, "allowed_group_ids", ids)
}

func (p *panel) groupBulk(action string) http.HandlerFunc {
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
		tx := p.offline(w, r)
		if tx == nil {
			return
		}
		defer tx.Rollback()
		ctx := r.Context()
		rows, err := tx.QueryContext(ctx, "SELECT id,name,is_disabled FROM groups WHERE id=ANY($1) AND "+groupAccess+" ORDER BY id FOR UPDATE", ids, mustAdminID(r))
		if err != nil {
			fail(w, 503)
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
			reply(w, 404, object{"detail": "Group not found"})
			return
		}
		if len(changed) > 0 {
			if !p.groupWireGuardSupported(w, tx) {
				return
			}
			for _, id := range changed {
				if err = p.enqueue(tx, 0, strconv.FormatInt(id, 10)); err != nil {
					fail(w, 503)
					return
				}
			}
			if action == "delete" {
				err = deleteGroups(ctx, tx, changed)
			} else {
				_, err = tx.ExecContext(ctx, "UPDATE groups SET is_disabled=$1 WHERE id=ANY($2)", action == "disable", changed)
			}
			if err != nil {
				fail(w, 503)
				return
			}
		}
		if tx.Commit() != nil {
			fail(w, 503)
			return
		}
		reply(w, 200, object{"groups": names, "count": len(names)})
	}
}

// The Python operation reconciles WireGuard allocations. Do not silently
// corrupt existing allocation state until that allocator has been ported.
func (p *panel) groupWireGuardSupported(w http.ResponseWriter, tx *sql.Tx) bool {
	var wireguard bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM core_configs WHERE type='wg')").Scan(&wireguard); err != nil {
		fail(w, 503)
		return false
	}
	if wireguard {
		reply(w, 501, object{"detail": "WireGuard group allocation synchronization is not implemented"})
		return false
	}
	return true
}

type bulkGroupInput struct {
	GroupIDs    []int64 `json:"group_ids"`
	HasGroupIDs []int64 `json:"has_group_ids"`
	HasNoGroup  bool    `json:"has_no_group"`
	Admins      []int64
	Users       []int64
	DryRun      bool `json:"dry_run"`
}

func (b bulkGroupInput) filter() (string, []any) {
	// Explicit user IDs are ORed with the conjunction of the other filters,
	// exactly as _create_group_filter in the Python backend.
	var conditions, ors []string
	var args []any
	add := func(ids []int64) string { args = append(args, ids); return fmt.Sprintf("$%d", len(args)) }
	if len(b.Admins) > 0 {
		conditions = append(conditions, "u.admin_id=ANY("+add(b.Admins)+")")
	}
	if len(b.HasGroupIDs) > 0 {
		conditions = append(conditions, "EXISTS(SELECT 1 FROM users_groups_association a WHERE a.user_id=u.id AND a.groups_id=ANY("+add(b.HasGroupIDs)+"))")
	}
	if b.HasNoGroup {
		conditions = append(conditions, "NOT EXISTS(SELECT 1 FROM users_groups_association a WHERE a.user_id=u.id)")
	}
	if len(b.Users) > 0 {
		ors = append(ors, "u.id=ANY("+add(b.Users)+")")
	}
	if len(conditions) > 0 {
		ors = append(ors, "("+strings.Join(conditions, " AND ")+")")
	}
	if len(ors) == 0 {
		return "true", args
	}
	return "(" + strings.Join(ors, " OR ") + ")", args
}

func (p *panel) groupMembershipBulk(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !p.write {
			fail(w, 503)
			return
		}
		var input bulkGroupInput
		if !decode(w, r, &input) || input.GroupIDs == nil {
			fail(w, 422)
			return
		}
		ctx := r.Context()
		var tx *sql.Tx
		var err error
		if input.DryRun {
			tx, err = p.db.BeginTx(ctx, nil)
		} else {
			tx = p.offline(w, r)
		}
		if err != nil {
			fail(w, 503)
			return
		}
		if tx == nil {
			return
		}
		defer tx.Rollback()
		groups := uniqueTemplateIDs(append(append([]int64{}, input.GroupIDs...), input.HasGroupIDs...))
		allowed, err := validateTemplateGroups(ctx, tx, mustAdminID(r), 0, groups)
		if err != nil {
			fail(w, 503)
			return
		}
		if !allowed {
			reply(w, 404, object{"detail": "Group not found"})
			return
		}
		filter, args := input.filter()
		if input.DryRun {
			var count int64
			if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM users u WHERE "+filter, args...).Scan(&count); err != nil {
				fail(w, 503)
				return
			}
			reply(w, 200, object{"affected_users": count})
			return
		}
		if !p.groupWireGuardSupported(w, tx) {
			return
		}
		// Lock all selected user rows in stable order before changing memberships.
		rows, err := tx.QueryContext(ctx, "SELECT u.id FROM users u WHERE "+filter+" ORDER BY u.id FOR UPDATE", args...)
		if err != nil {
			fail(w, 503)
			return
		}
		ids := []int64{}
		for rows.Next() {
			var id int64
			if err = rows.Scan(&id); err != nil {
				rows.Close()
				fail(w, 503)
				return
			}
			ids = append(ids, id)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			fail(w, 503)
			return
		}
		groups = uniqueTemplateIDs(input.GroupIDs)
		if len(ids) > 0 && len(groups) > 0 {
			var affected []int64
			query := "DELETE FROM users_groups_association WHERE user_id=ANY($1) AND groups_id=ANY($2) RETURNING user_id"
			if action == "add" {
				query = "INSERT INTO users_groups_association(user_id,groups_id) SELECT u,g FROM unnest($1::bigint[]) u CROSS JOIN unnest($2::bigint[]) g ON CONFLICT DO NOTHING RETURNING user_id"
			}
			changes, err := tx.QueryContext(ctx, "WITH changed AS ("+query+") SELECT DISTINCT user_id FROM changed", ids, groups)
			if err != nil {
				fail(w, 503)
				return
			}
			for changes.Next() {
				var id int64
				if err = changes.Scan(&id); err != nil {
					changes.Close()
					fail(w, 503)
					return
				}
				affected = append(affected, id)
			}
			err = changes.Err()
			changes.Close()
			if err != nil {
				fail(w, 503)
				return
			}
			if p.nodeSync && len(affected) > 0 {
				_, err = tx.ExecContext(ctx, `INSERT INTO panel_node_changes(node_id,user_id) SELECT n.id,s.id FROM nodes n CROSS JOIN unnest($1::bigint[]) AS s(id) WHERE n.connection_type='grpc' ORDER BY n.id,s.id ON CONFLICT(node_id,user_id) DO UPDATE SET revision=excluded.revision`, affected)
				if err != nil {
					fail(w, 503)
					return
				}
			}
		}
		if tx.Commit() != nil {
			fail(w, 503)
			return
		}
		reply(w, 200, object{"detail": fmt.Sprintf("operation has been successfuly done on %d users", len(ids))})
	}
}

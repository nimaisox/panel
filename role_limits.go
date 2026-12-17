package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

type effectiveUserLimits struct {
	isOwner                                                            bool
	requireTemplate                                                    bool
	canResetStrategy                                                   bool
	canNextPlan                                                        bool
	maxUsers, dataMin, dataMax, expireMin, expireMax, hwidMin, hwidMax sql.NullInt64
	allowedGroups                                                      []int64
}

func enforceUserRoleLimits(tx *sql.Tx, adminID int64, creating bool, currentUserID int64, limit *int64, expire *time.Time,
	hwid *int, groups []int64, groupsProvided bool, strategy *string, nextPlan json.RawMessage, hwidChanged ...bool) (int, error) {
	var v effectiveUserLimits
	var allowedRaw []byte
	query := "SELECT role.is_owner, " +
		"coalesce((a.permission_overrides->>'max_users')::bigint,(role.limits->>'max_users')::bigint), " +
		"coalesce((a.permission_overrides->>'data_limit_min')::bigint,(role.limits->>'data_limit_min')::bigint), " +
		"coalesce((a.permission_overrides->>'data_limit_max')::bigint,(role.limits->>'data_limit_max')::bigint), " +
		"coalesce((a.permission_overrides->>'expire_min')::bigint,(role.limits->>'expire_min')::bigint), " +
		"coalesce((a.permission_overrides->>'expire_max')::bigint,(role.limits->>'expire_max')::bigint), " +
		"coalesce((a.permission_overrides->>'min_hwid_per_user')::bigint,(role.limits->>'min_hwid_per_user')::bigint), " +
		"coalesce((a.permission_overrides->>'max_hwid_per_user')::bigint,(role.limits->>'max_hwid_per_user')::bigint), " +
		"coalesce((role.access->>'require_template')::boolean,false), " +
		"coalesce((role.features->>'can_use_reset_strategy')::boolean,true), " +
		"coalesce((role.features->>'can_use_next_plan')::boolean,true), role.access->'allowed_group_ids' " +
		"FROM admins a JOIN admin_roles role ON role.id=a.role_id WHERE a.id=$1"
	err := tx.QueryRow(query, adminID).Scan(&v.isOwner, &v.maxUsers, &v.dataMin, &v.dataMax, &v.expireMin, &v.expireMax,
		&v.hwidMin, &v.hwidMax, &v.requireTemplate, &v.canResetStrategy, &v.canNextPlan, &allowedRaw)
	if err != nil {
		return 503, err
	}
	if v.isOwner {
		return 0, nil
	}
	if v.requireTemplate {
		return 403, errors.New("Manual user create/modify is not allowed for your role")
	}
	if creating && v.maxUsers.Valid {
		var lockedID int64
		if err = tx.QueryRow("SELECT id FROM admins WHERE id=$1 FOR UPDATE", adminID).Scan(&lockedID); err != nil {
			return 503, err
		}
		var count int64
		if err = tx.QueryRow("SELECT count(*) FROM users WHERE admin_id=$1 AND id<>$2", adminID, currentUserID).Scan(&count); err != nil {
			return 503, err
		}
		if count >= v.maxUsers.Int64 {
			return 400, errors.New("User limit reached")
		}
	}
	if creating || limit != nil {
		value := int64(0)
		if limit != nil {
			value = *limit
		}
		if v.dataMax.Valid && value <= 0 {
			return 400, errors.New("Data limit cannot be unlimited for this role")
		}
		if v.dataMin.Valid && value < v.dataMin.Int64 {
			return 400, errors.New("Data limit is below the role minimum")
		}
		if value > 0 && v.dataMax.Valid && value > v.dataMax.Int64 {
			return 400, errors.New("Data limit exceeds the role maximum")
		}
	}
	if creating || expire != nil {
		if v.expireMax.Valid && expire == nil {
			return 400, errors.New("Expire cannot be unlimited for this role")
		}
		if v.expireMin.Valid && v.expireMin.Int64 > 0 && expire == nil {
			return 400, errors.New("Expire is below the role minimum")
		}
		if expire != nil {
			seconds := int64(time.Until(*expire).Seconds())
			if v.expireMin.Valid && seconds < v.expireMin.Int64 {
				return 400, errors.New("Expire is below the role minimum")
			}
			if v.expireMax.Valid && seconds > v.expireMax.Int64 {
				return 400, errors.New("Expire exceeds the role maximum")
			}
		}
	}
	if creating || hwid != nil || (len(hwidChanged) > 0 && hwidChanged[0]) {
		if v.hwidMax.Valid && (hwid == nil || *hwid <= 0) {
			return 400, fmt.Errorf("HWID limit cannot be unlimited; maximum is %d", v.hwidMax.Int64)
		}
		if hwid != nil {
			if v.hwidMin.Valid && int64(*hwid) < v.hwidMin.Int64 {
				return 400, fmt.Errorf("HWID limit must be at least %d", v.hwidMin.Int64)
			}
			if v.hwidMax.Valid && int64(*hwid) > v.hwidMax.Int64 {
				return 400, fmt.Errorf("HWID limit cannot exceed %d", v.hwidMax.Int64)
			}
		}
	}
	if strategy != nil && *strategy != "no_reset" && !v.canResetStrategy {
		return 403, errors.New("Reset strategy is not allowed for your role")
	}
	if len(nextPlan) > 0 && string(nextPlan) != "null" && !v.canNextPlan {
		return 403, errors.New("Next plan is not allowed for your role")
	}
	if groupsProvided && len(allowedRaw) > 0 && string(allowedRaw) != "null" {
		if err = json.Unmarshal(allowedRaw, &v.allowedGroups); err != nil {
			return 503, err
		}
		allowed := map[int64]bool{}
		for _, id := range v.allowedGroups {
			allowed[id] = true
		}
		for _, id := range groups {
			if !allowed[id] {
				return 403, errors.New("One or more groups are not allowed for your role")
			}
		}
	}
	return 0, nil
}

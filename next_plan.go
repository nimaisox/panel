package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
)

// processNextPlans activates a user's queued plan when the current plan expires
// or reaches its traffic limit. Each user is isolated in its own transaction so
// a malformed template cannot block other renewals.
func (p *panel) processNextPlans(ctx context.Context) error {
	rows, err := p.db.QueryContext(ctx, `SELECT u.id
 FROM users u JOIN next_plans np ON np.user_id=u.id
 WHERE u.status IN ('expired','limited')
 ORDER BY u.id LIMIT 100`)
	if err != nil {
		return err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}

	var firstErr error
	for _, id := range ids {
		if err := p.applyNextPlan(ctx, id); err != nil {
			log.Printf("cannot activate next plan for user %d: %v", id, err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (p *panel) applyNextPlan(ctx context.Context, userID int64) error {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := p.applyNextPlanTx(ctx, tx, userID, false); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	return tx.Commit()
}

func (p *panel) applyNextPlanTx(ctx context.Context, tx *sql.Tx, userID int64, manual bool) error {
	// Read the plan only after locking the user; a concurrent replacement
	// must not cause activation of an obsolete plan from an earlier snapshot.
	var lockedID int64
	if err := tx.QueryRowContext(ctx, "SELECT id FROM users WHERE id=$1 FOR UPDATE", userID).Scan(&lockedID); err != nil {
		return err
	}
	var status string
	var used, currentLimit int64
	var nextLimit int64
	var nextExpire sql.NullInt64
	var addRemaining bool
	var templateID sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT u.status::text,u.used_traffic,coalesce(u.data_limit,0),
 np.data_limit,np.expire,np.add_remaining_traffic,np.user_template_id
 FROM users u JOIN next_plans np ON np.user_id=u.id
 WHERE u.id=$1 AND ($2 OR u.status IN ('expired','limited'))
 FOR UPDATE OF u`, userID, manual).Scan(&status, &used, &currentLimit, &nextLimit, &nextExpire, &addRemaining, &templateID)
	if err != nil {
		return err
	}

	// Keep the same arithmetic as Python: a zero or NULL current limit is
	// treated as zero before subtracting the traffic already consumed.
	remaining := currentLimit - used
	newLimit := nextLimit
	if addRemaining {
		newLimit += remaining
	}
	var newStatus string = "active"
	var expireSQL any
	var onHoldTimeout sql.NullInt64
	var onHoldDuration any
	var resetStrategy string
	var extraSettings []byte
	var groupIDs []int64

	if templateID.Valid {
		err = tx.QueryRowContext(ctx, `SELECT data_limit,expire_duration,status::text,on_hold_timeout,
 data_limit_reset_strategy::text,extra_settings
 FROM user_templates WHERE id=$1`, templateID.Int64).
			Scan(&nextLimit, &nextExpire, &newStatus, &onHoldTimeout, &resetStrategy, &extraSettings)
		if err != nil {
			return err
		}
		newLimit = nextLimit
		if addRemaining {
			newLimit += remaining
		}
		if newStatus == "on_hold" {
			onHoldDuration = nextExpire
			expireSQL = nil
			if !onHoldTimeout.Valid || onHoldTimeout.Int64 <= 0 {
				onHoldTimeout = sql.NullInt64{}
			}
		} else {
			onHoldDuration = nil
			if nextExpire.Valid && nextExpire.Int64 > 0 {
				expireSQL = nextExpire.Int64
			}
		}

		groupRows, err := tx.QueryContext(ctx, `SELECT group_id FROM template_group_association WHERE user_template_id=$1 ORDER BY group_id`, templateID.Int64)
		if err != nil {
			return err
		}
		for groupRows.Next() {
			var groupID int64
			if err := groupRows.Scan(&groupID); err != nil {
				groupRows.Close()
				return err
			}
			groupIDs = append(groupIDs, groupID)
		}
		if err := groupRows.Err(); err != nil {
			groupRows.Close()
			return err
		}
		if err := groupRows.Close(); err != nil {
			return err
		}
	}

	if _, err := tx.ExecContext(ctx, `INSERT INTO user_usage_logs(user_id,used_traffic_at_reset,reset_at)
 VALUES($1,$2,now())`, userID, used); err != nil {
		return err
	}

	if templateID.Valid {
		if _, err := tx.ExecContext(ctx, `DELETE FROM users_groups_association WHERE user_id=$1`, userID); err != nil {
			return err
		}
		for _, groupID := range groupIDs {
			if _, err := tx.ExecContext(ctx, `INSERT INTO users_groups_association(user_id,groups_id) VALUES($1,$2)`, userID, groupID); err != nil {
				return err
			}
		}
	}

	if len(extraSettings) > 0 && string(extraSettings) != "null" && string(extraSettings) != "{}" {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET proxy_settings=jsonb_set(
 coalesce(proxy_settings::jsonb,'{}'::jsonb),'{shadowsocks}',
 coalesce(proxy_settings::jsonb->'shadowsocks','{}'::jsonb) ||
 jsonb_build_object('method',coalesce(nullif(($1::jsonb)->>'method',''),'chacha20-ietf-poly1305')),true)::json
 WHERE id=$2`, extraSettings, userID); err != nil {
			return err
		}
	}

	if templateID.Valid && newStatus == "on_hold" {
		_, err = tx.ExecContext(ctx, `UPDATE users SET status='on_hold',last_status_change=now(),
 used_traffic=0,data_limit=$1,data_limit_reset_strategy=$2,expire=NULL,
 on_hold_expire_duration=$3,online_at=NULL,edit_at=now(),on_hold_timeout=
 CASE WHEN $4::bigint IS NULL OR $4::bigint<=0 THEN NULL
 ELSE now()+make_interval(secs=>least($4::bigint,2147483647)) END
 WHERE id=$5`, newLimit, resetStrategy, onHoldDuration, onHoldTimeout, userID)
	} else if templateID.Valid {
		_, err = tx.ExecContext(ctx, `UPDATE users SET status='active',last_status_change=now(),
 used_traffic=0,data_limit=$1,data_limit_reset_strategy=$2,
 expire=CASE WHEN $3::bigint IS NULL OR $3::bigint<=0 THEN NULL
 ELSE now()+make_interval(secs=>least($3::bigint,2147483647)) END,
 on_hold_expire_duration=NULL,on_hold_timeout=NULL,edit_at=now()
 WHERE id=$4`, newLimit, resetStrategy, expireSQL, userID)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE users SET status='active',last_status_change=now(),
 used_traffic=0,data_limit=$1,
 expire=CASE WHEN $2::bigint IS NULL OR $2::bigint<=0 THEN NULL
 ELSE now()+make_interval(secs=>least($2::bigint,2147483647)) END,
 on_hold_expire_duration=NULL,on_hold_timeout=NULL,edit_at=now()
 WHERE id=$3`, newLimit, nextExpire, userID)
	}
	if err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM next_plans WHERE user_id=$1`, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM notification_reminders
 WHERE user_id=$1 AND type='data_usage' AND threshold>0`, userID); err != nil {
		return err
	}
	var clean bool
	if err := tx.QueryRowContext(ctx, `SELECT coalesce((general->'usage'->>'reset_usage_clean_chart_data')::boolean,false)
 FROM settings ORDER BY id LIMIT 1`).Scan(&clean); err != nil {
		return err
	}
	if clean {
		if _, err := tx.ExecContext(ctx, `DELETE FROM node_user_usages WHERE user_id=$1`, userID); err != nil {
			return err
		}
	}
	if err := p.enqueue(tx, userID, ""); err != nil {
		return err
	}
	return nil
}

// The user row is locked by modify before replacing a plan. The Python schema
// has no unique constraint on next_plans.user_id, so replace within that lock.
func saveNextPlan(tx *sql.Tx, userID, actorID int64, raw json.RawMessage) (int, error) {
	if string(raw) == "null" {
		if _, err := tx.Exec("DELETE FROM next_plans WHERE user_id=$1", userID); err != nil {
			return 503, errors.New("Cannot remove next plan")
		}
		return 0, nil
	}
	var plan struct {
		TemplateID   *int64 `json:"user_template_id"`
		DataLimit    *int64 `json:"data_limit"`
		Expire       *int64 `json:"expire"`
		AddRemaining bool   `json:"add_remaining_traffic"`
	}
	if err := json.Unmarshal(raw, &plan); err != nil || plan.Expire != nil && (*plan.Expire < 0 || *plan.Expire > 2147483647) {
		return 422, errors.New("Invalid next plan")
	}
	if plan.TemplateID != nil {
		var allowed bool
		err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM user_templates t, admins a JOIN admin_roles r ON r.id=a.role_id
		 WHERE t.id=$1 AND a.id=$2 AND (r.is_owner OR r.access->'allowed_template_ids' IS NULL
		 OR r.access->>'allowed_template_ids' IS NULL OR (r.access->'allowed_template_ids')::jsonb @> jsonb_build_array(t.id)))`, plan.TemplateID, actorID).Scan(&allowed)
		if err != nil {
			return 503, errors.New("Cannot validate user template")
		}
		if !allowed {
			return 404, errors.New("User Template not found")
		}
	}
	var limit int64
	if plan.DataLimit != nil {
		limit = *plan.DataLimit
	}
	if _, err := tx.Exec("DELETE FROM next_plans WHERE user_id=$1", userID); err != nil {
		return 503, errors.New("Cannot replace next plan")
	}
	if _, err := tx.Exec("INSERT INTO next_plans(user_id,user_template_id,data_limit,expire,add_remaining_traffic) VALUES($1,$2,$3,$4,$5)", userID, plan.TemplateID, limit, plan.Expire, plan.AddRemaining); err != nil {
		return 503, errors.New("Cannot save next plan")
	}
	return 0, nil
}

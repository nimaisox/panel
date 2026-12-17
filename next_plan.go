package main

import (
	"context"
	"database/sql"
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

	var status string
	var used, currentLimit int64
	var nextLimit int64
	var nextExpire sql.NullInt64
	var addRemaining bool
	var templateID sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT u.status::text,u.used_traffic,coalesce(u.data_limit,0),
 np.data_limit,np.expire,np.add_remaining_traffic,np.user_template_id
 FROM users u JOIN next_plans np ON np.user_id=u.id
 WHERE u.id=$1 AND u.status IN ('expired','limited')
 FOR UPDATE OF u`, userID).Scan(&status, &used, &currentLimit, &nextLimit, &nextExpire, &addRemaining, &templateID)
	if errors.Is(err, sql.ErrNoRows) {
		return tx.Commit()
	}
	if err != nil {
		return err
	}

	remaining := currentLimit - used
	if remaining < 0 {
		remaining = 0
	}
	newLimit := nextLimit
	if addRemaining {
		newLimit += remaining
	}
	var newStatus string = "active"
	var expireSQL any
	var onHoldTimeout any
	var onHoldDuration any
	var resetStrategy string
	var extraSettings []byte
	var groupIDs []int64

	if templateID.Valid {
		err = tx.QueryRowContext(ctx, `SELECT data_limit,expire_duration,status::text,on_hold_timeout,
 data_limit_reset_strategy::text,extra_settings
 FROM user_templates WHERE id=$1 AND NOT is_disabled`, templateID.Int64).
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
			if onHoldTimeout != nil {
				var timeoutSeconds int64
				if v, ok := onHoldTimeout.(int64); ok {
					timeoutSeconds = v
				}
				if timeoutSeconds > 0 {
					onHoldTimeout = timeoutSeconds
					if _, err := tx.ExecContext(ctx, `UPDATE users SET on_hold_timeout=now()+make_interval(secs=>least($1::bigint,2147483647)) WHERE id=$2`, timeoutSeconds, userID); err != nil {
						return err
					}
				} else {
					onHoldTimeout = nil
				}
			} else {
				onHoldTimeout = nil
			}
		} else {
			onHoldDuration = nil
			if duration, ok := nextExpire.(int64); ok && duration > 0 {
				expireSQL = duration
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
 jsonb_build_object('method',coalesce(nullif($1->>'method',''),'chacha20-ietf-poly1305')),true)::json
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
	return tx.Commit()
}

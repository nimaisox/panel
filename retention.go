package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"
)

type retentionPolicy struct {
	usage, stats, hourly, halfDay, daily *int
}

type usageRollupSpec struct {
	table        string
	keys, values []string
}

var rollupSpecs = []usageRollupSpec{
	{"node_usages", []string{"node_id"}, []string{"uplink", "downlink"}},
	{"node_outbound_usages", []string{"node_id", "outbound_tag"}, []string{"uplink", "downlink"}},
	{"node_user_usages", []string{"user_id", "node_id"}, []string{"used_traffic"}},
}

func (p *panel) cleanupRetention(ctx context.Context, now time.Time) error {
	var policy retentionPolicy
	if err := p.db.QueryRowContext(ctx, `SELECT (cleanup->>'usage_history_retention_days')::integer,
 (cleanup->>'node_stats_retention_days')::integer,(cleanup->>'usage_rollup_hourly_after_days')::integer,
 (cleanup->>'usage_rollup_half_day_after_days')::integer,(cleanup->>'usage_rollup_daily_after_days')::integer
 FROM settings ORDER BY id LIMIT 1`).Scan(&policy.usage, &policy.stats, &policy.hourly, &policy.halfDay, &policy.daily); err != nil {
		return err
	}
	last := 0
	for _, days := range []*int{policy.hourly, policy.halfDay, policy.daily} {
		if days != nil {
			if *days <= last || *days > 36500 {
				return fmt.Errorf("invalid rollup retention policy")
			}
			last = *days
		}
	}
	now = now.UTC()
	if policy.usage != nil {
		if *policy.usage < 1 || *policy.usage > 36500 {
			return fmt.Errorf("invalid usage retention policy")
		}
		cutoff := now.AddDate(0, 0, -*policy.usage)
		if last > 0 {
			cutoff = cutoff.Truncate(24 * time.Hour)
		}
		for _, spec := range rollupSpecs {
			if err := p.deleteRetentionRows(ctx, spec.table, cutoff); err != nil {
				return err
			}
		}
	}
	if policy.stats != nil {
		if *policy.stats < 1 || *policy.stats > 36500 {
			return fmt.Errorf("invalid stats retention policy")
		}
		if err := p.deleteRetentionRows(ctx, "node_stats", now.AddDate(0, 0, -*policy.stats)); err != nil {
			return err
		}
	}
	if last == 0 {
		return nil
	}
	deadline := time.Now().Add(120 * time.Second)
	for _, spec := range rollupSpecs {
		if err := p.rollupHistory(ctx, spec, policy, now, deadline); err != nil {
			return err
		}
	}
	return nil
}

// Only fixed table names from rollupSpecs and node_stats are passed here.
func (p *panel) deleteRetentionRows(ctx context.Context, table string, cutoff time.Time) error {
	for total := int64(0); total < 1000000; {
		result, err := p.db.ExecContext(ctx, "DELETE FROM "+table+" WHERE created_at<$1 AND id IN (SELECT id FROM "+table+" WHERE created_at<$1 ORDER BY created_at,id LIMIT 10000)", cutoff)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		total += n
		if n < 10000 {
			return nil
		}
	}
	return nil
}

// Match the reference's UTC whole-day eligibility and progressively coarser
// hourly, twelve-hour and daily buckets. Delete-returning aggregates precisely
// the rows actually removed, so a concurrent write cannot silently lose usage.
func (p *panel) rollupHistory(ctx context.Context, spec usageRollupSpec, policy retentionPolicy, now, deadline time.Time) error {
	if time.Now().After(deadline) {
		return nil
	}
	steps := []time.Duration{time.Hour, 12 * time.Hour, 24 * time.Hour}
	days := []*int{policy.hourly, policy.halfDay, policy.daily}
	minDays := 0
	for _, d := range days {
		if d != nil {
			minDays = *d
			break
		}
	}
	if minDays == 0 {
		return nil
	}
	rows, err := p.db.QueryContext(ctx, "SELECT DISTINCT created_at FROM "+spec.table+" WHERE created_at<$1 ORDER BY created_at", now.AddDate(0, 0, -minDays))
	if err != nil {
		return err
	}
	byDay := map[time.Time][]time.Time{}
	var orderedDays []time.Time
	for rows.Next() {
		var stamp time.Time
		if err := rows.Scan(&stamp); err != nil {
			rows.Close()
			return err
		}
		stamp = stamp.UTC()
		day := stamp.Truncate(24 * time.Hour)
		if _, ok := byDay[day]; !ok {
			orderedDays = append(orderedDays, day)
		}
		byDay[day] = append(byDay[day], stamp)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	buckets := 0
	for _, day := range orderedDays {
		target := -1
		for i, d := range days {
			if d != nil && !day.Add(24*time.Hour).After(now.AddDate(0, 0, -*d)) {
				target = i
			}
		}
		stamps := byDay[day]
		for level := 0; level <= target; level++ {
			step := steps[level]
			var merged []time.Time
			for i := 0; i < len(stamps); {
				start := stamps[i].Truncate(step)
				j := i + 1
				for j < len(stamps) && stamps[j].Truncate(step).Equal(start) {
					j++
				}
				if j-i > 1 || !stamps[i].Equal(start) {
					if buckets >= 2000 || time.Now().After(deadline) {
						return nil
					}
					if start.Add(step).After(now.AddDate(0, 0, -1)) {
						return fmt.Errorf("rollup must not touch usage newer than one day")
					}
					if err := p.mergeUsageBucket(ctx, spec, start, start.Add(step)); err != nil {
						return err
					}
					buckets++
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-time.After(200 * time.Millisecond):
					}
				}
				merged = append(merged, start)
				i = j
			}
			stamps = merged
		}
	}
	return nil
}

func (p *panel) mergeUsageBucket(ctx context.Context, spec usageRollupSpec, start, end time.Time) error {
	keys, values := strings.Join(spec.keys, ","), strings.Join(spec.values, ",")
	sums := make([]string, len(spec.values))
	for i, col := range spec.values {
		sums[i] = "sum(" + col + ")"
	}
	_, err := p.db.ExecContext(ctx, "WITH removed AS (DELETE FROM "+spec.table+" WHERE created_at >= $1 AND created_at < $2 RETURNING "+keys+","+values+") INSERT INTO "+spec.table+"(created_at,"+keys+","+values+") SELECT $1,"+keys+","+strings.Join(sums, ",")+" FROM removed GROUP BY "+keys, start, end)
	return err
}

func (p *panel) runRetention(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if err := p.cleanupRetention(ctx, now); err != nil && ctx.Err() == nil {
				log.Printf("cannot clean usage retention: %v", err)
			}
		}
	}
}

// Keep each user's newest updates according to the existing subscription policy.
func (p *panel) cleanupSubscriptionUpdates(ctx context.Context) error {
	if err := p.flushSubscriptionUpdates(ctx); err != nil {
		return err
	}
	_, err := p.db.ExecContext(ctx, `WITH config AS (
 SELECT coalesce((subscription->>'clients_limit')::integer,10) AS max_updates FROM settings ORDER BY id LIMIT 1
 ), ranked AS (
 SELECT id,row_number() OVER (PARTITION BY user_id ORDER BY created_at DESC,id DESC) AS rn FROM user_subscription_updates)
 DELETE FROM user_subscription_updates WHERE id IN (SELECT ranked.id FROM ranked CROSS JOIN config WHERE config.max_updates>0 AND ranked.rn>config.max_updates)`)
	return err
}

func (p *panel) runSubscriptionCleanup(ctx context.Context) {
	interval := int64(600)
	if raw := os.Getenv("JOB_CLEANUP_SUBSCRIPTION_UPDATES_INTERVAL"); raw != "" {
		if value, err := strconv.ParseInt(raw, 10, 32); err == nil && value > 0 {
			interval = value
		}
	}
	ticker := time.NewTicker(time.Duration(interval) * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := p.cleanupSubscriptionUpdates(ctx); err != nil && ctx.Err() == nil {
				log.Printf("cannot clean subscription updates: %v", err)
			}
		}
	}
}

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"unicode"
)

type hwidPolicy struct {
	Enabled       bool   `json:"enabled"`
	Forced        bool   `json:"forced"`
	RequireManual bool   `json:"require_hwid_for_manual_sub"`
	Fallback      *int64 `json:"fallback_limit"`
	Min           *int64 `json:"min_limit"`
	Max           *int64 `json:"max_limit"`
	Mode          string `json:"mode"`
}

func resolveHWIDPolicy(globalRaw, roleRaw []byte) (global hwidPolicy, effective *hwidPolicy, err error) {
	global = hwidPolicy{Enabled: true}
	role := hwidPolicy{Enabled: true, Mode: "use_global"}
	if err = json.Unmarshal(globalRaw, &global); err != nil {
		return
	}
	if err = json.Unmarshal(roleRaw, &role); err != nil {
		return
	}
	effective = &global
	switch role.Mode {
	case "disabled":
		effective = nil
	case "override":
		merged := global
		merged.Enabled = true
		merged.Forced = role.Forced
		if role.Fallback != nil {
			merged.Fallback = role.Fallback
		}
		if role.Min != nil {
			merged.Min = role.Min
		}
		if role.Max != nil {
			merged.Max = role.Max
		}
		effective = &merged
	}
	return
}

func subscriptionHWIDPolicy(globalRaw, roleRaw []byte, userLimit *int64, manual bool) (enabled, forced bool, limit int64, err error) {
	global, effective, err := resolveHWIDPolicy(globalRaw, roleRaw)
	if err != nil {
		return false, false, 0, err
	}
	if effective == nil || !effective.Enabled || (userLimit != nil && *userLimit == 0) {
		return false, false, 0, nil
	}
	if userLimit != nil {
		limit = *userLimit
	} else if effective.Fallback != nil {
		limit = *effective.Fallback
	}
	return true, effective.Forced && (!manual || global.RequireManual), limit, nil
}

// ASGI decodes raw HTTP header bytes as Latin-1. Preserve that interpretation
// for metadata and reject C0/C1 control characters in device identifiers.
func latin1Header(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		b.WriteRune(rune(s[i]))
	}
	return b.String()
}

func subscriptionHWID(r *http.Request) (string, bool) {
	raw := r.Header.Get("X-HWID")
	s := latin1Header(raw)
	if strings.TrimSpace(s) == "" {
		return "", true
	}
	if len(raw) > 256 {
		return "", false
	}
	for _, c := range s {
		if unicode.IsControl(c) {
			return "", false
		}
	}
	return s, true
}

func truncateRunes(s string, n int) string {
	for i := range s {
		if n == 0 {
			return s[:i]
		}
		n--
	}
	return s
}

func optionalText(s string, n int) any {
	if s == "" {
		return nil
	}
	return truncateRunes(s, n)
}

// Caller locks the parent user row in a READ COMMITTED transaction before
// counting devices so concurrent registrations, deletes and resets serialize.
func registerSubscriptionHWID(ctx context.Context, tx *sql.Tx, id int64, hwid string, limit int64, r *http.Request) (bool, error) {
	var recent bool
	err := tx.QueryRowContext(ctx, `SELECT last_used_at>now()-interval '300 seconds' FROM user_hwids WHERE user_id=$1 AND hwid=$2`, id, hwid).Scan(&recent)
	if err == nil && recent {
		return true, nil
	}
	if err != nil && err != sql.ErrNoRows {
		return false, err
	}
	if err == sql.ErrNoRows && limit > 0 {
		var count int64
		if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM user_hwids WHERE user_id=$1", id).Scan(&count); err != nil {
			return false, err
		}
		if count >= limit {
			return false, nil
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO user_hwids(user_id,hwid,device_os,os_version,device_model,created_at,last_used_at)
 VALUES($1,$2,$3,$4,$5,now(),now()) ON CONFLICT(user_id,hwid) DO UPDATE SET last_used_at=excluded.last_used_at`,
		id, hwid, optionalText(latin1Header(r.Header.Get("X-Device-OS")), 256), optionalText(latin1Header(r.Header.Get("X-Ver-OS")), 128), optionalText(latin1Header(r.Header.Get("X-Device-Model")), 256))
	return err == nil, err
}

func subscriptionIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return host
}

func recordSubscriptionUpdate(ctx context.Context, tx *sql.Tx, id int64, hwid string, r *http.Request) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO user_subscription_updates(user_id,created_at,user_agent,ip,hwid) VALUES($1,now(),$2,$3,$4)`, id,
		truncateRunes(latin1Header(r.UserAgent()), 512), optionalText(subscriptionIP(r), 64), optionalText(hwid, 256))
	return err
}

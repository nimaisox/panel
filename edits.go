package main

import (
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"time"
	"unicode/utf8"
)

func decode(w http.ResponseWriter, r *http.Request, target any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	d.DisallowUnknownFields()
	return d.Decode(target) == nil && d.Decode(new(any)) == io.EOF
}

func (p *panel) offline(w http.ResponseWriter, r *http.Request) *sql.Tx {
	tx, err := p.db.BeginTx(r.Context(), nil)
	if err != nil {
		fail(w, 503)
		return nil
	}
	if _, e := tx.Exec("LOCK TABLE nodes IN SHARE MODE"); e != nil {
		tx.Rollback()
		fail(w, 503)
		return nil
	}
	var busy bool
	check := "SELECT EXISTS(SELECT 1 FROM nodes)"
	if p.nodeSync {
		check = "SELECT EXISTS(SELECT 1 FROM nodes WHERE connection_type<>'grpc' OR coalesce(proxy_url,'')<>'')"
	}
	if err = tx.QueryRow(check).Scan(&busy); err != nil || busy {
		tx.Rollback()
		reply(w, 409, object{"detail": "Node edits require -sync-nodes and direct gRPC connections"})
		return nil
	}
	return tx
}

func (p *panel) groupWrite(w http.ResponseWriter, r *http.Request) {
	tx := p.offline(w, r)
	if tx == nil {
		return
	}
	defer tx.Rollback()
	id := r.PathValue("id")
	status := 200
	var body struct {
		Name     string
		Tags     []string `json:"inbound_tags"`
		Disabled *bool    `json:"is_disabled"`
	}
	if r.Method != "DELETE" && (!decode(w, r, &body) || utf8.RuneCountInString(body.Name) < 3 || utf8.RuneCountInString(body.Name) > 64 || r.Method == "POST" && len(body.Tags) == 0) {
		fail(w, 422)
		return
	}
	if id != "" {
		var exists bool
		if tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM groups g, admins a JOIN admin_roles ar ON ar.id=a.role_id
 WHERE g.id=$1 AND a.id=$2 AND (ar.is_owner OR ar.access->>'allowed_group_ids' IS NULL
 OR (ar.access->'allowed_group_ids')::jsonb @> jsonb_build_array(g.id)))`, id, mustAdminID(r)).Scan(&exists) != nil || !exists {
			fail(w, 404)
			return
		}
	}
	if r.Method == "DELETE" {
		// Record affected users before cascade removal of group membership.
		if err := p.enqueue(tx, 0, id); err != nil {
			fail(w, 503)
			return
		}
		groupID, _ := strconv.ParseInt(id, 10, 64)
		if !p.groupWireGuardSupported(w, tx) {
			return
		}
		if err := deleteGroups(r.Context(), tx, []int64{groupID}); err != nil {
			fail(w, 503)
			return
		}
		if tx.Commit() != nil {
			fail(w, 503)
			return
		}
		w.WriteHeader(204)
		return
	}
	var duplicate bool
	if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM groups WHERE name=$1 AND id<>coalesce(nullif($2,'')::bigint,0))", body.Name, id).Scan(&duplicate) != nil || duplicate {
		fail(w, 409)
		return
	}
	if id == "" {
		var n int64
		e := tx.QueryRow("INSERT INTO groups(name,is_disabled) VALUES($1,coalesce($2,false)) RETURNING id", body.Name, body.Disabled).Scan(&n)
		if e != nil {
			fail(w, 409)
			return
		}

		id = strconv.FormatInt(n, 10)
		status = 201
	} else if _, e := tx.Exec("UPDATE groups SET name=$1,is_disabled=coalesce($2,is_disabled) WHERE id=$3", body.Name, body.Disabled, id); e != nil {
		fail(w, 409)
		return
	}
	if body.Tags != nil {
		if _, e := tx.Exec("DELETE FROM inbounds_groups_association WHERE group_id=$1", id); e != nil {
			fail(w, 503)
			return
		}
		for _, tag := range body.Tags {
			if tag == "" || len(tag) > 256 {
				fail(w, 422)
				return
			}
			if _, e := tx.Exec("INSERT INTO inbounds(tag) VALUES($1) ON CONFLICT(tag) DO NOTHING", tag); e != nil {
				fail(w, 409)
				return
			}
			if _, e := tx.Exec("INSERT INTO inbounds_groups_association(group_id,inbound_id) SELECT $1,id FROM inbounds WHERE tag=$2", id, tag); e != nil {
				fail(w, 409)
				return
			}
		}
	}
	if p.enqueue(tx, 0, id) != nil {
		fail(w, 503)
		return
	}
	var disabled bool
	var total int
	var tags []byte
	if tx.QueryRow(`SELECT is_disabled,(SELECT count(*) FROM users_groups_association WHERE groups_id=groups.id),(SELECT coalesce(json_agg(tag),'[]') FROM inbounds JOIN inbounds_groups_association ON inbound_id=inbounds.id WHERE group_id=groups.id) FROM groups WHERE id=$1`, id).Scan(&disabled, &total, &tags) != nil || tx.Commit() != nil {
		fail(w, 503)
		return
	}
	n, _ := strconv.ParseInt(id, 10, 64)
	reply(w, status, object{"id": n, "name": body.Name, "is_disabled": disabled, "inbound_tags": json.RawMessage(tags), "total_users": total})
}

func uuid() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}
func credentials() string {
	b, _ := json.Marshal(object{"vless": object{"id": uuid()}, "vmess": object{"id": uuid()}, "trojan": object{"password": rand.Text()}, "shadowsocks": object{"method": "chacha20-ietf-poly1305", "password": rand.Text()}, "hysteria": object{"auth": rand.Text()}, "masque": object{"password": rand.Text(), "peer_ips": []string{}}})
	return string(b)
}

var validUsername = regexp.MustCompile(`^[a-zA-Z0-9_@.-]{3,128}$`)

func (p *panel) modify(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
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
		var id int64
		status := 200
		if action != "create" {
			f, arg := userFilter(r)
			args := []any{arg}
			if r.PathValue("ownScope") == "true" {
				f += " AND u.admin_id=$2"
				args = append(args, mustAdminID(r))
			}
			if tx.QueryRow("SELECT u.id FROM users u WHERE "+f+" FOR UPDATE", args...).Scan(&id) != nil {
				fail(w, 404)
				return
			}
		}
		switch action {
		case "delete":
			if _, err = tx.Exec("DELETE FROM users_groups_association WHERE user_id=$1", id); err == nil {
				_, err = tx.Exec("DELETE FROM users WHERE id=$1", id)
			}
			if err != nil || p.enqueue(tx, id, "") != nil || tx.Commit() != nil {
				fail(w, 409)
				return
			}
			w.WriteHeader(204)
			return
		case "active_next":
			if err = p.applyNextPlanTx(r.Context(), tx, id, true); err != nil {
				if err == sql.ErrNoRows {
					reply(w, 404, object{"detail": "User doesn't have next plan"})
				} else {
					fail(w, 503)
				}
				return
			}
			v, err := p.userObject(tx.QueryRow(userQuery+" WHERE u.id=$1", id), key)
			if err != nil || tx.Commit() != nil {
				fail(w, 503)
				return
			}
			reply(w, 200, v)
			return
		case "revoke":
			_, err = tx.Exec(`UPDATE users AS u SET sub_revoked_at=to_timestamp(`+tokenEpoch+`)+interval '1 millisecond',proxy_settings=$1 WHERE id=$2`, credentials(), id)
		case "reset":
			err = resetSelectedUserUsage(r.Context(), tx, []int64{id})
		case "disabled":
			var v struct{ Disabled *bool }
			if !decode(w, r, &v) || v.Disabled == nil {
				fail(w, 422)
				return
			}
			_, err = tx.Exec(`WITH desired AS (
 SELECT id, CASE WHEN $1 THEN 'disabled'::userstatus
 WHEN expire IS NOT NULL AND expire<=now() THEN 'expired'::userstatus
 WHEN data_limit>0 AND used_traffic>=data_limit THEN 'limited'::userstatus
 WHEN on_hold_expire_duration IS NOT NULL THEN 'on_hold'::userstatus ELSE 'active'::userstatus END AS new_status
 FROM users WHERE id=$2)
 UPDATE users u SET status=d.new_status,last_status_change=now(),
 edit_at=CASE WHEN d.new_status='on_hold' THEN now() ELSE u.edit_at END
 FROM desired d WHERE u.id=d.id AND u.status<>d.new_status`, *v.Disabled, id)
		default:
			var v struct {
				Username   string
				Note       *string
				Status     *string
				Limit      *int64  `json:"data_limit"`
				Groups     []int64 `json:"group_ids"`
				Expire     json.RawMessage
				Strategy   *string                   `json:"data_limit_reset_strategy"`
				HWID       json.RawMessage           `json:"hwid_limit"`
				NextPlan   json.RawMessage           `json:"next_plan"`
				Proxy      map[string]map[string]any `json:"proxy_settings"`
				AutoDelete *int                      `json:"auto_delete_in_days"`
			}
			if !decode(w, r, &v) || v.Note != nil && utf8.RuneCountInString(*v.Note) > 500 || v.Limit != nil && *v.Limit < 0 || v.Status != nil && *v.Status != "active" && *v.Status != "disabled" {
				fail(w, 422)
				return
			}
			if action == "create" {
				if !validUsername.MatchString(v.Username) || len(v.Groups) == 0 {
					fail(w, 422)
					return
				}
				if r.PathValue("ownScope") == "true" {
					err = tx.QueryRow("INSERT INTO users(username,admin_id,proxy_settings,status,used_traffic) VALUES($1,$2,$3,'active',0) RETURNING id", v.Username, mustAdminID(r), credentials()).Scan(&id)
				} else {
					err = tx.QueryRow("INSERT INTO users(username,admin_id,proxy_settings,status,used_traffic) VALUES($1,(SELECT id FROM admins WHERE username=$2),$3,'active',0) RETURNING id", v.Username, r.PathValue("owner"), credentials()).Scan(&id)
				}
				if err != nil {
					fail(w, 409)
					return
				}

				status = 201
			} else if v.Username != "" {
				var current string
				if tx.QueryRow("SELECT username FROM users WHERE id=$1", id).Scan(&current) != nil || current != v.Username {
					fail(w, 422)
					return
				}
			}
			// Python persists auto_delete_in_days at creation; its modify_user
			// routine leaves this field unchanged even when present in the request.
			if action == "create" {
				if _, err = tx.Exec("UPDATE users SET auto_delete_in_days=$1 WHERE id=$2", v.AutoDelete, id); err != nil {
					fail(w, 422)
					return
				}
			}
			if v.Strategy != nil && *v.Strategy != "no_reset" && *v.Strategy != "day" && *v.Strategy != "week" && *v.Strategy != "month" && *v.Strategy != "year" {
				fail(w, 422)
				return
			}
			if v.Proxy != nil && !mergeCredentials(tx, id, v.Proxy) {
				fail(w, 422)
				return
			}
			if v.HWID != nil {
				var limit *int
				if json.Unmarshal(v.HWID, &limit) != nil || limit != nil && *limit < 0 {
					fail(w, 422)
					return
				}
				if _, err = tx.Exec("UPDATE users SET hwid_limit=$1 WHERE id=$2", limit, id); err != nil {

					fail(w, 422)
					return
				}
			}
			var expiry any
			if v.Expire != nil && string(v.Expire) != "null" && string(v.Expire) != "0" {
				var t time.Time
				var epoch int64
				if json.Unmarshal(v.Expire, &epoch) == nil {
					t = time.Unix(epoch, 0)
				} else if json.Unmarshal(v.Expire, &t) != nil {
					fail(w, 422)
					return
				}
				expiry = t.UTC()
			}
			adminID, parseErr := strconv.ParseInt(r.PathValue("ownerID"), 10, 64)
			if parseErr != nil || adminID <= 0 {
				fail(w, http.StatusForbidden)
				return
			}
			var roleExpire *time.Time
			if expiry != nil {
				value := expiry.(time.Time)
				roleExpire = &value
			}
			var roleHWID *int
			if v.HWID != nil {
				var value *int
				if json.Unmarshal(v.HWID, &value) != nil {
					fail(w, http.StatusUnprocessableEntity)
					return
				}
				roleHWID = value
			}
			if action == "create" || v.HWID != nil {
				var code int
				var limitErr error
				roleHWID, code, limitErr = validateUserHWIDWrite(tx, adminID, id, action == "create", roleHWID)
				if limitErr != nil {
					if code == 503 {
						fail(w, 503)
					} else {
						reply(w, code, object{"detail": limitErr.Error()})
					}
					return
				}
			}
			code, limitErr := enforceUserRoleLimits(tx, adminID, action == "create", id, v.Limit, roleExpire, roleHWID, v.Groups, v.Groups != nil, v.Strategy, v.NextPlan, v.HWID != nil)
			if limitErr != nil {
				if code == 503 {
					fail(w, http.StatusServiceUnavailable)
				} else {
					reply(w, code, object{"detail": limitErr.Error()})
				}
				return
			}
			if v.NextPlan != nil {
				if code, planErr := saveNextPlan(tx, id, adminID, v.NextPlan); planErr != nil {
					reply(w, code, object{"detail": planErr.Error()})
					return
				}
			}
			strategy := "no_reset"
			if v.Strategy != nil {
				strategy = *v.Strategy
			}
			_, err = tx.Exec(`UPDATE users SET note=coalesce($1,note),status=coalesce($2,status),data_limit=nullif(coalesce($3,data_limit),0),expire=CASE WHEN $4 THEN $5 ELSE expire END,
				data_limit_reset_strategy=CASE WHEN $7 THEN $8::datalimitresetstrategy ELSE data_limit_reset_strategy END WHERE id=$6`,
				v.Note, v.Status, v.Limit, v.Expire != nil, expiry, id, v.Strategy != nil, strategy)
			if err == nil && v.Groups != nil {
				if _, err = tx.Exec("DELETE FROM users_groups_association WHERE user_id=$1", id); err != nil {
					fail(w, 503)
					return
				}
				for _, gid := range v.Groups {
					if _, err = tx.Exec("INSERT INTO users_groups_association(user_id,groups_id) VALUES($1,$2)", id, gid); err != nil {
						fail(w, 422)
						return
					}
				}
			}
		}
		if err != nil {
			fail(w, 409)
			return
		}
		if action != "reset" && action != "disabled" {
			_, err = tx.Exec(`UPDATE users SET edit_at=CURRENT_TIMESTAMP,status=CASE
			WHEN status='active' AND expire<=CURRENT_TIMESTAMP THEN 'expired'::userstatus
			WHEN status='active' AND data_limit>0 AND used_traffic>=data_limit THEN 'limited'::userstatus
			WHEN status='limited' AND (data_limit IS NULL OR data_limit<=0 OR used_traffic<data_limit) AND (expire IS NULL OR expire>CURRENT_TIMESTAMP) THEN 'active'::userstatus
			ELSE status END,
			last_status_change=CASE
			WHEN status='active' AND expire<=CURRENT_TIMESTAMP THEN CURRENT_TIMESTAMP
			WHEN status='active' AND data_limit>0 AND used_traffic>=data_limit THEN CURRENT_TIMESTAMP
			WHEN status='limited' AND (data_limit IS NULL OR data_limit<=0 OR used_traffic<data_limit) AND (expire IS NULL OR expire>CURRENT_TIMESTAMP) THEN CURRENT_TIMESTAMP
			ELSE last_status_change END WHERE id=$1`, id)
			if err != nil {
				fail(w, 503)
				return
			}
		}
		v, err := p.userObject(tx.QueryRow(userQuery+" WHERE u.id=$1", id), key)
		if err != nil || p.enqueue(tx, id, "") != nil || tx.Commit() != nil {
			fail(w, 503)
			return
		}
		reply(w, status, v)
	}
}

func mergeCredentials(tx *sql.Tx, id int64, changes map[string]map[string]any) bool {
	var raw []byte
	var saved map[string]map[string]any
	if tx.QueryRow("SELECT proxy_settings FROM users WHERE id=$1", id).Scan(&raw) != nil || json.Unmarshal(raw, &saved) != nil || saved == nil {
		return false
	}
	for protocol, opts := range changes {
		if protocol == "wireguard" {
			continue
		}
		for k, v := range opts {
			if v == nil || v == "" {
				continue
			}
			value, ok := v.(string)
			if !ok || len(value) > 512 {
				return false
			}
			switch protocol + "." + k {
			case "vmess.id", "vless.id":
				if !regexp.MustCompile(`(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`).MatchString(value) {
					return false
				}
			case "trojan.password", "masque.password", "hysteria.auth":
			case "shadowsocks.password":
				if len(value) < 22 {
					return false
				}
			case "shadowsocks.method":
				switch value {
				case "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-poly1305":
				default:
					return false
				}
			default:
				return false
			}
			if saved[protocol] == nil {
				saved[protocol] = map[string]any{}
			}
			saved[protocol][k] = value
		}
	}
	encoded, err := json.Marshal(saved)
	if err != nil {
		return false
	}
	_, err = tx.Exec("UPDATE users SET proxy_settings=$1 WHERE id=$2", string(encoded), id)
	return err == nil
}

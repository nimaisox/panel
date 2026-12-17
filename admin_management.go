package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/crypto/bcrypt"
)

type adminInput struct {
	Username            string          `json:"username"`
	Password            *string         `json:"password"`
	RoleID              *int64          `json:"role_id"`
	Status              *string         `json:"status"`
	DataLimit           *int64          `json:"data_limit"`
	TelegramID          *int64          `json:"telegram_id"`
	DiscordWebhook      *string         `json:"discord_webhook"`
	SubTemplate         *string         `json:"sub_template"`
	SubDomain           *string         `json:"sub_domain"`
	ProfileTitle        *string         `json:"profile_title"`
	SupportURL          *string         `json:"support_url"`
	CustomVariables     json.RawMessage `json:"custom_variables"`
	Note                *string         `json:"note"`
	NotificationEnable  json.RawMessage `json:"notification_enable"`
	PermissionOverrides json.RawMessage `json:"permission_overrides"`
}

func validAdminPassword(password, username string) bool {
	if len(password) < 12 || len([]byte(password)) > 72 || strings.Contains(password, `"`) {
		return false
	}
	var digits, upper, lower, special int
	for _, r := range password {
		if unicode.IsDigit(r) {
			digits++
		}
		if unicode.IsUpper(r) {
			upper++
		}
		if unicode.IsLower(r) {
			lower++
		}
		if strings.ContainsRune("!@#$%^&*()-_=+[]{}|;:,.<>?/~`", r) {
			special++
		}
	}
	if digits < 2 || upper < 2 || lower < 2 || special < 1 {
		return false
	}
	return username == "" || !strings.Contains(strings.ToLower(password), strings.ToLower(username))
}

func decodeAdminInput(w http.ResponseWriter, r *http.Request, creating bool) (adminInput, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var input adminInput
	decoder := json.NewDecoder(r.Body)
	if decoder.Decode(&input) != nil {
		fail(w, http.StatusBadRequest)
		return input, false
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		fail(w, http.StatusBadRequest)
		return input, false
	}
	if creating && (input.Username == "" || len(input.Username) > 34 || strings.TrimSpace(input.Username) != input.Username) {
		fail(w, http.StatusUnprocessableEntity)
		return input, false
	}
	if input.Password != nil && !validAdminPassword(*input.Password, input.Username) {
		fail(w, http.StatusUnprocessableEntity)
		return input, false
	}
	if creating && input.Password == nil {
		fail(w, http.StatusUnprocessableEntity)
		return input, false
	}
	if input.DataLimit != nil && *input.DataLimit < 0 {
		fail(w, http.StatusUnprocessableEntity)
		return input, false
	}
	if input.Status != nil && *input.Status != "active" && *input.Status != "disabled" {
		fail(w, http.StatusUnprocessableEntity)
		return input, false
	}
	if input.Note != nil && len(*input.Note) > 500 {
		fail(w, http.StatusUnprocessableEntity)
		return input, false
	}
	if len(input.CustomVariables) > 0 {
		var values []json.RawMessage
		if json.Unmarshal(input.CustomVariables, &values) != nil || values == nil {
			fail(w, http.StatusUnprocessableEntity)
			return input, false
		}
	}
	for _, raw := range []json.RawMessage{input.NotificationEnable, input.PermissionOverrides} {
		if len(raw) > 0 {
			var value map[string]json.RawMessage
			if json.Unmarshal(raw, &value) != nil || value == nil {
				fail(w, http.StatusUnprocessableEntity)
				return input, false
			}
		}
	}
	if input.DiscordWebhook != nil && len(*input.DiscordWebhook) > 1024 {
		fail(w, http.StatusUnprocessableEntity)
		return input, false
	}
	if input.SubDomain != nil && len(*input.SubDomain) > 256 {
		fail(w, http.StatusUnprocessableEntity)
		return input, false
	}
	if input.ProfileTitle != nil && len(*input.ProfileTitle) > 512 {
		fail(w, http.StatusUnprocessableEntity)
		return input, false
	}
	if input.SupportURL != nil && len(*input.SupportURL) > 1024 {
		fail(w, http.StatusUnprocessableEntity)
		return input, false
	}
	return input, true
}

const adminDetailsSQL = `(to_jsonb(a)-'hashed_password') ||
	jsonb_build_object(
		'total_users',(SELECT count(*) FROM users u WHERE u.admin_id=a.id),
		'lifetime_used_traffic',a.used_traffic+COALESCE((SELECT sum(l.used_traffic_at_reset) FROM admin_usage_logs l WHERE l.admin_id=a.id),0),
		'role',to_jsonb(role),
		'is_disabled',a.status='disabled',
		'is_limited',a.status='limited'
	)`

func (p *panel) adminManagementRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /api/admin", p.protected(p.createAdmin))
	m.HandleFunc("GET /api/admins", p.protected(p.listAdmins))
	m.HandleFunc("GET /api/admins/simple", p.protected(p.listAdminsSimple))
	m.HandleFunc("PUT /api/admin/{username}", p.protected(p.modifyAdmin))
	m.HandleFunc("PUT /api/admin/by-username/{username}", p.protected(p.modifyAdmin))
	m.HandleFunc("PUT /api/admin/by-id/{id}", p.protected(p.modifyAdmin))
	m.HandleFunc("DELETE /api/admin/{username}", p.protected(p.deleteAdmin))
	m.HandleFunc("DELETE /api/admin/by-username/{username}", p.protected(p.deleteAdmin))
	m.HandleFunc("DELETE /api/admin/by-id/{id}", p.protected(p.deleteAdmin))
	m.HandleFunc("POST /api/admin/{username}/reset", p.protected(p.resetAdminUsage))
	m.HandleFunc("POST /api/admin/by-username/{username}/reset", p.protected(p.resetAdminUsage))
	m.HandleFunc("POST /api/admin/by-id/{id}/reset", p.protected(p.resetAdminUsage))
	m.HandleFunc("POST /api/admins/bulk/delete", p.protected(p.bulkAdminAction("delete_admins")))
	m.HandleFunc("POST /api/admins/bulk/reset", p.protected(p.bulkAdminAction("reset_admins")))
	m.HandleFunc("POST /api/admins/bulk/disable", p.protected(p.bulkAdminAction("disable_admins")))
	m.HandleFunc("POST /api/admins/bulk/enable", p.protected(p.bulkAdminAction("enable_admins")))
	m.HandleFunc("POST /api/admins/bulk/users/disable", p.protected(p.bulkAdminAction("disable_users")))
	m.HandleFunc("POST /api/admins/bulk/users/activate", p.protected(p.bulkAdminAction("activate_users")))
	m.HandleFunc("DELETE /api/admins/bulk/users", p.protected(p.bulkAdminAction("delete_users")))
}

func (p *panel) createAdmin(w http.ResponseWriter, r *http.Request) {
	if !p.write {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	input, ok := decodeAdminInput(w, r, true)
	if !ok {
		return
	}
	if input.RoleID == nil || *input.RoleID <= 0 || *input.RoleID == 1 {
		reply(w, http.StatusForbidden, object{"detail": "Owner role cannot be assigned via this endpoint"})
		return
	}
	var roleOwner bool
	err := p.db.QueryRowContext(r.Context(), "SELECT is_owner FROM admin_roles WHERE id=$1", *input.RoleID).Scan(&roleOwner)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, http.StatusUnprocessableEntity)
		return
	}
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	if roleOwner {
		reply(w, http.StatusForbidden, object{"detail": "Owner role cannot be assigned via this endpoint"})
		return
	}
	var duplicate bool
	if err := p.db.QueryRowContext(r.Context(), "SELECT EXISTS(SELECT 1 FROM admins WHERE username=$1)", input.Username).Scan(&duplicate); err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	if duplicate {
		fail(w, http.StatusConflict)
		return
	}
	if input.TelegramID != nil {
		if err := p.db.QueryRowContext(r.Context(), "SELECT EXISTS(SELECT 1 FROM admins WHERE telegram_id=$1)", *input.TelegramID).Scan(&duplicate); err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
		if duplicate {
			reply(w, http.StatusConflict, object{"detail": "Telegram ID is already assigned to another admin"})
			return
		}
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(*input.Password), 12)
	if err != nil {
		fail(w, http.StatusInternalServerError)
		return
	}
	status := "active"
	if input.Status != nil {
		status = *input.Status
	}
	var dataLimit any
	if input.DataLimit != nil && *input.DataLimit > 0 {
		dataLimit = *input.DataLimit
	}
	var telegram, webhook, subTemplate, subDomain, profileTitle, supportURL, customVars, note, notification, overrides any
	if input.TelegramID != nil {
		telegram = *input.TelegramID
	}
	if input.DiscordWebhook != nil {
		webhook = *input.DiscordWebhook
	}
	if input.SubTemplate != nil {
		subTemplate = *input.SubTemplate
	}
	if input.SubDomain != nil {
		subDomain = *input.SubDomain
	}
	if input.ProfileTitle != nil {
		profileTitle = *input.ProfileTitle
	}
	if input.SupportURL != nil {
		supportURL = *input.SupportURL
	}
	if len(input.CustomVariables) > 0 {
		customVars = string(input.CustomVariables)
	}
	if input.Note != nil {
		note = *input.Note
	}
	if len(input.NotificationEnable) > 0 {
		notification = string(input.NotificationEnable)
	}
	if len(input.PermissionOverrides) > 0 {
		overrides = string(input.PermissionOverrides)
	}
	var id int64
	err = p.db.QueryRowContext(r.Context(), `INSERT INTO admins
		(username,hashed_password,role_id,status,data_limit,telegram_id,discord_webhook,sub_template,sub_domain,profile_title,support_url,custom_variables,note,notification_enable,permission_overrides,created_at)
		VALUES($1,$2,$3,$4::adminstatus,$5,$6,$7,$8,$9,$10,$11,$12::json,$13,$14::jsonb,$15::jsonb,CURRENT_TIMESTAMP)
		RETURNING id`,
		input.Username, string(hash), *input.RoleID, status, dataLimit, telegram, webhook, subTemplate, subDomain, profileTitle, supportURL, customVars, note, notification, overrides).Scan(&id)
	if err != nil {
		if strings.Contains(err.Error(), "unique") {
			fail(w, http.StatusConflict)
		} else {
			fail(w, http.StatusServiceUnavailable)
		}
		return
	}
	var raw []byte
	err = p.db.QueryRowContext(r.Context(), "SELECT "+adminDetailsSQL+" FROM admins a JOIN admin_roles role ON role.id=a.role_id WHERE a.id=$1", id).Scan(&raw)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	reply(w, http.StatusCreated, json.RawMessage(raw))
}

func (p *panel) resolveAdminID(r *http.Request) (int64, error) {
	if id := r.PathValue("id"); id != "" {
		value, err := strconv.ParseInt(id, 10, 64)
		if err != nil || value <= 0 {
			return 0, errors.New("invalid admin id")
		}
		return value, nil
	}
	username := r.PathValue("username")
	if username == "" {
		return 0, errors.New("missing admin identity")
	}
	var id int64
	err := p.db.QueryRowContext(r.Context(), "SELECT id FROM admins WHERE username=$1", username).Scan(&id)
	return id, err
}

func (p *panel) modifyAdmin(w http.ResponseWriter, r *http.Request) {
	if !p.write {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	id, err := p.resolveAdminID(r)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, http.StatusNotFound)
		return
	}
	if err != nil {
		fail(w, http.StatusUnprocessableEntity)
		return
	}
	var currentRole int64
	var currentStatus string
	var currentLimit sql.NullInt64
	err = p.db.QueryRowContext(r.Context(), "SELECT role_id,status::text,data_limit FROM admins WHERE id=$1", id).Scan(&currentRole, &currentStatus, &currentLimit)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, http.StatusNotFound)
		return
	}
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	isOwner := r.PathValue("isOwner") == "true"
	if currentRole == 1 && (!isOwner || id != mustAdminID(r)) {
		reply(w, http.StatusForbidden, object{"detail": "Owner cannot be modified via this endpoint"})
		return
	}
	input, ok := decodeAdminInput(w, r, false)
	if !ok {
		return
	}
	if !isOwner && input.RoleID != nil && id == mustAdminID(r) && *input.RoleID != currentRole {
		reply(w, http.StatusForbidden, object{"detail": "You're not allowed to change your own role"})
		return
	}
	if input.RoleID != nil {
		if currentRole == 1 && *input.RoleID != currentRole {
			reply(w, http.StatusForbidden, object{"detail": "Owner role cannot be changed via this endpoint"})
			return
		}
		var ownerRole bool
		if err := p.db.QueryRowContext(r.Context(), "SELECT is_owner FROM admin_roles WHERE id=$1", *input.RoleID).Scan(&ownerRole); err != nil {
			fail(w, http.StatusUnprocessableEntity)
			return
		}
		if ownerRole && !(isOwner && currentRole == 1 && id == mustAdminID(r)) {
			reply(w, http.StatusForbidden, object{"detail": "Owner role cannot be assigned via this endpoint"})
			return
		}
	}
	if !isOwner && id == mustAdminID(r) {
		if input.Status != nil && *input.Status == "disabled" {
			reply(w, http.StatusForbidden, object{"detail": "You're not allowed to disable your own account"})
			return
		}
		if input.DataLimit != nil {
			current := int64(0)
			if currentLimit.Valid {
				current = currentLimit.Int64
			}
			next := *input.DataLimit
			if next <= 0 {
				next = 0
			}
			if next != current {
				reply(w, http.StatusForbidden, object{"detail": "You're not allowed to change your own data limit"})
				return
			}
		}
		if len(input.PermissionOverrides) > 0 {
			reply(w, http.StatusForbidden, object{"detail": "You're not allowed to change your own limits"})
			return
		}
	}
	if input.TelegramID != nil {
		var duplicate bool
		if err := p.db.QueryRowContext(r.Context(), "SELECT EXISTS(SELECT 1 FROM admins WHERE telegram_id=$1 AND id<>$2)", *input.TelegramID, id).Scan(&duplicate); err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
		if duplicate {
			reply(w, http.StatusConflict, object{"detail": "Telegram ID is already assigned to another admin"})
			return
		}
	}
	var passwordHash any
	if input.Password != nil {
		hash, err := bcrypt.GenerateFromPassword([]byte(*input.Password), 12)
		if err != nil {
			fail(w, http.StatusInternalServerError)
			return
		}
		passwordHash = string(hash)
	}
	var roleID, dataLimit, telegram, webhook, subTemplate, subDomain, profileTitle, supportURL, customVars, note, notification, overrides, status any
	if input.RoleID != nil {
		roleID = *input.RoleID
	}
	if input.DataLimit != nil {
		if *input.DataLimit > 0 {
			dataLimit = *input.DataLimit
		} else {
			dataLimit = nil
		}
	}
	if input.TelegramID != nil {
		telegram = *input.TelegramID
	}
	if input.DiscordWebhook != nil {
		webhook = *input.DiscordWebhook
	}
	if input.SubTemplate != nil {
		subTemplate = *input.SubTemplate
	}
	if input.SubDomain != nil {
		subDomain = *input.SubDomain
	}
	if input.ProfileTitle != nil {
		profileTitle = *input.ProfileTitle
	}
	if input.SupportURL != nil {
		supportURL = *input.SupportURL
	}
	if len(input.CustomVariables) > 0 {
		customVars = string(input.CustomVariables)
	}
	if input.Note != nil {
		note = *input.Note
	}
	if len(input.NotificationEnable) > 0 {
		notification = string(input.NotificationEnable)
	}
	if len(input.PermissionOverrides) > 0 {
		overrides = string(input.PermissionOverrides)
	}
	if input.Status != nil {
		status = *input.Status
	}
	_, err = p.db.ExecContext(r.Context(), `UPDATE admins SET
		hashed_password=COALESCE($2,hashed_password),
		role_id=COALESCE($3,role_id),
		data_limit=CASE WHEN $16 THEN $4 ELSE data_limit END,
		telegram_id=COALESCE($5,telegram_id),
		discord_webhook=COALESCE($6,discord_webhook),
		sub_template=COALESCE($7,sub_template),
		sub_domain=COALESCE($8,sub_domain),
		profile_title=COALESCE($9,profile_title),
		support_url=COALESCE($10,support_url),
		custom_variables=COALESCE($11::json,custom_variables),
		note=COALESCE($12,note),
		notification_enable=COALESCE($13::jsonb,notification_enable),
		permission_overrides=COALESCE($14::jsonb,permission_overrides),
		status=COALESCE($15::adminstatus,status),
		password_reset_at=CASE WHEN $2 IS NOT NULL THEN CURRENT_TIMESTAMP ELSE password_reset_at END,
		last_status_change=CASE WHEN $15 IS NOT NULL AND $15::adminstatus<>status THEN CURRENT_TIMESTAMP ELSE last_status_change END
		WHERE id=$1`,
		id, passwordHash, roleID, dataLimit, telegram, webhook, subTemplate, subDomain, profileTitle, supportURL, customVars, note, notification, overrides, status, input.DataLimit != nil)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	// Match the Python model: changing a data limit recalculates limited/active,
	// but never silently reactivates an explicitly disabled account.
	if input.DataLimit != nil {
		_, err = p.db.ExecContext(r.Context(), `UPDATE admins SET status=CASE
			WHEN status='disabled' THEN status
			WHEN data_limit IS NOT NULL AND data_limit>0 AND used_traffic>=data_limit THEN 'limited'::adminstatus
			ELSE 'active'::adminstatus END,
			last_status_change=CASE
				WHEN status='disabled' THEN last_status_change
				WHEN data_limit IS NOT NULL AND data_limit>0 AND used_traffic>=data_limit AND status<>'limited' THEN CURRENT_TIMESTAMP
				WHEN (data_limit IS NULL OR data_limit<=0 OR used_traffic<data_limit) AND status='limited' THEN CURRENT_TIMESTAMP
				ELSE last_status_change END
			WHERE id=$1`, id)
		if err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
	}
	var raw []byte
	err = p.db.QueryRowContext(r.Context(), "SELECT "+adminDetailsSQL+" FROM admins a JOIN admin_roles role ON role.id=a.role_id WHERE a.id=$1", id).Scan(&raw)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	reply(w, http.StatusOK, json.RawMessage(raw))
}

func mustAdminID(r *http.Request) int64 {
	id, _ := strconv.ParseInt(r.PathValue("ownerID"), 10, 64)
	return id
}

func (p *panel) deleteAdmin(w http.ResponseWriter, r *http.Request) {
	if !p.write {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	id, err := p.resolveAdminID(r)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, http.StatusNotFound)
		return
	}
	if err != nil {
		fail(w, http.StatusUnprocessableEntity)
		return
	}
	var roleID int64
	if err := p.db.QueryRowContext(r.Context(), "SELECT role_id FROM admins WHERE id=$1", id).Scan(&roleID); errors.Is(err, sql.ErrNoRows) {
		fail(w, http.StatusNotFound)
		return
	} else if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	if roleID == 1 || id == mustAdminID(r) {
		reply(w, http.StatusForbidden, object{"detail": "Owner or current admin cannot be deleted via this endpoint"})
		return
	}
	tx, err := p.db.BeginTx(r.Context(), nil)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(r.Context(), "UPDATE users SET admin_id=NULL WHERE admin_id=$1", id); err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	for _, table := range []string{"api_keys", "passkey_challenges", "admin_passkeys", "admin_usage_logs", "admin_notification_reminders"} {
		if _, err = tx.ExecContext(r.Context(), "DELETE FROM "+table+" WHERE admin_id=$1", id); err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
	}
	if _, err = tx.ExecContext(r.Context(), "DELETE FROM admins WHERE id=$1", id); err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	if err = tx.Commit(); err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (p *panel) listAdmins(w http.ResponseWriter, r *http.Request) {
	offset, limit := 0, 50
	if value := r.URL.Query().Get("offset"); value != "" {
		n, err := strconv.Atoi(value)
		if err != nil || n < 0 {
			fail(w, http.StatusUnprocessableEntity)
			return
		}
		offset = n
	}
	if value := r.URL.Query().Get("limit"); value != "" {
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 || n > 200 {
			fail(w, http.StatusUnprocessableEntity)
			return
		}
		limit = n
	}
	conditions := []string{"TRUE"}
	args := []any{}
	if r.PathValue("ownScope") == "true" {
		conditions = append(conditions, "a.id=$"+strconv.Itoa(len(args)+1))
		args = append(args, mustAdminID(r))
	}
	if value := r.URL.Query().Get("username"); value != "" {
		conditions = append(conditions, "a.username=$"+strconv.Itoa(len(args)+1))
		args = append(args, value)
	}
	ids := r.URL.Query()["ids"]
	if len(ids) == 1 {
		ids = strings.Split(ids[0], ",")
	}
	if len(ids) > 0 {
		placeholders := make([]string, 0, len(ids))
		for _, raw := range ids {
			id, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || id <= 0 {
				fail(w, http.StatusUnprocessableEntity)
				return
			}
			placeholders = append(placeholders, "$"+strconv.Itoa(len(args)+1))
			args = append(args, id)
		}
		conditions = append(conditions, "a.id IN ("+strings.Join(placeholders, ",")+")")
	}
	usernames := r.URL.Query()["usernames"]
	if len(usernames) == 1 {
		usernames = strings.Split(usernames[0], ",")
	}
	if len(usernames) > 0 {
		placeholders := make([]string, 0, len(usernames))
		for _, username := range usernames {
			if username == "" {
				fail(w, http.StatusUnprocessableEntity)
				return
			}
			placeholders = append(placeholders, "$"+strconv.Itoa(len(args)+1))
			args = append(args, username)
		}
		conditions = append(conditions, "a.username IN ("+strings.Join(placeholders, ",")+")")
	}
	if r.PathValue("isOwner") != "true" {
		conditions = append(conditions, "role.is_owner=false")
	}
	where := strings.Join(conditions, " AND ")
	var total, active, disabled, limited int
	countQuery := "SELECT count(*),count(*) FILTER(WHERE a.status='active'),count(*) FILTER(WHERE a.status='disabled'),count(*) FILTER(WHERE a.status='limited') FROM admins a JOIN admin_roles role ON role.id=a.role_id WHERE " + where
	if err := p.db.QueryRowContext(r.Context(), countQuery, args...).Scan(&total, &active, &disabled, &limited); err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	order := "a.username ASC"
	switch r.URL.Query().Get("sort") {
	case "-username":
		order = "a.username DESC"
	case "created_at":
		order = "a.created_at ASC"
	case "-created_at":
		order = "a.created_at DESC"
	case "used_traffic":
		order = "a.used_traffic ASC"
	case "-used_traffic":
		order = "a.used_traffic DESC"
	}
	args = append(args, limit, offset)
	query := "SELECT " + adminDetailsSQL + " FROM admins a JOIN admin_roles role ON role.id=a.role_id WHERE " + where + " ORDER BY " + order + " LIMIT $" + strconv.Itoa(len(args)-1) + " OFFSET $" + strconv.Itoa(len(args))
	rows, err := p.db.QueryContext(r.Context(), query, args...)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	defer rows.Close()
	admins := []json.RawMessage{}
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
		admins = append(admins, raw)
	}
	if rows.Err() != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	reply(w, http.StatusOK, object{"admins": admins, "total": total, "active": active, "disabled": disabled, "limited": limited})
}

func (p *panel) listAdminsSimple(w http.ResponseWriter, r *http.Request) {
	offset, limit := 0, 50
	if value := r.URL.Query().Get("offset"); value != "" {
		n, err := strconv.Atoi(value)
		if err != nil || n < 0 {
			fail(w, http.StatusUnprocessableEntity)
			return
		}
		offset = n
	}
	all := r.URL.Query().Get("all") == "true"
	if value := r.URL.Query().Get("limit"); value != "" {
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 || n > 5000 {
			fail(w, http.StatusUnprocessableEntity)
			return
		}
		limit = n
	}
	conditions := []string{"TRUE"}
	args := []any{}
	if r.PathValue("ownScope") == "true" {
		conditions = append(conditions, "a.id=$"+strconv.Itoa(len(args)+1))
		args = append(args, mustAdminID(r))
	}
	if search := r.URL.Query().Get("search"); search != "" {
		conditions = append(conditions, "a.username ILIKE $"+strconv.Itoa(len(args)+1))
		args = append(args, "%"+strings.ReplaceAll(strings.ReplaceAll(search, "\\", "\\\\"), "%", "\\%")+"%")
	}
	ids := r.URL.Query()["ids"]
	if len(ids) == 1 {
		ids = strings.Split(ids[0], ",")
	}
	if len(ids) > 0 {
		placeholders := make([]string, 0, len(ids))
		for _, raw := range ids {
			id, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || id <= 0 {
				fail(w, http.StatusUnprocessableEntity)
				return
			}
			placeholders = append(placeholders, "$"+strconv.Itoa(len(args)+1))
			args = append(args, id)
		}
		conditions = append(conditions, "a.id IN ("+strings.Join(placeholders, ",")+")")
	}
	usernames := r.URL.Query()["usernames"]
	if len(usernames) == 1 {
		usernames = strings.Split(usernames[0], ",")
	}
	if len(usernames) > 0 {
		placeholders := make([]string, 0, len(usernames))
		for _, username := range usernames {
			if username == "" {
				fail(w, http.StatusUnprocessableEntity)
				return
			}
			placeholders = append(placeholders, "$"+strconv.Itoa(len(args)+1))
			args = append(args, username)
		}
		conditions = append(conditions, "a.username IN ("+strings.Join(placeholders, ",")+")")
	}
	if r.PathValue("isOwner") != "true" {
		conditions = append(conditions, "role.is_owner=false")
	}
	where := strings.Join(conditions, " AND ")
	var total int
	if err := p.db.QueryRowContext(r.Context(), "SELECT count(*) FROM admins a JOIN admin_roles role ON role.id=a.role_id WHERE "+where, args...).Scan(&total); err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	order := "a.id ASC"
	switch r.URL.Query().Get("sort") {
	case "-id":
		order = "a.id DESC"
	case "username":
		order = "a.username ASC"
	case "-username":
		order = "a.username DESC"
	}
	query := "SELECT a.id,a.username FROM admins a JOIN admin_roles role ON role.id=a.role_id WHERE " + where + " ORDER BY " + order
	if !all {
		args = append(args, limit, offset)
		query += " LIMIT $" + strconv.Itoa(len(args)-1) + " OFFSET $" + strconv.Itoa(len(args))
	}
	rows, err := p.db.QueryContext(r.Context(), query, args...)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	defer rows.Close()
	items := []object{}
	for rows.Next() {
		var id int64
		var username string
		if err := rows.Scan(&id, &username); err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
		items = append(items, object{"id": id, "username": username})
	}
	if rows.Err() != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	reply(w, http.StatusOK, object{"admins": items, "total": total})
}

type bulkAdminTarget struct {
	id                 int64
	username           string
	roleID             int64
	status             string
	used               int64
	isOwner            bool
	disconnectLimited  bool
	disconnectDisabled bool
}

func (p *panel) bulkAdminAction(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !p.write {
			fail(w, http.StatusServiceUnavailable)
			return
		}
		var input struct {
			IDs []int64 `json:"ids"`
		}
		if !decode(w, r, &input) {
			return
		}
		seen := make(map[int64]bool, len(input.IDs))
		for _, id := range input.IDs {
			if id <= 0 || seen[id] {
				fail(w, http.StatusUnprocessableEntity)
				return
			}
			seen[id] = true
		}
		if len(input.IDs) > 500 {
			fail(w, http.StatusUnprocessableEntity)
			return
		}
		if len(input.IDs) == 0 {
			reply(w, http.StatusOK, object{"admins": []string{}, "count": 0})
			return
		}
		tx, err := p.db.BeginTx(r.Context(), nil)
		if err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
		defer tx.Rollback()
		rows, err := tx.QueryContext(r.Context(), `SELECT a.id,a.username,a.role_id,a.status::text,a.used_traffic,
			role.is_owner,role.disconnect_users_when_limited,role.disconnect_users_when_disabled
			FROM admins a JOIN admin_roles role ON role.id=a.role_id
			WHERE a.id=ANY($1) ORDER BY a.id FOR UPDATE OF a`, input.IDs)
		if err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
		targets := make([]bulkAdminTarget, 0, len(input.IDs))
		for rows.Next() {
			var target bulkAdminTarget
			if err := rows.Scan(&target.id, &target.username, &target.roleID, &target.status, &target.used,
				&target.isOwner, &target.disconnectLimited, &target.disconnectDisabled); err != nil {
				rows.Close()
				fail(w, http.StatusServiceUnavailable)
				return
			}
			targets = append(targets, target)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			fail(w, http.StatusServiceUnavailable)
			return
		}
		rows.Close()
		if len(targets) != len(input.IDs) {
			fail(w, http.StatusNotFound)
			return
		}
		currentID := mustAdminID(r)
		currentIsOwner := r.PathValue("isOwner") == "true"
		for _, target := range targets {
			if target.isOwner && !currentIsOwner {
				fail(w, http.StatusForbidden)
				return
			}
			if (action == "delete_admins" || action == "disable_admins") && target.id == currentID {
				fail(w, http.StatusForbidden)
				return
			}
			if action == "delete_admins" && target.isOwner {
				fail(w, http.StatusForbidden)
				return
			}
		}
		names := make([]string, 0, len(targets))
		for _, target := range targets {
			names = append(names, target.username)
		}
		changedNames := names
		switch action {
		case "delete_admins":
			if _, err = tx.ExecContext(r.Context(), "UPDATE users SET admin_id=NULL WHERE admin_id=ANY($1)", input.IDs); err == nil {
				for _, table := range []string{"api_keys", "passkey_challenges", "admin_passkeys", "admin_usage_logs", "admin_notification_reminders"} {
					if _, err = tx.ExecContext(r.Context(), "DELETE FROM "+table+" WHERE admin_id=ANY($1)", input.IDs); err != nil {
						break
					}
				}
			}
			if err == nil {
				_, err = tx.ExecContext(r.Context(), "DELETE FROM admins WHERE id=ANY($1)", input.IDs)
			}
		case "reset_admins":
			for _, target := range targets {
				if _, err = tx.ExecContext(r.Context(), "DELETE FROM admin_notification_reminders WHERE admin_id=$1 AND type='data_usage'", target.id); err != nil {
					break
				}
				if target.used > 0 {
					if _, err = tx.ExecContext(r.Context(), "INSERT INTO admin_usage_logs(admin_id,used_traffic_at_reset,reset_at) VALUES($1,$2,CURRENT_TIMESTAMP)", target.id, target.used); err != nil {
						break
					}
				}
				if _, err = tx.ExecContext(r.Context(), "UPDATE admins SET used_traffic=0,status=CASE WHEN status='limited' THEN 'active'::adminstatus ELSE status END,last_status_change=CASE WHEN status='limited' THEN CURRENT_TIMESTAMP ELSE last_status_change END WHERE id=$1", target.id); err != nil {
					break
				}
				if p.nodeSync && target.status == "limited" && target.disconnectLimited {
					if err = p.enqueueAdminUsers(r.Context(), tx, target.id); err != nil {
						break
					}
				}
			}
		case "disable_admins", "enable_admins":
			status := "active"
			if action == "disable_admins" {
				status = "disabled"
			}
			changedNames = []string{}
			for _, target := range targets {
				if target.status == status {
					continue
				}
				if _, err = tx.ExecContext(r.Context(), "UPDATE admins SET status=$1::adminstatus,last_status_change=CURRENT_TIMESTAMP WHERE id=$2", status, target.id); err != nil {
					break
				}
				changedNames = append(changedNames, target.username)
				if p.nodeSync && target.disconnectDisabled {
					if err = p.enqueueAdminUsers(r.Context(), tx, target.id); err != nil {
						break
					}
				}
			}
		case "disable_users", "activate_users", "delete_users":
			userIDs := []int64{}
			rows, err = tx.QueryContext(r.Context(), "SELECT id FROM users WHERE admin_id=ANY($1) ORDER BY id FOR UPDATE", input.IDs)
			if err == nil {
				for rows.Next() {
					var id int64
					if err = rows.Scan(&id); err != nil {
						break
					}
					userIDs = append(userIDs, id)
				}
				if err == nil {
					err = rows.Err()
				}
				rows.Close()
			}
			if err == nil && action == "disable_users" {
				_, err = tx.ExecContext(r.Context(), "UPDATE users SET status='disabled'::userstatus,edit_at=CURRENT_TIMESTAMP WHERE admin_id=ANY($1) AND status='active'", input.IDs)
			}
			if err == nil && action == "activate_users" {
				_, err = tx.ExecContext(r.Context(), "UPDATE users SET status='active'::userstatus,edit_at=CURRENT_TIMESTAMP WHERE admin_id=ANY($1) AND status='disabled'", input.IDs)
			}
			if err == nil && action == "delete_users" && len(userIDs) > 0 {
				_, err = tx.ExecContext(r.Context(), "DELETE FROM users_groups_association WHERE user_id=ANY($1)", userIDs)
				if err == nil {
					_, err = tx.ExecContext(r.Context(), "DELETE FROM users WHERE id=ANY($1)", userIDs)
				}
			}
			if err == nil && p.nodeSync {
				for _, id := range userIDs {
					if err = p.enqueue(tx, id, ""); err != nil {
						break
					}
				}
			}
		default:
			fail(w, http.StatusNotFound)
			return
		}
		if err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
		if err = tx.Commit(); err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
		reply(w, http.StatusOK, object{"admins": changedNames, "count": len(changedNames)})
	}
}

func (p *panel) enqueueAdminUsers(ctx context.Context, tx *sql.Tx, adminID int64) error {
	rows, err := tx.QueryContext(ctx, "SELECT id FROM users WHERE admin_id=$1 ORDER BY id", adminID)
	if err != nil {
		return err
	}
	ids := []int64{}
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
	for _, id := range ids {
		if err := p.enqueue(tx, id, ""); err != nil {
			return err
		}
	}
	return nil
}

func (p *panel) resetAdminUsage(w http.ResponseWriter, r *http.Request) {
	if !p.write {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	id, err := p.resolveAdminID(r)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, http.StatusNotFound)
		return
	}
	if err != nil {
		fail(w, http.StatusUnprocessableEntity)
		return
	}
	tx, err := p.db.BeginTx(r.Context(), nil)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	defer tx.Rollback()
	var roleID int64
	var used int64
	var status string
	var disconnectWhenLimited bool
	err = tx.QueryRowContext(r.Context(), `SELECT a.role_id,a.used_traffic,a.status::text,role.disconnect_users_when_limited
		FROM admins a JOIN admin_roles role ON role.id=a.role_id WHERE a.id=$1 FOR UPDATE OF a`, id).
		Scan(&roleID, &used, &status, &disconnectWhenLimited)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, http.StatusNotFound)
		return
	}
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	if roleID == 1 && r.PathValue("isOwner") != "true" {
		fail(w, http.StatusForbidden)
		return
	}
	if _, err = tx.ExecContext(r.Context(), "DELETE FROM admin_notification_reminders WHERE admin_id=$1 AND type='data_usage'", id); err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	if used > 0 {
		if _, err = tx.ExecContext(r.Context(), "INSERT INTO admin_usage_logs(admin_id,used_traffic_at_reset,reset_at) VALUES($1,$2,CURRENT_TIMESTAMP)", id, used); err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
	}
	_, err = tx.ExecContext(r.Context(), `UPDATE admins SET used_traffic=0,
		status=CASE WHEN status='limited' THEN 'active'::adminstatus ELSE status END,
		last_status_change=CASE WHEN status='limited' THEN CURRENT_TIMESTAMP ELSE last_status_change END
		WHERE id=$1`, id)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	if p.nodeSync && status == "limited" && disconnectWhenLimited {
		rows, queryErr := tx.QueryContext(r.Context(), "SELECT id FROM users WHERE admin_id=$1 ORDER BY id", id)
		if queryErr != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
		var userIDs []int64
		for rows.Next() {
			var userID int64
			if rows.Scan(&userID) != nil {
				rows.Close()
				fail(w, http.StatusServiceUnavailable)
				return
			}
			userIDs = append(userIDs, userID)
		}
		if rows.Err() != nil {
			rows.Close()
			fail(w, http.StatusServiceUnavailable)
			return
		}
		rows.Close()
		for _, userID := range userIDs {
			if err = p.enqueue(tx, userID, ""); err != nil {
				fail(w, http.StatusServiceUnavailable)
				return
			}
		}
	}
	if err = tx.Commit(); err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	var raw []byte
	err = p.db.QueryRowContext(r.Context(), "SELECT "+adminDetailsSQL+" FROM admins a JOIN admin_roles role ON role.id=a.role_id WHERE a.id=$1", id).Scan(&raw)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	reply(w, http.StatusOK, json.RawMessage(raw))
}

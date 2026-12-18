package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"net/http"

	"regexp"
	"strconv"
	"strings"
)

type subscriptionSettings struct {
	Rules           []struct{ Pattern, Target string }
	Manual          map[string]bool `json:"manual_sub_request"`
	Interval        json.RawMessage `json:"update_interval"`
	Title           string          `json:"profile_title"`
	Support         string          `json:"support_url"`
	DisableTemplate bool            `json:"disable_sub_template"`
}

func (s subscriptionSettings) target(r *http.Request) string {
	if f := r.PathValue("format"); f != "" {
		if !s.Manual[f] {
			return "block"
		}
		return f
	}
	for _, rule := range s.Rules {
		match, e := regexp.MatchString(rule.Pattern, r.UserAgent())
		if e != nil {
			return "block"
		}
		if match {
			return rule.Target
		}
	}
	return "block"
}

const downloadQuery = `SELECT u.username,u.proxy_settings,u.used_traffic,coalesce(u.data_limit,0),
 coalesce(floor(extract(epoch from u.expire))::bigint,0),s.subscription,
 u.status='active' AND a.status='active' AND (u.expire IS NULL OR u.expire>now())
 AND (coalesce(u.data_limit,0)=0 OR u.used_traffic<u.data_limit),
 u.id,u.hwid_limit,s.hwid,ar.hwid
 FROM users u JOIN admins a ON u.admin_id=a.id JOIN admin_roles ar ON ar.id=a.role_id
 CROSS JOIN settings s WHERE `

const permittedHosts = `SELECT ` + hostFields + `,inbound
 FROM hosts h JOIN inbounds i ON i.tag=h.inbound_tag
 JOIN LATERAL (
 SELECT elem AS inbound FROM core_configs c CROSS JOIN LATERAL jsonb_array_elements(c.config::jsonb->'inbounds') elem
 WHERE elem->>'tag'=h.inbound_tag AND NOT (h.inbound_tag=ANY(string_to_array(coalesce(c.exclude_inbound_tags,''),',')))
 ORDER BY c.sort_order,c.id LIMIT 1
 ) cfg ON true
 WHERE NOT coalesce(h.is_disabled,false) AND (coalesce(h.status,'')='' OR 'active'=ANY(string_to_array(h.status,',')))
 AND EXISTS (SELECT 1 FROM users_groups_association ug JOIN groups g ON g.id=ug.groups_id
 JOIN inbounds_groups_association ig ON ig.group_id=g.id WHERE ug.user_id=$1 AND NOT g.is_disabled AND ig.inbound_id=i.id)
 ORDER BY h.priority,h.id`

func (p *panel) download(w http.ResponseWriter, r *http.Request, id string, issued int64) {
	preview := r.PathValue("owner") != ""
	publicGET := !preview && r.Method == http.MethodGet
	write := publicGET && p.write && r.Header.Get("X-HWID") != ""
	opts := &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead}
	if write {
		opts = &sql.TxOptions{Isolation: sql.LevelReadCommitted}
	}
	tx, e := p.db.BeginTx(r.Context(), opts)
	if e != nil {
		fail(w, 503)
		return
	}
	defer tx.Rollback()
	var username string
	var credentials, settings []byte
	var used, total, expire int64
	var allowed sql.NullBool
	var userID int64
	var userLimit *int64
	var globalHWID, roleHWID []byte
	filter := validSubscription
	args := []any{id, issued}
	if preview {
		filter = "u.id=$1"
		args = args[:1]
		if r.PathValue("ownScope") == "true" {
			filter += " AND u.admin_id=$2"
			args = append(args, mustAdminID(r))
		}
	}
	query := downloadQuery + filter + " LIMIT 1"
	if write {
		query += " FOR UPDATE OF u"
	}
	e = tx.QueryRowContext(r.Context(), query, args...).Scan(&username, &credentials, &used, &total, &expire, &settings, &allowed, &userID, &userLimit, &globalHWID, &roleHWID)
	if e == sql.ErrNoRows {
		fail(w, 404)
		return
	}
	if e != nil {
		fail(w, 503)
		return
	}
	if !allowed.Bool && r.Method != http.MethodHead {
		fail(w, 403)
		return
	}
	var conf subscriptionSettings
	var keys map[string]struct{ Method, Password, ID string }
	if json.Unmarshal(settings, &conf) != nil || json.Unmarshal(credentials, &keys) != nil {
		fail(w, 503)
		return
	}
	if !preview && r.PathValue("format") == "" && strings.Contains(r.Header.Get("Accept"), "text/html") && !conf.DisableTemplate {
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(200)
			return
		}
		fail(w, 501)
		return
	}
	format := conf.target(r)
	if preview {
		format = r.PathValue("format")
	}
	switch format {
	case "links", "links_base64", "outline", "clash", "clash_meta", "sing_box", "xray":
	case "block":
		reply(w, 406, object{"detail": "Client not supported"})
		return
	default:
		fail(w, 501)
		return
	}
	if publicGET {
		hwid, valid := subscriptionHWID(r)
		if !valid {
			reply(w, 400, object{"detail": "Value error, X-HWID must be an ID of at most 256 characters without control characters"})
			return
		}
		manual := r.PathValue("format") != ""
		enabled, forced, limit, err := subscriptionHWIDPolicy(globalHWID, roleHWID, userLimit, manual)
		if err != nil {
			fail(w, 503)
			return
		}
		if enabled && forced && hwid == "" {
			reply(w, 403, object{"detail": "HWID header required"})
			return
		}
		if enabled && hwid != "" {
			if !write {
				fail(w, 503)
				return
			}
			registered, err := registerSubscriptionHWID(r.Context(), tx, userID, hwid, limit, r)
			if err != nil {
				fail(w, 503)
				return
			}
			if !registered {
				reply(w, 403, object{"detail": "Device limit reached"})
				return
			}
		}
		// Commit registration before rendering; a registered device remains
		// registered even if the client format subsequently fails.
		if write {
			if err := tx.Commit(); err != nil {
				fail(w, 503)
				return
			}
			tx, e = p.db.BeginTx(r.Context(), &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
			if e != nil {
				fail(w, 503)
				return
			}
			defer tx.Rollback()
		}
		if p.write && !manual {
			p.queueSubscriptionUpdate(userID, hwid, r)
		}
	}
	headers := w.Header()
	headers.Set("Cache-Control", "no-store")
	headers.Set("Subscription-Userinfo", fmt.Sprintf("upload=0; download=%d; total=%d; expire=%d", used, total, expire))
	headers.Set("Profile-Update-Interval", subscriptionInterval(conf.Interval))
	headers.Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte(conf.Title)))
	headers.Set("Support-URL", conf.Support)
	if r.Method == "HEAD" {
		w.WriteHeader(200)
		return
	}
	rows, e := tx.QueryContext(r.Context(), permittedHosts, id)
	if e != nil {
		fail(w, 503)
		return
	}
	defer rows.Close()
	var configs []connection
	candidates := 0
	for rows.Next() {
		var h host
		var inbound inboundConfig
		var hb, ib []byte
		if rows.Scan(&hb, &ib) != nil || json.Unmarshal(hb, &h) != nil || json.Unmarshal(ib, &inbound) != nil {
			fail(w, 503)
			return
		}
		k := keys[inbound.Protocol]
		for _, addr := range h.Address {
			candidates++
			if !validAddress(addr) {
				continue
			}
			c, ok := inbound.connection(h, addr, username, k.ID, k.Method, k.Password)
			if ok {
				configs = append(configs, c)
			}
		}
	}
	if rows.Err() != nil {
		fail(w, 503)
		return
	}
	rows.Close()
	if err := tx.Commit(); err != nil {
		fail(w, 503)
		return
	}
	if candidates > 0 && len(configs) == 0 {
		fail(w, 501)
		return
	}
	renderSubscription(w, format, configs)
}

type inboundConfig struct {
	Protocol string
	Port     json.RawMessage
	Settings struct{ Method, Password string }
	Stream   struct {
		Network, Security string
		WS                struct {
			Path, Host string
			Headers    map[string]string
		} `json:"wsSettings"`
	} `json:"streamSettings"`
}

func (i inboundConfig) connection(h host, addr, username, id, method, password string) (connection, bool) {
	// Do not silently drop peer verification requirements or unsupported transports.
	if h.Pin != nil && *h.Pin != "" || len(h.Verify) > 0 || len(h.ECH) > 0 || h.Cipher != nil && *h.Cipher != "" || len(h.Transport) > 0 || len(h.Mask) > 0 || len(h.Headers) > 0 || h.Route != nil && *h.Route != "" {
		return connection{}, false
	}
	port, _ := strconv.Atoi(strings.Trim(string(i.Port), `"`))
	if h.Port != nil {
		port = *h.Port
	}
	if port < 1 || port > 65535 {
		return connection{}, false
	}

	title := strings.ReplaceAll(h.Remark, "{USERNAME}", username)
	network := i.Stream.Network
	if network == "" || network == "raw" {
		network = "tcp"
	}
	if network != "tcp" && network != "ws" {
		return connection{}, false
	}
	security := i.Stream.Security
	if security == "" {
		security = "none"
	}
	if security != "none" && security != "tls" {
		return connection{}, false
	}
	if h.Security != "" && h.Security != "inbound_default" {
		security = h.Security
	}
	c := connection{protocol: i.Protocol, addr: addr, port: port, name: title, network: network, tls: security == "tls", id: id, password: password, method: method}
	switch i.Protocol {
	case "shadowsocks":
		if network != "tcp" || c.tls || method == "" || password == "" {
			return connection{}, false
		}
		if strings.HasPrefix(i.Settings.Method, "2022-") {
			if i.Settings.Password == "" {
				return connection{}, false
			}
			size := 32
			if strings.Contains(i.Settings.Method, "aes-128-gcm") {
				size = 16
			}
			if raw, e := base64.StdEncoding.DecodeString(password); e != nil || len(raw) != size {
				hash := sha256.Sum256([]byte(password))
				password = base64.StdEncoding.EncodeToString(hash[:size])
			}
			c.method = i.Settings.Method
			c.password = i.Settings.Password + ":" + password
		}
	case "vmess", "vless":
		if id == "" {
			return connection{}, false
		}
	case "trojan":
		if password == "" {
			return connection{}, false
		}
	default:
		return connection{}, false
	}
	if network == "ws" {
		c.path = i.Stream.WS.Path
		if h.Path != nil {
			c.path = *h.Path
		}
		c.host = i.Stream.WS.Host
		if c.host == "" {
			c.host = i.Stream.WS.Headers["Host"]
		}
		if len(h.Host) > 0 {
			c.host = h.Host[0]
		}
	}
	if c.tls {
		if len(h.SNI) > 0 {
			c.sni = h.SNI[0]
		}
		if h.Fingerprint != "none" {
			c.fp = h.Fingerprint
		}
		c.alpn = h.ALPN
		if h.SNIHost && c.sni != "" {
			c.host = c.sni
		}
	}
	return c, true
}

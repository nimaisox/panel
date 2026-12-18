package main

import (
	"bytes"
	"context"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"io/fs"
	"math"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

//go:embed app/templates/subscription/index.html
var defaultSubscriptionHTML string

type subscriptionApp struct {
	Name          string            `json:"name"`
	IconURL       string            `json:"icon_url"`
	ImportURL     string            `json:"import_url"`
	Description   map[string]string `json:"description"`
	Recommended   bool              `json:"recommended"`
	ShowWhenHWID  bool              `json:"show_when_hwid_enabled"`
	Platform      string            `json:"platform"`
	DownloadLinks []struct {
		Name     string `json:"name"`
		URL      string `json:"url"`
		Language string `json:"language"`
	} `json:"download_links"`
}
type customSubscriptionVariable struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type pageSubscriptionSettings struct {
	AllowBrowser    bool                         `json:"allow_browser_config"`
	DisableTemplate bool                         `json:"disable_sub_template"`
	Apps            []subscriptionApp            `json:"applications"`
	Announce        string                       `json:"announce"`
	AnnounceURL     string                       `json:"announce_url"`
	Title           string                       `json:"profile_title"`
	Support         string                       `json:"support_url"`
	Interval        json.RawMessage              `json:"update_interval"`
	Custom          []customSubscriptionVariable `json:"custom_variables"`
}

type subscriptionPageData struct {
	Username, Status, Strategy, Announce, AnnounceURL string
	Limit, Used, HoldDuration                         int64
	Expire, HoldTimeout                               *time.Time
	RemainingDays                                     int64
	Links                                             []string
	Apps                                              []subscriptionApp
}

func readableSubscriptionSize(size int64) string {
	if size <= 0 {
		return "0 B"
	}
	units := []string{"B", "KB", "MB", "GB", "TB", "PB", "EB"}
	v := float64(size)
	i := 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	s := strconv.FormatFloat(math.RoundToEven(v*100)/100, 'f', -1, 64)
	if !strings.Contains(s, ".") {
		s += ".0"
	}
	return s + " " + units[i]
}

func pageDate(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04:05")
}
func safeAnnouncement(s string) template.HTML {
	return template.HTML(strings.ReplaceAll(html.EscapeString(s), "\n", "<br>"))
}
func safeImportURL(s string) template.URL {
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	switch strings.ToLower(u.Scheme) {
	case "javascript", "data", "vbscript", "file":
		return ""
	}
	return template.URL(s)
}

func renderDefaultSubscriptionPage(data subscriptionPageData) ([]byte, error) {
	return renderSubscriptionHTML(defaultSubscriptionHTML, data)
}

// Accept only expressions present in the repository template. Never pass
// arbitrary template actions from an administrator through to Go.
var jinjaDirective = regexp.MustCompile(`(?s)\{\{.*?\}\}|\{%.*?%\}`)

func renderSubscriptionHTML(source string, data subscriptionPageData) ([]byte, error) {
	if source != defaultSubscriptionHTML {
		remainder := jinjaDirective.ReplaceAllStringFunc(source, func(tag string) string {
			if defaultPageReplacer.Replace(tag) == tag {
				return tag
			}
			return ""
		})
		if strings.Contains(remainder, "{{") || strings.Contains(remainder, "{%") || strings.Contains(remainder, "{#") {
			return nil, fmt.Errorf("unsupported Jinja directive")
		}
	}
	source = defaultPageReplacer.Replace(source)
	if strings.Contains(source, "{%") || strings.Contains(source, " | bytesformat") {
		return nil, fmt.Errorf("untranslated default subscription template")
	}
	t, err := template.New("subscription").Funcs(template.FuncMap{
		"size": readableSubscriptionSize, "datetime": pageDate, "announce": safeAnnouncement, "importURL": safeImportURL, "days": func(s int64) int64 { return s / 86400 },
		"statusClass": func(s string) string {
			if s == "on_hold" {
				return "on-hold"
			}
			return s
		},
	}).Parse(source)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err = t.Execute(&b, data); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

var subscriptionField = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_]*)\}`)

func formatSubscriptionText(s string, vars map[string]string) string {
	return subscriptionField.ReplaceAllStringFunc(s, func(field string) string {
		if value, ok := vars[field[1:len(field)-1]]; ok {
			return value
		}
		return "<missing>"
	})
}
func subscriptionInterval(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return "12"
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var n int
	if json.Unmarshal(raw, &n) == nil {
		return strconv.Itoa(n)
	}
	return "12"
}

func uniquePageLinks(configs []connection) []string {
	links := []string{}
	taken := map[string]bool{"Panel": true, "DIRECT": true, "REJECT": true}
	for _, c := range configs {
		base := c.name
		for n := 2; taken[c.name]; n++ {
			c.name = fmt.Sprintf("%s (%d)", base, n)
		}
		taken[c.name] = true
		links = append(links, c.link())
	}
	return links
}

func loadPageConnections(ctx context.Context, tx *sql.Tx, id string, username string, credentials []byte) ([]connection, error) {
	var keys map[string]struct{ Method, Password, ID string }
	if err := json.Unmarshal(credentials, &keys); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, permittedHosts, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	configs := []connection{}
	for rows.Next() {
		var h host
		var inbound inboundConfig
		var hb, ib []byte
		if err = rows.Scan(&hb, &ib); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(hb, &h); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(ib, &inbound); err != nil {
			return nil, err
		}
		k := keys[inbound.Protocol]
		for _, addr := range h.Address {
			if validAddress(addr) {
				if c, ok := inbound.connection(h, addr, username, k.ID, k.Method, k.Password); ok {
					configs = append(configs, c)
				}
			}
		}
	}
	return configs, rows.Err()
}

func subscriptionOptionalTimestamp(v any) *time.Time {
	if ptr, ok := v.(*string); ok && ptr != nil {
		if t, e := time.Parse(time.RFC3339Nano, *ptr); e == nil {
			return &t
		}
	}
	return nil
}
func subscriptionOptionalInt(v any) int64 {
	if ptr, ok := v.(*int64); ok && ptr != nil {
		return *ptr
	}
	return 0
}

// Browser and metadata endpoints never register devices or consume HWID
// slots. Expose links only when the reference browser/HWID policy allows it.
func (p *panel) subscriptionPage(w http.ResponseWriter, r *http.Request, id string, issued int64, key []byte) bool {
	path := r.PathValue("format")
	browser := path == "" && strings.Contains(r.Header.Get("Accept"), "text/html")
	if !browser && path != "raw" && path != "apps" {
		return false
	}
	ctx := r.Context()
	tx, err := p.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		fail(w, 503)
		return true
	}
	defer tx.Rollback()
	var raw, global, role, credentials, custom []byte
	var userLimit *int64
	var adminTemplate, adminTitle, adminSupport, adminName string
	var hold *int64
	var timeout *time.Time
	var canConnect bool
	err = tx.QueryRowContext(ctx, `SELECT s.subscription,s.hwid,coalesce(ar.hwid,'{}'::json),u.hwid_limit,u.proxy_settings,
 coalesce(a.sub_template,''),coalesce(a.profile_title,''),coalesce(a.support_url,''),coalesce(a.username,''),a.custom_variables,
 u.on_hold_expire_duration,u.on_hold_timeout,coalesce(a.status='active' AND u.status IN ('active','on_hold') AND (u.expire IS NULL OR u.expire>now()) AND (u.data_limit IS NULL OR u.data_limit=0 OR u.used_traffic<u.data_limit),false)
 FROM users u LEFT JOIN admins a ON u.admin_id=a.id LEFT JOIN admin_roles ar ON a.role_id=ar.id CROSS JOIN settings s WHERE `+validSubscription+" LIMIT 1", id, issued).
		Scan(&raw, &global, &role, &userLimit, &credentials, &adminTemplate, &adminTitle, &adminSupport, &adminName, &custom, &hold, &timeout, &canConnect)
	if err == sql.ErrNoRows {
		fail(w, 404)
		return true
	}
	if err != nil {
		fail(w, 503)
		return true
	}
	settings := pageSubscriptionSettings{AllowBrowser: true, Title: "Subscription", Support: "https://t.me/"}
	if json.Unmarshal(raw, &settings) != nil {
		fail(w, 503)
		return true
	}
	if browser && settings.DisableTemplate {
		return false
	}
	if browser && r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(200)
		return true
	}
	user, err := p.userObject(tx.QueryRowContext(ctx, userQuery+" WHERE "+validSubscription, id, issued), key)
	if err != nil {
		fail(w, 503)
		return true
	}
	enabled, forced, limit, err := subscriptionHWIDPolicy(global, role, userLimit, false)
	if err != nil {
		fail(w, 503)
		return true
	}
	globalSettings, _, err := resolveHWIDPolicy(global, role)
	if err != nil {
		fail(w, 503)
		return true
	}
	hwidEnabled := enabled && (forced || limit > 0)
	data := subscriptionPageData{Username: user["username"].(string), Status: user["status"].(string), Strategy: user["data_limit_reset_strategy"].(string),
		Limit: subscriptionOptionalInt(user["data_limit"]), Used: user["used_traffic"].(int64), Expire: subscriptionOptionalTimestamp(user["expire"]), HoldTimeout: timeout, Links: []string{}, Apps: []subscriptionApp{}}
	if hold != nil {
		data.HoldDuration = *hold
	}
	if data.Expire != nil {
		data.RemainingDays = int64(math.Floor(time.Until(*data.Expire).Hours() / 24))
	}
	// Use the canonical subscription URL constructed by the same token code.
	linkURL := user["subscription_url"].(string)
	vars := map[string]string{"USERNAME": data.Username, "ADMIN_USERNAME": adminName, "DATA_USAGE": readableSubscriptionSize(data.Used), "DATA_LIMIT": "∞", "DATA_LEFT": "∞", "USAGE_PERCENTAGE": "∞",
		"DAYS_LEFT": "∞", "TIME_LEFT": "∞", "EXPIRE_DATE": "∞", "JALALI_EXPIRE_DATE": "∞", "url": linkURL}
	vars["STATUS_EMOJI"] = map[string]string{"active": "✅", "expired": "⌛️", "limited": "🪫", "disabled": "❌", "on_hold": "🔌"}[data.Status]
	if data.Limit > 0 {
		vars["DATA_LIMIT"] = readableSubscriptionSize(data.Limit)
		vars["DATA_LEFT"] = readableSubscriptionSize(max(0, data.Limit-data.Used))
		vars["USAGE_PERCENTAGE"] = strconv.FormatFloat(math.RoundToEven(float64(data.Used)*10000/float64(data.Limit))/100, 'f', -1, 64)
	}
	if data.Expire != nil {
		vars["EXPIRE_DATE"] = data.Expire.UTC().Format("2006-01-02")
		vars["DAYS_LEFT"] = strconv.FormatInt(max(0, data.RemainingDays+1), 10)
	}
	if data.Status == "on_hold" && data.HoldDuration > 0 {
		vars["DAYS_LEFT"] = strconv.FormatInt(data.HoldDuration/86400, 10)
		vars["EXPIRE_DATE"] = "-"
		vars["JALALI_EXPIRE_DATE"] = "-"
	}
	var adminCustom []customSubscriptionVariable
	if len(custom) > 0 && json.Unmarshal(custom, &adminCustom) != nil {
		fail(w, 503)
		return true
	}
	for _, v := range append(settings.Custom, adminCustom...) {
		vars[v.Key] = formatSubscriptionText(v.Value, vars)
	}
	title := adminTitle
	if title == "" {
		title = settings.Title
	}
	if title == "" {
		title = "Subscription"
	}
	title = formatSubscriptionText(title, vars)
	vars["PROFILE_TITLE"] = title
	for _, a := range settings.Apps {
		if hwidEnabled && !a.ShowWhenHWID {
			continue
		}
		a.ImportURL = formatSubscriptionText(a.ImportURL, vars)
		if a.Description == nil {
			a.Description = map[string]string{}
		}
		if a.DownloadLinks == nil {
			a.DownloadLinks = []struct {
				Name     string `json:"name"`
				URL      string `json:"url"`
				Language string `json:"language"`
			}{}
		}
		data.Apps = append(data.Apps, a)
	}
	data.Announce = formatSubscriptionText(settings.Announce, vars)
	data.AnnounceURL = formatSubscriptionText(settings.AnnounceURL, vars)
	if path == "apps" {
		reply(w, 200, data.Apps)
		return true
	}
	if settings.AllowBrowser && (!hwidEnabled || !globalSettings.RequireManual) && canConnect {
		configs, err := loadPageConnections(ctx, tx, id, data.Username, credentials)
		if err != nil {
			fail(w, 503)
			return true
		}
		data.Links = uniquePageLinks(configs)
	}
	if path == "raw" {
		for _, k := range []string{"proxy_settings", "note", "admin", "subscription_url", "auto_delete_in_days"} {
			delete(user, k)
		}
		user["ip"] = nil
		user["on_hold_expire_duration"] = hold
		user["on_hold_timeout"] = timeout
		var expiry int64
		if data.Expire != nil {
			expiry = data.Expire.Unix()
		}
		if adminSupport == "" {
			adminSupport = settings.Support
		}
		headers := object{"content-disposition": fmt.Sprintf("attachment; filename=%q", data.Username), "profile-web-page-url": r.URL.String(), "support-url": adminSupport, "profile-title": "base64:" + base64.StdEncoding.EncodeToString([]byte(title)),
			"profile-update-interval": subscriptionInterval(settings.Interval), "subscription-userinfo": fmt.Sprintf("upload=0; download=%d; total=%d; expire=%d", data.Used, data.Limit, expiry), "announce": "base64:" + base64.StdEncoding.EncodeToString([]byte(data.Announce)), "announce-url": data.AnnounceURL, "Cache-Control": "no-store"}
		reply(w, 200, object{"body": object{"user": user, "links": data.Links, "announce": data.Announce, "announce_url": data.AnnounceURL, "apps": data.Apps}, "headers": headers})
		return true
	}
	// Do not ignore a configured custom template or execute arbitrary Go code.
	configured := adminTemplate
	if configured == "" {
		configured = os.Getenv("SUBSCRIPTION_PAGE_TEMPLATE")
	}
	if configured == "" {
		configured = "subscription/index.html"
	}
	source, err := subscriptionTemplateSource(configured)
	if err != nil {
		fail(w, 501)
		return true
	}
	content, err := renderSubscriptionHTML(source, data)
	if err != nil {
		fail(w, 501)
		return true
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(200)
	w.Write(content)
	return true
}

var defaultPageReplacer = strings.NewReplacer(
	"{{ user.username }}",
	"{{.Username}}",
	"{% if announce %}",
	"{{if .Announce}}",
	"{{ announce | replace('\\n', '<br>' | safe) }}",
	"{{announce .Announce}}",
	"{% if announce_url %}",
	"{{if .AnnounceURL}}",
	"{{ announce_url }}",
	"{{.AnnounceURL}}",
	"{% endif %}",
	"{{end}}",
	"{% if user.status.value == 'active' %}",
	"{{if eq .Status \"active\"}}",
	"{% elif user.status.value == 'limited' %}",
	"{{else if eq .Status \"limited\"}}",
	"{% elif user.status.value == 'on_hold' %}",
	"{{else if eq .Status \"on_hold\"}}",
	"{% elif user.status.value == 'expired' %}",
	"{{else if eq .Status \"expired\"}}",
	"{% elif user.status.value == 'disabled' %}",
	"{{else if eq .Status \"disabled\"}}",
	"{{ user.status.value }}",
	"{{.Status}}",
	"{% if not user.data_limit %}",
	"{{if not .Limit}}",
	"{% else %}",
	"{{else}}",
	"{{ user.data_limit | bytesformat }}",
	"{{size .Limit}}",
	"{{ user.used_traffic | bytesformat }}",
	"{{size .Used}}",
	"{% if user.data_limit_reset_strategy != 'no_reset' %}",
	"{{if ne .Strategy \"no_reset\"}}",
	"{{ user.data_limit_reset_strategy.value }}",
	"{{.Strategy}}",
	"{% if user.status.value == 'on_hold' %}",
	"{{if eq .Status \"on_hold\"}}",
	"{% if not user.on_hold_expire_duration %}",
	"{{if not .HoldDuration}}",
	"{{ (user.on_hold_expire_duration / 86400) | int }}",
	"{{days .HoldDuration}}",
	"{% if not user.expire %}",
	"{{if not .Expire}}",
	"{% set current_datetime = now() %}",
	"",
	"{% set remaining_days = ((user.expire - current_datetime).days) %}",
	"",
	"{{ user.expire | datetime }}",
	"{{datetime .Expire}}",
	"{{ remaining_days | int }}",
	"{{.RemainingDays}}",
	"{% if user.on_hold_timeout %}",
	"{{if .HoldTimeout}}",
	"{{ user.on_hold_timeout | datetime }}",
	"{{datetime .HoldTimeout}}",
	"{% if user.status in ('active','on_hold') %}",
	"{{if or (eq .Status \"active\") (eq .Status \"on_hold\")}}",
	"{% for link in links %}",
	"{{range .Links}}",
	"{{ link }}",
	"{{.}}",
	"{% endfor %}",
	"{{end}}",
	"{% if apps %}",
	"{{if .Apps}}",
	"{% for app in apps %}",
	"{{range .Apps}}",
	"{% if app.icon_url %}",
	"{{if .IconURL}}",
	"{{ app.icon_url }}",
	"{{.IconURL}}",
	"{{ app.name }}",
	"{{.Name}}",
	"{% if app.recommended %}",
	"{{if .Recommended}}",
	"{% if app.platform %}",
	"{{if .Platform}}",
	"{{ app.platform.value }}",
	"{{.Platform}}",
	"{% if app.description[\"en\"] %}",
	"{{if index .Description \"en\"}}",
	"{{ app.description[\"en\"] }}",
	"{{index .Description \"en\"}}",
	"{% if app.download_links %}",
	"{{if .DownloadLinks}}",
	"{% for link in app.download_links %}",
	"{{range .DownloadLinks}}",
	"{% if link.language.value == 'en' %}",
	"{{if eq .Language \"en\"}}",
	"{{ link.url }}",
	"{{.URL}}",
	"{{ link.name }}",
	"{{.Name}}",
	"{% if app.import_url %}",
	"{{if .ImportURL}}",
	"{{ app.import_url }}",
	"{{importURL .ImportURL}}",
)

func subscriptionTemplateSource(name string) (string, error) {
	if !fs.ValidPath(name) || !strings.HasSuffix(name, ".html") {
		return "", fs.ErrInvalid
	}
	if dir := os.Getenv("CUSTOM_TEMPLATES_DIRECTORY"); dir != "" {
		root, err := os.OpenRoot(dir)
		if err == nil {
			defer root.Close()
			b, e := root.ReadFile(name)
			if e == nil {
				return string(b), nil
			}
			if !os.IsNotExist(e) {
				return "", e
			}
		} else if !os.IsNotExist(err) {
			return "", err
		}
	}
	if name == "subscription/index.html" {
		return defaultSubscriptionHTML, nil
	}
	return "", fs.ErrNotExist
}

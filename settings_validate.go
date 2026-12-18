package main

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

var settingsEnums = map[string]string{
	"Language":            "fa en ru zh",
	"Platform":            "android ios windows macos linux appletv androidtv",
	"ConfigFormat":        "links links_base64 xray wireguard sing_box clash clash_meta outline block",
	"HeaderPlacement":     "header body_start body_end",
	"OnHoldTimeoutAction": "activate disable delete",
	"RunMethod":           "webhook long-polling",
	"ShadowsocksMethods":  "aes-128-gcm aes-256-gcm chacha20-ietf-poly1305 xchacha20-poly1305",
}

func (f settingField) parse(v any) (any, bool) {
	if v == nil {
		return nil, strings.HasSuffix(f.kind, "?")
	}
	k := strings.TrimSuffix(f.kind, "?")
	if strings.HasPrefix(k, "[]") {
		a, ok := v.([]any)
		if !ok {
			return nil, false
		}
		f.kind = k[2:]
		for i, x := range a {
			y, valid := f.parse(x)
			if !valid {
				return nil, false
			}
			a[i] = y
		}
		return a, true
	}
	if f.model != "" {
		obj, ok := v.(object)
		if !ok {
			return nil, false
		}
		return normalizeSetting(f.model, obj)
	}
	switch k {
	case "bool":
		switch strings.ToLower(fmt.Sprint(v)) {
		case "1", "true", "t", "on", "yes", "y":
			return true, true
		case "0", "false", "f", "off", "no", "n":
			return false, true
		}
		return nil, false
	case "int":
		n, err := strconv.Atoi(strings.TrimSpace(fmt.Sprint(v)))
		return n, err == nil && (f.min < 0 || n >= f.min) && (f.max < 0 || n <= f.max)
	case "map", "translations":
		m, ok := v.(object)
		if k == "translations" {
			for lang, val := range m {
				if _, yes := val.(string); !yes || !slices.Contains(strings.Fields(settingsEnums["Language"]), lang) {
					return nil, false
				}
			}
		}
		return m, ok
	case "str":
		s, ok := v.(string)
		return s, ok && (f.max < 0 || utf8.RuneCountInString(s) <= f.max)
	}
	s, ok := v.(string)
	return s, ok && slices.Contains(strings.Fields(settingsEnums[k]), s)
}

var variableName = regexp.MustCompile("^[A-Z][A-Z0-9_]{0,63}$")
var telegramToken = regexp.MustCompile("^[0-9]{8,12}:[A-Za-z0-9_-]{35}$")
var settingsProxy = regexp.MustCompile(`^(http|https|socks4|socks5)://([^\s:@]+:[^\s:@]+@)?[a-zA-Z0-9.-]+:[0-9]{1,5}$`)
var reservedSettingsKeys = strings.Fields("SERVER_IP SERVER_IPV6 USERNAME DATA_USAGE DATA_LIMIT DATA_LEFT DAYS_LEFT EXPIRE_DATE JALALI_EXPIRE_DATE TIME_LEFT STATUS_EMOJI USAGE_PERCENTAGE ADMIN_USERNAME PROFILE_TITLE PROTOCOL TRANSPORT URL FORMAT")

func thresholds(v any) (any, bool) {
	var values []any
	switch x := v.(type) {
	case nil:
	case []any:
		values = x
	case string:
		for _, s := range strings.Split(x, ",") {
			if strings.TrimSpace(s) != "" {
				values = append(values, s)
			}
		}
	default:
		values = []any{x}
	}
	var seen [101]bool
	for _, item := range values {
		n, err := strconv.Atoi(strings.TrimSpace(fmt.Sprint(item)))
		if err != nil || n < 1 || n > 100 {
			return nil, false
		}
		seen[n] = true
	}
	out := []any{}
	for n, ok := range seen {
		if ok {
			out = append(out, n)
		}
	}
	return out, true
}

func normalizeSetting(model string, input object) (object, bool) {
	out := object{}
	for key, f := range settingModels[model] {
		v, present := input[key]
		if !present {
			v = f.fallback
		}
		if model == "CustomVariable" && key == "key" {
			v = projectSettings(model, input).(object)["key"]
		}
		var ok bool
		if key == "usage_limit_warning_percentages" {
			v, ok = thresholds(v)
		} else {
			v, ok = f.parse(v)
		}
		if !ok {
			return nil, false
		}
		if key == "proxy_url" && v != nil {
			if v == "" {
				v = nil
			} else if !settingsProxy.MatchString(v.(string)) {
				return nil, false
			}
		}
		if key == "discord_webhook_url" && v != nil && v != "" {
			u, err := url.Parse(v.(string))
			if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Hostname(), "discord.com") {
				return nil, false
			}
		}
		out[key] = v
	}
	has := func(k string) bool { return out[k] != nil && out[k] != "" && out[k] != 0 }
	switch model {
	case "Telegram":
		for _, k := range []string{"webhook_url", "mini_app_web_url"} {
			if has(k) {
				s := out[k].(string)
				if !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") {
					return nil, false
				}
			}
		}
		if has("token") && !telegramToken.MatchString(out["token"].(string)) {
			return nil, false
		}
		if out["enable"] == true && (!has("token") || out["method"] == "webhook" && (!has("webhook_url") || !has("webhook_secret"))) {
			return nil, false
		}
	case "Webhook":
		if out["enable"] == true && len(out["webhooks"].([]any)) == 0 {
			return nil, false
		}
	case "NotificationSettings":
		if out["notify_discord"] == true && !has("discord_webhook_url") || out["notify_telegram"] == true && (!has("telegram_api_token") || !has("telegram_chat_id")) {
			return nil, false
		}
	case "CleanupSettings":
		last := 0
		for _, k := range []string{"usage_rollup_hourly_after_days", "usage_rollup_half_day_after_days", "usage_rollup_daily_after_days"} {
			if n, ok := out[k].(int); ok {
				if n <= last {
					return nil, false
				}
				last = n
			}
		}
	case "Application":
		if has("import_url") && !strings.Contains(out["import_url"].(string), "{url}") {
			return nil, false
		}
	case "CustomVariable":
		key := out["key"].(string)
		if !variableName.MatchString(key) || slices.Contains(reservedSettingsKeys, key) {
			return nil, false
		}
	case "Subscription":
		out["url_prefix"] = strings.Trim(out["url_prefix"].(string), "/")
		seen := map[string]bool{}
		for _, a := range out["applications"].([]any) {
			app := a.(object)
			if app["recommended"] == true {
				key := fmt.Sprint(app["platform"], app["show_when_hwid_enabled"])
				if seen[key] {
					return nil, false
				}
				seen[key] = true
			}
		}
	}
	if vars, ok := out["custom_variables"].([]any); ok {
		seen := map[any]bool{}
		for _, item := range vars {
			key := item.(object)["key"]
			if seen[key] {
				return nil, false
			}
			seen[key] = true
		}
	}
	return out, true
}

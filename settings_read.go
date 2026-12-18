package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
)

type settingField struct {
	model    string
	fallback any
	kind     string
	min, max int
}

// Project only model fields. Keep arbitrary maps (e.g. response_headers)
// intact and avoid rounding large integer identifiers through float64.
func projectSettings(model string, value any) any {
	if model == "" || value == nil {
		return value
	}
	if items, ok := value.([]any); ok {
		for i, item := range items {
			items[i] = projectSettings(model, item)
		}
		return items
	}
	input, _ := value.(map[string]any)
	out := make(map[string]any)
	for name, field := range settingModels[model] {
		v, ok := input[name]
		if !ok {
			v = field.fallback
		}
		out[name] = projectSettings(field.model, v)
	}
	if model == "CustomVariable" {
		if k, ok := out["key"].(string); ok {
			k = strings.TrimSpace(k)
			if strings.HasPrefix(k, "{") && strings.HasSuffix(k, "}") {
				k = strings.TrimSpace(k[1 : len(k)-1])
			}
			out["key"] = strings.ToUpper(k)
		}
	}
	return out
}

func (p *panel) settingsResponse(w http.ResponseWriter, r *http.Request) {
	var raw []byte
	if err := p.db.QueryRowContext(r.Context(), "SELECT row_to_json(s) FROM settings s ORDER BY id LIMIT 1").Scan(&raw); err != nil {
		fail(w, 503)
		return
	}
	var input map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&input); err != nil {
		fail(w, 503)
		return
	}
	reply(w, 200, projectSettings("SettingsSchema", input))
}

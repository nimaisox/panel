package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Only general uses exclude_unset semantics. Preserve unrecognized stored
// fields but ignore unrecognized request fields, including nested ones.
func mergeGeneral(model string, stored, patch, parsed object) object {
	if stored == nil {
		stored = object{}
	}
	for key, field := range settingModels[model] {
		v, sent := patch[key]
		if !sent {
			continue
		}
		old, exists := stored[key].(object)
		if sub, ok := v.(object); ok && exists && field.model != "" {
			stored[key] = mergeGeneral(field.model, old, sub, parsed[key].(object))
		} else {
			stored[key] = parsed[key]
		}
	}
	return stored
}

func omitSettingNulls(model string, m object) {
	for k, f := range settingModels[model] {
		if m[k] == nil {
			delete(m, k)
			continue
		}
		if f.model == "" {
			continue
		}
		switch v := m[k].(type) {
		case object:
			omitSettingNulls(f.model, v)
		case []any:
			for _, item := range v {
				omitSettingNulls(f.model, item.(object))
			}
		}
	}
}

func applySettings(stored, patch object) (object, int) {
	changes, ok := normalizeSetting("SettingsSchema", patch)
	if !ok {
		return nil, 422
	}
	if g, ok := changes["general"].(object); ok {
		sent := patch["general"].(object)
		if vars := g["custom_variables"]; vars != nil {
			sub, provided := changes["subscription"].(object)
			if !provided {
				current, _ := stored["subscription"].(object)
				sub, ok = normalizeSetting("Subscription", current)
				if !ok {
					return nil, 503
				}
			}
			sub["custom_variables"] = vars
			changes["subscription"] = sub
			delete(sent, "custom_variables")
		}
		old, _ := stored["general"].(object)
		merged := mergeGeneral("General", old, sent, g)
		if _, valid := normalizeSetting("General", merged); !valid {
			return nil, 400
		}
		changes["general"] = merged
	}
	for key, val := range changes {
		if val == nil {
			delete(changes, key)
			continue
		}
		if key != "general" {
			omitSettingNulls(settingModels["SettingsSchema"][key].model, val.(object))
		}
		stored[key] = val
	}
	return changes, 200
}

func (p *panel) modifySettings(w http.ResponseWriter, r *http.Request) {
	d := json.NewDecoder(r.Body)
	d.UseNumber()
	var patch object
	if d.Decode(&patch) != nil || patch == nil || d.Decode(new(any)) != io.EOF {
		fail(w, 422)
		return
	}
	ctx := r.Context()
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		fail(w, 503)
		return
	}
	defer tx.Rollback()
	var raw []byte
	var id int64
	if err = tx.QueryRowContext(ctx, "SELECT id,row_to_json(s) FROM settings s ORDER BY id LIMIT 1 FOR UPDATE").Scan(&id, &raw); err != nil {
		fail(w, 503)
		return
	}
	var stored object
	d = json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&stored) != nil {
		fail(w, 503)
		return
	}
	changes, status := applySettings(stored, patch)
	if status != 200 {
		fail(w, status)
		return
	}
	args := []any{id}
	var sets []string
	// Column names come exclusively from the static schema.
	for key := range settingModels["SettingsSchema"] {
		if val, ok := changes[key]; ok {
			data, err := json.Marshal(val)
			if err != nil {
				fail(w, 503)
				return
			}
			args = append(args, string(data))
			sets = append(sets, fmt.Sprintf("%s=$%d::json", key, len(args)))
		}
	}
	if len(sets) > 0 {
		if _, err = tx.ExecContext(ctx, "UPDATE settings SET "+strings.Join(sets, ",")+" WHERE id=$1", args...); err != nil {
			fail(w, 503)
			return
		}
	}
	result := projectSettings("SettingsSchema", stored).(object)
	g, _ := result["general"].(object)
	sub, _ := result["subscription"].(object)
	if g != nil && sub != nil {
		g["custom_variables"] = sub["custom_variables"]
	}
	if tx.Commit() != nil {
		fail(w, 503)
		return
	}
	reply(w, 200, result)
}

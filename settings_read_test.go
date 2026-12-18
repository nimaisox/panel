package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSettingsProjection(t *testing.T) {
	raw := `{"id":1,"general":{},"notification_enable":{},"notification_settings":{"telegram_chat_id":9007199254740993},"subscription":{"rules":[],"response_headers":{"X-Flag":false},"custom_variables":[{"key":" {test} ","private":true}]}}`
	d := json.NewDecoder(strings.NewReader(raw))
	d.UseNumber()
	var in map[string]any
	if err := d.Decode(&in); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(projectSettings("SettingsSchema", in))
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{`"telegram_chat_id":9007199254740993`, `"custom_variables":null`, `"custom_variables":[{"key":"TEST","value":""}]`, `"X-Flag":false`, `"record_node_usage":true`, `"status_change":true`, `"cleanup":null`} {
		if !strings.Contains(string(b), part) {
			t.Errorf("missing %s", part)
		}
	}
	if strings.Contains(string(b), `"id":`) || strings.Contains(string(b), "private") {
		t.Fatal("unexpected fields")
	}
}

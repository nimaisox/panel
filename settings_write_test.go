package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func settingsFixture(t *testing.T, raw string) object {
	t.Helper()
	var m object
	d := json.NewDecoder(strings.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestSettingsMerge(t *testing.T) {
	stored := settingsFixture(t, `{"general":{"usage":{"record_node_stats":true},"legacy":123},"subscription":{"rules":[],"profile_title":"keep"},"hwid":{"max_limit":12}}`)
	patch := settingsFixture(t, `{"general":{"usage":{"record_node_usage":false},"custom_variables":[{"key":" {foo} "}],"ignored":true},"hwid":{"enabled":false},"telegram":null,"id":2}`)
	changes, status := applySettings(stored, patch)
	if status != 200 || len(changes) != 3 {
		t.Fatal(changes, status)
	}
	g := changes["general"].(object)
	usage := g["usage"].(object)
	if usage["record_node_stats"] != true || usage["record_node_usage"] != false || g["legacy"] == nil || g["ignored"] != nil || g["custom_variables"] != nil {
		t.Fatal(g)
	}
	sub := changes["subscription"].(object)
	if sub["profile_title"] != "keep" || sub["custom_variables"].([]any)[0].(object)["key"] != "FOO" {
		t.Fatal(sub)
	}
	hw := changes["hwid"].(object)
	if _, found := hw["max_limit"]; found || hw["enabled"] != false {
		t.Fatal(hw)
	}
}

func TestInvalidSettings(t *testing.T) {
	for _, raw := range []string{
		`{"general":{"usage":null}}`, `{"general":{"node_health":{"probe_timeout":0}}}`,
		`{"general":{"custom_variables":[{"key":"username"}]}}`,
		`{"subscription":{"rules":[],"custom_variables":[{"key":"foo"},{"key":"{FOO}"}]}}`,
		`{"subscription":{"rules":[{"pattern":"test","target":"bad"}]}}`,
		`{"webhook":{"enable":true,"timeout":1,"recurrent":1}}`,
		`{"notification_settings":{"notify_telegram":true,"max_retries":2}}`,
		`{"telegram":{"enable":true}}`, `{"hwid":{"max_limit":-1}}`,
		`{"cleanup":{"usage_rollup_hourly_after_days":4,"usage_rollup_daily_after_days":4}}`,
	} {
		if _, code := applySettings(object{}, settingsFixture(t, raw)); code != 422 {
			t.Errorf("%s returned %d", raw, code)
		}
	}
}

func TestSettingsTransaction(t *testing.T) {
	dsn := testDB(t)
	if err := initialize(dsn, "admin", "sample-pass-1234"); err != nil {
		t.Fatal(err)
	}
	db, err := database(dsn, true)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	p := &panel{db: db}
	put := func(raw string, status int) {
		w := httptest.NewRecorder()
		p.modifySettings(w, httptest.NewRequest("PUT", "/api/settings", strings.NewReader(raw)))
		if w.Code != status {
			t.Fatalf("status %d", w.Code)
		}
	}
	put(`{"general":{"stop_nodes_on_shutdown":false}}`, 200)
	put(`{"general":{"usage":{"record_node_stats":true}}}`, 200)
	put(`{"general":{"stop_nodes_on_shutdown":true},"hwid":{"min_limit":-2}}`, 422)
	var stop, stats bool
	if err := db.QueryRow("SELECT general->>'stop_nodes_on_shutdown', general#>>'{usage,record_node_stats}' FROM settings").Scan(&stop, &stats); err != nil || stop || !stats {
		t.Fatal(stop, stats, err)
	}
}

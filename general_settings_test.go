package main

import "testing"

func TestGeneralSettingsDefaults(t *testing.T) {
	g, err := readGeneralSettings([]byte(`{"usage":{"record_node_usage":false},"node_health":{"fail_threshold":7},"custom_variables":[{"key":"STALE"}]}`), []byte(`[{"key":"CURRENT","value":"demo"}]`))
	if err != nil || g.Usage.NodeUsage || g.Health.Fail != 7 || g.Health.Recover != 2 || !g.Stop || len(g.Variables) != 1 || g.Variables[0].Key != "CURRENT" {
		t.Fatal(g, err)
	}
}

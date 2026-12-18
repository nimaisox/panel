package main

import (
	"encoding/json"
	"net/http"
)

// Match General.model_validate, including defaults for newly added fields.
// Only the public general section is exposed to settings.read_general.
type generalSettings struct {
	Method        string                       `json:"default_method"`
	TimeoutAction string                       `json:"on_hold_timeout_action"`
	Variables     []customSubscriptionVariable `json:"custom_variables"`
	Usage         struct {
		NodeUsage bool `json:"record_node_usage"`
		NodeStats bool `json:"record_node_stats"`
		Clean     bool `json:"reset_usage_clean_chart_data"`
		Outbound  bool `json:"record_outbound_usage"`
	} `json:"usage"`
	Health struct {
		Fail    int `json:"fail_threshold"`
		Recover int `json:"recover_threshold"`
		Timeout int `json:"probe_timeout"`
		Backoff int `json:"max_backoff"`
	} `json:"node_health"`
	Stop bool `json:"stop_nodes_on_shutdown"`
}

func readGeneralSettings(raw, variables []byte) (generalSettings, error) {
	g := generalSettings{Method: "chacha20-ietf-poly1305", TimeoutAction: "activate", Stop: true}
	g.Usage.NodeUsage = true
	g.Health.Fail, g.Health.Recover, g.Health.Timeout, g.Health.Backoff = 3, 2, 5, 60
	if err := json.Unmarshal(raw, &g); err != nil {
		return g, err
	}
	g.Variables = []customSubscriptionVariable{}
	if len(variables) > 0 {
		if err := json.Unmarshal(variables, &g.Variables); err != nil {
			return g, err
		}
	}
	return g, nil
}

func (p *panel) generalSettingsResponse(w http.ResponseWriter, r *http.Request) {
	var raw, vars []byte
	if err := p.db.QueryRowContext(r.Context(), "SELECT general,subscription->'custom_variables' FROM settings ORDER BY id LIMIT 1").Scan(&raw, &vars); err != nil {
		fail(w, 503)
		return
	}
	g, err := readGeneralSettings(raw, vars)
	if err != nil {
		fail(w, 503)
		return
	}
	reply(w, 200, g)
}

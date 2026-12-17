package main

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

type host struct {
	RandomAgent bool              `json:"random_user_agent"`
	SNIHost     bool              `json:"use_sni_as_host"`
	Headers     map[string]string `json:"http_headers"`
	Verify      []string          `json:"verify_peer_cert_by_name"`
	Pin         *string           `json:"pinned_peer_cert_sha256"`
	Cipher      *string           `json:"cipher_suites"`
	Route       *string           `json:"vless_route"`
	ECH         object            `json:"ech"`
	Transport   object            `json:"transport_settings"`
	Noise       object            `json:"noise_settings"`
	Mux         object            `json:"mux_settings"`
	Mask        object            `json:"final_mask_settings"`
	Fragment    object            `json:"fragment_settings"`
	Templates   object            `json:"subscription_templates"`

	ID          int64    `json:"id"`
	Remark      string   `json:"remark"`
	Address     []string `json:"address"`
	Tag         string   `json:"inbound_tag"`
	Port        *int     `json:"port"`
	Priority    int      `json:"priority"`
	Disabled    bool     `json:"is_disabled"`
	Security    string   `json:"security"`
	SNI         []string `json:"sni"`
	Host        []string `json:"host"`
	Path        *string  `json:"path"`
	Status      []string `json:"status"`
	Fingerprint string   `json:"fingerprint"`
	ALPN        []string `json:"alpn"`
	Insecure    *bool    `json:"allowinsecure"`
}

var hostname = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$`)

func validAddress(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	return hostname.MatchString(s)
}
func (h *host) valid() bool {
	if h.Security == "" {
		h.Security = "inbound_default"
	}
	if h.Fingerprint == "" {
		h.Fingerprint = "none"
	}
	if h.Tag == "" || h.Remark == "" || len(h.Address) == 0 || h.Port != nil && (*h.Port < 1 || *h.Port > 65535) {
		return false
	}
	for _, a := range h.Address {
		if !validAddress(a) {
			return false
		}
	}
	for _, s := range h.Status {
		switch s {
		case "active", "limited", "expired", "on_hold", "disabled":
		default:
			return false
		}
	}
	return true
}

const hostFields = `(to_jsonb(h)-'wireguard_overrides') || jsonb_build_object(
 'address',string_to_array(h.address,','),'sni',string_to_array(coalesce(h.sni,''),','),
 'host',string_to_array(coalesce(h.host,''),','),'status',string_to_array(coalesce(h.status,''),','),
 'verify_peer_cert_by_name',string_to_array(coalesce(h.verify_peer_cert_by_name,''),','),
 'is_disabled',coalesce(h.is_disabled,false),'alpn',string_to_array(coalesce(nullif(h.alpn,'none'),''),','))`

func (p *panel) hostRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/hosts", p.protected(p.hostList))
	m.HandleFunc("GET /api/host/{hostID}", p.protected(p.hostList))
	if p.write {
		m.HandleFunc("PUT /api/hosts", p.protected(p.editHost))
		for _, action := range []string{"enable", "disable", "delete"} {
			m.HandleFunc("POST /api/hosts/bulk/"+action, p.protected(func(w http.ResponseWriter, r *http.Request) { p.hostAction(w, r, action) }))
		}

		for _, route := range []string{"POST /api/host/{$}", "POST /api/host", "PUT /api/host/{hostID}", "DELETE /api/host/{hostID}"} {
			m.HandleFunc(route, p.protected(p.editHost))
		}
	}
}

func (p *panel) hostList(w http.ResponseWriter, r *http.Request) {
	var ids []int64
	q := r.URL.Query()
	item := r.PathValue("hostID")
	if item != "" {
		q.Set("ids", item)
		q.Del("offset")
		q.Del("limit")
	}
	for _, s := range q["ids"] {
		n, e := strconv.ParseInt(s, 10, 64)
		if e != nil {
			fail(w, 422)
			return
		}
		ids = append(ids, n)
	}
	var limit, offset int
	for k, d := range map[string]*int{"limit": &limit, "offset": &offset} {
		if q.Has(k) {
			n, e := strconv.Atoi(q.Get(k))
			if e != nil || n < 0 {
				fail(w, 422)
				return
			}
			*d = n
		}
	}
	rows, e := p.db.QueryContext(r.Context(), "SELECT "+hostFields+` FROM hosts h WHERE $1::bigint[] IS NULL OR h.id=ANY($1) ORDER BY priority,id LIMIT nullif($2::bigint,0) OFFSET $3`, ids, limit, offset)
	if e != nil {
		fail(w, 503)
		return
	}
	defer rows.Close()
	data := []json.RawMessage{}
	for rows.Next() {
		var raw []byte
		if rows.Scan(&raw) != nil {
			fail(w, 503)
			return
		}
		data = append(data, raw)
	}
	if rows.Err() != nil {
		fail(w, 503)
		return
	}
	if item != "" {
		if len(data) == 0 {
			fail(w, 404)
			return
		}
		reply(w, 200, data[0])
		return
	}
	reply(w, 200, data)
}

func (p *panel) editHost(w http.ResponseWriter, r *http.Request) {
	if r.Method == "DELETE" {
		p.hostAction(w, r, "delete")
		return
	}
	batch := r.URL.Path == "/api/hosts"
	hosts := make([]host, 1)
	if batch {
		if !decode(w, r, &hosts) || len(hosts) == 0 {
			fail(w, 422)
			return
		}
	} else {
		if !decode(w, r, &hosts[0]) {
			fail(w, 422)
			return
		}
		hosts[0].ID = 0
		if r.Method == "PUT" {
			n, e := strconv.ParseInt(r.PathValue("hostID"), 10, 64)
			if e != nil || n <= 0 {
				fail(w, 422)
				return
			}
			hosts[0].ID = n
		}
	}
	tx := p.offline(w, r)
	if tx == nil {
		return
	}
	defer tx.Rollback()
	if _, err := tx.Exec("LOCK TABLE hosts IN SHARE ROW EXCLUSIVE MODE"); err != nil {
		fail(w, 503)
		return
	}
	seen := map[int64]bool{}
	var data []byte
	for _, h := range hosts {
		if !h.valid() {
			fail(w, 422)
			return
		}
		if h.ID != 0 && seen[h.ID] {
			fail(w, 400)
			return
		}
		seen[h.ID] = true
		if x, ok := h.Transport["xhttp_settings"].(map[string]any); ok && x["download_settings"] != nil {
			fail(w, 501)
			return
		}
		var status int
		data, status = saveHost(tx, h)
		if status != 200 {
			fail(w, status)
			return
		}
	}
	if tx.Commit() != nil {
		fail(w, 503)
		return
	}
	if batch {
		p.hostList(w, r)
		return
	}
	status := 200
	if r.Method == "POST" {
		status = 201
	}
	reply(w, status, json.RawMessage(data))
}

func saveHost(tx *sql.Tx, h host) ([]byte, int) {
	var exists bool
	if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM inbounds WHERE tag=$1)", h.Tag).Scan(&exists) != nil || !exists {
		return nil, 422
	}
	args := []any{h.Remark, strings.Join(h.Address, ","), h.Tag, h.Port, h.Priority, h.Disabled, h.Security, strings.Join(h.SNI, ","), strings.Join(h.Host, ","), h.Path, strings.Join(h.Status, ","), h.Fingerprint, strings.Join(h.ALPN, ","), h.Insecure, h.RandomAgent, h.SNIHost, h.Headers, strings.Join(h.Verify, ","), h.Pin, h.Cipher, h.Route, h.ECH, h.Transport, h.Noise, h.Mux, h.Mask, h.Fragment, h.Templates}
	const columns = "(remark,address,inbound_tag,port,priority,is_disabled,security,sni,host,path,status,fingerprint,alpn,allowinsecure,random_user_agent,use_sni_as_host,http_headers,verify_peer_cert_by_name,pinned_peer_cert_sha256,cipher_suites,vless_route,ech,transport_settings,noise_settings,mux_settings,final_mask_settings,fragment_settings,subscription_templates)"
	const values = "($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,nullif($13,''),$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28)"
	query := "INSERT INTO hosts AS h " + columns + " VALUES " + values
	if h.ID != 0 {
		query = "UPDATE hosts AS h SET " + columns + "=" + values + " WHERE id=$29"
		args = append(args, h.ID)
	}
	var data []byte
	e := tx.QueryRow(query+" RETURNING "+hostFields, args...).Scan(&data)
	if e == sql.ErrNoRows {
		return nil, 404
	}
	if e != nil {
		return nil, 422
	}
	return data, 200
}

func (p *panel) hostAction(w http.ResponseWriter, r *http.Request, action string) {
	var body struct {
		IDs []int64 `json:"ids"`
	}
	single := r.Method == "DELETE"
	if single {
		n, e := strconv.ParseInt(r.PathValue("hostID"), 10, 64)
		if e != nil {
			fail(w, 422)
			return
		}
		body.IDs = []int64{n}
	} else if !decode(w, r, &body) || len(body.IDs) == 0 {
		fail(w, 422)
		return
	}
	wanted := map[int64]bool{}
	for _, id := range body.IDs {
		wanted[id] = true
	}
	tx := p.offline(w, r)
	if tx == nil {
		return
	}
	defer tx.Rollback()
	if _, err := tx.Exec("LOCK TABLE hosts IN SHARE ROW EXCLUSIVE MODE"); err != nil {
		fail(w, 503)
		return
	}
	var ids []byte
	if tx.QueryRow("SELECT coalesce(json_agg(id::text ORDER BY priority,id),'[]') FROM hosts WHERE id=ANY($1)", body.IDs).Scan(&ids) != nil {
		fail(w, 503)
		return
	}
	var found []string
	if json.Unmarshal(ids, &found) != nil || len(found) != len(wanted) {
		fail(w, 404)
		return
	}
	var err error
	if action == "delete" {
		var referenced bool
		err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM hosts WHERE NOT(id=ANY($1)) AND transport_settings #>> '{xhttp_settings,download_settings}'=ANY($2))`, body.IDs, found).Scan(&referenced)
		if err != nil || referenced {
			fail(w, 409)
			return
		}
		_, err = tx.Exec("DELETE FROM hosts WHERE id=ANY($1)", body.IDs)
	} else {
		_, err = tx.Exec("UPDATE hosts SET is_disabled=$1 WHERE id=ANY($2)", action == "disable", body.IDs)
	}
	if err != nil || tx.Commit() != nil {
		fail(w, 409)
		return
	}
	if single {
		w.WriteHeader(204)
		return
	}
	reply(w, 200, object{"hosts": found, "count": len(found)})
}

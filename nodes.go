package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	pb "github.com/nimaisox/panel/internal/nodepb"
	"google.golang.org/grpc"
	grpccreds "google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
)

type nodeTarget struct {
	id                                     int64
	address, cert, key, state, kind, proxy string
	port, timeout, keep                    int
}

const nodeSelect = `SELECT id,address,port,server_ca,coalesce(api_key,''),status,connection_type,coalesce(proxy_url,''),default_timeout,keep_alive FROM nodes`

func scanTarget(row scanner) (nodeTarget, error) {
	var n nodeTarget
	err := row.Scan(&n.id, &n.address, &n.port, &n.cert, &n.key, &n.state, &n.kind, &n.proxy, &n.timeout, &n.keep)
	return n, err
}

func (n nodeTarget) connect(ctx context.Context, call func(context.Context, pb.NodeServiceClient) error) error {
	if n.kind != "grpc" || n.proxy != "" || n.key == "" || n.port < 1 || n.port > 65535 || !validAddress(n.address) {
		return errors.New("invalid gRPC node configuration")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(n.cert)) {
		return errors.New("invalid node CA")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(max(1, min(60, n.timeout)))*time.Second)
	defer cancel()
	tc := grpccreds.NewTLS(&tls.Config{RootCAs: roots, ServerName: n.address, MinVersion: tls.VersionTLS12})
	conn, err := grpc.NewClient("passthrough:///"+net.JoinHostPort(n.address, strconv.Itoa(n.port)), grpc.WithTransportCredentials(tc), grpc.WithNoProxy(), grpc.WithDisableRetry())
	if err != nil {
		return err
	}
	defer conn.Close()
	return call(metadata.AppendToOutgoingContext(ctx, "x-api-key", n.key), pb.NewNodeServiceClient(conn))
}

func (p *panel) nodeRoutes(m *http.ServeMux) {
	get := func(path string, h http.HandlerFunc) { m.HandleFunc("GET /api/node"+path, p.protected(h)) }
	get("/settings", func(w http.ResponseWriter, r *http.Request) { reply(w, 200, object{"min_node_version": "v1.0.0"}) })
	get("s", p.nodes)
	get("/{nodeID}", p.nodes)
	get("s/realtime_stats", p.allStats)
	for _, path := range []string{"realtime_stats", "outbounds_latency", "online_stats/{userID}", "online_stats/{userID}/ip"} {
		get("/{nodeID}/"+path, p.nodeRead)
	}
	m.HandleFunc("PUT /api/nodes/order", p.protected(p.nodeOrder))
	if p.nodeSync {
		m.HandleFunc("PUT /api/node/{nodeID}/sync", p.protected(p.syncNode))
		m.HandleFunc("POST /api/node/{nodeID}/reconnect", p.protected(p.reconnect))
		m.HandleFunc("POST /api/node", p.protected(p.registerNode))
	}
	m.HandleFunc("POST /api/node/{nodeID}/reset", p.protected(p.resetNodeUsage))
}

func parseID(s string) (int64, bool) {
	id, e := strconv.ParseInt(s, 10, 64)
	return id, e == nil && id > 0
}

// The dashboard can display the node without receiving its API key or proxy credentials.
const nodeJSON = `(to_jsonb(n)-'api_key'-'proxy_url') || jsonb_build_object('core_version',n.xray_version,'api_key',null,'proxy_url',null,
 'lifetime_uplink',n.uplink+coalesce((select sum(uplink) from node_usage_reset_logs where node_id=n.id),0),
 'lifetime_downlink',n.downlink+coalesce((select sum(downlink) from node_usage_reset_logs where node_id=n.id),0))`

func (p *panel) nodes(w http.ResponseWriter, r *http.Request) {
	if s := r.PathValue("nodeID"); s != "" {
		id, ok := parseID(s)
		if !ok {
			fail(w, 422)
			return
		}
		var raw []byte
		err := p.db.QueryRowContext(r.Context(), "SELECT "+nodeJSON+" FROM nodes n WHERE n.id=$1", id).Scan(&raw)
		if err == sql.ErrNoRows {
			fail(w, 404)
			return
		}
		if err != nil {
			fail(w, 503)
			return
		}
		reply(w, 200, json.RawMessage(raw))
		return
	}
	q := r.URL.Query()
	var ids []int64
	for _, s := range q["ids"] {
		id, ok := parseID(s)
		if !ok {
			fail(w, 422)
			return
		}
		ids = append(ids, id)
	}
	var limit, offset, core int
	for k, n := range map[string]*int{"offset": &offset, "limit": &limit, "core_id": &core} {
		if q.Has(k) {
			v, e := strconv.Atoi(q.Get(k))
			if e != nil || v < 0 {
				fail(w, 422)
				return
			}
			*n = v
		}
	}
	var idsArg, statusesArg any
	if len(ids) > 0 {
		idsArg = ids
	}
	if len(q["status"]) > 0 {
		statusesArg = q["status"]
	}
	if enabled := q.Get("enabled"); enabled != "" && enabled != "true" && enabled != "false" {
		fail(w, 422)
		return
	}
	var raw []byte
	err := p.db.QueryRowContext(r.Context(), `WITH selected AS (SELECT * FROM nodes WHERE
 ($1::bigint[] IS NULL OR id=ANY($1)) AND ($2::text[] IS NULL OR status::text=ANY($2))
 AND ($3::bigint=0 OR coalesce(core_config_id,1)=$3) AND (NOT $4 OR status NOT IN ('disabled','limited'))
 AND ($5='' OR strpos(lower(name),lower($5))>0 OR strpos(lower(coalesce(api_key,'')),lower($5))>0))
 SELECT json_build_object('total',(SELECT count(*) FROM selected),'nodes',coalesce(json_agg(`+nodeJSON+` ORDER BY n.sort_order,n.id),'[]'))
 FROM (SELECT * FROM selected ORDER BY sort_order,id LIMIT nullif($6::bigint,0) OFFSET $7) n`, idsArg, statusesArg, core, q.Get("enabled") == "true", q.Get("search"), limit, offset).Scan(&raw)
	if err != nil {
		fail(w, 503)
		return
	}
	reply(w, 200, json.RawMessage(raw))
}

func statsObject(v *pb.SystemStatsResponse) object {
	return object{"mem_total": v.MemTotal, "mem_used": v.MemUsed, "cpu_cores": v.CpuCores, "cpu_usage": v.CpuUsage, "incoming_bandwidth_speed": v.IncomingBandwidthSpeed, "outgoing_bandwidth_speed": v.OutgoingBandwidthSpeed, "uptime": v.Uptime}
}

func (p *panel) nodeRead(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r.PathValue("nodeID"))
	if !ok {
		fail(w, 422)
		return
	}
	n, e := scanTarget(p.db.QueryRowContext(r.Context(), nodeSelect+" WHERE id=$1", id))
	if e == sql.ErrNoRows {
		fail(w, 404)
		return
	}
	if e != nil {
		fail(w, 503)
		return
	}
	if n.kind != "grpc" || n.proxy != "" {
		fail(w, 501)
		return
	}
	if n.state != "connected" {
		fail(w, 406)
		return
	}
	uid := r.PathValue("userID")
	if uid != "" {
		u, ok := parseID(uid)
		if !ok {
			fail(w, 422)
			return
		}
		var exists bool
		if p.db.QueryRowContext(r.Context(), "SELECT EXISTS(SELECT 1 FROM users WHERE id=$1)", u).Scan(&exists) != nil {
			fail(w, 503)
			return
		}
		if !exists {
			fail(w, 404)
			return
		}
		uid = strconv.FormatInt(u, 10)
	}
	var data any
	e = n.connect(r.Context(), func(ctx context.Context, c pb.NodeServiceClient) error {
		switch {
		case strings.HasSuffix(r.URL.Path, "/ip"):
			v, e := c.GetUserOnlineIpListStats(ctx, &pb.StatRequest{Name: uid})
			if e != nil {
				return e
			}
			if v.Ips == nil {
				v.Ips = map[string]int64{}
			}
			data = object{"ips": v.Ips}
		case uid != "":
			v, e := c.GetUserOnlineStats(ctx, &pb.StatRequest{Name: uid})
			if e != nil {
				return e
			}
			data = map[int64]int64{id: v.Value}
		case strings.HasSuffix(r.URL.Path, "/outbounds_latency"):
			v, e := c.GetOutboundsLatency(ctx, &pb.LatencyRequest{Name: r.URL.Query().Get("name")})
			if e != nil {
				return e
			}
			rows := []object{}
			for _, l := range v.Latencies {
				rows = append(rows, object{"name": l.Name, "alive": l.Alive, "delay": l.Delay, "link": l.Link, "last_seen_time": l.LastSeenTime, "last_try_time": l.LastTryTime, "source": l.Source})
			}
			data = object{"latencies": rows}
		default:
			v, e := c.GetSystemStats(ctx, &pb.Empty{})
			if e != nil {
				return e
			}
			data = statsObject(v)
		}
		return nil
	})
	if e != nil {
		fail(w, 502)
		return
	}
	reply(w, 200, data)
}

func (p *panel) allStats(w http.ResponseWriter, r *http.Request) {
	rows, e := p.db.QueryContext(r.Context(), nodeSelect+" WHERE status='connected' AND connection_type='grpc'")
	if e != nil {
		fail(w, 503)
		return
	}
	defer rows.Close()
	var nodes []nodeTarget
	for rows.Next() {
		n, e := scanTarget(rows)
		if e != nil {
			fail(w, 503)
			return
		}
		nodes = append(nodes, n)
	}
	if rows.Err() != nil {
		fail(w, 503)
		return
	}
	results := map[int64]object{}
	var lock sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, n := range nodes {
		select {
		case sem <- struct{}{}:
		case <-r.Context().Done():
			return
		}
		wg.Go(func() {
			defer func() { <-sem }()
			var stats object
			_ = n.connect(r.Context(), func(ctx context.Context, c pb.NodeServiceClient) error {
				v, e := c.GetSystemStats(ctx, &pb.Empty{})
				if e == nil {
					stats = statsObject(v)
				}
				return e
			})
			lock.Lock()
			results[n.id] = stats
			lock.Unlock()
		})
	}
	wg.Wait()
	reply(w, 200, results)
}

func (n nodeTarget) probe(ctx context.Context) (*pb.BaseInfoResponse, error) {
	var info *pb.BaseInfoResponse
	err := n.connect(ctx, func(ctx context.Context, c pb.NodeServiceClient) error {
		var e error
		info, e = c.GetBaseInfo(ctx, &pb.Empty{})
		return e
	})
	return info, err
}

var keyPattern = regexp.MustCompile(`(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

func (p *panel) registerNode(w http.ResponseWriter, r *http.Request) {
	var v struct {
		Name        string
		Address     string
		Port        int
		APIport     int     `json:"api_port"`
		Kind        string  `json:"connection_type"`
		CA          string  `json:"server_ca"`
		Key         string  `json:"api_key"`
		Timeout     int     `json:"default_timeout"`
		Internal    int     `json:"internal_timeout"`
		Keep        int     `json:"keep_alive"`
		Core        int64   `json:"core_config_id"`
		Proxy       string  `json:"proxy_url"`
		Coefficient float64 `json:"usage_coefficient"`
		Limit       int64   `json:"data_limit"`
		Reset       string  `json:"data_limit_reset_strategy"`
		ResetTime   int     `json:"reset_time"`
	}
	v.Timeout = 10
	v.Internal = 15
	v.APIport = 62051
	v.Port = 62050
	v.Coefficient = 1
	v.ResetTime = -1
	if !decode(w, r, &v) || v.Kind != "grpc" || v.Proxy != "" || v.Name == "" || v.Core <= 0 || v.Timeout < 3 || v.Timeout > 60 || v.Internal < 3 || v.Internal > 60 || v.Port < 1 || v.Port > 65535 || v.APIport < 1 || v.APIport > 65535 || v.Coefficient < 0 || v.Keep < 0 || (v.Keep > 0 && v.Keep < 20) || !validAddress(v.Address) || !keyPattern.MatchString(v.Key) || len(v.CA) > 2048 || strings.Contains(v.CA, "PRIVATE KEY") {
		fail(w, 422)
		return
	}
	if v.Limit < 0 || (v.Reset != "" && v.Reset != "no_reset" && v.Reset != "day" && v.Reset != "week" && v.Reset != "month" && v.Reset != "year") || v.ResetTime < -1 {
		fail(w, 422)
		return
	}
	if v.Reset == "" {
		v.Reset = "no_reset"
	}
	if v.Reset == "no_reset" && v.ResetTime == 0 {
		v.ResetTime = -1
	}
	maxResetTime := map[string]int{"day": 86400, "week": 7 * 86400, "month": 29 * 86400, "year": 366 * 86400}
	if v.Reset != "no_reset" && v.ResetTime >= maxResetTime[v.Reset] {
		fail(w, 422)
		return
	}
	var exists bool
	if err := p.db.QueryRowContext(r.Context(), "SELECT EXISTS(SELECT 1 FROM core_configs WHERE id=$1 AND type='xray')", v.Core).Scan(&exists); err != nil || !exists {
		fail(w, 422)
		return
	}
	n := nodeTarget{kind: v.Kind, address: v.Address, port: v.Port, timeout: v.Timeout, key: v.Key, cert: v.CA}
	info, err := n.probe(r.Context())
	if err != nil {
		fail(w, 502)
		return
	}
	if !info.Started {
		reply(w, 409, object{"detail": "Node core is not running"})
		return
	}
	var raw []byte
	err = p.db.QueryRowContext(r.Context(), `INSERT INTO nodes AS n(name,address,port,connection_type,api_port,core_config_id,api_key,server_ca,default_timeout,internal_timeout,keep_alive,usage_coefficient,
 node_version,xray_version,status,created_at,last_status_change,uplink,downlink,data_limit,data_limit_reset_strategy,reset_time)
 VALUES($1,$2,$3,'grpc',$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,'connected',now(),now(),0,0,$14,$15,$16)
 RETURNING `+nodeJSON, v.Name, v.Address, v.Port, v.APIport, v.Core, v.Key, v.CA, v.Timeout, v.Internal, v.Keep, v.Coefficient, info.NodeVersion, info.CoreVersion, v.Limit, v.Reset, v.ResetTime).Scan(&raw)
	if err != nil {
		fail(w, 409)
		return
	}
	reply(w, 201, json.RawMessage(raw))
}

func (p *panel) resetNodeUsage(w http.ResponseWriter, r *http.Request) {
	if !p.write {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	id, ok := parseID(r.PathValue("nodeID"))
	if !ok {
		fail(w, http.StatusUnprocessableEntity)
		return
	}
	tx, err := p.db.BeginTx(r.Context(), nil)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	defer tx.Rollback()
	var status string
	var uplink, downlink int64
	err = tx.QueryRowContext(r.Context(), "SELECT status::text,uplink,downlink FROM nodes WHERE id=$1 FOR UPDATE", id).Scan(&status, &uplink, &downlink)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, http.StatusNotFound)
		return
	}
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	if status == "limited" && !p.nodeSync {
		reply(w, http.StatusNotImplemented, object{"detail": "Resetting a limited node requires -sync-nodes"})
		return
	}
	if _, err = tx.ExecContext(r.Context(), "INSERT INTO node_usage_reset_logs(created_at,node_id,uplink,downlink) VALUES(now(),$1,$2,$3)", id, uplink, downlink); err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	if status == "limited" {
		if _, err = tx.ExecContext(r.Context(), "UPDATE nodes SET uplink=0,downlink=0,status='connected',last_status_change=now() WHERE id=$1", id); err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
		if _, err = tx.ExecContext(r.Context(), "INSERT INTO panel_node_changes(node_id,user_id) SELECT $1,id FROM users ON CONFLICT(node_id,user_id) DO UPDATE SET revision=excluded.revision", id); err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
	} else if _, err = tx.ExecContext(r.Context(), "UPDATE nodes SET uplink=0,downlink=0 WHERE id=$1", id); err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	if err = tx.Commit(); err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	var raw []byte
	if err = p.db.QueryRowContext(r.Context(), "SELECT "+nodeJSON+" FROM nodes n WHERE n.id=$1", id).Scan(&raw); err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	reply(w, http.StatusOK, json.RawMessage(raw))
}

func (p *panel) reconnect(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r.PathValue("nodeID"))
	if !ok {
		fail(w, 422)
		return
	}
	tx, err := p.db.BeginTx(r.Context(), nil)
	if err != nil {
		fail(w, 503)
		return
	}
	defer tx.Rollback()
	n, err := scanTarget(tx.QueryRow(nodeSelect+" WHERE id=$1 FOR UPDATE", id))
	if err == sql.ErrNoRows {
		fail(w, 404)
		return
	}
	if err != nil {
		fail(w, 503)
		return
	}
	if n.kind != "grpc" || n.proxy != "" {
		fail(w, 501)
		return
	}
	if n.state == "disabled" || n.state == "limited" {
		fail(w, 409)
		return
	}
	info, err := n.probe(r.Context())
	if err != nil || !info.Started {
		fail(w, 502)
		return
	}
	if _, err = tx.Exec("UPDATE nodes SET status='connected',node_version=$1,xray_version=$2,last_status_change=now(),message=NULL WHERE id=$3", info.NodeVersion, info.CoreVersion, id); err != nil || tx.Commit() != nil {
		fail(w, 503)
		return
	}
	reply(w, 200, object{})
}

func (p *panel) nodeOrder(w http.ResponseWriter, r *http.Request) {
	if !p.write {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	var input struct {
		OrderedIDs []int64 `json:"ordered_ids"`
	}
	if !decode(w, r, &input) || len(input.OrderedIDs) == 0 || len(input.OrderedIDs) > 1000 {
		fail(w, http.StatusUnprocessableEntity)
		return
	}
	seen := make(map[int64]bool, len(input.OrderedIDs))
	for _, id := range input.OrderedIDs {
		if id <= 0 || seen[id] {
			fail(w, http.StatusUnprocessableEntity)
			return
		}
		seen[id] = true
	}
	tx, err := p.db.BeginTx(r.Context(), nil)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(r.Context(), "SELECT id FROM nodes WHERE id=ANY($1) ORDER BY id FOR UPDATE", input.OrderedIDs)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	found := 0
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			fail(w, http.StatusServiceUnavailable)
			return
		}
		found++
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		fail(w, http.StatusServiceUnavailable)
		return
	}
	rows.Close()
	if found != len(input.OrderedIDs) {
		fail(w, http.StatusNotFound)
		return
	}
	type nodeOrderSlot struct {
		id    int64
		order int
	}
	rows, err = tx.QueryContext(r.Context(), "SELECT id,sort_order FROM nodes WHERE id=ANY($1) ORDER BY sort_order,id", input.OrderedIDs)
	if err != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	slots := make([]nodeOrderSlot, 0, len(input.OrderedIDs))
	for rows.Next() {
		var slot nodeOrderSlot
		if err = rows.Scan(&slot.id, &slot.order); err != nil {
			rows.Close()
			fail(w, http.StatusServiceUnavailable)
			return
		}
		slots = append(slots, slot)
	}
	if err = rows.Err(); err != nil {
		rows.Close()
		fail(w, http.StatusServiceUnavailable)
		return
	}
	rows.Close()
	if len(slots) != len(input.OrderedIDs) {
		fail(w, http.StatusNotFound)
		return
	}
	for i, id := range input.OrderedIDs {
		if _, err = tx.ExecContext(r.Context(), "UPDATE nodes SET sort_order=$1 WHERE id=$2", slots[i].order, id); err != nil {
			fail(w, http.StatusServiceUnavailable)
			return
		}
	}
	if tx.Commit() != nil {
		fail(w, http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

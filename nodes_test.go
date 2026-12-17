package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/nimaisox/panel/internal/nodepb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	grpccreds "google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const testAPIKey = "12345678-0000-4000-8000-012345678901"

type testNode struct {
	pb.UnimplementedNodeServiceServer
	probes   atomic.Int64
	traffic  atomic.Int64
	fail     atomic.Bool
	pause    atomic.Bool
	entered  chan struct{}
	resume   chan struct{}
	received chan []*pb.User
}

func checkNodeKey(ctx context.Context) error {
	key := metadata.ValueFromIncomingContext(ctx, "x-api-key")
	if len(key) != 1 || key[0] != testAPIKey {
		return status.Error(codes.Unauthenticated, "bad key")
	}
	return nil
}

func (s *testNode) GetBaseInfo(ctx context.Context, _ *pb.Empty) (*pb.BaseInfoResponse, error) {
	s.probes.Add(1)
	return &pb.BaseInfoResponse{Started: true, CoreVersion: "sample", NodeVersion: "test"}, checkNodeKey(ctx)
}
func (s *testNode) GetSystemStats(ctx context.Context, _ *pb.Empty) (*pb.SystemStatsResponse, error) {
	return &pb.SystemStatsResponse{MemTotal: 2048, CpuUsage: 25.5}, checkNodeKey(ctx)
}
func (s *testNode) GetUserOnlineStats(ctx context.Context, q *pb.StatRequest) (*pb.OnlineStatResponse, error) {
	return &pb.OnlineStatResponse{Name: q.Name, Value: 3}, checkNodeKey(ctx)
}
func (s *testNode) GetOutboundsLatency(ctx context.Context, q *pb.LatencyRequest) (*pb.LatencyResponse, error) {
	return &pb.LatencyResponse{Latencies: []*pb.Latency{{Name: q.Name, Alive: true, Delay: 7}}}, checkNodeKey(ctx)
}
func (s *testNode) SyncUsers(ctx context.Context, q *pb.Users) (*pb.Empty, error) {
	if e := checkNodeKey(ctx); e != nil {
		return nil, e
	}
	s.received <- q.Users
	return &pb.Empty{}, nil
}

func (s *testNode) SyncUsersChunked(stream grpc.ClientStreamingServer[pb.UsersChunk, pb.Empty]) error {
	if err := checkNodeKey(stream.Context()); err != nil {
		return err
	}
	v, e := stream.Recv()
	if e != nil {
		return e
	}
	if !v.Last || v.Index != 0 || len(v.Users) == 0 {
		return status.Error(codes.InvalidArgument, "bad batch")
	}
	if s.fail.Load() {
		return status.Error(codes.Unavailable, "test interruption")
	}
	if s.pause.Load() {
		close(s.entered)
		select {
		case <-s.resume:
		case <-stream.Context().Done():
			return stream.Context().Err()
		}
	}
	s.received <- v.Users
	return stream.SendAndClose(&pb.Empty{})
}

func TestNodeQuotaEnforcementAndManualReset(t *testing.T) {
	dsn := testDB(t)
	if err := initialize(dsn, "quotaowner", "sample-pass-1234"); err != nil {
		t.Fatal(err)
	}
	p, err := connectPanel(dsn, true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.db.Close()
	if err = p.enableSync(); err != nil {
		t.Fatal(err)
	}
	var nodeID, userID int64
	if err = p.db.QueryRow(`INSERT INTO nodes(name,address,port,status,connection_type,created_at,uplink,downlink,data_limit)
 VALUES('quota-node','127.0.0.1',62051,'connected','grpc',now(),0,0,10) RETURNING id`).Scan(&nodeID); err != nil {
		t.Fatal(err)
	}
	if err = p.db.QueryRow(`INSERT INTO users(username,status,used_traffic,admin_id) VALUES('quota-user','active',0,1) RETURNING id`).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	tx, err := p.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = applyTraffic(tx, nodeID, counters{Outbounds: map[string]int64{}}, counters{Outbounds: map[string]int64{"uplinktest": 10}}); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var status string
	if err = p.db.QueryRow("SELECT status::text FROM nodes WHERE id=$1", nodeID).Scan(&status); err != nil || status != "limited" {
		t.Fatalf("node quota status=%q err=%v", status, err)
	}
	req := httptest.NewRequest("POST", "/api/node/"+fmt.Sprint(nodeID)+"/reset", nil)
	req.SetPathValue("nodeID", fmt.Sprint(nodeID))
	res := httptest.NewRecorder()
	p.resetNodeUsage(res, req)
	if res.Code != 200 {
		t.Fatalf("manual node reset: %d %s", res.Code, res.Body.String())
	}
	var uplink, downlink, logs, queued int64
	if err = p.db.QueryRow(`SELECT uplink,downlink,(SELECT count(*) FROM node_usage_reset_logs WHERE node_id=$1),
 (SELECT count(*) FROM panel_node_changes WHERE node_id=$1 AND user_id=$2) FROM nodes WHERE id=$1`, nodeID, userID).Scan(&uplink, &downlink, &logs, &queued); err != nil {
		t.Fatal(err)
	}
	if uplink != 0 || downlink != 0 || logs != 1 || queued != 1 {
		t.Fatalf("reset state uplink=%d downlink=%d logs=%d queued=%d", uplink, downlink, logs, queued)
	}
	if err = p.db.QueryRow("SELECT status::text FROM nodes WHERE id=$1", nodeID).Scan(&status); err != nil || status != "connected" {
		t.Fatalf("node reset status=%q err=%v", status, err)
	}
}

func TestNodeDelivery(t *testing.T) {
	file := testDB(t)
	if err := initialize(file, "owner", "sample-pass-1234"); err != nil {
		t.Fatal(err)
	}
	p, err := connectPanel(file, true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.db.Close()
	if err = p.enableSync(); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fixture := httptest.NewTLSServer(nil)
	cert := fixture.TLS.Certificates[0]
	fixture.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
	server := grpc.NewServer(grpc.Creds(grpccreds.NewServerTLSFromCert(&cert)))
	defer server.Stop()
	fake := &testNode{received: make(chan []*pb.User, 10), entered: make(chan struct{}), resume: make(chan struct{})}
	pb.RegisterNodeServiceServer(server, fake)
	go server.Serve(listener)
	h := p.routes(handler(nil, "/dashboard/"))
	token := ""
	call := func(method, path, body string, want int) object {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		if path == "/api/admin/token" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want || strings.Contains(w.Body.String(), testAPIKey) {
			t.Fatalf("%s: %d wanted %d or leaked key", path, w.Code, want)
		}
		var result object
		if want != 204 && json.Unmarshal(w.Body.Bytes(), &result) != nil {
			t.Fatal("invalid json")
		}
		return result
	}
	token = call("POST", "/api/admin/token", "username=owner&password=sample-pass-1234", 200)["access_token"].(string)
	config := object{"name": "test", "address": "127.0.0.1", "port": listener.Addr().(*net.TCPAddr).Port, "api_key": testAPIKey, "core_config_id": 1, "server_ca": ca, "connection_type": "grpc", "keep_alive": 20}
	raw, _ := json.Marshal(config)
	call("POST", "/api/node", strings.Replace(string(raw), "grpc", "rest", 1), 422)
	call("POST", "/api/node", strings.Replace(string(raw), testAPIKey, "22345678-0000-4000-8000-012345678901", 1), 502)
	config["server_ca"] = "not-a-cert"
	invalid, _ := json.Marshal(config)
	call("POST", "/api/node", string(invalid), 502)
	call("POST", "/api/node", string(raw), 201)
	var secondID int64
	if err := p.db.QueryRowContext(t.Context(), `INSERT INTO nodes(name,address,port,status,created_at,uplink,downlink,server_ca,connection_type,sort_order)
		VALUES('second-node','127.0.0.1',$1,'connected',now(),0,0,$2,'grpc',1) RETURNING id`,
		listener.Addr().(*net.TCPAddr).Port, ca).Scan(&secondID); err != nil {
		t.Fatal(err)
	}
	call("PUT", "/api/nodes/order", fmt.Sprintf(`{"ordered_ids":[%d,1]}`, secondID), 204)
	listed := call("GET", "/api/nodes", "", 200)
	if listed["total"] != float64(2) {
		t.Fatalf("unfiltered node list: %#v", listed)
	}
	nodeRows := listed["nodes"].([]any)
	if nodeRows[0].(map[string]any)["name"] != "second-node" {
		t.Fatalf("node order not persisted: %#v", nodeRows)
	}
	if call("GET", "/api/nodes?status=connected", "", 200)["total"] != float64(2) {
		t.Fatal("node status filter")
	}
	if call("GET", "/api/nodes?core_id=1", "", 200)["total"] != float64(2) {
		t.Fatal("default core filter")
	}
	if call("GET", "/api/nodes?enabled=true", "", 200)["total"] != float64(2) {
		t.Fatal("enabled node filter")
	}
	if call("GET", "/api/nodes?search=12345678", "", 200)["total"] != float64(1) {
		t.Fatal("node API key search")
	}
	if _, err := p.db.ExecContext(t.Context(), "UPDATE nodes SET status='disabled' WHERE id=$1", secondID); err != nil {
		t.Fatal(err)
	}
	if call("GET", "/api/nodes?enabled=true", "", 200)["total"] != float64(1) {
		t.Fatal("disabled node should not be enabled")
	}
	if _, err := p.db.ExecContext(t.Context(), "DELETE FROM nodes WHERE id=$1", secondID); err != nil {
		t.Fatal(err)
	}
	call("GET", "/api/node/1", "", 200)
	if call("GET", "/api/node/1/realtime_stats", "", 200)["cpu_usage"] != 25.5 {
		t.Fatal("stats")
	}
	call("GET", "/api/nodes/realtime_stats", "", 200)
	call("GET", "/api/node/1/outbounds_latency?name=test", "", 200)
	call("POST", "/api/node/1/reconnect", "", 200)
	call("POST", "/api/group", `{"name":"test","inbound_tags":["Shadowsocks TCP","other"]}`, 201)
	u := call("POST", "/api/user", `{"username":"example","group_ids":[1]}`, 201)
	uid := fmt.Sprintf("%.0f", u["id"])
	if call("GET", "/api/node/1/online_stats/"+uid, "", 200)["1"] != float64(3) {
		t.Fatal("online stats")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	fake.fail.Store(true)
	if code := p.deliver(ctx, 1, false); code != 502 {
		t.Fatal("delivery failure", code)
	}
	fake.fail.Store(false)
	fake.pause.Store(true)
	done := make(chan int, 1)
	go func() { done <- p.deliver(ctx, 1, false) }()
	select {
	case <-fake.entered:
	case <-ctx.Done():
		t.Fatal("no retry")
	}
	if p.deliver(ctx, 1, true) != 409 {
		t.Fatal("overlapping snapshot")
	}
	call("PUT", "/api/user/example/disabled", `{"disabled":true}`, 200)
	fake.pause.Store(false)
	close(fake.resume)
	if code := <-done; code != 200 {
		t.Fatal("delivery", code)
	}
	check := func(active bool) {
		t.Helper()
		select {
		case list := <-fake.received:
			if len(list) != 1 || list[0].Email != uid {
				t.Fatal("wrong user")
			}
			user := list[0]
			if active {
				if len(user.Inbounds) != 1 || user.Inbounds[0] != "Shadowsocks TCP" || user.Proxies.GetShadowsocks().GetPassword() == "" || user.Proxies.GetVless() != nil {
					t.Fatal("wrong scope")
				}
			} else if len(user.Inbounds) != 0 {
				t.Fatal("expected removal")
			}
		case <-ctx.Done():
			t.Fatal("delivery timeout")
		}
	}
	check(true)
	if code := p.deliver(ctx, 1, false); code != 200 {
		t.Fatal("lost concurrent edit", code)
	}
	check(false)
	call("PUT", "/api/user/example/disabled", `{"disabled":false}`, 200)
	call("PUT", "/api/node/1/sync", "", 200)
	check(true)
	call("PUT", "/api/group/1", `{"name":"test","is_disabled":true}`, 200)
	if code := p.deliver(ctx, 1, false); code != 200 {
		t.Fatal(code)
	}
	check(false)
	before := fake.probes.Load()
	workerCtx, shutdown := context.WithCancel(ctx)
	defer shutdown()
	stopped := make(chan struct{})
	go func() { defer close(stopped); p.runSync(workerCtx) }()
	call("PUT", "/api/group/1", `{"name":"test","is_disabled":false}`, 200)
	check(true)
	if fake.probes.Load() == before {
		t.Fatal("missing keep-alive")
	}
	shutdown()
	select {
	case <-stopped:
	case <-ctx.Done():
		t.Fatal("worker shutdown")
	}
	verifyUsage(t, ctx, p, fake)
	verifyHistory(t, p, u["subscription_url"].(string), call)
	if code := p.deliver(ctx, 1, false); code != 200 {
		t.Fatal(code)
	}
	check(false)
	call("DELETE", "/api/user/example", "", 204)
	if code := p.deliver(ctx, 1, false); code != 200 {
		t.Fatal(code)
	}
	check(false)
	if p.deliver(ctx, 1, false) != 204 {
		t.Fatal("pending changes")
	}
}

func (s *testNode) GetStats(ctx context.Context, q *pb.StatRequest) (*pb.StatResponse, error) {
	if q.GetReset_() {
		return nil, status.Error(codes.InvalidArgument, "destructive read")
	}
	name := "1"
	if q.Type == pb.StatType_Outbounds {
		name = "direct"
	} else if q.Type != pb.StatType_UsersStat {
		return nil, status.Error(codes.InvalidArgument, "type")
	}
	return &pb.StatResponse{Stats: []*pb.Stat{{Name: name, Type: "uplink", Value: s.traffic.Load()}, {Name: name, Type: "downlink", Value: 12}}}, checkNodeKey(ctx)
}

func verifyUsage(t *testing.T, ctx context.Context, p *panel, fake *testNode) {
	t.Helper()
	if err := p.enableUsage(); err != nil {
		t.Fatal(err)
	}
	exec := func(query string) {
		t.Helper()
		if _, err := p.db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	exec("UPDATE nodes SET usage_coefficient=2")
	exec("UPDATE users SET data_limit=24")
	collect := func(n int64) {
		t.Helper()
		fake.traffic.Store(n)
		if err := p.collect(ctx, 1); err != nil {
			t.Fatal(err)
		}
	}
	collect(100)
	collect(110)
	collect(110)
	exec("UPDATE system SET uplink=9223372036854775807")
	fake.traffic.Store(2)
	if p.collect(ctx, 1) == nil {
		t.Fatal("expected rollback")
	}
	exec("UPDATE system SET uplink=10")
	collect(2)
	var ok bool
	err := p.db.QueryRow(`SELECT u.used_traffic=24 AND u.online_at IS NOT NULL AND u.status='limited' AND a.used_traffic=24
 AND (SELECT sum(used_traffic) FROM node_user_usages)=24 AND (SELECT sum(uplink) FROM node_usages)=12
 AND (SELECT uplink FROM system)=12 AND (SELECT uplink FROM nodes)=12
 FROM users u JOIN admins a ON u.admin_id=a.id`).Scan(&ok)
	if err != nil || !ok {
		t.Fatal("traffic accounting", err)
	}
}

func verifyHistory(t *testing.T, p *panel, sub string, call func(string, string, string, int) object) {
	t.Helper()
	get := func(path string) map[string]any {
		t.Helper()
		result := call("GET", path, "", 200)
		return result["stats"].(map[string]any)
	}
	for _, path := range []string{"/api/user/example/usage", "/api/user/by-username/example/usage", "/api/user/by-id/1/usage", "/api/admin/owner/usage", "/api/admin/by-id/1/usage?group_by_node=true&node_id=2", "/api/admin/by-username/owner/usage", "/api/users/usage?admin=owner&core_id=1", sub + "/usage?group_by_node=true&node_id=2"} {
		var sum float64
		for _, row := range get(path)["-1"].([]any) {
			sum += row.(map[string]any)["total_traffic"].(float64)
		}
		if sum != 24 {
			t.Fatalf("history %s: %v", path, sum)
		}
	}
	for _, path := range []string{"/api/node/usage?group_by_node=true", "/api/users/usage?group_by_admin=true", "/api/users/usage?node_id=1"} {
		if get(path)["1"] == nil {
			t.Fatal(path)
		}
	}
	if len(get("/api/users/usage?node_id=2")) != 0 {
		t.Fatal("node filter")
	}
	call("GET", "/api/users/usage?group_by_node=true&group_by_admin=true", "", 400)
	call("GET", "/api/node/usage?period=minute&start=2000-01-01T00:00:00Z", "", 400)
	call("GET", "/api/user/by-id/999/usage", "", 404)
	if _, err := p.db.Exec(`INSERT INTO node_outbound_usages(node_id,outbound_tag,created_at,uplink,downlink)
 SELECT 1,'direct',t,5,7 FROM unnest(ARRAY['2024-01-01 00:20Z','2024-01-01 00:30Z','2024-01-01 00:40Z','2024-01-01 01:30Z']::timestamptz[]) t`); err != nil {
		t.Fatal(err)
	}
	points := get("/api/node/usage/outbounds?start=2024-01-01T03:40:00%2B03:30&end=2024-01-01T05:00:00%2B03:30")["direct"].([]any)
	if len(points) != 1 {
		t.Fatal(points)
	}
	point := points[0].(map[string]any)
	if point["period_start"] != "2024-01-01T04:00:00+03:30" || point["uplink"] != float64(10) || point["downlink"] != float64(14) {
		t.Fatal(point)
	}
}

func TestExpiry(t *testing.T) {
	file := testDB(t)
	if err := initialize(file, "owner", "sample-pass-1234"); err != nil {
		t.Fatal(err)
	}
	p, err := connectPanel(file, true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.db.Close()
	if err = p.enableSync(); err != nil {
		t.Fatal(err)
	}
	_, err = p.db.Exec(`INSERT INTO users(username,status,used_traffic,expire,proxy_settings)
 VALUES('past','active',0,now()-interval '1 minute','{}'),
 ('future','active',0,now()+interval '1 day','{}'),
 ('disabled','disabled',0,now()-interval '1 minute','{}')`)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = p.expireUsers(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	var ok bool
	err = p.db.QueryRow(`SELECT count(*) FILTER(WHERE username='past' AND status='expired')=1
 AND count(*) FILTER(WHERE username='future' AND status='active')=1
 AND count(*) FILTER(WHERE username='disabled' AND status='disabled')=1 FROM users`).Scan(&ok)
	if err != nil || !ok {
		t.Fatal("expiry", err)
	}
}

func TestOnHoldActivation(t *testing.T) {
	file := testDB(t)
	if err := initialize(file, "owner", "sample-pass-1234"); err != nil {
		t.Fatal(err)
	}
	p, err := connectPanel(file, true)
	if err != nil {
		t.Fatal(err)
	}
	defer p.db.Close()
	if err = p.enableSync(); err != nil {
		t.Fatal(err)
	}
	_, err = p.db.Exec(`INSERT INTO users(username,status,used_traffic,proxy_settings,on_hold_expire_duration,online_at)
 VALUES('online','on_hold',0,'{}',3600,now()),('waiting','on_hold',0,'{}',3600,NULL)`)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = p.activateUsers(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	var ok bool
	err = p.db.QueryRow(`SELECT count(*) FILTER(WHERE username='online' AND status='active' AND expire>now()+interval '59 minutes' AND on_hold_expire_duration IS NULL)=1
 AND count(*) FILTER(WHERE username='waiting' AND status='on_hold' AND expire IS NULL)=1 FROM users`).Scan(&ok)
	if err != nil || !ok {
		t.Fatal("activation", err)
	}
}

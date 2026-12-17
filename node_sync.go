package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	pb "github.com/nimaisox/panel/internal/nodepb"
)

const queueDDL = `CREATE TABLE IF NOT EXISTS panel_node_changes (
 revision bigserial PRIMARY KEY,
 node_id bigint NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
 user_id bigint NOT NULL,
 UNIQUE(node_id,user_id)
)`

func (p *panel) enableSync() error {
	if !p.write {
		return errors.New("node synchronization requires -write")
	}
	if _, err := p.db.Exec(queueDDL); err != nil {
		return err
	}
	p.nodeSync = true
	return nil
}

// Store identifiers, never credentials. Re-read the current state on every attempt.
// There is deliberately no users foreign key: a deleted user still needs removal.
func (p *panel) enqueue(tx *sql.Tx, userID int64, groupID string) error {
	if !p.nodeSync {
		return nil
	}
	selection := "SELECT $1::bigint AS id"
	var arg any = userID
	if groupID != "" {
		selection = "SELECT user_id AS id FROM users_groups_association WHERE groups_id=$1"
		arg = groupID
	}
	_, err := tx.Exec(`INSERT INTO panel_node_changes(node_id,user_id)
 SELECT n.id,s.id FROM nodes n CROSS JOIN (`+selection+`) s
 WHERE n.connection_type='grpc' ORDER BY n.id,s.id
 ON CONFLICT(node_id,user_id) DO UPDATE SET revision=excluded.revision`, arg)
	return err
}

type proxyKeys map[string]struct{ ID, Password, Method, Auth string }

func (k proxyKeys) assign(p *pb.Proxy, protocol string) bool {
	v := k[protocol]
	switch protocol {
	case "vmess":
		if v.ID == "" {
			return false
		}
		p.Vmess = &pb.Vmess{Id: v.ID}
	case "vless":
		if v.ID == "" {
			return false
		}
		p.Vless = &pb.Vless{Id: v.ID}
	case "trojan":
		if v.Password == "" {
			return false
		}
		p.Trojan = &pb.Trojan{Password: v.Password}
	case "shadowsocks":
		if v.Password == "" || v.Method == "" {
			return false
		}
		p.Shadowsocks = &pb.Shadowsocks{Password: v.Password, Method: v.Method}
	case "hysteria":
		if v.Auth == "" {
			return false
		}
		p.Hysteria = &pb.Hysteria{Auth: v.Auth}
	case "masque":
		if v.Password == "" {
			return false
		}
		p.Masque = &pb.Masque{Pass: v.Password}
	default:
		return false
	}
	return true
}

func nodeUsers(tx *sql.Tx, id int64, ids []int64) ([]*pb.User, error) {
	var config []byte
	var exclude string
	err := tx.QueryRow(`SELECT c.config,coalesce(c.exclude_inbound_tags,'') FROM core_configs c JOIN nodes n ON c.id=coalesce(n.core_config_id,1) WHERE n.id=$1 AND c.type='xray'`, id).Scan(&config, &exclude)
	if err != nil {
		return nil, err
	}
	var core struct {
		Inbounds []struct{ Tag, Protocol string }
	}
	if err = json.Unmarshal(config, &core); err != nil {
		return nil, err
	}
	protocols := map[string]string{}
	excluded := map[string]bool{}
	for _, tag := range strings.Split(exclude, ",") {
		excluded[tag] = true
	}
	for _, i := range core.Inbounds {
		if excluded[i.Tag] || i.Protocol == "dokodemo-door" {
			continue
		}
		switch i.Protocol {
		case "vless", "vmess", "shadowsocks", "trojan", "hysteria", "masque":
		default:
			return nil, errors.New("unsupported core protocol")
		}
		if protocols[i.Tag] != "" {
			return nil, errors.New("duplicate inbound")
		}
		protocols[i.Tag] = i.Protocol
	}
	if len(protocols) == 0 {
		return nil, errors.New("no supported core inbounds")
	}
	rows, err := tx.Query(`SELECT u.id,u.proxy_settings,json_agg(DISTINCT i.tag ORDER BY i.tag)
 FROM users u JOIN users_groups_association ug ON u.id=ug.user_id
 JOIN groups g ON g.id=ug.groups_id AND NOT g.is_disabled
 JOIN inbounds_groups_association ig ON ig.group_id=g.id
 JOIN inbounds i ON i.id=ig.inbound_id
 LEFT JOIN admins a ON a.id=u.admin_id LEFT JOIN admin_roles r ON r.id=a.role_id
 WHERE ($1::bigint[] IS NULL OR u.id=ANY($1)) AND u.status IN ('active','on_hold')
 AND (u.expire IS NULL OR u.expire>now()) AND (coalesce(u.data_limit,0)=0 OR u.used_traffic<u.data_limit)
 AND (a.id IS NULL OR a.status='active' OR (a.status='limited' AND NOT r.disconnect_users_when_limited)
 OR (a.status='disabled' AND NOT r.disconnect_users_when_disabled))
 AND (SELECT status FROM nodes WHERE id=$2) <> 'limited'
 GROUP BY u.id ORDER BY u.id`, ids, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[int64]bool{}
	var users []*pb.User
	for rows.Next() {
		var uid int64
		var raw, tags []byte
		if err = rows.Scan(&uid, &raw, &tags); err != nil {
			return nil, err
		}
		var keys proxyKeys
		var names []string
		if json.Unmarshal(raw, &keys) != nil || json.Unmarshal(tags, &names) != nil {
			return nil, errors.New("invalid user data")
		}
		user := &pb.User{Email: strconv.FormatInt(uid, 10), Proxies: &pb.Proxy{}}
		for _, name := range names {
			protocol, ok := protocols[name]
			if !ok {
				continue
			}
			if !keys.assign(user.Proxies, protocol) {
				return nil, errors.New("missing proxy credentials")
			}
			user.Inbounds = append(user.Inbounds, name)
		}
		if len(user.Inbounds) > 0 {
			users = append(users, user)
			seen[uid] = true
		}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	for _, uid := range ids {
		if !seen[uid] {
			users = append(users, &pb.User{Email: strconv.FormatInt(uid, 10), Proxies: &pb.Proxy{}})
		}
	}
	return users, nil
}

// Serialize full and incremental delivery across panel processes. Acknowledging
// the exact revisions read before the RPC preserves edits arriving during it.
func (p *panel) deliver(ctx context.Context, id int64, full bool) int {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return 503
	}
	defer tx.Rollback()
	var locked bool
	if tx.QueryRow("SELECT pg_try_advisory_xact_lock($1)", -id).Scan(&locked) != nil {
		return 503
	}
	if !locked {
		return 409
	}
	n, err := scanTarget(tx.QueryRow(nodeSelect+" WHERE id=$1 FOR SHARE", id))
	if err == sql.ErrNoRows {
		return 404
	}
	if err != nil {
		return 503
	}
	if n.kind != "grpc" || n.proxy != "" {
		return 501
	}
	if n.state != "connected" && n.state != "limited" {
		return 406
	}
	var revisions, ids []int64
	if !full {
		rows, e := tx.Query("SELECT revision,user_id FROM panel_node_changes WHERE node_id=$1 ORDER BY revision LIMIT 100", id)
		if e != nil {
			return 503
		}
		defer rows.Close()
		for rows.Next() {
			var revision, uid int64
			if rows.Scan(&revision, &uid) != nil {
				return 503
			}
			revisions = append(revisions, revision)
			ids = append(ids, uid)
		}
		if rows.Err() != nil {
			return 503
		}
		if len(ids) == 0 {
			return 204
		}
	}
	users, err := nodeUsers(tx, id, ids)
	if err != nil {
		return 409
	}
	err = n.connect(ctx, func(ctx context.Context, c pb.NodeServiceClient) error {
		if full {
			_, e := c.SyncUsers(ctx, &pb.Users{Users: users})
			return e
		}
		stream, e := c.SyncUsersChunked(ctx)
		if e != nil {
			return e
		}
		if e = stream.Send(&pb.UsersChunk{Users: users, Last: true}); e != nil {
			return e
		}
		_, e = stream.CloseAndRecv()
		return e
	})
	if err != nil {
		return 502
	}
	if !full {
		if _, err = tx.Exec("DELETE FROM panel_node_changes WHERE revision=ANY($1)", revisions); err != nil {
			return 503
		}
	}
	if tx.Commit() != nil {
		return 503
	}
	return 200
}

func (p *panel) syncNode(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r.PathValue("nodeID"))
	if !ok {
		fail(w, 422)
		return
	}
	if code := p.deliver(r.Context(), id, true); code != 200 {
		fail(w, code)
		return
	}
	p.nodes(w, r)
}
func (p *panel) runSync(ctx context.Context) {
	var workers sync.WaitGroup
	defer workers.Wait()
	workers.Go(func() { p.keepAlive(ctx) })
	if p.collectUsage {
		workers.Go(func() { p.runUsage(ctx) })
	}
	slots := make(chan struct{}, 4)
	var active sync.Map
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	resetTicker := time.NewTicker(30 * time.Second)
	defer resetTicker.Stop()
	if err := p.resetScheduledNodeUsage(ctx); err != nil && ctx.Err() == nil {
		log.Print("cannot reset scheduled node usage")
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-resetTicker.C:
			if err := p.resetScheduledNodeUsage(ctx); err != nil && ctx.Err() == nil {
				log.Print("cannot reset scheduled node usage")
			}
		}
		rows, e := p.db.QueryContext(ctx, `SELECT DISTINCT node_id FROM panel_node_changes JOIN nodes ON id=node_id WHERE status IN ('connected','limited') AND connection_type='grpc' ORDER BY node_id`)
		if e != nil {
			if ctx.Err() == nil {
				log.Print("cannot read node changes")
			}
			continue
		}
		var ids []int64
		for rows.Next() {
			var id int64
			if rows.Scan(&id) == nil {
				ids = append(ids, id)
			}
		}
		rows.Close()
		for _, id := range ids {
			if _, busy := active.LoadOrStore(id, true); busy {
				continue
			}
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return
			}
			workers.Go(func() {
				defer active.Delete(id)
				defer func() { <-slots }()
				if code := p.deliver(ctx, id, false); code >= 400 && ctx.Err() == nil {
					log.Printf("node %d synchronization pending (%d)", id, code)
				}
			})
		}
	}
}

// The node's keep_alive clock is independent of queued user edits.
func (p *panel) keepAlive(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	due := map[int64]time.Time{}
	var beats sync.WaitGroup
	defer beats.Wait()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			rows, e := p.db.QueryContext(ctx, nodeSelect+" WHERE connection_type='grpc' AND status='connected' AND keep_alive>0 AND coalesce(proxy_url,'')=''")
			if e != nil {
				continue
			}
			next := make(map[int64]time.Time)
			for rows.Next() {
				n, e := scanTarget(rows)
				if e != nil {
					continue
				}
				if now.Before(due[n.id]) {
					next[n.id] = due[n.id]
					continue
				}
				interval := time.Duration(min(15, max(5, n.keep/4))) * time.Second
				next[n.id] = now.Add(interval)
				beats.Go(func() {
					beat, cancel := context.WithTimeout(ctx, interval)
					defer cancel()
					if _, err := n.probe(beat); err != nil && ctx.Err() == nil {
						log.Printf("node %d keep-alive failed", n.id)
					}
				})
			}
			rows.Close()
			due = next
		}
	}
}

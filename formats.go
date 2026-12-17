package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

type connection struct {
	protocol, addr, name, network, id, password, method, path, host, sni, fp string
	port                                                                     int
	tls                                                                      bool
	alpn                                                                     []string
}

func (c connection) link() string {
	endpoint := net.JoinHostPort(c.addr, strconv.Itoa(c.port))
	fragment := "#" + strings.ReplaceAll(url.QueryEscape(c.name), "+", "%20")
	if c.protocol == "shadowsocks" {
		return "ss://" + base64.StdEncoding.EncodeToString([]byte(c.method+":"+c.password)) + "@" + endpoint + fragment
	}
	q := url.Values{"type": {c.network}, "security": {"none"}}
	if c.network == "ws" {
		q.Set("path", c.path)
		if c.host != "" {
			q.Set("host", c.host)
		}
	}
	if c.tls {
		q.Set("security", "tls")
		if c.sni != "" {
			q.Set("sni", c.sni)
		}
		if c.fp != "" {
			q.Set("fp", c.fp)
		}
		if len(c.alpn) > 0 {
			q.Set("alpn", strings.Join(c.alpn, ","))
		}
	}
	user := c.password
	switch c.protocol {
	case "vmess":
		v := object{"v": "2", "ps": c.name, "add": c.addr, "port": strconv.Itoa(c.port), "id": c.id, "aid": "0", "scy": "auto", "net": c.network, "type": "none", "host": c.host, "path": c.path, "tls": q.Get("security"), "sni": c.sni, "fp": c.fp, "alpn": q.Get("alpn")}
		raw, _ := json.Marshal(v)
		return "vmess://" + base64.StdEncoding.EncodeToString(raw)
	case "vless":
		user = c.id
		q.Set("encryption", "none")
	}
	return c.protocol + "://" + url.User(user).String() + "@" + endpoint + "?" + q.Encode() + fragment
}

func (c connection) clash() object {
	p := object{"name": c.name, "server": c.addr, "port": c.port, "type": c.protocol}
	switch c.protocol {
	case "shadowsocks":
		p["type"] = "ss"
		p["cipher"] = c.method
		p["password"] = c.password
	case "trojan":
		p["password"] = c.password
	case "vmess":
		p["alterId"] = 0
		p["cipher"] = "auto"
		fallthrough
	case "vless":
		p["uuid"] = c.id
		p["tls"] = c.tls
	}
	if c.network == "ws" {
		p["network"] = "ws"
		opts := object{"path": c.path}
		if c.host != "" {
			opts["headers"] = object{"Host": c.host}
		}
		p["ws-opts"] = opts
	}
	if c.tls {
		if c.sni != "" {
			if c.protocol == "trojan" {
				p["sni"] = c.sni
			} else {
				p["servername"] = c.sni
			}
		}
		if c.fp != "" {
			p["client-fingerprint"] = c.fp
		}
		if len(c.alpn) > 0 {
			p["alpn"] = c.alpn
		}
	}
	return p
}

func (c connection) singBox() object {
	p := object{"type": c.protocol, "tag": c.name, "server": c.addr, "server_port": c.port}
	switch c.protocol {
	case "shadowsocks":
		p["method"] = c.method
		p["password"] = c.password
	case "trojan":
		p["password"] = c.password
	case "vmess":
		p["security"] = "auto"
		fallthrough
	case "vless":
		p["uuid"] = c.id
	}
	if c.network == "ws" {
		ws := object{"type": "ws", "path": c.path}
		if c.host != "" {
			ws["headers"] = object{"Host": c.host}
		}
		p["transport"] = ws
	}
	if c.tls {
		tls := object{"enabled": true}
		if c.sni != "" {
			tls["server_name"] = c.sni
		}
		if len(c.alpn) > 0 {
			tls["alpn"] = c.alpn
		}
		if c.fp != "" {
			tls["utls"] = object{"enabled": true, "fingerprint": c.fp}
		}
		p["tls"] = tls
	}
	return p
}

func (c connection) xray() object {
	server := object{"address": c.addr, "port": c.port}
	settings := object{"servers": []object{server}}
	switch c.protocol {
	case "shadowsocks":
		server["method"] = c.method
		server["password"] = c.password
	case "trojan":
		server["password"] = c.password
	case "vless", "vmess":
		user := object{"id": c.id}
		if c.protocol == "vless" {
			user["encryption"] = "none"
		} else {
			user["security"] = "auto"
		}
		server["users"] = []object{user}
		settings = object{"vnext": []object{server}}
	}
	stream := object{"network": c.network}
	if c.network == "ws" {
		stream["wsSettings"] = object{"path": c.path, "host": c.host}
	}
	if c.tls {
		stream["security"] = "tls"
		tls := object{"serverName": c.sni}
		if c.fp != "" {
			tls["fingerprint"] = c.fp
		}
		if len(c.alpn) > 0 {
			tls["alpn"] = c.alpn
		}
		stream["tlsSettings"] = tls
	}
	return object{"remarks": c.name, "outbounds": []object{{"tag": "proxy", "protocol": c.protocol, "settings": settings, "streamSettings": stream}}}
}

func renderSubscription(w http.ResponseWriter, format string, configs []connection) {
	links := []string{}
	items := []object{}
	names := []string{}
	taken := map[string]bool{"Panel": true, "DIRECT": true, "REJECT": true}
	for _, c := range configs {
		base := c.name
		for n := 2; taken[c.name]; n++ {
			c.name = fmt.Sprintf("%s (%d)", base, n)
		}
		taken[c.name] = true
		switch format {
		case "outline":
			if c.protocol != "shadowsocks" {
				continue
			}
			p := c.singBox()
			delete(p, "type")
			reply(w, 200, p)
			return
		case "clash", "clash_meta":
			if format == "clash" && c.protocol == "vless" || c.protocol == "trojan" && !c.tls {
				continue
			}
			items = append(items, c.clash())
		case "sing_box":
			items = append(items, c.singBox())
		case "xray":
			items = append(items, c.xray())
		default:
			links = append(links, c.link())
		}
		names = append(names, c.name)
	}
	if len(configs) > 0 && len(names) == 0 {
		fail(w, 501)
		return
	}
	switch format {
	case "outline":
		reply(w, 200, object{})
	case "clash", "clash_meta":
		// JSON is a YAML subset. Keep untrusted names and credentials quoted.
		v := object{"proxies": items}
		if len(names) > 0 {
			v["proxy-groups"] = []object{{"name": "Panel", "type": "select", "proxies": names}}
			v["rules"] = []string{"MATCH,Panel"}
		}
		w.Header().Set("Content-Type", "application/yaml")
		json.NewEncoder(w).Encode(v)
	case "sing_box":
		if len(items) > 0 {
			items = append([]object{{"type": "selector", "tag": "Panel", "outbounds": names}}, items...)
		}
		reply(w, 200, object{"outbounds": items})
	case "xray":
		reply(w, 200, items)
	default:
		body := strings.Join(links, "\n")
		if format == "links_base64" {
			body = base64.StdEncoding.EncodeToString([]byte(body))
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte(body))
	}
}

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	_ "github.com/mattn/go-sqlite3"
	"golang.org/x/crypto/bcrypt"
)

type object = map[string]any
type panel struct {
	db    *sql.DB
	slots chan struct{}
}
type identity struct {
	jwt.RegisteredClaims
	ID      int64  `json:"aid"`
	Access  string `json:"access"`
	Binding string `json:"binding"`
}

func openPanel(filename string) (*panel, error) {
	path, err := filepath.Abs(filename)
	if err != nil {
		return nil, err
	}
	uri := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_query_only=1&_busy_timeout=3000"}
	db, err := sql.Open("sqlite3", uri.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(8)
	p := &panel{db, make(chan struct{}, 4)}
	if _, err = p.key(); err != nil {
		db.Close()
		return nil, err
	}
	return p, nil
}
func (p *panel) key() ([]byte, error) {
	var key []byte
	err := p.db.QueryRow("SELECT secret_key FROM jwt ORDER BY id LIMIT 1").Scan(&key)
	if err == nil && len(key) < 32 {
		err = errors.New("invalid JWT key")
	}
	return key, err
}

func binding(key []byte, hash string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("admin-token-binding:" + hash))
	return hex.EncodeToString(mac.Sum(nil))
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, code int) {
	if code == 401 {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	reply(w, code, object{"detail": http.StatusText(code)})
}

const ownerSQL = ` FROM admins a JOIN admin_roles r ON r.id=a.role_id WHERE r.is_owner=1 AND a.status='active' AND a.username=? COLLATE BINARY`

func (p *panel) login(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	if r.ParseForm() != nil || r.PostForm.Get("username") == "" || r.PostForm.Get("password") == "" {
		fail(w, 422)
		return
	}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		fail(w, 429)
		return
	}
	username := r.PostForm.Get("username")
	var hash string
	var id int64
	err := p.db.QueryRowContext(r.Context(), "SELECT a.id,a.hashed_password"+ownerSQL, username).Scan(&id, &hash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		fail(w, 503)
		return
	}
	password := []byte(r.PostForm.Get("password"))
	if err != nil || len(password) > 72 || bcrypt.CompareHashAndPassword([]byte(hash), password) != nil {
		fail(w, 401)
		return
	}
	key, err := p.key()
	if err != nil {
		fail(w, 503)
		return
	}
	now := time.Now()
	claims := identity{jwt.RegisteredClaims{Subject: username, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour))}, id, "admin", binding(key, hash)}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
	if err != nil {
		fail(w, 500)
		return
	}
	reply(w, 200, object{"access_token": token, "token_type": "bearer"})
}

func (p *panel) protected(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := strings.Fields(r.Header.Get("Authorization"))
		if len(auth) != 2 || !strings.EqualFold(auth[0], "Bearer") {
			fail(w, 401)
			return
		}
		key, err := p.key()
		if err != nil {
			fail(w, 503)
			return
		}
		var c identity
		_, err = jwt.ParseWithClaims(auth[1], &c, func(*jwt.Token) (any, error) { return key, nil }, jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
		if err != nil || c.Access != "admin" || c.IssuedAt == nil || c.ID <= 0 {
			fail(w, 401)
			return
		}
		var hash string
		var valid bool
		err = p.db.QueryRowContext(r.Context(), `SELECT a.hashed_password, a.password_reset_at IS NULL OR julianday(a.password_reset_at)<=julianday(?,'unixepoch')`+ownerSQL+" AND a.id=?", c.IssuedAt.Unix(), c.Subject, c.ID).Scan(&hash, &valid)
		if err != nil || !valid || !hmac.Equal([]byte(binding(key, hash)), []byte(c.Binding)) {
			fail(w, 401)
			return
		}
		r.SetPathValue("owner", c.Subject)
		next(w, r)
	}
}

func (p *panel) routes(public http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/admin/token", p.login)
	mux.HandleFunc("GET /api/admin", p.protected(p.profile))
	mux.HandleFunc("GET /api/system", p.protected(p.stats))
	mux.HandleFunc("GET /api/system/resources", p.protected(func(w http.ResponseWriter, r *http.Request) { reply(w, 200, resources(r)) }))
	mux.HandleFunc("GET /api/system/users", p.protected(p.stats))
	mux.HandleFunc("GET /api/groups", p.protected(p.groups))
	mux.HandleFunc("GET /api/group/{id}", p.protected(p.groups))
	mux.HandleFunc("GET /api/inbounds", p.protected(p.inbounds))
	for table, col := range map[string]string{"users": "username", "admins": "username", "groups": "name", "nodes": "name", "user_templates": "name"} {
		mux.HandleFunc("GET /api/"+table+"/simple", p.protected(p.simple(table, col)))
	}
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { fail(w, 501) })
	mux.Handle("/", public)
	return mux
}

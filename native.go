package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

type object = map[string]any
type panel struct {
	subPath      string
	db           *sql.DB
	slots        chan struct{}
	write        bool
	nodeSync     bool
	collectUsage bool
}
type identity struct {
	jwt.RegisteredClaims
	ID      int64  `json:"aid"`
	Access  string `json:"access"`
	Binding string `json:"binding"`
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

const ownerSQL = ` FROM admins a JOIN admin_roles r ON r.id=a.role_id WHERE r.is_owner AND a.status='active' AND a.username=$1`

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

func apiKeyHash(raw string) (string, bool) {
	if !strings.HasPrefix(raw, "pg_key_") || len(raw) != 43 || !keyPattern.MatchString(raw[7:]) {
		return "", false
	}
	uuid := raw[7:]
	if uuid[14] != '4' || !strings.ContainsRune("89ab", rune(uuid[19])) {
		return "", false
	}
	digest := sha256.Sum256([]byte(raw))
	lookup := base64.RawURLEncoding.EncodeToString(digest[:16])
	return "v1$" + lookup + "$sha256$" + hex.EncodeToString(digest[:]), true
}

// API keys are currently accepted only for active owner accounts with inherited
// permissions. Custom grants remain unavailable until endpoint-level RBAC is
// implemented; rejecting them is safer than silently granting owner access.
func (p *panel) authenticateAPIKey(w http.ResponseWriter, r *http.Request, raw string) bool {
	if !p.write {
		fail(w, 503)
		return false
	}
	hash, ok := apiKeyHash(strings.TrimSpace(raw))
	if !ok {
		fail(w, 401)
		return false
	}
	tx, err := p.db.BeginTx(r.Context(), nil)
	if err != nil {
		fail(w, 503)
		return false
	}
	defer tx.Rollback()
	var keyID, adminID int64
	var username string
	var maxRequests sql.NullInt64
	var deleteOnLimit bool
	err = tx.QueryRowContext(r.Context(), `SELECT k.id,a.id,a.username,k.max_requests,k.delete_on_limit
		FROM api_keys k
		JOIN admins a ON a.id=k.admin_id
		JOIN admin_roles role ON role.id=a.role_id
		WHERE k.key_hash=$1 AND k.status='active' AND k.inherit_permissions
		AND a.status='active' AND role.is_owner
		AND (k.expire_date IS NULL OR k.expire_date>CURRENT_TIMESTAMP)
		AND (k.max_requests IS NULL OR k.request_count<k.max_requests)
		FOR UPDATE OF k`, hash).Scan(&keyID, &adminID, &username, &maxRequests, &deleteOnLimit)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 401)
		return false
	}
	if err != nil {
		fail(w, 503)
		return false
	}
	var requestCount int64
	if err = tx.QueryRowContext(r.Context(), "UPDATE api_keys SET request_count=request_count+1 WHERE id=$1 RETURNING request_count", keyID).Scan(&requestCount); err != nil {
		fail(w, 503)
		return false
	}
	if deleteOnLimit && maxRequests.Valid && requestCount >= maxRequests.Int64 {
		if _, err = tx.ExecContext(r.Context(), "DELETE FROM api_keys WHERE id=$1", keyID); err != nil {
			fail(w, 503)
			return false
		}
	}
	if err = tx.Commit(); err != nil {
		fail(w, 503)
		return false
	}
	r.SetPathValue("owner", username)
	r.SetPathValue("ownerID", strconv.FormatInt(adminID, 10))
	return true
}

func (p *panel) protected(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		apiKey := strings.TrimSpace(r.Header.Get("X-Api-Key"))
		if apiKey == "" {
			auth := strings.Fields(r.Header.Get("Authorization"))
			if len(auth) == 2 && strings.EqualFold(auth[0], "ApiKey") {
				apiKey = auth[1]
			}
		}
		if apiKey != "" {
			if p.authenticateAPIKey(w, r, apiKey) {
				next(w, r)
			}
			return
		}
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
		err = p.db.QueryRowContext(r.Context(), `SELECT a.hashed_password, a.password_reset_at IS NULL OR a.password_reset_at<=to_timestamp($2)`+ownerSQL+" AND a.id=$3", c.Subject, c.IssuedAt.Unix(), c.ID).Scan(&hash, &valid)
		if err != nil || !valid || !hmac.Equal([]byte(binding(key, hash)), []byte(c.Binding)) {
			fail(w, 401)
			return
		}
		r.SetPathValue("owner", c.Subject)
		r.SetPathValue("ownerID", strconv.FormatInt(c.ID, 10))
		next(w, r)
	}
}

func (p *panel) routes(public http.Handler) http.Handler {
	mux := http.NewServeMux()
	p.userRoutes(mux)
	p.historyRoutes(mux)
	p.hostRoutes(mux)
	p.nodeRoutes(mux)
	p.catalog(mux)
	mux.HandleFunc("POST /api/admin/token", p.login)
	mux.HandleFunc("GET /api/admin", p.protected(p.profile))
	mux.HandleFunc("GET /api/system", p.protected(p.stats))
	mux.HandleFunc("GET /api/system/resources", p.protected(func(w http.ResponseWriter, r *http.Request) { reply(w, 200, resources(r)) }))
	mux.HandleFunc("GET /api/system/users", p.protected(p.stats))
	mux.HandleFunc("GET /api/groups", p.protected(p.groups))
	mux.HandleFunc("GET /api/group/{id}", p.protected(p.groups))
	mux.HandleFunc("GET /api/inbounds", p.protected(p.inbounds))
	for table, col := range map[string]string{"users": "username", "admins": "username", "groups": "name", "nodes": "name"} {
		mux.HandleFunc("GET /api/"+table+"/simple", p.protected(p.simple(table, col)))
	}
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { fail(w, 501) })
	mux.Handle("/", public)
	return mux
}

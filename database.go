package main

import (
	"crypto/rand"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"errors"
	"regexp"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"golang.org/x/crypto/bcrypt"
)

//go:embed schema.sql
var schema string

func initialize(dsn, owner, password string) error {
	if !regexp.MustCompile(`^[a-zA-Z0-9_.@-]{3,34}$`).MatchString(owner) || len(password) < 12 || len(password) > 72 {
		return errors.New("invalid owner or PANEL_OWNER_PASSWORD (12-72 bytes required)")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return err
	}
	db, err := database(dsn, true)
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(schema); err != nil {
		return err
	}
	key := make([]byte, 32)
	rand.Read(key)
	if _, err = tx.Exec("INSERT INTO jwt(secret_key) VALUES($1)", hex.EncodeToString(key)); err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT INTO admins(username,hashed_password,created_at,role_id) VALUES($1,$2,CURRENT_TIMESTAMP,1)", owner, string(hash)); err != nil {
		return err
	}
	return tx.Commit()
}

func database(dsn string, write bool) (*sql.DB, error) {
	if !strings.HasPrefix(dsn, "postgres://") && !strings.HasPrefix(dsn, "postgresql://") {
		return nil, errors.New("expected PostgreSQL DATABASE_URL")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("invalid PostgreSQL connection configuration")
	}
	cfg.RuntimeParams["timezone"] = "UTC"
	cfg.RuntimeParams["search_path"] = "public"
	if !write {
		cfg.RuntimeParams["default_transaction_read_only"] = "on"
	}
	db := stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(8)
	return db, nil
}
func connectPanel(dsn string, write bool) (*panel, error) {
	db, err := database(dsn, write)
	if err != nil {
		return nil, err
	}
	subPath, err := subscriptionPath()
	if err != nil {
		db.Close()
		return nil, err
	}
	p := &panel{subPath: subPath, db: db, slots: make(chan struct{}, 4), write: write, subUpdates: subscriptionBuffer{wake: make(chan struct{}, 1)}}
	if _, err = p.key(); err != nil {
		db.Close()
		return nil, err
	}
	return p, nil
}

// Only called on internally constructed filter SQL.
func bind(query string) string {
	var b strings.Builder
	n := 0
	for _, c := range query {
		if c == '?' {
			n++
			b.WriteString("$" + strconv.Itoa(n))
		} else {
			b.WriteRune(c)
		}
	}
	return b.String()
}

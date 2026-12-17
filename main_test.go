package main

import (
	"net/http"
	"net/http/httptest"

	"os"
	"strings"
	"testing"
)

func TestPanel(t *testing.T) {
	t.Setenv("HOME_PAGE_TEMPLATE", "")
	t.Setenv("CUSTOM_TEMPLATES_DIRECTORY", "")
	d := t.TempDir()
	for _, name := range []string{"index.html", "404.html", "app-123456.js"} {
		if err := os.WriteFile(d+"/"+name, []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(d)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	h := handler(root, "/panel/")
	for _, tc := range []struct {
		path        string
		status      int
		body, cache string
	}{
		{"/health", 200, `{"status":"ok"}`, ""},
		{"/", 200, "<!doctype html>", ""},
		{"/panel/", 200, "index.html", "no-store"},
		{"/panel/users", 404, "404.html", "no-store"},
		{"/panel/app-123456.js", 200, "app-123456.js", "public, max-age=31536000"},
		{"/panel/../go.mod", 404, "404 page", ""},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", tc.path, nil))
		if w.Code != tc.status || !strings.HasPrefix(w.Body.String(), tc.body) || !strings.HasPrefix(w.Header().Get("Cache-Control"), tc.cache) {
			t.Errorf("%s returned %d %v", tc.path, w.Code, w.Header())
		}
	}
}

func TestHealthCommand(t *testing.T) {
	server := httptest.NewServer(handler(nil, "/dashboard/"))
	defer server.Close()
	if err := checkHealth(server.Listener.Addr().String()); err != nil {
		t.Fatal(err)
	}
	redirect := httptest.NewServer(http.RedirectHandler(server.URL+"/health", 302))
	defer redirect.Close()
	if checkHealth(redirect.Listener.Addr().String()) == nil {
		t.Fatal("redirect accepted")
	}
}

func TestDatabaseRejectsNonPostgreSQLSchemes(t *testing.T) {
	for _, dsn := range []string{
		"sqlite:///panel.db",
		"mysql://panel:secret@localhost/panel",
		"mariadb://panel:secret@localhost/panel",
		"file:panel.db",
	} {
		if db, err := database(dsn, false); err == nil {
			if db != nil {
				db.Close()
			}
			t.Errorf("database(%q) unexpectedly accepted a non-PostgreSQL DSN", dsn)
		}
	}
}

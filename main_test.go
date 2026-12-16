package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestPanel(t *testing.T) {
	t.Setenv("HOME_PAGE_TEMPLATE", "")
	t.Setenv("CUSTOM_TEMPLATES_DIRECTORY", "")
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.RequestURI != "/api/user?a=1" || r.Header.Get("Authorization") != "Bearer test" || strings.Contains(r.Header.Get("X-Forwarded-For"), "spoof") {
			t.Error("incorrect request")
		}
		w.WriteHeader(201)
		io.Copy(w, r.Body)
	}))
	defer backend.Close()
	u, _ := url.Parse(backend.URL)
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
	h := handler(u, root, "/panel/")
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
	r := httptest.NewRequest("POST", "/api/user?a=1", strings.NewReader("data"))
	r.Header.Set("Authorization", "Bearer test")
	r.Header.Set("X-Forwarded-For", "spoof")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 201 || w.Body.String() != "data" {
		t.Fatal(w.Code)
	}
}

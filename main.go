package main

import (
	"context"
	_ "embed"
	"errors"
	"flag"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"path"
	"regexp"
	"strings"
	"syscall"
	"time"
)

//go:embed app/templates/home/index.html
var home []byte

var hashed = regexp.MustCompile(`^.+-[A-Za-z0-9_-]{6,}\.[A-Za-z0-9]+$`)

func asset(w http.ResponseWriter, r *http.Request, root *os.Root, name string) {
	if name == "" || strings.HasSuffix(name, "/") {
		name += "index.html"
	}
	if !fs.ValidPath(name) {
		http.NotFound(w, r)
		return
	}
	file, err := root.Open(name)
	if err != nil && errors.Is(err, fs.ErrNotExist) && !strings.HasPrefix(name, "statics/") {
		name = "404.html"
		file, err = root.Open(name)
		if err == nil {
			defer file.Close()
			data, e := io.ReadAll(file)
			if e != nil {
				http.NotFound(w, r)
				return
			}
			cache(w, name)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(404)
			w.Write(data)
			return
		}
	}
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	cache(w, path.Base(name))
	http.ServeContent(w, r, name, info.ModTime(), file)
}

func cache(w http.ResponseWriter, name string) {
	h := w.Header()
	switch name {
	case "index.html", "404.html", "sw.js", "manifest.webmanifest":
		h.Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
		h.Set("Pragma", "no-cache")
		h.Set("Expires", "0")
	default:
		if hashed.MatchString(name) {
			h.Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			h.Set("Cache-Control", "public, max-age=3600")
		}
	}
}

func handler(target *url.URL, root *os.Root, prefix string) http.Handler {
	proxy := &httputil.ReverseProxy{Rewrite: func(p *httputil.ProxyRequest) {
		p.SetURL(target)
		p.Out.Host = p.In.Host
		p.SetXForwarded()
		p.Out.Header.Del("X-Real-IP")
		p.Out.Header.Del("CF-Connecting-IP")
	}}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" || r.Method == "HEAD" {
			p := r.URL.Path
			switch {
			case p == "/health":
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(`{"status":"ok"}`))
				return
			case p == "/" && os.Getenv("HOME_PAGE_TEMPLATE") == "" && os.Getenv("CUSTOM_TEMPLATES_DIRECTORY") == "":
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Write(home)
				return
			case root != nil && strings.HasPrefix(p, "/statics/"):
				asset(w, r, root, p[1:])
				return
			case root != nil && strings.HasPrefix(p, prefix):
				asset(w, r, root, strings.TrimPrefix(p, prefix))
				return
			case root != nil && p == strings.TrimSuffix(prefix, "/"):
				http.Redirect(w, r, prefix, 307)
				return
			}
		}
		if target == nil {
			http.NotFound(w, r)
			return
		}
		proxy.ServeHTTP(w, r)
	})
}

func main() {
	listen := flag.String("listen", "127.0.0.1:8080", "HTTP address")
	upstream := flag.String("backend", "http://127.0.0.1:8000", "Python origin")
	dir := flag.String("dashboard", "", "optional compiled dashboard directory")
	sqlite := flag.String("sqlite", "", "standalone read-only SQLite panel database")
	flag.Parse()
	target, err := url.Parse(*upstream)
	if err != nil || target.Hostname() == "" || target.User != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == *listen || target.RawQuery != "" || target.Fragment != "" || target.Path != "" && target.Path != "/" {
		log.Fatal("invalid backend origin")
	}
	prefix := "/" + strings.Trim(os.Getenv("DASHBOARD_PATH"), "/") + "/"
	if prefix == "//" {
		prefix = "/dashboard/"
	}
	var root *os.Root
	if *dir != "" {
		root, err = os.OpenRoot(*dir)
		if err != nil {
			log.Fatal(err)
		}
		defer root.Close()
		if _, err = root.Stat("index.html"); err != nil {
			log.Fatal(err)
		}
	}
	var app http.Handler = handler(target, root, prefix)
	if *sqlite != "" {
		p, e := openPanel(*sqlite)
		if e != nil {
			log.Fatal(e)
		}
		defer p.db.Close()
		app = p.routes(handler(nil, root, prefix))
	}
	srv := &http.Server{Addr: *listen, Handler: app, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}()
	<-ctx.Done()
	deadline, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(deadline); err != nil {
		log.Print(err)
	}
}

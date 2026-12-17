package main

import (
	"context"
	_ "embed"
	"errors"
	"flag"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path"
	"regexp"
	"strings"
	"sync"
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

func handler(root *os.Root, prefix string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" || r.Method == "HEAD" {
			p := r.URL.Path
			switch {
			case p == "/health":
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(`{"status":"ok"}`))
				return
			case p == "/":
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
		http.NotFound(w, r)

	})
}

func main() {
	check := flag.Bool("healthcheck", false, "check the local HTTP server on the -listen port and exit")
	listen := flag.String("listen", "127.0.0.1:8080", "HTTP address")
	dir := flag.String("dashboard", "", "optional compiled dashboard directory")
	dsn := os.Getenv("DATABASE_URL")
	syncNodes := flag.Bool("sync-nodes", false, "enable gRPC node registration and user delivery with -write")
	collectUsage := flag.Bool("collect-usage", false, "account gRPC traffic with -write -sync-nodes")
	write := flag.Bool("write", false, "allow user, group and host edits")
	initOwner := flag.String("init-owner", "", "create new database with this owner")
	flag.Parse()
	if *check {
		if err := checkHealth(*listen); err != nil {
			log.Fatal(err)
		}
		return
	}
	if dsn == "" {
		log.Fatal("missing DATABASE_URL")
	}
	if *initOwner != "" {
		if e := initialize(dsn, *initOwner, os.Getenv("PANEL_OWNER_PASSWORD")); e != nil {
			log.Fatal(e)
		}
		return
	}
	var err error
	if dir := os.Getenv("CUSTOM_TEMPLATES_DIRECTORY"); dir != "" || os.Getenv("HOME_PAGE_TEMPLATE") != "" {
		name := os.Getenv("HOME_PAGE_TEMPLATE")
		if name == "" {
			name = "home/index.html"
		}
		if dir == "" {
			dir = "app/templates"
		}
		root, e := os.OpenRoot(dir)
		if e != nil {
			log.Fatal(e)
		}
		data, e := root.ReadFile(name)
		root.Close()
		if e == nil {
			home = data
		} else if !errors.Is(e, fs.ErrNotExist) || name != "home/index.html" {
			log.Fatal(e)
		}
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
	p, e := connectPanel(dsn, *write)
	if e != nil {
		log.Fatal(e)
	}
	defer p.db.Close()
	if *syncNodes {
		if e := p.enableSync(); e != nil {
			log.Fatal(e)
		}
	}
	if *collectUsage {
		if err := p.enableUsage(); err != nil {
			log.Fatal(err)
		}
	}
	app := p.routes(handler(root, prefix))
	srv := &http.Server{Addr: *listen, Handler: app, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// User lifecycle processing is a panel feature, not a node transport feature.
	// Keep expiry, quota enforcement, renewals and on-hold timeouts running in
	// write mode even when this instance has no gRPC nodes.
	var workers sync.WaitGroup
	if p.write {
		workers.Go(func() { p.runExpiry(ctx) })
		workers.Go(func() { p.runAutoDelete(ctx) })
		workers.Go(func() { p.runRetention(ctx) })
		workers.Go(func() { p.runSubscriptionCleanup(ctx) })
		workers.Go(func() { p.runSubscriptionUpdates(ctx) })
	}
	if p.nodeSync {
		workers.Go(func() { p.runSync(ctx) })
	}
	defer func() {
		stop()
		workers.Wait()
	}()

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
	if p.write {
		flushCtx, flushCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer flushCancel()
		if err := p.flushSubscriptionUpdates(flushCtx); err != nil {
			log.Printf("final subscription update flush: %v", err)
		}
	}
}

// checkHealth runs in the distroless image without a shell or curl.
func checkHealth(listen string) error {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	client := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Get("http://" + net.JoinHostPort(host, port) + "/health")
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errors.New(res.Status)
	}
	return nil
}

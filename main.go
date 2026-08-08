// Command junos4noob is a standalone, dependency-free (stdlib only) HTTP
// server: a small visual wizard that lets someone with no Junos background
// (typically a developer) describe a firewall rule in plain terms — where
// the traffic comes from, where it goes, what it is — and get back a
// ready-to-review Junos `set` command block.
//
// It is a companion to srxtool-go, not a fork of it: this binary never
// imports srxtool-go's code and has no dependency on it at build time. The
// only relationship is a data contract — the wizard's zone/object/
// application pickers are populated by uploading, in the browser, the
// inventory JSON that srxtool-go's own "Analyze" page already lets you
// download (POST /api/analyze → .../inventory/report.json). That file is
// parsed entirely client-side (web/app.js); this server never even sees
// it. See README.md.
package main

import (
	"context"
	"embed"
	"encoding/json"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

//go:embed web/index.html web/app.js web/style.css
var webFS embed.FS

func main() {
	host := getenv("J4N_HOST", "127.0.0.1")
	port := getenv("J4N_PORT", "8090")

	static, err := fs.Sub(webFS, "web")
	if err != nil {
		log.Fatalf("embedding the frontend failed: %v", err)
	}

	srv := &http.Server{
		Addr:              host + ":" + port,
		Handler:           securityHeaders(rateLimited(router(static))),
		ReadTimeout:       10 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		log.Printf("junos4noob listening on http://%s", srv.Addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	log.Println("shutting down")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// router wires the two routes this tool needs: the static wizard, and the
// one stateless endpoint that turns a filled-in wizard into commands.
func router(static fs.FS) http.Handler {
	mux := http.NewServeMux()

	fileServer := http.FileServer(http.FS(static))
	mux.Handle("GET /app.js", fileServer)
	mux.Handle("GET /style.css", fileServer)
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		f, err := static.Open("index.html")
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		defer f.Close()
		_, _ = io.Copy(w, f)
	})

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})

	mux.HandleFunc("POST /api/generate", handleGenerate)

	return mux
}

// handleGenerate: POST /api/generate — the wizard's only backend call.
// Stateless: no upload, no session, no file on disk. It receives exactly
// what the operator picked (as JSON) and returns the generated commands —
// see builder.go's GenerateRule for the actual logic and why every error
// message is safe to show as-is.
func handleGenerate(w http.ResponseWriter, r *http.Request) {
	var req Request
	dec := json.NewDecoder(io.LimitReader(r.Body, 64*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "unreadable request body")
		return
	}

	res, err := GenerateRule(req)
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

// securityHeaders: same defensive posture as srxtool-go — this is a local,
// no-auth tool, so the headers matter more than any server-side session
// state (there is none here).
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		next.ServeHTTP(w, r)
	})
}

// rateLimited: a minimal token bucket per source IP, applied to every
// request. The wizard is cheap to serve (no parsing, no file I/O) so a
// generous limit is enough to stop accidental hammering (e.g. a stuck
// retry loop), not a real abuse-prevention layer — this tool is meant to
// run on localhost/LAN for a handful of developers, not on the open
// internet.
func rateLimited(next http.Handler) http.Handler {
	const refillPerSec = 5.0
	const burst = 20.0

	type bucket struct {
		tokens float64
		last   time.Time
	}
	var mu sync.Mutex
	buckets := map[string]*bucket{}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		mu.Lock()
		b, ok := buckets[ip]
		now := time.Now()
		if !ok {
			b = &bucket{tokens: burst, last: now}
			buckets[ip] = b
		}
		elapsed := now.Sub(b.last).Seconds()
		b.tokens += elapsed * refillPerSec
		if b.tokens > burst {
			b.tokens = burst
		}
		b.last = now
		allowed := b.tokens >= 1
		if allowed {
			b.tokens--
		}
		mu.Unlock()

		if !allowed {
			writeError(w, http.StatusTooManyRequests, "too many requests, try again in a few seconds")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func clientIP(r *http.Request) string {
	if h := r.Header.Get("X-Forwarded-For"); h != "" {
		return h
	}
	return r.RemoteAddr
}

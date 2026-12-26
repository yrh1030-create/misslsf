package webguest

import (
	"embed"
	"net/http"
)

//go:embed assets/*
var assetFS embed.FS

// StrictContentSecurityPolicy forbids inline scripts, third-party CDNs, external fonts, framing, and form posts (PRD §4.2 item 5).
const StrictContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

func setSecurityHeaders(w http.ResponseWriter, contentType string) {
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("Content-Security-Policy", StrictContentSecurityPolicy)
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
	h.Set("Pragma", "no-cache")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
}

// RegisterRoutes mounts the same-origin, zero-external-dependency guest Clash onboarding page.
func RegisterRoutes(mux *http.ServeMux) {
	serveAsset := func(file, contentType string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			data, err := assetFS.ReadFile("assets/" + file)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			setSecurityHeaders(w, contentType)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
		}
	}

	mux.HandleFunc("GET /join", serveAsset("join.html", "text/html; charset=utf-8"))
	mux.HandleFunc("GET /join/assets/join.js", serveAsset("join.js", "application/javascript; charset=utf-8"))
	mux.HandleFunc("GET /join/assets/input.js", serveAsset("input.js", "application/javascript; charset=utf-8"))
	mux.HandleFunc("GET /join/assets/join.css", serveAsset("join.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /invite", serveAsset("index.html", "text/html; charset=utf-8"))
	mux.HandleFunc("GET /invite/", serveAsset("index.html", "text/html; charset=utf-8"))
	mux.HandleFunc("GET /invite/assets/v12/style.css", serveAsset("style.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /invite/assets/v12/x25519.js", serveAsset("x25519.js", "application/javascript; charset=utf-8"))
	mux.HandleFunc("GET /invite/assets/v12/yaml.js", serveAsset("yaml.js", "application/javascript; charset=utf-8"))
	mux.HandleFunc("GET /invite/assets/v12/app.js", serveAsset("app.js", "application/javascript; charset=utf-8"))
}

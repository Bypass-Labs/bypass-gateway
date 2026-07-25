// dashboard_security.go — local-dashboard hardening: loopback-only bind, a
// cross-origin/CSRF guard for the local API, and single-use state for the
// login callback. The dashboard runs on the user's machine, so its threat
// model is a malicious web page in the same browser reaching localhost.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"os"
	"strings"
)

const (
	dashboardCSRFHeader = "X-WCF-CSRF"
	dashboardCSRFCookie = "wcf_csrf"
)

func safeLoopbackListenAddr(addr, publicBindEnv string) string {
	if os.Getenv(publicBindEnv) != "" {
		return addr
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if strings.EqualFold(host, "localhost") {
		return addr
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return addr
	}
	return net.JoinHostPort("127.0.0.1", port)
}

// safeDashboardListenAddr forces the dashboard to bind loopback unless the
// operator explicitly opts into a public bind via WCF_ALLOW_PUBLIC_DASHBOARD.
// A dashboard reachable off-host would expose local proxy/auth controls.
func safeDashboardListenAddr(addr string) string {
	return safeLoopbackListenAddr(addr, "WCF_ALLOW_PUBLIC_DASHBOARD")
}

// safeProxyListenAddr keeps the unauthenticated forward proxy off the LAN by
// default. Public proxy exposure requires a separate, explicit opt-in.
func safeProxyListenAddr(addr string) string {
	return safeLoopbackListenAddr(addr, "WCF_ALLOW_PUBLIC_PROXY")
}

func applySafeClientListenAddresses(cfg *Config) {
	cfg.SetProxyAddr(safeProxyListenAddr(cfg.GetProxyAddr()))
	cfg.SetDashboardAddr(safeDashboardListenAddr(cfg.GetDashboardAddr()))
}

// issueCSRF sets the double-submit CSRF cookie so the dashboard JS can echo it
// back as a header. Not HttpOnly precisely so the JS can read it.
func (d *Dashboard) issueCSRF(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     dashboardCSRFCookie,
		Value:    d.csrfToken,
		Path:     "/",
		HttpOnly: false,
		SameSite: http.SameSiteStrictMode,
	})
}

// withLocalDashboardSecurity guards the local dashboard against cross-site
// attacks (a malicious page hitting localhost): it rejects cross-site/cross-
// origin requests and requires a double-submit CSRF token on /api routes.
// Read-only dashboard visibility APIs, /api/health, and /proxy.pac are exempt
// — and seed the CSRF cookie — so local watchers, the dashboard's first data
// load, liveness probes, and the OS PAC fetch work without a pre-existing
// browser session. Cross-origin checks above still protect that local data from
// malicious web pages. Mutations continue to require double-submit CSRF.
func (d *Dashboard) withLocalDashboardSecurity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && !sameOriginHost(origin, r.Host) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}

		exempt := dashboardReadOnlyAPI(r) || r.URL.Path == "/api/health" || r.URL.Path == "/proxy.pac"
		isAPI := strings.HasPrefix(r.URL.Path, "/api/")

		// Seed the CSRF cookie on exempt endpoints and on page loads (non-API).
		if exempt || !isAPI {
			d.issueCSRF(w)
		}

		if isAPI && !exempt {
			if !d.csrfValid(r) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func dashboardReadOnlyAPI(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	switch r.URL.Path {
	case "/api/status", "/api/requests", "/api/stats", "/api/stats/providers", "/api/stats/timeline":
		return true
	default:
		return false
	}
}

// csrfValid checks the double-submit token: the header and the cookie must both
// equal the dashboard's per-process token.
func (d *Dashboard) csrfValid(r *http.Request) bool {
	if d.csrfToken == "" {
		return false
	}
	cookie, err := r.Cookie(dashboardCSRFCookie)
	if err != nil {
		return false
	}
	return r.Header.Get(dashboardCSRFHeader) == d.csrfToken && cookie.Value == d.csrfToken
}

// sameOriginHost reports whether origin's host:port matches the request host.
func sameOriginHost(origin, host string) bool {
	if i := strings.Index(origin, "://"); i >= 0 {
		origin = origin[i+3:]
	}
	return strings.EqualFold(origin, host)
}

// issueAuthState mints a single-use state token for the login callback
// (anti-CSRF/replay). The caller embeds it in the login/callback URL;
// handleAuthCallback consumes it exactly once.
func (d *Dashboard) issueAuthState() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	state := hex.EncodeToString(b)
	d.stateMu.Lock()
	if d.authStates == nil {
		d.authStates = make(map[string]struct{})
	}
	d.authStates[state] = struct{}{}
	d.stateMu.Unlock()
	return state
}

// consumeAuthState reports whether state was previously issued, removing it so
// it cannot be replayed.
func (d *Dashboard) consumeAuthState(state string) bool {
	if state == "" {
		return false
	}
	d.stateMu.Lock()
	defer d.stateMu.Unlock()
	if _, ok := d.authStates[state]; !ok {
		return false
	}
	delete(d.authStates, state)
	return true
}

// newCSRFToken returns a random per-process CSRF token.
func newCSRFToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

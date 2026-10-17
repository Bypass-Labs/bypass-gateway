package main

import (
	"bytes"
	"embed"
	"net/http"
	"net/url"
	"strings"
)

// Locale pages are selected only through the bounded route table below. No
// request path is passed directly to the embedded filesystem.
//
//go:embed webdemo/*/*.html
var localizedPagesFS embed.FS

func supportedLanguage(language string) bool {
	switch language {
	case "en", "ru", "es", "ar":
		return true
	}
	return false
}

var localizedMarketingPages = map[string]string{
	"/": "index.html", "/platform": "platform.html", "/security": "security.html",
	"/productivity": "productivity.html", "/cost-savings": "cost-savings.html",
	"/contact": "contact.html", "/docs": "docs.html",
}

func localizedDynamicPage(path string) []byte {
	switch path {
	case "/get-started":
		return getStartedHTML
	case "/login":
		return loginHTML
	case "/onboarding":
		return onboardingHTML
	case "/join":
		return joinHTML
	case "/app":
		return appHTML
	case "/demo":
		return workspaceHTML
	}
	return nil
}

// redirectLegacyLanguage preserves explicit old links, but never records a
// user preference. Public pages otherwise depend only on their URL path.
func redirectLegacyLanguage(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	language := r.URL.Query().Get("lang")
	if language == "en" || !supportedLanguage(language) {
		return false
	}
	_, static := localizedMarketingPages[r.URL.Path]
	if !static && localizedDynamicPage(r.URL.Path) == nil {
		return false
	}
	query := r.URL.Query()
	query.Del("lang")
	target := url.URL{Path: "/" + language + r.URL.Path, RawQuery: query.Encode()}
	http.Redirect(w, r, target.String(), http.StatusMovedPermanently)
	return true
}

func (s *demoServer) handleLocalizedPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 2)
	language := parts[0]
	if language == "en" || !supportedLanguage(language) {
		http.NotFound(w, r)
		return
	}
	if len(parts) == 1 {
		target := url.URL{Path: "/" + language + "/", RawQuery: r.URL.RawQuery}
		http.Redirect(w, r, target.String(), http.StatusMovedPermanently)
		return
	}
	path := "/" + parts[1]
	if path == "/workspace" {
		target := url.URL{Path: "/" + language + "/demo", RawQuery: r.URL.RawQuery}
		http.Redirect(w, r, target.String(), http.StatusMovedPermanently)
		return
	}
	page := localizedDynamicPage(path)
	if page != nil {
		tag := `<html lang="` + language + `"`
		if language == "ar" {
			tag += ` dir="rtl"`
		}
		tag += ">"
		page = bytes.Replace(page, []byte(`<html lang="en">`), []byte(tag), 1)
		if path == "/get-started" {
			page = bytes.Replace(page, []byte(`href="https://gateway.bypasslabs.ai/get-started"`), []byte(`href="https://gateway.bypasslabs.ai/`+language+`/get-started"`), 1)
		}
	} else {
		name, ok := localizedMarketingPages[path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		var err error
		page, err = localizedPagesFS.ReadFile("webdemo/" + language + "/" + name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Language", language)
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet {
		_, _ = w.Write(page)
	}
}

var localizationAssetPaths = map[string]string{
	"/assets/locale.js":       "webdemo/assets/locale.js",
	"/locales/app.js":         "webdemo/locales/app.js",
	"/locales/join.js":        "webdemo/locales/join.js",
	"/locales/login.js":       "webdemo/locales/login.js",
	"/locales/onboarding.js":  "webdemo/locales/onboarding.js",
	"/locales/get-started.js": "webdemo/locales/get-started.js",
	"/locales/workspace.js":   "webdemo/locales/workspace.js",
}

func (s *demoServer) handleLocalizationAsset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name, ok := localizationAssetPaths[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	data, err := marketingFS.ReadFile(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}

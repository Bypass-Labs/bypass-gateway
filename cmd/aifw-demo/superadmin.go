package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	superAdminEmailEnv                 = "AIFW_SUPER_ADMIN_EMAIL"
	superAdminPasswordHashEnv          = "AIFW_SUPER_ADMIN_PASSWORD_BCRYPT"
	superAdminSessionSecretEnv         = "AIFW_SUPER_ADMIN_SESSION_SECRET"
	superAdminAllowInsecureLoopbackEnv = "AIFW_SUPER_ADMIN_ALLOW_INSECURE_LOOPBACK"
	superAdminPricingCatalogEnv        = "AIFW_SUPER_ADMIN_PRICING_JSON"
	superAdminRecoveryDaysEnv          = "AIFW_SUPER_ADMIN_RECOVERY_DAYS"

	superAdminAudience                = "wcf://super-admin"
	superAdminSecureCookieName        = "__Host-wcf_super_admin"
	superAdminDevelopmentCookieName   = "wcf_super_admin_dev"
	superAdminLoginAttemptsPerMinute  = 5
	superAdminReauthAttemptsPerMinute = 5
	superAdminSessionLifetime         = 30 * time.Minute
	superAdminSessionRotationAfter    = 10 * time.Minute
	superAdminRecoveryWindow          = 30 * 24 * time.Hour
	superAdminSessionVersion          = 1
	superAdminMinimumBcryptCost       = 12
)

type superAdminPrice struct {
	Provider            string  `json:"provider"`
	Model               string  `json:"model"`
	InputUSDPerMillion  float64 `json:"input_usd_per_million"`
	OutputUSDPerMillion float64 `json:"output_usd_per_million"`
}

type superAdminPricingCatalog struct {
	Version       string            `json:"version"`
	EffectiveDate string            `json:"effective_date"`
	Assumptions   []string          `json:"assumptions"`
	Sources       []string          `json:"sources"`
	Entries       []superAdminPrice `json:"entries"`
}

type superAdminConfig struct {
	email                 string
	passwordHash          []byte
	sessionSecret         []byte
	allowInsecureLoopback bool
	sessionTTL            time.Duration
	recoveryWindow        time.Duration
	now                   func() time.Time
	pricing               superAdminPricingCatalog
}

type superAdminService struct {
	server        *demoServer
	config        superAdminConfig
	aead          cipher.AEAD
	loginLimiter  *ipRateLimiter
	reauthLimiter *ipRateLimiter

	revokedMu sync.Mutex
	revoked   map[string]time.Time
	bootEpoch string
}

type superAdminSession struct {
	Version   int       `json:"v"`
	Audience  string    `json:"aud"`
	Subject   string    `json:"sub"`
	SessionID string    `json:"sid"`
	BootEpoch string    `json:"boot"`
	CSRFToken string    `json:"csrf"`
	IssuedAt  time.Time `json:"iat"`
	ExpiresAt time.Time `json:"exp"`
}

type superAdminCostEstimate struct {
	Estimated                  bool     `json:"estimated"`
	EstimatedUSD               float64  `json:"estimated_usd"`
	PricedInputTokens          int64    `json:"priced_input_tokens"`
	PricedOutputTokens         int64    `json:"priced_output_tokens"`
	UnpricedInputTokens        int64    `json:"unpriced_input_tokens"`
	UnpricedOutputTokens       int64    `json:"unpriced_output_tokens"`
	UnpricedModels             []string `json:"unpriced_models"`
	Formula                    string   `json:"formula"`
	CatalogVersion             string   `json:"catalog_version"`
	CatalogEffectiveDate       string   `json:"catalog_effective_date"`
	HistoryScope               string   `json:"history_scope"`
	Source                     string   `json:"source"`
	IncludesProviderInvoices   bool     `json:"includes_provider_invoices"`
	CoverageStatus             string   `json:"coverage_status"`
	CoverageComplete           bool     `json:"coverage_complete"`
	PricedTokenCoveragePercent float64  `json:"priced_token_coverage_percent"`
	Assumptions                []string `json:"assumptions"`
	PricingSources             []string `json:"pricing_sources"`
}

var (
	errSuperAdminSession       = errors.New("invalid super-admin session")
	errSuperAdminHTTPSRequired = errors.New("super-admin requires https")
)

func defaultSuperAdminPricingCatalog() superAdminPricingCatalog {
	return superAdminPricingCatalog{
		Version:       "wcf-standard-uncached-nonbatch-2026-07-25",
		EffectiveDate: "2026-07-25",
		Assumptions: []string{
			"standard API pricing for uncached input and output on the default service tier",
			"non-batch requests; excludes negotiated discounts, credits, taxes, tools, storage, regional premiums, and provider invoices",
		},
		Sources: []string{
			"https://platform.claude.com/docs/en/about-claude/pricing",
			"https://developers.openai.com/api/docs/models",
		},
		Entries: []superAdminPrice{
			{Provider: "Anthropic", Model: "claude-haiku-4-5", InputUSDPerMillion: 1, OutputUSDPerMillion: 5},
			{Provider: "Anthropic", Model: "claude-sonnet-4", InputUSDPerMillion: 3, OutputUSDPerMillion: 15},
			{Provider: "Anthropic", Model: "claude-sonnet-4-5", InputUSDPerMillion: 3, OutputUSDPerMillion: 15},
			{Provider: "Anthropic", Model: "claude-sonnet-4-6", InputUSDPerMillion: 3, OutputUSDPerMillion: 15},
			{Provider: "Anthropic", Model: "claude-opus-4-8", InputUSDPerMillion: 5, OutputUSDPerMillion: 25},
			{Provider: "Anthropic", Model: "claude-fable-5", InputUSDPerMillion: 10, OutputUSDPerMillion: 50},
			{Provider: "OpenAI", Model: "gpt-5.6-sol", InputUSDPerMillion: 5, OutputUSDPerMillion: 30},
			{Provider: "OpenAI", Model: "gpt-5.6-terra", InputUSDPerMillion: 2.5, OutputUSDPerMillion: 15},
			{Provider: "OpenAI", Model: "gpt-5.6-luna", InputUSDPerMillion: 1, OutputUSDPerMillion: 6},
		},
	}
}

func loadSuperAdminConfig(bindAddr string) (superAdminConfig, bool, error) {
	email := strings.TrimSpace(os.Getenv(superAdminEmailEnv))
	passwordHash := strings.TrimSpace(os.Getenv(superAdminPasswordHashEnv))
	rawSecret := strings.TrimSpace(os.Getenv(superAdminSessionSecretEnv))
	configIntent := email != "" || passwordHash != "" || rawSecret != "" ||
		strings.TrimSpace(os.Getenv(superAdminAllowInsecureLoopbackEnv)) != "" ||
		strings.TrimSpace(os.Getenv(superAdminPricingCatalogEnv)) != "" ||
		strings.TrimSpace(os.Getenv(superAdminRecoveryDaysEnv)) != ""
	if !configIntent {
		return superAdminConfig{}, false, nil
	}
	if email == "" || passwordHash == "" || rawSecret == "" {
		return superAdminConfig{}, false, fmt.Errorf("%s, %s, and %s must be configured together",
			superAdminEmailEnv, superAdminPasswordHashEnv, superAdminSessionSecretEnv)
	}
	email = normalizeIdentityEmail(email)
	if email == "" {
		return superAdminConfig{}, false, fmt.Errorf("%s must be a valid email address", superAdminEmailEnv)
	}
	hash := []byte(passwordHash)
	cost, err := bcrypt.Cost(hash)
	if err != nil {
		return superAdminConfig{}, false, fmt.Errorf("%s must contain a bcrypt password hash", superAdminPasswordHashEnv)
	}
	if cost < superAdminMinimumBcryptCost {
		return superAdminConfig{}, false, fmt.Errorf("%s bcrypt cost must be at least %d", superAdminPasswordHashEnv, superAdminMinimumBcryptCost)
	}
	secret, err := decodeDemoAuditHMACKey(rawSecret)
	if err != nil {
		return superAdminConfig{}, false, fmt.Errorf("%s: %w", superAdminSessionSecretEnv, err)
	}
	allowInsecure, err := strictDemoOptIn(superAdminAllowInsecureLoopbackEnv)
	if err != nil {
		return superAdminConfig{}, false, err
	}
	if allowInsecure && !isLoopbackBind(bindAddr) {
		return superAdminConfig{}, false, fmt.Errorf("%s=1 requires a loopback-only listen address", superAdminAllowInsecureLoopbackEnv)
	}
	recoveryWindow, err := loadSuperAdminRecoveryWindow()
	if err != nil {
		return superAdminConfig{}, false, err
	}
	pricing := defaultSuperAdminPricingCatalog()
	if raw := strings.TrimSpace(os.Getenv(superAdminPricingCatalogEnv)); raw != "" {
		if err := json.Unmarshal([]byte(raw), &pricing); err != nil {
			return superAdminConfig{}, false, fmt.Errorf("%s must be valid JSON: %w", superAdminPricingCatalogEnv, err)
		}
		if err := validateSuperAdminPricingCatalog(pricing); err != nil {
			return superAdminConfig{}, false, fmt.Errorf("%s: %w", superAdminPricingCatalogEnv, err)
		}
	}
	return superAdminConfig{
		email:                 email,
		passwordHash:          hash,
		sessionSecret:         secret,
		allowInsecureLoopback: allowInsecure,
		sessionTTL:            superAdminSessionLifetime,
		recoveryWindow:        recoveryWindow,
		now:                   time.Now,
		pricing:               pricing,
	}, true, nil
}

func loadSuperAdminRecoveryWindow() (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(superAdminRecoveryDaysEnv))
	if raw == "" {
		return superAdminRecoveryWindow, nil
	}
	days, err := strconv.Atoi(raw)
	if err != nil || days < 1 || days > 90 {
		return 0, fmt.Errorf("%s must be an integer from 1 through 90", superAdminRecoveryDaysEnv)
	}
	return time.Duration(days) * 24 * time.Hour, nil
}

func isLoopbackBind(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validateSuperAdminPricingCatalog(catalog superAdminPricingCatalog) error {
	if strings.TrimSpace(catalog.Version) == "" || strings.TrimSpace(catalog.EffectiveDate) == "" {
		return errors.New("pricing version and effective_date are required")
	}
	if _, err := time.Parse("2006-01-02", catalog.EffectiveDate); err != nil {
		return errors.New("pricing effective_date must use YYYY-MM-DD")
	}
	if len(catalog.Assumptions) == 0 || len(catalog.Sources) == 0 {
		return errors.New("pricing assumptions and sources are required")
	}
	seen := make(map[string]struct{}, len(catalog.Entries))
	for _, entry := range catalog.Entries {
		key := superAdminPriceKey(entry.Provider, entry.Model)
		if key == "\x00" || strings.HasPrefix(key, "\x00") || strings.HasSuffix(key, "\x00") {
			return errors.New("every price requires an exact provider and model")
		}
		if entry.InputUSDPerMillion < 0 || entry.OutputUSDPerMillion < 0 {
			return errors.New("prices cannot be negative")
		}
		if _, exists := seen[key]; exists {
			return fmt.Errorf("duplicate price for %s/%s", entry.Provider, entry.Model)
		}
		seen[key] = struct{}{}
	}
	return nil
}

func newSuperAdminService(server *demoServer, config superAdminConfig) *superAdminService {
	if config.now == nil {
		config.now = time.Now
	}
	if config.sessionTTL <= 0 {
		config.sessionTTL = superAdminSessionLifetime
	}
	if config.recoveryWindow <= 0 {
		config.recoveryWindow = superAdminRecoveryWindow
	}
	block, err := aes.NewCipher(config.sessionSecret)
	if err != nil {
		panic("validated super-admin session key rejected by AES")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic("initialize super-admin session cipher")
	}
	bootEpoch, err := randomURLToken(24)
	if err != nil {
		panic("initialize super-admin boot epoch")
	}
	return &superAdminService{
		server: server, config: config, aead: aead,
		loginLimiter:  newIPRateLimiter(superAdminLoginAttemptsPerMinute, config.now),
		reauthLimiter: newIPRateLimiter(superAdminReauthAttemptsPerMinute, config.now),
		revoked:       make(map[string]time.Time),
		bootEpoch:     bootEpoch,
	}
}

func (s *demoServer) handleSuperAdminAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s == nil || s.superAdmin == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "super-admin is unavailable"})
		return
	}
	switch r.URL.Path {
	case "/api/super-admin/login":
		s.superAdmin.handleLogin(w, r)
	case "/api/super-admin/session":
		s.superAdmin.handleSession(w, r)
	case "/api/super-admin/logout":
		s.superAdmin.handleLogout(w, r)
	default:
		s.superAdmin.handleAuthenticatedAPI(w, r)
	}
}

func (s *superAdminService) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if err := s.requireRequestSecurity(r); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "secure transport required"})
		return
	}
	if !sameOriginMutation(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "request origin is not allowed"})
		return
	}
	if !requestHasJSONContentType(r) {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "application/json is required"})
		return
	}
	if !s.loginLimiter.allow(remoteIPOf(r)) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many login attempts"})
		return
	}
	var body struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := decodeRequestJSON(r, &body); err != nil || len(body.Email) > 320 || len(body.Password) > 1024 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}
	candidateEmail := normalizeIdentityEmail(body.Email)
	emailMatch := subtle.ConstantTimeCompare([]byte(candidateEmail), []byte(s.config.email)) == 1
	passwordMatch := bcrypt.CompareHashAndPassword(s.config.passwordHash, []byte(body.Password)) == nil
	if !emailMatch || !passwordMatch {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}
	session, raw, err := s.issueSession(s.config.email)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "session service unavailable"})
		return
	}
	s.setSessionCookie(w, r, raw, session.ExpiresAt)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "csrf_token": session.CSRFToken, "expires_at": session.ExpiresAt,
	})
}

func (s *superAdminService) handleSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	session, err := s.authenticateRequest(r)
	if err != nil {
		writeSuperAdminAuthError(w)
		return
	}
	if s.config.now().UTC().Sub(session.IssuedAt) >= superAdminSessionRotationAfter {
		rotated, raw, rotateErr := s.issueSession(session.Subject)
		if rotateErr != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "session service unavailable"})
			return
		}
		s.revokeSession(session)
		session = rotated
		s.setSessionCookie(w, r, raw, session.ExpiresAt)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"operator":      session.Subject,
		"csrf_token":    session.CSRFToken,
		"expires_at":    session.ExpiresAt,
	})
}

func (s *superAdminService) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	session, err := s.authenticateMutation(r)
	if err != nil {
		writeSuperAdminMutationError(w, err)
		return
	}
	s.revokeSession(session)
	s.clearSessionCookie(w, r)
	w.WriteHeader(http.StatusNoContent)
}

func (s *superAdminService) issueSession(subject string) (superAdminSession, string, error) {
	now := s.config.now().UTC()
	sessionID, err := randomURLToken(24)
	if err != nil {
		return superAdminSession{}, "", err
	}
	csrf, err := randomURLToken(32)
	if err != nil {
		return superAdminSession{}, "", err
	}
	session := superAdminSession{
		Version: superAdminSessionVersion, Audience: superAdminAudience, Subject: subject,
		SessionID: sessionID, BootEpoch: s.bootEpoch, CSRFToken: csrf, IssuedAt: now, ExpiresAt: now.Add(s.config.sessionTTL),
	}
	raw, err := s.sealSession(session)
	return session, raw, err
}

func (s *superAdminService) sealSession(session superAdminSession) (string, error) {
	payload, err := json.Marshal(session)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := s.aead.Seal(nonce, nonce, payload, []byte(superAdminSecureCookieName))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (s *superAdminService) openSession(raw string) (superAdminSession, error) {
	if len(raw) < 32 || len(raw) > 4096 {
		return superAdminSession{}, errSuperAdminSession
	}
	sealed, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || len(sealed) <= s.aead.NonceSize() {
		return superAdminSession{}, errSuperAdminSession
	}
	nonce, ciphertext := sealed[:s.aead.NonceSize()], sealed[s.aead.NonceSize():]
	payload, err := s.aead.Open(nil, nonce, ciphertext, []byte(superAdminSecureCookieName))
	if err != nil {
		return superAdminSession{}, errSuperAdminSession
	}
	var session superAdminSession
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&session); err != nil {
		return superAdminSession{}, errSuperAdminSession
	}
	now := s.config.now().UTC()
	if session.Version != superAdminSessionVersion || session.Audience != superAdminAudience ||
		subtle.ConstantTimeCompare([]byte(session.Subject), []byte(s.config.email)) != 1 ||
		subtle.ConstantTimeCompare([]byte(session.BootEpoch), []byte(s.bootEpoch)) != 1 ||
		session.SessionID == "" || session.CSRFToken == "" || !session.ExpiresAt.After(now) ||
		session.IssuedAt.After(now.Add(time.Minute)) || session.ExpiresAt.Sub(session.IssuedAt) > s.config.sessionTTL {
		return superAdminSession{}, errSuperAdminSession
	}
	if s.sessionRevoked(session.SessionID, now) {
		return superAdminSession{}, errSuperAdminSession
	}
	return session, nil
}

func (s *superAdminService) authenticateRequest(r *http.Request) (superAdminSession, error) {
	if err := s.requireRequestSecurity(r); err != nil {
		return superAdminSession{}, err
	}
	name := s.cookieName(r)
	var raw string
	for _, cookie := range r.Cookies() {
		if cookie.Name != name {
			continue
		}
		if raw != "" {
			return superAdminSession{}, errSuperAdminSession
		}
		raw = cookie.Value
	}
	if raw == "" {
		return superAdminSession{}, errSuperAdminSession
	}
	return s.openSession(raw)
}

func (s *superAdminService) authenticateMutation(r *http.Request) (superAdminSession, error) {
	session, err := s.authenticateRequest(r)
	if err != nil {
		return superAdminSession{}, err
	}
	if !sameOriginMutation(r) {
		return superAdminSession{}, errors.New("request origin is not allowed")
	}
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(session.CSRFToken)) != 1 {
		return superAdminSession{}, errors.New("csrf token is invalid")
	}
	return session, nil
}

func (s *superAdminService) requireRequestSecurity(r *http.Request) error {
	if requestUsesHTTPS(r) {
		return nil
	}
	if !s.config.allowInsecureLoopback {
		return errSuperAdminHTTPSRequired
	}
	host := r.Host
	if parsed, err := url.Parse("//" + host); err == nil && parsed.Hostname() != "" {
		host = parsed.Hostname()
	}
	hostIP := net.ParseIP(strings.Trim(host, "[]"))
	remoteIP := net.ParseIP(remoteIPOf(r))
	if (hostIP == nil || !hostIP.IsLoopback()) && !strings.EqualFold(host, "localhost") {
		return errSuperAdminHTTPSRequired
	}
	if remoteIP == nil || !remoteIP.IsLoopback() {
		return errSuperAdminHTTPSRequired
	}
	return nil
}

func (s *superAdminService) cookieName(r *http.Request) string {
	if requestUsesHTTPS(r) {
		return superAdminSecureCookieName
	}
	return superAdminDevelopmentCookieName
}

func (s *superAdminService) setSessionCookie(w http.ResponseWriter, r *http.Request, value string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: s.cookieName(r), Value: value, Path: "/", Expires: expires.UTC(),
		MaxAge: int(expires.Sub(s.config.now().UTC()).Seconds()), HttpOnly: true,
		Secure: requestUsesHTTPS(r), SameSite: http.SameSiteStrictMode,
	})
}

func (s *superAdminService) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: s.cookieName(r), Value: "", Path: "/", Expires: time.Unix(1, 0).UTC(),
		MaxAge: -1, HttpOnly: true, Secure: requestUsesHTTPS(r), SameSite: http.SameSiteStrictMode,
	})
}

func (s *superAdminService) revokeSession(session superAdminSession) {
	s.revokedMu.Lock()
	s.revoked[session.SessionID] = session.ExpiresAt
	s.pruneRevokedLocked(s.config.now().UTC())
	s.revokedMu.Unlock()
}

func (s *superAdminService) sessionRevoked(id string, now time.Time) bool {
	s.revokedMu.Lock()
	defer s.revokedMu.Unlock()
	s.pruneRevokedLocked(now)
	_, revoked := s.revoked[id]
	return revoked
}

func (s *superAdminService) pruneRevokedLocked(now time.Time) {
	for id, expires := range s.revoked {
		if !expires.After(now) {
			delete(s.revoked, id)
		}
	}
}

func sameOriginMutation(r *http.Request) bool {
	source := strings.TrimSpace(r.Header.Get("Origin"))
	if source == "" {
		referer := strings.TrimSpace(r.Header.Get("Referer"))
		if referer == "" {
			return false
		}
		u, err := url.Parse(referer)
		if err != nil {
			return false
		}
		source = u.Scheme + "://" + u.Host
	}
	canonical := canonicalOrigin(source)
	return canonical != "" && sameRequestOrigin(canonical, r)
}

func requestHasJSONContentType(r *http.Request) bool {
	value := strings.TrimSpace(r.Header.Get("Content-Type"))
	if value == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(value)
	return err == nil && strings.EqualFold(mediaType, "application/json")
}

func writeSuperAdminAuthError(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Cookie realm="wcf-super-admin"`)
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "super-admin authentication required"})
}

func writeSuperAdminMutationError(w http.ResponseWriter, err error) {
	if errors.Is(err, errSuperAdminSession) || errors.Is(err, errSuperAdminHTTPSRequired) {
		writeSuperAdminAuthError(w)
		return
	}
	writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
}

func randomURLToken(size int) (string, error) {
	raw := make([]byte, size)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func superAdminPriceKey(provider, model string) string {
	return strings.ToLower(strings.TrimSpace(provider)) + "\x00" + strings.ToLower(strings.TrimSpace(model))
}

func estimateSuperAdminCosts(events []UsageEvent, catalog superAdminPricingCatalog) superAdminCostEstimate {
	prices := make(map[string]superAdminPrice, len(catalog.Entries))
	for _, price := range catalog.Entries {
		prices[superAdminPriceKey(price.Provider, price.Model)] = price
	}
	unpriced := make(map[string]struct{})
	result := superAdminCostEstimate{
		CatalogVersion: catalog.Version, CatalogEffectiveDate: catalog.EffectiveDate,
		Formula:      "(input_tokens × input_usd_per_million + output_tokens × output_usd_per_million) / 1,000,000",
		HistoryScope: "newest 1,000 retained durable Fleet Activity events per tenant",
		Source:       "authenticated client telemetry plus configured exact provider/model price catalog",
		Assumptions:  append([]string(nil), catalog.Assumptions...), PricingSources: append([]string(nil), catalog.Sources...),
	}
	for _, event := range events {
		input, output := int64(max(event.InputTokens, 0)), int64(max(event.OutputTokens, 0))
		price, priced := prices[superAdminPriceKey(event.Provider, event.Model)]
		if !priced {
			result.UnpricedInputTokens += input
			result.UnpricedOutputTokens += output
			label := strings.TrimSpace(event.Provider) + " / " + strings.TrimSpace(event.Model)
			if label == " / " {
				label = "unknown provider / unknown model"
			}
			unpriced[label] = struct{}{}
			continue
		}
		result.PricedInputTokens += input
		result.PricedOutputTokens += output
		result.EstimatedUSD += (float64(input)*price.InputUSDPerMillion + float64(output)*price.OutputUSDPerMillion) / 1_000_000
	}
	for label := range unpriced {
		result.UnpricedModels = append(result.UnpricedModels, label)
	}
	sort.Strings(result.UnpricedModels)
	pricedTokens := result.PricedInputTokens + result.PricedOutputTokens
	totalTokens := pricedTokens + result.UnpricedInputTokens + result.UnpricedOutputTokens
	result.Estimated = pricedTokens > 0
	result.CoverageComplete = len(result.UnpricedModels) == 0
	switch {
	case pricedTokens == 0 && totalTokens > 0:
		result.CoverageStatus = "unpriced"
	case !result.CoverageComplete:
		result.CoverageStatus = "partial"
	default:
		result.CoverageStatus = "complete"
	}
	if totalTokens > 0 {
		result.PricedTokenCoveragePercent = 100 * float64(pricedTokens) / float64(totalTokens)
	}
	return result
}

// JWT validation step order (slice 1). DO NOT reorder.
//
//  1. Read Authorization: Bearer <raw>. Empty → ErrNoCredentials.
//  2. Reject if starts with "ey" + JWE header pattern (5 base64 segments) → ErrJWEUnsupported.
//  3. jwt.ParseUnverified(raw) → header, claims. Parse error → ErrInvalidToken.
//  4. Algorithm allowlist check (FIRST gate after header decode).
//     a. header.alg must be in pkg-constant set {RS256,RS384,RS512,ES256,ES384,ES512,EdDSA}.
//     b. header.alg must be in tenant.AllowedAlgs (already intersected w/ pkg set at
//        tenant.Validate time). "none" and HS* are rejected here before any JWKS call.
//     → ErrAlgorithmNotAllowed
//  5. Claim presence: iss, aud, exp, iat, nbf, sub, kid (+ jti if tenant.RequireJTI).
//     → ErrMissingClaim
//  6. Claim sanitization: iss, aud, sub contain no control chars (unicode.IsControl);
//     sub is non-empty after TrimSpace. → ErrControlCharInClaim / ErrEmptySubject.
//  7. Tenant resolution: tenants, err := store.ByIssuer(ctx, iss).
//     len==0 → ErrIssuerNotTrusted; len>1 → ErrAmbiguousIssuer.
//     Then filter tenants by aud == "aifw://"+t.ID. len==0 → ErrAudienceMismatch;
//     len>1 → ErrAmbiguousIssuer. Result: exactly one *tenant.Tenant.
//  8. Time checks (under tenant.MaxClockSkew, already clamped to ≤60s):
//     - now > exp + skew → ErrTokenExpired
//     - now < nbf - skew → ErrTokenNotYetValid
//     - exp - iat > tenant.MaxJWTLifetime → ErrLifetimeTooLong
//     This single inequality is sufficient: combined with the expiry check above
//     (now ≤ exp + skew), it implies now - iat ≤ MaxJWTLifetime + skew, so
//     backdated-iat attacks (iat far in the past) are caught here even without
//     a separate now-iat check.
//  9. Signature verification.
//     - verifier := jwks.Lookup(ctx, tenant, iss, kid)     ← per-(tenant,iss) cache
//     - if header.alg != verifier.jwkAlg → ErrAlgorithmMismatch
//     - verifier.Verify(signingInput, sig) → ErrInvalidToken on failure.
// 10. Replay cache (ONLY if step 9 succeeds):
//     - ttl := (exp - now) + skew + 5s
//     - jti.CheckAndRecord(ctx, tenant.ID, jti, ttl) → ErrReplayDetected on clash.
// 11. Build Identity: roles := FilterRoles(rawRoles, tenant.RoleAllowlist);
//     on stripped != nil, Events.RoleDeltaDetected(...). Populate audit provenance fields.
//     Return *Identity.

package identity

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode"

	jwtv5 "github.com/golang-jwt/jwt/v5"

	"github.com/aifw/aifw/internal/tenant"
)

// JWTResolverConfig configures a JWTResolver.
type JWTResolverConfig struct {
	Tenants                 tenant.Store
	JWKS                    *JWKSCache
	JTI                     *JTICache
	Now                     func() time.Time
	Events                  EventSink
	Logger                  *slog.Logger
	RejectBareJWTTyp        bool // opt-in: reject typ=JWT on stateful endpoints
	RequireJTIDefaultSkew5s bool // unused placeholder for future tuning
}

// JWTResolver is the OIDC/JWT identity resolver.
type JWTResolver struct {
	tenants    tenant.Store
	jwks       *JWKSCache
	jti        *JTICache
	now        func() time.Time
	events     EventSink
	logger     *slog.Logger
	rejectTypJ bool
}

// NewJWTResolver validates the config and returns a JWTResolver.
func NewJWTResolver(cfg JWTResolverConfig) (*JWTResolver, error) {
	if cfg.Tenants == nil {
		return nil, fmt.Errorf("identity: JWTResolver requires Tenants")
	}
	if cfg.JWKS == nil {
		return nil, fmt.Errorf("identity: JWTResolver requires JWKS cache")
	}
	if cfg.JTI == nil {
		return nil, fmt.Errorf("identity: JWTResolver requires JTI cache")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Events == nil {
		cfg.Events = NopEventSink{}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &JWTResolver{
		tenants:    cfg.Tenants,
		jwks:       cfg.JWKS,
		jti:        cfg.JTI,
		now:        cfg.Now,
		events:     cfg.Events,
		logger:     cfg.Logger,
		rejectTypJ: cfg.RejectBareJWTTyp,
	}, nil
}

var supportedAlgs = map[string]struct{}{
	"RS256": {}, "RS384": {}, "RS512": {},
	"ES256": {}, "ES384": {}, "ES512": {},
	"EdDSA": {},
}

// Resolve implements Resolver. On any error path it fires
// EventSink.TokenRejected exactly once via a deferred wrapper, so the
// audit/alerting layers downstream observe every 4xx without each
// rejection site needing to call the sink itself.
func (j *JWTResolver) Resolve(ctx context.Context, r *http.Request) (id *Identity, err error) {
	var resolvedTenantID string
	defer func() {
		if err != nil {
			j.events.TokenRejected(resolvedTenantID, "", err)
		}
	}()

	// Step 1.
	authz := r.Header.Get("Authorization")
	if authz == "" || !strings.HasPrefix(authz, "Bearer ") {
		return nil, ErrNoCredentials
	}
	raw := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
	if raw == "" {
		return nil, ErrNoCredentials
	}

	// Step 2. JWE has 5 dot-separated base64url segments; JWS has 3.
	if strings.Count(raw, ".") == 4 {
		return nil, ErrJWEUnsupported
	}

	// Step 3a. Manually decode the header so that we can enforce our
	// alg allowlist BEFORE invoking golang-jwt's ParseUnverified — its
	// internal signing-method registry rejects unknown algs before we
	// get a chance to emit ErrAlgorithmNotAllowed, and that rejection
	// also prevents us from reading the header fields we need for audit.
	header, err := decodeJWTHeader(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: header: %v", ErrInvalidToken, err)
	}
	alg, _ := header["alg"].(string)
	if _, ok := supportedAlgs[alg]; !ok {
		return nil, ErrAlgorithmNotAllowed
	}
	// Now that we've cleared the alg gate, delegate to golang-jwt for
	// the claims JSON decode. This is the ONLY call into jwt/v5 — no
	// signature verification or Keyfunc paths are involved.
	parser := jwtv5.NewParser(jwtv5.WithoutClaimsValidation())
	tok, _, err := parser.ParseUnverified(raw, jwtv5.MapClaims{})
	if err != nil {
		return nil, fmt.Errorf("%w: parse: %v", ErrInvalidToken, err)
	}
	// crit header: if present, every listed parameter must be understood
	// by us. We understand none, so any non-empty crit → reject.
	if critRaw, ok := header["crit"]; ok {
		if arr, ok := critRaw.([]interface{}); !ok || len(arr) > 0 {
			return nil, ErrUnknownCrit
		}
	}
	// typ header opt-in rejection.
	if j.rejectTypJ {
		if typ, _ := header["typ"].(string); typ == "JWT" {
			return nil, ErrTypDisallowed
		}
	}
	kid, _ := header["kid"].(string)
	if kid == "" {
		return nil, fmt.Errorf("%w: kid", ErrMissingClaim)
	}

	claims, ok := tok.Claims.(jwtv5.MapClaims)
	if !ok {
		return nil, ErrInvalidToken
	}

	// Step 5. Required claims.
	iss, _ := claims["iss"].(string)
	if iss == "" {
		return nil, fmt.Errorf("%w: iss", ErrMissingClaim)
	}
	if _, ok := claims["aud"]; !ok {
		return nil, fmt.Errorf("%w: aud", ErrMissingClaim)
	}
	sub, _ := claims["sub"].(string)
	if _, ok := claims["sub"]; !ok {
		return nil, fmt.Errorf("%w: sub", ErrMissingClaim)
	}
	exp, err := claimFloat(claims, "exp")
	if err != nil {
		return nil, fmt.Errorf("%w: exp", ErrMissingClaim)
	}
	iat, err := claimFloat(claims, "iat")
	if err != nil {
		return nil, fmt.Errorf("%w: iat", ErrMissingClaim)
	}
	nbf, err := claimFloat(claims, "nbf")
	if err != nil {
		return nil, fmt.Errorf("%w: nbf", ErrMissingClaim)
	}
	jti, _ := claims["jti"].(string)

	// Step 6. Sanitization.
	if hasControl(iss) {
		return nil, fmt.Errorf("%w: iss", ErrControlCharInClaim)
	}
	if strings.TrimSpace(sub) == "" {
		return nil, ErrEmptySubject
	}
	if hasControl(sub) {
		return nil, fmt.Errorf("%w: sub", ErrControlCharInClaim)
	}

	// Step 7. Tenant resolution via (iss, aud).
	t, err := j.resolveTenant(ctx, iss, claims["aud"])
	if err != nil {
		return nil, err
	}
	resolvedTenantID = t.ID

	// Step 4b (deferred until the tenant is known): header.alg must be in this
	// tenant's AllowedAlgs, not merely the package-wide supported set. Without
	// this a tenant that restricts itself to e.g. EdDSA would still accept RS256
	// tokens. AllowedAlgs is guaranteed non-empty by tenant.Validate.
	algAllowed := false
	for _, a := range t.AllowedAlgs {
		if a == alg {
			algAllowed = true
			break
		}
	}
	if !algAllowed {
		return nil, ErrAlgorithmNotAllowed
	}

	// Require jti if tenant mandates it (part of step 5, but needs tenant).
	if t.RequireJTI && jti == "" {
		return nil, fmt.Errorf("%w: jti", ErrMissingClaim)
	}

	// Step 8. Time checks.
	now := j.now()
	skew := t.MaxClockSkew
	expT := time.Unix(int64(exp), 0)
	iatT := time.Unix(int64(iat), 0)
	nbfT := time.Unix(int64(nbf), 0)
	if now.After(expT.Add(skew)) {
		return nil, ErrTokenExpired
	}
	if now.Before(nbfT.Add(-skew)) {
		return nil, ErrTokenNotYetValid
	}
	if expT.Sub(iatT) > t.MaxJWTLifetime {
		return nil, ErrLifetimeTooLong
	}

	// Step 9. Signature verification.
	v, err := j.jwks.Lookup(ctx, t, iss, kid)
	if err != nil {
		return nil, err
	}
	if v.JWKAlg() != alg {
		return nil, ErrAlgorithmMismatch
	}
	signingInput, sig, err := splitSigningInput(raw)
	if err != nil {
		return nil, ErrInvalidToken
	}
	if err := v.Verify(signingInput, sig); err != nil {
		return nil, err
	}

	// Step 10. Replay cache.
	if jti != "" {
		ttl := expT.Sub(now) + skew + 5*time.Second
		if ttl <= 0 {
			ttl = time.Second
		}
		if err := j.jti.CheckAndRecord(ctx, t.ID, jti, ttl); err != nil {
			return nil, err
		}
	}

	// Step 11. Build identity.
	rawRoles := extractRoles(claims)
	filtered, stripped := FilterRoles(rawRoles, t.RoleAllowlist)
	if len(stripped) > 0 {
		j.events.RoleDeltaDetected(t.ID, sub, stripped)
	}
	sid, _ := claims["sid"].(string)
	id = &Identity{
		Sub:                     sub,
		Tenant:                  t.ID,
		Roles:                   filtered,
		AuthMethod:              AuthOIDC,
		SessionID:               sid,
		IssuedAt:                iatT,
		ExpiresAt:               expT,
		JTI:                     jti,
		SourceIP:                stripPort(r.RemoteAddr),
		UserAgent:               r.Header.Get("User-Agent"),
		RawRolesBeforeAllowlist: rawRoles,
		IssuerRaw:               iss,
		Kid:                     kid,
		AlgRaw:                  alg,
	}
	return id, nil
}

func (j *JWTResolver) resolveTenant(ctx context.Context, iss string, audClaim interface{}) (*tenant.Tenant, error) {
	ts, err := j.tenants.ByIssuer(ctx, iss)
	if err != nil {
		return nil, err
	}
	if len(ts) == 0 {
		return nil, ErrIssuerNotTrusted
	}
	// Normalize aud to []string.
	var auds []string
	switch v := audClaim.(type) {
	case string:
		auds = []string{v}
	case []interface{}:
		for _, a := range v {
			if s, ok := a.(string); ok {
				auds = append(auds, s)
			}
		}
	}
	for _, a := range auds {
		if hasControl(a) {
			return nil, fmt.Errorf("%w: aud", ErrControlCharInClaim)
		}
	}
	var matched []*tenant.Tenant
	for _, t := range ts {
		want := "aifw://" + t.ID
		for _, a := range auds {
			if a == want {
				matched = append(matched, t)
				break
			}
		}
	}
	if len(matched) == 0 {
		return nil, ErrAudienceMismatch
	}
	if len(matched) > 1 {
		return nil, ErrAmbiguousIssuer
	}
	return matched[0], nil
}

// splitSigningInput returns the base64-decoded signature and the raw
// "<header>.<payload>" bytes. The signature is decoded using the
// standard raw-url-safe alphabet with no padding.
func splitSigningInput(raw string) (signingInput, sig []byte, err error) {
	i := strings.LastIndex(raw, ".")
	if i <= 0 {
		return nil, nil, fmt.Errorf("malformed jwt")
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(raw[i+1:])
	if err != nil {
		return nil, nil, err
	}
	return []byte(raw[:i]), sigBytes, nil
}

func claimFloat(c jwtv5.MapClaims, key string) (float64, error) {
	v, ok := c[key]
	if !ok {
		return 0, fmt.Errorf("missing")
	}
	switch x := v.(type) {
	case float64:
		return x, nil
	case int64:
		return float64(x), nil
	case int:
		return float64(x), nil
	case json.Number:
		f, err := x.Float64()
		return f, err
	}
	return 0, fmt.Errorf("not numeric")
}

func extractRoles(c jwtv5.MapClaims) []string {
	// Try "roles" then "groups".
	for _, k := range []string{"roles", "groups"} {
		v, ok := c[k]
		if !ok {
			continue
		}
		switch x := v.(type) {
		case []interface{}:
			out := make([]string, 0, len(x))
			for _, s := range x {
				if ss, ok := s.(string); ok {
					out = append(out, ss)
				}
			}
			return out
		case string:
			if x == "" {
				return nil
			}
			return strings.Split(x, " ")
		}
	}
	return nil
}

// decodeJWTHeader extracts the protected header JSON from a compact JWS.
// It intentionally does not validate the rest of the token — ParseUnverified
// still runs afterward and will reject structural errors.
func decodeJWTHeader(raw string) (map[string]interface{}, error) {
	dot := strings.IndexByte(raw, '.')
	if dot <= 0 {
		return nil, fmt.Errorf("no header segment")
	}
	hb, err := base64.RawURLEncoding.DecodeString(raw[:dot])
	if err != nil {
		return nil, err
	}
	var out map[string]interface{}
	if err := json.Unmarshal(hb, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func hasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

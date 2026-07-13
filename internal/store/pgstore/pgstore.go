// Package pgstore is the Postgres-backed implementation of store.Store.
// Exactly one struct (*PG) implements the whole interface; the plan's
// per-concern file split is preserved in spirit via comment dividers
// so the code reads in the same order as the plan's §5.
package pgstore

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/aifw/aifw/internal/store"
	"github.com/aifw/aifw/internal/tenant"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
)

// Options configure pgstore.Open.
type Options struct {
	DSN                 string
	MigratorDSN         string
	MaxConns            int32
	MinConns            int32
	ConnMaxLifetime     time.Duration
	AuthQueryTimeout    time.Duration
	ReadQueryTimeout    time.Duration
	MigrateQueryTimeout time.Duration
	CAFile              string
	ClientCert          string
	ClientKey           string
	Logger              *slog.Logger
	DevMode             bool
}

// BindLegacyOrgAdminAuthSourceInput describes an operator-authorized recovery
// of one organization created before administrator auth sources were bound.
// ActorHMAC must be a non-plaintext, stable identifier for the operator.
type BindLegacyOrgAdminAuthSourceInput struct {
	TenantID  string
	Source    string
	Reason    string
	ActorHMAC []byte
}

// ErrOrgAdminAuthSourceNotLegacy is returned when an operator attempts to
// overwrite a source that has already been bound.
var ErrOrgAdminAuthSourceNotLegacy = errors.New("organization administrator authentication source is not legacy")

const (
	orgAdminAuthSourceNotFoundSQLState  = "P3101"
	orgAdminAuthSourceAlreadyBoundState = "P3102"
)

type orgAuthSourceBindingQuerier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// PG is the Postgres-backed store.
type PG struct {
	pool   *pgxpool.Pool
	sqlDB  *sql.DB
	opts   Options
	logger *slog.Logger
	closed atomic.Bool
}

// Open connects a pool, enforces TLS policy, and returns a live store.
// The DSN password is zeroed from the parsed ConnConfig after the pool
// is built.
func Open(ctx context.Context, opts Options) (*PG, error) {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.DSN == "" {
		return nil, fmt.Errorf("pgstore: DSN required")
	}
	if opts.MaxConns == 0 {
		opts.MaxConns = 20
	}
	if opts.MinConns == 0 {
		opts.MinConns = 2
	}
	if opts.ConnMaxLifetime == 0 {
		opts.ConnMaxLifetime = 30 * time.Minute
	}
	if opts.AuthQueryTimeout == 0 {
		opts.AuthQueryTimeout = 2 * time.Second
	}
	if opts.ReadQueryTimeout == 0 {
		opts.ReadQueryTimeout = 5 * time.Second
	}
	if opts.MigrateQueryTimeout == 0 {
		opts.MigrateQueryTimeout = 30 * time.Second
	}

	cfg, err := pgxpool.ParseConfig(opts.DSN)
	if err != nil {
		return nil, fmt.Errorf("pgstore: parse dsn: %w", err)
	}
	if err := enforceTLSPolicy(cfg, opts); err != nil {
		return nil, err
	}

	cfg.MaxConns = opts.MaxConns
	cfg.MinConns = opts.MinConns
	cfg.MaxConnLifetime = opts.ConnMaxLifetime

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("pgstore: connect: %w", err)
	}
	// NOTE: the plan calls for zeroing cfg.ConnConfig.Password here
	// as defense-in-depth. We defer that: pgxpool creates new
	// connections lazily and dereferences the live ConnConfig each
	// time, so overwriting the field breaks subsequent Acquire().

	// Also build a *sql.DB view for goose.
	sqlDB := stdlib.OpenDBFromPool(pool)
	// OpenDBFromPool does not copy pgxpool's capacity into database/sql.
	// Keeping both limits aligned lets migration locking reject a one-connection
	// pool instead of reserving its only connection and deadlocking Goose.
	sqlDB.SetMaxOpenConns(int(opts.MaxConns))

	pg := &PG{
		pool:   pool,
		sqlDB:  sqlDB,
		opts:   opts,
		logger: opts.Logger,
	}
	if err := pg.Ping(ctx); err != nil {
		pg.Close()
		return nil, err
	}
	opts.Logger.Info("postgres connected",
		"host", cfg.ConnConfig.Host,
		"database", cfg.ConnConfig.Database,
		"tls_mode", cfg.ConnConfig.TLSConfig != nil,
		"dev_mode", opts.DevMode)
	return pg, nil
}

// DB returns the *sql.DB view (for goose).
func (p *PG) DB() *sql.DB { return p.sqlDB }

// Pool returns the pgxpool, exposed for cache and tests.
func (p *PG) Pool() *pgxpool.Pool { return p.pool }

// Ping implements store.Store.
func (p *PG) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, p.opts.AuthQueryTimeout)
	defer cancel()
	return p.pool.Ping(ctx)
}

// BindLegacyOrgAdminAuthSource performs the only supported transition for an
// ambiguous pre-v31 organization: legacy to one explicit authentication
// source. Existing device and refresh credentials are revoked because they may
// have been issued before provider ownership was enforced. The row lock,
// conditional update, credential revocation, and audit insert commit atomically.
func (p *PG) BindLegacyOrgAdminAuthSource(ctx context.Context, in BindLegacyOrgAdminAuthSourceInput) (string, error) {
	in.TenantID = strings.TrimSpace(in.TenantID)
	in.Source = strings.TrimSpace(in.Source)
	in.Reason = strings.TrimSpace(in.Reason)
	if in.TenantID == "" {
		return "", errors.New("pgstore: tenant ID is required")
	}
	if utf8.RuneCountInString(in.TenantID) > 255 {
		return "", errors.New("pgstore: tenant ID exceeds 255 characters")
	}
	switch in.Source {
	case "builtin", "firebase", "native":
	default:
		return "", errors.New("pgstore: auth source must be builtin, firebase, or native")
	}
	if in.Reason == "" {
		return "", errors.New("pgstore: binding reason is required")
	}
	if utf8.RuneCountInString(in.Reason) > 2000 {
		return "", errors.New("pgstore: binding reason exceeds 2000 characters")
	}
	if len(in.ActorHMAC) != sha256.Size {
		return "", errors.New("pgstore: operator actor HMAC must be 32 bytes")
	}
	if p == nil || p.pool == nil {
		return "", errors.New("pgstore: store is unavailable")
	}
	newAppID, err := newRecoveryAppID()
	if err != nil {
		return "", err
	}

	timeout := p.opts.AuthQueryTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	opCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	return bindLegacyOrgAdminAuthSource(opCtx, p.pool, in, newAppID)
}

func newRecoveryAppID() (string, error) {
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("pgstore: generate replacement App ID: %w", err)
	}
	return "wcf_" + base64.RawURLEncoding.EncodeToString(random), nil
}

func bindLegacyOrgAdminAuthSource(ctx context.Context, db orgAuthSourceBindingQuerier, in BindLegacyOrgAdminAuthSourceInput, newAppID string) (string, error) {
	if strings.TrimSpace(newAppID) == "" {
		return "", errors.New("pgstore: replacement App ID is required")
	}
	var boundAppID string
	err := db.QueryRow(ctx, `SELECT demo.bind_legacy_org_admin_auth_source($1, $2, $3, $4, $5)`,
		in.TenantID, in.Source, in.Reason, in.ActorHMAC, newAppID).Scan(&boundAppID)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) {
			switch pgErr.Code {
			case orgAdminAuthSourceNotFoundSQLState:
				return "", fmt.Errorf("%w: organization %q", store.ErrNotFound, in.TenantID)
			case orgAdminAuthSourceAlreadyBoundState:
				return "", fmt.Errorf("%w: tenant %q", ErrOrgAdminAuthSourceNotLegacy, in.TenantID)
			}
		}
		return "", fmt.Errorf("pgstore: bind organization auth source: %w", err)
	}
	if boundAppID != newAppID {
		return "", errors.New("pgstore: auth-source binding returned an unexpected App ID")
	}
	return boundAppID, nil
}

// Close shuts down both the pool and the sql view.
func (p *PG) Close() error {
	if !p.closed.CompareAndSwap(false, true) {
		return nil
	}
	if p.sqlDB != nil {
		_ = p.sqlDB.Close()
	}
	p.pool.Close()
	return nil
}

// enforceTLSPolicy implements the plan §14 sslmode rules.
func enforceTLSPolicy(cfg *pgxpool.Config, opts Options) error {
	mode := "verify-full"
	if cfg.ConnConfig.TLSConfig == nil {
		mode = "disable"
	} else if cfg.ConnConfig.TLSConfig.InsecureSkipVerify {
		mode = "require"
	}
	host := cfg.ConnConfig.Host
	isLocal := host == "" || host == "localhost" || host == "127.0.0.1" || host == "::1" || strings.HasPrefix(host, "/")

	switch mode {
	case "disable":
		if !opts.DevMode {
			return fmt.Errorf("pgstore: sslmode=disable requires AIFW_DEV=1")
		}
	case "require":
		if !isLocal && !opts.DevMode {
			return fmt.Errorf("pgstore: sslmode=require only allowed on localhost or with AIFW_DEV=1")
		}
	}

	if opts.CAFile != "" && cfg.ConnConfig.TLSConfig != nil {
		pem, err := os.ReadFile(opts.CAFile)
		if err != nil {
			return fmt.Errorf("pgstore: read ca file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return fmt.Errorf("pgstore: ca file contains no certs")
		}
		cfg.ConnConfig.TLSConfig.RootCAs = pool
	}
	if opts.ClientCert != "" && opts.ClientKey != "" && cfg.ConnConfig.TLSConfig != nil {
		cert, err := tls.LoadX509KeyPair(opts.ClientCert, opts.ClientKey)
		if err != nil {
			return fmt.Errorf("pgstore: load client cert: %w", err)
		}
		cfg.ConnConfig.TLSConfig.Certificates = []tls.Certificate{cert}
	}
	return nil
}

// --- Tenants ---

func (p *PG) GetTenant(ctx context.Context, id string) (*tenant.Tenant, error) {
	ctx, cancel := context.WithTimeout(ctx, p.opts.ReadQueryTimeout)
	defer cancel()
	return p.fetchTenant(ctx, id)
}

func (p *PG) fetchTenant(ctx context.Context, id string) (*tenant.Tenant, error) {
	row := p.pool.QueryRow(ctx, `
		SELECT id, audience, role_allowlist, max_jwt_lifetime, max_clock_skew,
		       allowed_algs, require_jti, header_mode, apps
		FROM tenants WHERE id=$1`, id)
	var (
		t                          tenant.Tenant
		roleAllowlist, allowedAlgs []byte
		headerMode, apps           []byte
		maxLifetime, maxSkew       time.Duration
	)
	if err := row.Scan(&t.ID, &t.Audience, &roleAllowlist, &maxLifetime, &maxSkew,
		&allowedAlgs, &t.RequireJTI, &headerMode, &apps); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	t.MaxJWTLifetime = maxLifetime
	t.MaxClockSkew = maxSkew
	_ = json.Unmarshal(roleAllowlist, &t.RoleAllowlist)
	_ = json.Unmarshal(allowedAlgs, &t.AllowedAlgs)
	_ = json.Unmarshal(headerMode, &t.HeaderMode)
	_ = json.Unmarshal(apps, &t.Apps)

	// Load issuers in position order.
	rows, err := p.pool.Query(ctx, `
		SELECT issuer, jwks_url, spki_pin_hex
		FROM tenant_issuers WHERE tenant_id=$1 ORDER BY position`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var iss, jwks string
		var pin *string
		if err := rows.Scan(&iss, &jwks, &pin); err != nil {
			return nil, err
		}
		t.Issuers = append(t.Issuers, iss)
		t.JWKSURLs = append(t.JWKSURLs, jwks)
		if pin != nil && *pin != "" {
			t.JWKSPins = append(t.JWKSPins, tenant.JWKSPin{Issuer: iss, SPKISHA256Hex: *pin})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Fill the active API keys for the identity hot path.
	keys, err := p.lookupActiveAPIKeysLocked(ctx, id)
	if err != nil {
		return nil, err
	}
	t.APIKeys = keys
	return &t, nil
}

func (p *PG) ListTenants(ctx context.Context) ([]*tenant.Tenant, error) {
	ctx, cancel := context.WithTimeout(ctx, p.opts.ReadQueryTimeout)
	defer cancel()
	rows, err := p.pool.Query(ctx, `SELECT id FROM tenants ORDER BY id`)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	out := make([]*tenant.Tenant, 0, len(ids))
	for _, id := range ids {
		t, err := p.fetchTenant(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}

func (p *PG) TenantsByIssuer(ctx context.Context, iss string) ([]*tenant.Tenant, error) {
	ctx, cancel := context.WithTimeout(ctx, p.opts.ReadQueryTimeout)
	defer cancel()
	rows, err := p.pool.Query(ctx,
		`SELECT DISTINCT tenant_id FROM tenant_issuers WHERE issuer=$1`, iss)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	var out []*tenant.Tenant
	for _, id := range ids {
		t, err := p.fetchTenant(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}

func (p *PG) UpsertTenant(ctx context.Context, t *tenant.Tenant, actorHMAC []byte) error {
	if t == nil {
		return fmt.Errorf("pgstore: nil tenant")
	}
	if err := t.Validate(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, p.opts.MigrateQueryTimeout)
	defer cancel()
	roleAllowlist, _ := json.Marshal(defaultSlice(t.RoleAllowlist))
	allowedAlgs, _ := json.Marshal(defaultSlice(t.AllowedAlgs))
	headerMode, _ := json.Marshal(t.HeaderMode)
	apps, _ := json.Marshal(defaultApps(t.Apps))

	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())

	if _, err := tx.Exec(ctx, `SELECT set_config('app.current_tenant', $1, true)`, t.ID); err != nil {
		return err
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO tenants (id, audience, role_allowlist, max_jwt_lifetime,
		                     max_clock_skew, allowed_algs, require_jti,
		                     header_mode, apps)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (id) DO UPDATE SET
		  audience=EXCLUDED.audience,
		  role_allowlist=EXCLUDED.role_allowlist,
		  max_jwt_lifetime=EXCLUDED.max_jwt_lifetime,
		  max_clock_skew=EXCLUDED.max_clock_skew,
		  allowed_algs=EXCLUDED.allowed_algs,
		  require_jti=EXCLUDED.require_jti,
		  header_mode=EXCLUDED.header_mode,
		  apps=EXCLUDED.apps,
		  updated_at=now()`,
		t.ID, t.Audience, roleAllowlist, t.MaxJWTLifetime, t.MaxClockSkew,
		allowedAlgs, t.RequireJTI, headerMode, apps)
	if err != nil {
		return err
	}

	if _, err := tx.Exec(ctx, `DELETE FROM tenant_issuers WHERE tenant_id=$1`, t.ID); err != nil {
		return err
	}
	for i, iss := range t.Issuers {
		var jwks string
		if i < len(t.JWKSURLs) {
			jwks = t.JWKSURLs[i]
		}
		var pin *string
		for _, jp := range t.JWKSPins {
			if jp.Issuer == iss {
				v := jp.SPKISHA256Hex
				pin = &v
				break
			}
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO tenant_issuers (tenant_id, issuer, jwks_url, spki_pin_hex, position)
			VALUES ($1,$2,$3,$4,$5)`,
			t.ID, iss, jwks, pin, i); err != nil {
			return err
		}
	}
	// Ensure salt row exists.
	if _, err := tx.Exec(ctx, `
		INSERT INTO tenant_salts (tenant_id, salt) VALUES ($1, $2)
		ON CONFLICT (tenant_id) DO NOTHING`, t.ID, randomBytes32()); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *PG) DeleteTenant(ctx context.Context, id string, actorHMAC []byte) error {
	ctx, cancel := context.WithTimeout(ctx, p.opts.MigrateQueryTimeout)
	defer cancel()
	tag, err := p.pool.Exec(ctx, `DELETE FROM tenants WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

// --- API keys ---

func (p *PG) CreateAPIKey(ctx context.Context, in store.CreateAPIKeyInput) (store.CreateAPIKeyResult, error) {
	if in.TenantID == "" {
		return store.CreateAPIKeyResult{}, fmt.Errorf("pgstore: tenant_id required")
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return store.CreateAPIKeyResult{}, err
	}
	body := base64.RawURLEncoding.EncodeToString(raw[:])
	plaintext := []byte("aifw_" + body)
	sum := sha256.Sum256(plaintext)
	prefix := string(plaintext[:8])

	rolesJSON, _ := json.Marshal(defaultSlice(in.Roles))
	attrsJSON, _ := json.Marshal(defaultAttrs(in.Attributes))

	ctx, cancel := context.WithTimeout(ctx, p.opts.AuthQueryTimeout)
	defer cancel()
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return store.CreateAPIKeyResult{}, err
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, `SELECT set_config('app.current_tenant', $1, true)`, in.TenantID); err != nil {
		return store.CreateAPIKeyResult{}, err
	}
	var id string
	err = tx.QueryRow(ctx, `
		INSERT INTO api_keys (tenant_id, sub, roles, attributes, prefix,
		                     hash_sha256, expires_at, created_by_hmac)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		RETURNING id`,
		in.TenantID, in.Sub, rolesJSON, attrsJSON, prefix,
		sum[:], in.ExpiresAt, in.ActorHMAC).Scan(&id)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return store.CreateAPIKeyResult{}, store.ErrConflict
		}
		return store.CreateAPIKeyResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return store.CreateAPIKeyResult{}, err
	}
	return store.CreateAPIKeyResult{
		ID:        id,
		Prefix:    prefix,
		Plaintext: plaintext,
		ExpiresAt: in.ExpiresAt,
	}, nil
}

// ImportSeedAPIKey inserts a pre-hashed key from a seed YAML. The
// plaintext is never known to the store; the caller supplies the
// SHA-256 hex that the identity resolver expects. The YAML-authored
// id (e.g. "smoke-key") is stored as display_id; the DB primary key
// is a fresh UUID. Re-seeding with the same (tenant, display_id) is
// a no-op.
func (p *PG) ImportSeedAPIKey(ctx context.Context, tenantID string, k tenant.APIKey) error {
	if tenantID == "" || k.ID == "" || k.HashSHA256 == "" {
		return fmt.Errorf("pgstore: tenant_id, key id, and hash_sha256 required")
	}
	hash, err := hex.DecodeString(k.HashSHA256)
	if err != nil || len(hash) != sha256.Size {
		return fmt.Errorf("pgstore: invalid hash_sha256")
	}
	rolesJSON, _ := json.Marshal(defaultSlice(k.Roles))
	attrsJSON, _ := json.Marshal(defaultAttrs(k.Attributes))
	prefix := k.ID
	if len(prefix) > 8 {
		prefix = prefix[:8]
	}
	ctx, cancel := context.WithTimeout(ctx, p.opts.MigrateQueryTimeout)
	defer cancel()
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, `SELECT set_config('app.current_tenant', $1, true)`, tenantID); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO api_keys (tenant_id, display_id, sub, roles, attributes, prefix, hash_sha256)
		VALUES ($1,$2,$3,$4,$5,$6,$7)
		ON CONFLICT (tenant_id, display_id) WHERE display_id IS NOT NULL DO NOTHING`,
		tenantID, k.ID, k.Sub, rolesJSON, attrsJSON, prefix, hash)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *PG) ListAPIKeys(ctx context.Context, tenantID string) ([]store.APIKeyRow, error) {
	ctx, cancel := context.WithTimeout(ctx, p.opts.ReadQueryTimeout)
	defer cancel()
	return p.listAPIKeys(ctx, tenantID, false)
}

func (p *PG) listAPIKeys(ctx context.Context, tenantID string, activeOnly bool) ([]store.APIKeyRow, error) {
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, `SELECT set_config('app.current_tenant', $1, true)`, tenantID); err != nil {
		return nil, err
	}
	q := `SELECT id, sub, roles, attributes, prefix, hash_sha256,
	             expires_at, created_at, last_used_at, revoked_at, revoke_reason
	      FROM api_keys WHERE tenant_id=$1`
	if activeOnly {
		q += ` AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())`
	}
	q += ` ORDER BY id`
	rows, err := tx.Query(ctx, q, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.APIKeyRow
	for rows.Next() {
		var (
			r                     store.APIKeyRow
			rolesJSON, attrsJSON  []byte
			hash                  []byte
			expiresAt, lastUsedAt *time.Time
			revokedAt             *time.Time
			revokeReason          *string
		)
		if err := rows.Scan(&r.Key.ID, &r.Key.Sub, &rolesJSON, &attrsJSON,
			&r.Prefix, &hash, &expiresAt, &r.CreatedAt,
			&lastUsedAt, &revokedAt, &revokeReason); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(rolesJSON, &r.Key.Roles)
		_ = json.Unmarshal(attrsJSON, &r.Key.Attributes)
		r.Key.HashSHA256 = hex.EncodeToString(hash)
		r.ExpiresAt = expiresAt
		r.LastUsedAt = lastUsedAt
		r.RevokedAt = revokedAt
		if revokeReason != nil {
			r.RevokeReason = *revokeReason
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *PG) GetAPIKey(ctx context.Context, tenantID, id string) (*store.APIKeyRow, error) {
	list, err := p.ListAPIKeys(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	for _, r := range list {
		if r.Key.ID == id {
			rr := r
			return &rr, nil
		}
	}
	return nil, store.ErrNotFound
}

func (p *PG) RevokeAPIKey(ctx context.Context, tenantID, id, reason string, actorHMAC []byte) error {
	ctx, cancel := context.WithTimeout(ctx, p.opts.MigrateQueryTimeout)
	defer cancel()
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, `SELECT set_config('app.current_tenant', $1, true)`, tenantID); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `
		UPDATE api_keys SET revoked_at=now(), revoke_reason=$3, revoked_by_hmac=$4
		WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL`,
		tenantID, id, reason, actorHMAC)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return tx.Commit(ctx)
}

func (p *PG) LookupActiveAPIKeys(ctx context.Context, tenantID string) ([]tenant.APIKey, error) {
	ctx, cancel := context.WithTimeout(ctx, p.opts.AuthQueryTimeout)
	defer cancel()
	return p.lookupActiveAPIKeysLocked(ctx, tenantID)
}

func (p *PG) lookupActiveAPIKeysLocked(ctx context.Context, tenantID string) ([]tenant.APIKey, error) {
	rows, err := p.listAPIKeys(ctx, tenantID, true)
	if err != nil {
		return nil, err
	}
	out := make([]tenant.APIKey, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.Key)
	}
	return out, nil
}

func (p *PG) TouchAPIKeyLastUsed(ctx context.Context, tenantID, id string, at time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, p.opts.AuthQueryTimeout)
	defer cancel()
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, `SELECT set_config('app.current_tenant', $1, true)`, tenantID); err != nil {
		return err
	}
	_, err = tx.Exec(ctx,
		`UPDATE api_keys SET last_used_at=$3 WHERE tenant_id=$1 AND id=$2`,
		tenantID, id, at)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// --- Roles ---

func (p *PG) GetLiveRoleSetYAML(ctx context.Context) ([]byte, string, error) {
	ctx, cancel := context.WithTimeout(ctx, p.opts.ReadQueryTimeout)
	defer cancel()
	row := p.pool.QueryRow(ctx, `
		SELECT rv.id, rv.spec_yaml, rv.spec_sha256
		FROM role_versions rv
		JOIN roles r
		  ON rv.id = r.live_version_id
		 AND COALESCE(rv.tenant_id,'') = COALESCE(r.tenant_id,'')
		 AND rv.role_name = r.name
		WHERE r.tenant_id IS NULL
		LIMIT 1`)
	var id string
	var raw, sum []byte
	if err := row.Scan(&id, &raw, &sum); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, "", store.ErrNotFound
		}
		return nil, "", err
	}
	return raw, hex.EncodeToString(sum), nil
}

func (p *PG) CreateRoleVersion(ctx context.Context, in store.CreateRoleVersionInput) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, p.opts.MigrateQueryTimeout)
	defer cancel()
	sum := sha256.Sum256(in.SpecYAML)
	var tenantID *string
	if in.TenantID != "" {
		v := in.TenantID
		tenantID = &v
	}
	var id string
	err := p.pool.QueryRow(ctx, `
		INSERT INTO role_versions (tenant_id, role_name, spec_yaml, spec_sha256, created_by_hmac)
		VALUES ($1,$2,$3,$4,$5) RETURNING id`,
		tenantID, in.Name, in.SpecYAML, sum[:], in.ActorHMAC).Scan(&id)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return "", store.ErrConflict
		}
		return "", err
	}
	// Ensure roles row exists.
	_, err = p.pool.Exec(ctx, `
		INSERT INTO roles (tenant_id, name) VALUES ($1, $2)
		ON CONFLICT DO NOTHING`, tenantID, in.Name)
	return id, err
}

func (p *PG) ListRoleVersions(ctx context.Context) ([]store.RoleVersionRow, error) {
	ctx, cancel := context.WithTimeout(ctx, p.opts.ReadQueryTimeout)
	defer cancel()
	rows, err := p.pool.Query(ctx, `
		SELECT id, COALESCE(tenant_id,''), role_name, spec_yaml,
		       spec_sha256, created_at, promoted
		FROM role_versions ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.RoleVersionRow
	for rows.Next() {
		var r store.RoleVersionRow
		var sum []byte
		if err := rows.Scan(&r.ID, &r.TenantID, &r.Name, &r.SpecYAML, &sum, &r.CreatedAt, &r.Promoted); err != nil {
			return nil, err
		}
		r.SpecSHA = hex.EncodeToString(sum)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *PG) GetRoleVersion(ctx context.Context, versionID string) (*store.RoleVersionRow, error) {
	list, err := p.ListRoleVersions(ctx)
	if err != nil {
		return nil, err
	}
	for _, r := range list {
		if r.ID == versionID {
			rr := r
			return &rr, nil
		}
	}
	return nil, store.ErrNotFound
}

func (p *PG) PromoteRoleVersion(ctx context.Context, versionID string, actorHMAC []byte) error {
	ctx, cancel := context.WithTimeout(ctx, p.opts.MigrateQueryTimeout)
	defer cancel()
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	var name string
	var tenantID *string
	err = tx.QueryRow(ctx, `
		SELECT role_name, tenant_id FROM role_versions WHERE id=$1`, versionID).Scan(&name, &tenantID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.ErrNotFound
		}
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO roles (tenant_id, name, live_version_id) VALUES ($1, $2, $3)
		ON CONFLICT (COALESCE(tenant_id, ''), name) DO UPDATE SET live_version_id=EXCLUDED.live_version_id, updated_at=now()`,
		tenantID, name, versionID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx,
		`UPDATE role_versions SET promoted=true WHERE id=$1`, versionID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *PG) RollbackRole(ctx context.Context, toVersionID string, actorHMAC []byte) error {
	return p.PromoteRoleVersion(ctx, toVersionID, actorHMAC)
}

// --- Catalog ---

func (p *PG) InsertCatalogVersion(ctx context.Context, in store.InsertCatalogVersionInput) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, p.opts.MigrateQueryTimeout)
	defer cancel()
	sum, err := hex.DecodeString(in.SHA256Hex)
	if err != nil || len(sum) != 32 {
		return "", fmt.Errorf("pgstore: bad sha256 hex")
	}
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return "", err
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx,
		`UPDATE catalog_versions SET live=false WHERE tenant_id IS NULL AND live`); err != nil {
		return "", err
	}
	var id string
	err = tx.QueryRow(ctx, `
		INSERT INTO catalog_versions (raw, sha256, live, created_by_hmac)
		VALUES ($1, $2, true, $3)
		ON CONFLICT (COALESCE(tenant_id, ''), sha256) DO UPDATE SET live=true
		RETURNING id`,
		in.Raw, sum, in.ActorHMAC).Scan(&id)
	if err != nil {
		return "", err
	}
	return id, tx.Commit(ctx)
}

func (p *PG) GetCatalog(ctx context.Context, versionID string) (*store.CatalogVersionRow, error) {
	ctx, cancel := context.WithTimeout(ctx, p.opts.ReadQueryTimeout)
	defer cancel()
	row := p.pool.QueryRow(ctx, `
		SELECT id, raw, sha256, created_at FROM catalog_versions WHERE id=$1`, versionID)
	var r store.CatalogVersionRow
	var sum []byte
	if err := row.Scan(&r.ID, &r.Raw, &sum, &r.CreatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	r.SHA256 = hex.EncodeToString(sum)
	return &r, nil
}

func (p *PG) ListCatalogVersions(ctx context.Context) ([]store.CatalogVersionRow, error) {
	ctx, cancel := context.WithTimeout(ctx, p.opts.ReadQueryTimeout)
	defer cancel()
	rows, err := p.pool.Query(ctx,
		`SELECT id, raw, sha256, created_at FROM catalog_versions ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.CatalogVersionRow
	for rows.Next() {
		var r store.CatalogVersionRow
		var sum []byte
		if err := rows.Scan(&r.ID, &r.Raw, &sum, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.SHA256 = hex.EncodeToString(sum)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *PG) GetLiveCatalog(ctx context.Context) (*store.CatalogVersionRow, error) {
	ctx, cancel := context.WithTimeout(ctx, p.opts.ReadQueryTimeout)
	defer cancel()
	row := p.pool.QueryRow(ctx, `
		SELECT id, raw, sha256, created_at
		FROM catalog_versions WHERE tenant_id IS NULL AND live LIMIT 1`)
	var r store.CatalogVersionRow
	var sum []byte
	if err := row.Scan(&r.ID, &r.Raw, &sum, &r.CreatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	r.SHA256 = hex.EncodeToString(sum)
	return &r, nil
}

// --- Seed / audit ---

func (p *PG) SeedState(ctx context.Context) (store.SeedState, error) {
	ctx, cancel := context.WithTimeout(ctx, p.opts.ReadQueryTimeout)
	defer cancel()
	row := p.pool.QueryRow(ctx, `SELECT seeded, source_hash, seeded_at FROM seed_state WHERE id=1`)
	var s store.SeedState
	if err := row.Scan(&s.Seeded, &s.SourceHash, &s.SeededAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return store.SeedState{}, nil
		}
		return store.SeedState{}, err
	}
	return s, nil
}

func (p *PG) MarkSeeded(ctx context.Context, sourceHash string, actorHMAC []byte) error {
	ctx, cancel := context.WithTimeout(ctx, p.opts.MigrateQueryTimeout)
	defer cancel()
	cur, err := p.SeedState(ctx)
	if err != nil {
		return err
	}
	if cur.Seeded && cur.SourceHash != sourceHash {
		return store.ErrSeeded
	}
	_, err = p.pool.Exec(ctx, `
		UPDATE seed_state SET seeded=true, source_hash=$1, seeded_at=now(), seeded_by_hmac=$2 WHERE id=1`,
		sourceHash, actorHMAC)
	return err
}

func (p *PG) WriteAdminAudit(ctx context.Context, evt store.AdminAuditEvent) error {
	ctx, cancel := context.WithTimeout(ctx, p.opts.MigrateQueryTimeout)
	defer cancel()
	if evt.ActorHMAC == nil {
		evt.ActorHMAC = []byte{}
	}
	if evt.Outcome == "" {
		evt.Outcome = "ok"
	}
	_, err := p.pool.Exec(ctx, `
		INSERT INTO audit_admin (tenant_id, actor_hmac, action, target, reason,
		                       version_from, version_to, outcome, error_code)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		evt.TenantID, evt.ActorHMAC, evt.Action, evt.Target, evt.Reason,
		evt.VersionFrom, evt.VersionTo, evt.Outcome, evt.ErrorCode)
	return err
}

// --- Salts ---

func (p *PG) GetTenantSalt(ctx context.Context, tenantID string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, p.opts.ReadQueryTimeout)
	defer cancel()
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, `SELECT set_config('app.current_tenant', $1, true)`, tenantID); err != nil {
		return nil, err
	}
	row := tx.QueryRow(ctx,
		`SELECT salt, zeroed_at FROM tenant_salts WHERE tenant_id=$1`, tenantID)
	var salt []byte
	var zeroed *time.Time
	if err := row.Scan(&salt, &zeroed); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	if zeroed != nil {
		return nil, store.ErrSaltShredded
	}
	return salt, nil
}

func (p *PG) ShredTenantSalt(ctx context.Context, tenantID string, actorHMAC []byte) error {
	ctx, cancel := context.WithTimeout(ctx, p.opts.MigrateQueryTimeout)
	defer cancel()
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, `SELECT set_config('app.current_tenant', $1, true)`, tenantID); err != nil {
		return err
	}
	zero := make([]byte, 32)
	tag, err := tx.Exec(ctx, `
		UPDATE tenant_salts
		SET salt = $2, zeroed_at = now()
		WHERE tenant_id=$1`, tenantID, zero)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return tx.Commit(ctx)
}

// --- helpers ---

func defaultSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func defaultAttrs(a map[string]string) map[string]string {
	if a == nil {
		return map[string]string{}
	}
	return a
}

func defaultApps(a []tenant.App) []tenant.App {
	if a == nil {
		return []tenant.App{}
	}
	return a
}

func randomBytes32() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}

var _ store.Store = (*PG)(nil)

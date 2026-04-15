package pgstore

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/aifw/aifw/internal/tenant"
)

// Cache is an atomic snapshot of all tenants and their active API
// keys. It is refreshed every `refresh` interval and exposes a
// tenant.Store adapter so the identity layer can read from it without
// any change to internal/identity/apikey.go.
type Cache struct {
	src     *PG
	refresh time.Duration
	snap    atomic.Pointer[snapshot]
	stopCh  chan struct{}
	logger  *slog.Logger
	takenAt atomic.Int64 // unix nanos of last successful refresh
}

type snapshot struct {
	byID     map[string]*tenant.Tenant
	byIssuer map[string][]*tenant.Tenant
	all      []*tenant.Tenant
	source   string
}

// NewCache builds a cache and performs an initial warm-up load.
// The refresh goroutine is only started by Start().
func NewCache(ctx context.Context, src *PG, refresh time.Duration, logger *slog.Logger) (*Cache, error) {
	if refresh <= 0 {
		refresh = 5 * time.Second
	}
	if logger == nil {
		logger = slog.Default()
	}
	c := &Cache{
		src:     src,
		refresh: refresh,
		stopCh:  make(chan struct{}),
		logger:  logger,
	}
	if err := c.refreshOnce(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

// Start kicks off the refresh goroutine.
func (c *Cache) Start() {
	go c.loop()
}

// Stop halts the refresh goroutine.
func (c *Cache) Stop() {
	select {
	case <-c.stopCh:
	default:
		close(c.stopCh)
	}
}

// Age returns how long ago the last successful refresh happened.
func (c *Cache) Age() time.Duration {
	ts := c.takenAt.Load()
	if ts == 0 {
		return time.Hour
	}
	return time.Since(time.Unix(0, ts))
}

func (c *Cache) loop() {
	tk := time.NewTicker(c.refresh)
	defer tk.Stop()
	for {
		select {
		case <-c.stopCh:
			return
		case <-tk.C:
			ctx, cancel := context.WithTimeout(context.Background(), c.refresh)
			if err := c.refreshOnce(ctx); err != nil {
				c.logger.Warn("cache refresh failed", "err", err.Error())
			}
			cancel()
		}
	}
}

func (c *Cache) refreshOnce(ctx context.Context) error {
	tenants, err := c.src.ListTenants(ctx)
	if err != nil {
		return err
	}
	snap := &snapshot{
		byID:     make(map[string]*tenant.Tenant, len(tenants)),
		byIssuer: make(map[string][]*tenant.Tenant),
		all:      tenants,
		source:   "postgres",
	}
	for _, t := range tenants {
		snap.byID[t.ID] = t
		for _, iss := range t.Issuers {
			snap.byIssuer[iss] = append(snap.byIssuer[iss], t)
		}
	}
	c.snap.Store(snap)
	c.takenAt.Store(time.Now().UnixNano())
	return nil
}

// AsTenantStore returns a tenant.Store view backed by the snapshot.
func (c *Cache) AsTenantStore() tenant.Store { return &cacheAdapter{c: c} }

type cacheAdapter struct{ c *Cache }

func (a *cacheAdapter) Get(ctx context.Context, id string) (*tenant.Tenant, error) {
	s := a.c.snap.Load()
	if s == nil {
		return nil, tenant.ErrTenantNotFound
	}
	t, ok := s.byID[id]
	if !ok {
		return nil, tenant.ErrTenantNotFound
	}
	return t, nil
}

func (a *cacheAdapter) List(ctx context.Context) ([]*tenant.Tenant, error) {
	s := a.c.snap.Load()
	if s == nil {
		return nil, nil
	}
	out := make([]*tenant.Tenant, len(s.all))
	copy(out, s.all)
	return out, nil
}

func (a *cacheAdapter) ByIssuer(ctx context.Context, iss string) ([]*tenant.Tenant, error) {
	s := a.c.snap.Load()
	if s == nil {
		return nil, nil
	}
	got := s.byIssuer[iss]
	if len(got) == 0 {
		return nil, nil
	}
	out := make([]*tenant.Tenant, len(got))
	copy(out, got)
	return out, nil
}

// Probe is the Postgres readiness check wired into handleReadyz. It
// is a thin ping with a caller-provided timeout context.
func (c *Cache) Probe(ctx context.Context) error {
	return c.src.Ping(ctx)
}

package identity

import (
	"time"

	"github.com/aifw/aifw/internal/tenant"
)

// primeKey installs a verifier for (tenant.ID, iss, kid) in the JWKS
// cache without making an HTTP call. Test-only.
func (c *JWKSCache) primeKey(t *tenant.Tenant, iss, kid string, v verifier, ttl time.Duration) {
	entry := c.getOrCreate(t.ID, iss)
	entry.mu.Lock()
	entry.keys[kid] = v
	entry.expireAt = c.now().Add(ttl)
	entry.mu.Unlock()
}

// installStubFetch replaces the entry with a stub that pretends the
// last fetch ran at lastRefresh. Used to assert rate-limiter behaviour.
func (c *JWKSCache) installStubFetch(t *tenant.Tenant, iss string, lastRefresh time.Time) {
	e := c.getOrCreate(t.ID, iss)
	e.mu.Lock()
	e.lastRefr = lastRefresh
	e.mu.Unlock()
}

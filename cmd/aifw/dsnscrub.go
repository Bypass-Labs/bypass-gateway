package main

import (
	"net/url"
	"strings"
)

// maskDSN returns a printable version of a Postgres DSN with the
// password fully redacted. Supports both URL and key=value forms.
func maskDSN(dsn string) string {
	if dsn == "" {
		return ""
	}
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return "<malformed>"
		}
		if u.User != nil {
			u.User = url.UserPassword(u.User.Username(), "REDACTED")
		}
		// Postgres also accepts the password in the query string
		// (?password=... / ?sslpassword=...); redact those too or the
		// credential leaks to logs despite the userinfo being masked.
		if q := u.Query(); len(q) > 0 {
			changed := false
			for _, k := range []string{"password", "sslpassword"} {
				if q.Has(k) {
					q.Set(k, "REDACTED")
					changed = true
				}
			}
			if changed {
				u.RawQuery = q.Encode()
			}
		}
		return u.String()
	}
	// key=value pair form
	parts := strings.Fields(dsn)
	for i, p := range parts {
		if strings.HasPrefix(p, "password=") {
			parts[i] = "password=REDACTED"
		}
	}
	return strings.Join(parts, " ")
}

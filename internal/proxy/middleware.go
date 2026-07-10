package proxy

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"runtime/debug"

	"github.com/aifw/aifw/internal/identity"
)

// newRequestID returns a 16-byte hex random ID. Crypto-secure; not a counter.
func newRequestID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// requestIDMiddleware attaches a request ID to every request. A trusted
// listener may forward an upstream X-Request-Id; everywhere else we mint
// fresh.
func requestIDMiddleware(next http.Handler, mint func() string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var id string
		if identity.IsTrustedListener(r.Context()) {
			id = r.Header.Get("X-Request-Id")
		}
		if id == "" {
			id = mint()
		}
		ctx := WithRequestID(r.Context(), id)
		w.Header().Set("X-AIFW-Request-Id", id)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// recoveryMiddleware turns panics into 500 envelopes.
func recoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				_ = debug.Stack()
				writeError(w, errInternal(nil))
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// smugglingGuardMiddleware rejects requests that send both Content-Length
// and Transfer-Encoding (HTTP smuggling).
func smugglingGuardMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Length") != "" && r.Header.Get("Transfer-Encoding") != "" {
			writeError(w, errInvalidRequest(nil))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// chainMiddleware applies middlewares right-to-left so the call order
// matches the slice order.
func chainMiddleware(h http.Handler, mws ...func(http.Handler) http.Handler) http.Handler {
	for i := len(mws) - 1; i >= 0; i-- {
		h = mws[i](h)
	}
	return h
}

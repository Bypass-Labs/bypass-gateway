package main

import "net/http"

// operatorAuthConfig configures bearer-token auth for the operator-only routes
// (dashboard, GDPR, setup). Set BearerToken/BearerTokenSHA256 (or the
// AIFW_OPERATOR_TOKEN / AIFW_OPERATOR_TOKEN_SHA256 env vars) for a single admin
// token, or Tokens for per-operator, role- and tenant-scoped credentials.
type operatorAuthConfig struct {
	BearerToken       string                `yaml:"bearer_token" json:"bearer_token"`
	BearerTokenEnv    string                `yaml:"bearer_token_env" json:"bearer_token_env"`
	BearerTokenSHA256 string                `yaml:"bearer_token_sha256" json:"bearer_token_sha256"`
	Tenants           []string              `yaml:"tenants" json:"tenants"`
	Roles             []string              `yaml:"roles" json:"roles"`
	Tokens            []operatorTokenConfig `yaml:"tokens" json:"tokens"`
}

// operatorTokenConfig is a single scoped operator credential. Name identifies
// it in audit logs; Roles/Tenants bound what routes and tenants it may touch.
type operatorTokenConfig struct {
	Name              string   `yaml:"name" json:"name"`
	BearerToken       string   `yaml:"bearer_token" json:"bearer_token"`
	BearerTokenEnv    string   `yaml:"bearer_token_env" json:"bearer_token_env"`
	BearerTokenSHA256 string   `yaml:"bearer_token_sha256" json:"bearer_token_sha256"`
	Roles             []string `yaml:"roles" json:"roles"`
	Tenants           []string `yaml:"tenants" json:"tenants"`
}

// registerEmbeddedUI serves an embedded static UI (http.FileSystem) at prefix,
// redirecting the bare prefix to prefix+"/" so relative asset paths resolve.
func registerEmbeddedUI(mux *http.ServeMux, prefix string, files http.FileSystem) {
	mux.Handle(prefix+"/", http.StripPrefix(prefix, http.FileServer(files)))
	mux.HandleFunc(prefix, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, prefix+"/", http.StatusTemporaryRedirect)
	})
}

package scopetoken

// Claims is the canonical claim shape for an AI Firewall scope token.
// JSON marshal order is fixed by the field order to keep the serialized
// payload deterministic across implementations.
type Claims struct {
	Iss             string   `json:"iss"`
	Sub             string   `json:"sub"`
	Aud             string   `json:"aud"`
	Htm             string   `json:"htm"`
	Htu             string   `json:"htu"`
	ArgHash         string   `json:"arg_hash"`
	Scopes          []string `json:"scopes"`
	Iat             int64    `json:"iat"`
	Exp             int64    `json:"exp"`
	Jti             string   `json:"jti"`
	Tenant          string   `json:"tenant"`
	PolicyVersion   string   `json:"policy_version"`
	ParentRequestID string   `json:"parent_request_id"`
}

package main

// claimAudienceContains reports whether a JWT "aud" claim contains want. Per
// RFC 7519 the audience may be a single string or an array of strings, and the
// golang-jwt/jwt MapClaims decodes it as string, []string, or []any — handle
// all three so audience checks don't silently fail on the array form.
func claimAudienceContains(aud any, want string) bool {
	switch v := aud.(type) {
	case string:
		return v == want
	case []string:
		for _, s := range v {
			if s == want {
				return true
			}
		}
	case []any:
		for _, x := range v {
			if s, ok := x.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

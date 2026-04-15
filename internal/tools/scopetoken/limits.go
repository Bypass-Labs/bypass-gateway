package scopetoken

import "time"

// DefaultTTL is the token lifetime when neither catalog nor tenant overrides.
const DefaultTTL = 2 * time.Second

// HardCapTTL is the absolute maximum a scope token can live.
const HardCapTTL = 10 * time.Second

// MaxClockSkew is the verifier's tolerance for clock skew.
const MaxClockSkew = 1 * time.Second

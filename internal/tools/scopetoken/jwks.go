package scopetoken

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"sort"
)

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	X   string `json:"x"`
}

type jwksDoc struct {
	Keys []jwk `json:"keys"`
}

// PublishJWKS marshals the keyring as a JWKS document plus an ETag derived
// from the SHA-256 of the JSON. Both current and previous keys are
// published so a client mid-rotation still verifies.
func PublishJWKS(kr *Keyring) (body []byte, etag string, err error) {
	if kr == nil {
		return nil, "", ErrKeyringInvalid
	}
	pubs := kr.PublicKeys()
	doc := jwksDoc{Keys: make([]jwk, 0, len(pubs))}
	kids := make([]string, 0, len(pubs))
	for kid := range pubs {
		kids = append(kids, kid)
	}
	sort.Strings(kids)
	for _, kid := range kids {
		pub := pubs[kid]
		doc.Keys = append(doc.Keys, jwk{
			Kty: "OKP",
			Crv: "Ed25519",
			Kid: kid,
			Alg: "EdDSA",
			Use: "sig",
			X:   base64.RawURLEncoding.EncodeToString(pub),
		})
	}
	body, err = json.Marshal(doc)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(body)
	etag = `"` + hex.EncodeToString(sum[:])[:16] + `"`
	return body, etag, nil
}

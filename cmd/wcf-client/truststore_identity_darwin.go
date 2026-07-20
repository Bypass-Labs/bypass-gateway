//go:build darwin

package main

func uniqueCACleanupIdentities(certIdentity, persistedIdentity *caCertificateIdentity) []caCertificateIdentity {
	identities := make([]caCertificateIdentity, 0, 2)
	if certIdentity != nil {
		identities = append(identities, *certIdentity)
	}
	if persistedIdentity != nil && (certIdentity == nil || *persistedIdentity != *certIdentity) {
		identities = append(identities, *persistedIdentity)
	}
	return identities
}

// tlsca.go — WCF root CA generation and TLS interception for AI hosts.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const leafCertificateRenewBefore = 2 * time.Hour

// WFCA manages a per-machine root CA for TLS interception.
type WFCA struct {
	caCert  *x509.Certificate
	caKey   *ecdsa.PrivateKey
	caPEM   []byte // PEM-encoded CA cert for export
	certDir string
	now     func() time.Time

	mu    sync.Mutex
	cache map[string]*tls.Certificate // host → leaf cert cache
}

// LoadOrCreateCA loads an existing WCF CA from configDir, or generates
// a new one if none exists. Returns nil if TLS inspection is disabled.
func LoadOrCreateCA(configDir string) (*WFCA, error) {
	certDir := filepath.Join(configDir, "ca")
	certPath := filepath.Join(certDir, "wfca.crt")
	keyPath := filepath.Join(certDir, "wfca.key")

	w := &WFCA{certDir: certDir, now: time.Now, cache: make(map[string]*tls.Certificate)}

	// Try loading existing CA.
	if _, err := os.Stat(certPath); err == nil {
		return w, w.load(certPath, keyPath)
	}

	// Generate new CA.
	if err := os.MkdirAll(certDir, 0700); err != nil {
		return nil, fmt.Errorf("create ca dir: %w", err)
	}
	if err := w.generate(certPath, keyPath); err != nil {
		return nil, err
	}
	slog.Info("wfca_generated", "cert", certPath)
	return w, nil
}

func (w *WFCA) load(certPath, keyPath string) error {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return fmt.Errorf("read ca cert: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return fmt.Errorf("read ca key: %w", err)
	}

	block, _ := pem.Decode(certPEM)
	if block == nil {
		return fmt.Errorf("invalid ca cert PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse ca cert: %w", err)
	}

	block, _ = pem.Decode(keyPEM)
	if block == nil {
		return fmt.Errorf("invalid ca key PEM")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse ca key: %w", err)
	}

	w.caCert = cert
	w.caKey = key
	w.caPEM = certPEM
	return nil
}

func (w *WFCA) generate(certPath, keyPath string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate ca key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return fmt.Errorf("generate ca serial: %w", err)
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "WebCook Firewall CA",
			Organization: []string{"WebCook Technologies"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour), // 10 years
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("create ca cert: %w", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return fmt.Errorf("parse generated cert: %w", err)
	}

	// Write cert PEM.
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	if err := os.WriteFile(certPath, certPEM, 0644); err != nil {
		return fmt.Errorf("write ca cert: %w", err)
	}

	// Write key PEM (restricted permissions).
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal ca key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		return fmt.Errorf("write ca key: %w", err)
	}

	w.caCert = cert
	w.caKey = key
	w.caPEM = certPEM
	return nil
}

// CertPEM returns the PEM-encoded CA certificate for trust store import.
func (w *WFCA) CertPEM() []byte { return w.caPEM }

// CertPath returns the path to the CA certificate file.
func (w *WFCA) CertPath() string { return filepath.Join(w.certDir, "wfca.crt") }

// LeafCert returns a TLS certificate for the given host, signed by the CA.
// Certificates are cached per host.
func (w *WFCA) LeafCert(host string) (*tls.Certificate, error) {
	now := w.currentTime()
	w.mu.Lock()
	if c, ok := w.cache[host]; ok && reusableLeafCertificate(c, now) {
		w.mu.Unlock()
		return c, nil
	}
	w.mu.Unlock()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	issuedAt := w.currentTime()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             issuedAt.Add(-time.Hour),
		NotAfter:              issuedAt.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	// Add host as SAN.
	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{host}
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, w.caCert, &key.PublicKey, w.caKey)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}

	tlsCert := &tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  key,
		Leaf:        leaf,
	}

	w.mu.Lock()
	// Re-check: another goroutine may have minted a cert for this host while
	// we were generating ours (browsers open many parallel TLS connections to
	// the same host). Return the existing one so all connections agree.
	if c, ok := w.cache[host]; ok && reusableLeafCertificate(c, w.currentTime()) {
		w.mu.Unlock()
		return c, nil
	}
	w.cache[host] = tlsCert
	w.mu.Unlock()

	return tlsCert, nil
}

func (w *WFCA) currentTime() time.Time {
	if w.now != nil {
		return w.now()
	}
	return time.Now()
}

func reusableLeafCertificate(c *tls.Certificate, now time.Time) bool {
	if c == nil || len(c.Certificate) == 0 {
		return false
	}
	leaf := c.Leaf
	if leaf == nil {
		var err error
		leaf, err = x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			return false
		}
	}
	return !now.Before(leaf.NotBefore) && leaf.NotAfter.After(now.Add(leafCertificateRenewBefore))
}

// tlsca.go — WCF root CA generation and TLS interception for AI hosts.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	leafCertificateRenewBefore = 2 * time.Hour
	maxCAPrivateKeyPEMBytes    = 64 * 1024
)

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

type tlsCAStartupResult struct {
	CA            *WFCA
	Err           error
	RecoveredFrom error
}

var caStartupProcessMu sync.Mutex

// initializeTLSCA loads the inspection CA and repairs app-owned material that
// cannot be used. Routing is cleared before replacement so an already-running
// application can never be left pointed at a newly generated, untrusted CA.
func initializeTLSCA(
	configDir string,
	snap ConfigSnapshot,
	clearRouting func(string, string, string) error,
	removeTrust func(string) error,
) tlsCAStartupResult {
	caStartupProcessMu.Lock()
	defer caStartupProcessMu.Unlock()
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return tlsCAStartupResult{Err: fmt.Errorf("prepare CA configuration directory: %w", err)}
	}
	releaseLock, err := acquireCAStartupLock(configDir)
	if err != nil {
		return tlsCAStartupResult{Err: fmt.Errorf("acquire CA startup lock: %w", err)}
	}
	defer releaseLock()

	ca, loadErr := LoadOrCreateCA(configDir)
	if loadErr == nil {
		return tlsCAStartupResult{CA: ca}
	}
	result := tlsCAStartupResult{RecoveredFrom: loadErr}
	if clearRouting == nil {
		result.Err = fmt.Errorf("load inspection CA: %w; routing cleanup is unavailable", loadErr)
		return result
	}
	certPath := filepath.Join(configDir, "ca", "wfca.crt")
	if err := clearRouting(snap.ProxyAddr, snap.DashboardAddr, certPath); err != nil {
		result.Err = fmt.Errorf("load inspection CA: %w; clear existing routing before CA repair: %v", loadErr, err)
		return result
	}
	if removeTrust == nil {
		result.Err = fmt.Errorf("load inspection CA: %w; trusted-root cleanup is unavailable", loadErr)
		return result
	}
	if err := removeTrust(certPath); err != nil {
		result.Err = fmt.Errorf("load inspection CA: %w; remove old CA trust before repair: %v", loadErr, err)
		return result
	}
	if err := resetInvalidCAFiles(configDir); err != nil {
		result.Err = fmt.Errorf("load inspection CA: %w; reset invalid CA material: %v", loadErr, err)
		return result
	}
	repaired, repairErr := LoadOrCreateCA(configDir)
	if repairErr != nil {
		result.Err = fmt.Errorf("load inspection CA: %w; generate replacement CA: %v", loadErr, repairErr)
		return result
	}
	result.CA = repaired
	return result
}

// LoadOrCreateCA loads an existing WCF CA from configDir, or generates
// a new one if none exists. Returns nil if TLS inspection is disabled.
func LoadOrCreateCA(configDir string) (*WFCA, error) {
	certDir := filepath.Join(configDir, "ca")
	certPath := filepath.Join(certDir, "wfca.crt")
	keyPath := filepath.Join(certDir, "wfca.key")

	w := &WFCA{certDir: certDir, now: time.Now, cache: make(map[string]*tls.Certificate)}
	if err := ensureCADirectory(certDir); err != nil {
		return nil, fmt.Errorf("prepare ca dir: %w", err)
	}

	// Try loading existing CA.
	if _, err := os.Lstat(certPath); err == nil {
		if err := w.load(certPath, keyPath); err != nil {
			return nil, err
		}
		return w, nil
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("inspect ca cert: %w", err)
	}
	if _, err := os.Lstat(keyPath); err == nil {
		return nil, fmt.Errorf("incomplete CA material: private key exists without certificate")
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("inspect ca key: %w", err)
	}

	// Generate new CA.
	if err := w.generate(certPath, keyPath); err != nil {
		return nil, err
	}
	slog.Info("wfca_generated", "cert", certPath)
	return w, nil
}

func ensureCADirectory(path string) error {
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("CA path is not a real directory")
		}
		return os.Chmod(path, 0o700)
	}
	if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	return os.Chmod(path, 0o700)
}

func resetInvalidCAFiles(configDir string) error {
	certDir := filepath.Join(configDir, "ca")
	if err := ensureCADirectory(certDir); err != nil {
		return err
	}
	for _, name := range []string{"wfca.crt", "wfca.key"} {
		path := filepath.Join(certDir, name)
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if info.IsDir() {
			return fmt.Errorf("CA file path is a directory: %s", name)
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	return nil
}

func publishCAFile(path string, data []byte, mode fs.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".wfca-pending-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// Hard-link publication is atomic and refuses to replace another process's
	// completed file. The temporary link is removed by the deferred cleanup.
	return os.Link(tmpName, path)
}

func (w *WFCA) load(certPath, keyPath string) error {
	certPEM, exists, err := readBoundedRegularFile(certPath, maxCACertificatePEMBytes)
	if err != nil {
		return fmt.Errorf("read ca cert: %w", err)
	}
	if !exists {
		return fmt.Errorf("read ca cert: %w", os.ErrNotExist)
	}
	keyPEM, exists, err := readBoundedRegularFile(keyPath, maxCAPrivateKeyPEMBytes)
	if err != nil {
		return fmt.Errorf("read ca key: %w", err)
	}
	if !exists {
		return fmt.Errorf("read ca key: %w", os.ErrNotExist)
	}

	cert, err := parseCACertificatePEM(certPEM)
	if err != nil {
		return fmt.Errorf("validate ca cert: %w", err)
	}

	block, trailing := pem.Decode(keyPEM)
	if block == nil || block.Type != "EC PRIVATE KEY" || len(bytes.TrimSpace(trailing)) != 0 {
		return fmt.Errorf("CA key file must contain exactly one EC PRIVATE KEY")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse ca key: %w", err)
	}
	if err := validateLoadedCAKeyPair(cert, key, w.currentTime()); err != nil {
		return err
	}

	w.caCert = cert
	w.caKey = key
	w.caPEM = certPEM
	return nil
}

func validateLoadedCAKeyPair(cert *x509.Certificate, key *ecdsa.PrivateKey, now time.Time) error {
	if cert == nil || key == nil {
		return fmt.Errorf("CA certificate or private key is unavailable")
	}
	if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return fmt.Errorf("CA certificate is not valid at the current time")
	}
	if err := cert.CheckSignatureFrom(cert); err != nil {
		return fmt.Errorf("CA certificate is not self-signed: %w", err)
	}
	publicKey, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("CA certificate does not contain an ECDSA public key")
	}
	if !publicKey.Equal(&key.PublicKey) {
		return fmt.Errorf("CA certificate and private key do not match")
	}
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

	// Encode the complete pair before publishing either file. Publish the key
	// first so a crash can only leave an incomplete pair, which startup recovery
	// recognizes and replaces, never a certificate with a missing key.
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal ca key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := publishCAFile(keyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("publish ca key: %w", err)
	}
	if err := publishCAFile(certPath, certPEM, 0o644); err != nil {
		_ = os.Remove(keyPath)
		return fmt.Errorf("publish ca cert: %w", err)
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

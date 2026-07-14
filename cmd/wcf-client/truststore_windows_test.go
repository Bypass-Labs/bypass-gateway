//go:build windows

package main

import (
	"bytes"
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

func TestNativeWindowsCertificateStoreInstallIsExactAndIdempotent(t *testing.T) {
	ca, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := loadCACertificate(ca.CertPath())
	if err != nil {
		t.Fatal(err)
	}
	identity := caIdentityForCertificate(certificate)
	store, err := windows.CertOpenStore(
		uintptr(windows.CERT_STORE_PROV_MEMORY),
		0,
		0,
		0,
		0,
	)
	if err != nil {
		t.Fatal(err)
	}
	storeClosed := false
	defer func() {
		if !storeClosed {
			_ = windows.CertCloseStore(store, 0)
		}
	}()

	for attempt := 0; attempt < 2; attempt++ {
		stored, err := addCertificateToStore(store, certificate.Raw)
		if err != nil {
			t.Fatalf("native store add %d: %v", attempt+1, err)
		}
		storedDER, derErr := certificateContextDER(stored)
		storedIdentity, identityErr := certificateContextIdentity(stored)
		storedDER = bytes.Clone(storedDER)
		_ = windows.CertFreeCertificateContext(stored)
		if derErr != nil || identityErr != nil {
			t.Fatalf("inspect native store result %d: der=%v identity=%v", attempt+1, derErr, identityErr)
		}
		if !bytes.Equal(storedDER, certificate.Raw) || storedIdentity != identity {
			t.Fatalf("native store add %d returned a different certificate", attempt+1)
		}
	}

	stored, found, err := findCertificateByIdentity(store, identity)
	if err != nil || !found {
		t.Fatalf("find exact native-store certificate: found=%t err=%v", found, err)
	}
	if err := windows.CertDeleteCertificateFromStore(stored); err != nil {
		t.Fatalf("delete exact native-store certificate: %v", err)
	}
	if stored, found, err = findCertificateByIdentity(store, identity); err != nil || found {
		if stored != nil {
			_ = windows.CertFreeCertificateContext(stored)
		}
		t.Fatalf("duplicate certificate remained after one exact delete: found=%t err=%v", found, err)
	}
	closeErr := windows.CertCloseStore(store, windows.CERT_CLOSE_STORE_CHECK_FLAG)
	storeClosed = true
	if closeErr != nil {
		t.Fatalf("close native memory store without leaked contexts: %v", closeErr)
	}
}

func TestNativeWindowsCurrentUserRootStoreRoundTrip(t *testing.T) {
	if os.Getenv("WCF_TEST_CURRENT_USER_ROOT") != "1" {
		t.Skip("set WCF_TEST_CURRENT_USER_ROOT=1 to exercise the real CurrentUser Root store")
	}
	ca, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := loadCACertificate(ca.CertPath())
	if err != nil {
		t.Fatal(err)
	}
	identity := caIdentityForCertificate(certificate)
	t.Cleanup(func() {
		if err := deleteCAIdentity(identity); err != nil {
			t.Errorf("clean exact CurrentUser root certificate: %v", err)
		}
	})

	store, err := openCurrentUserRootStore()
	if err != nil {
		t.Fatal(err)
	}
	storeClosed := false
	defer func() {
		if !storeClosed {
			_ = windows.CertCloseStore(store, 0)
		}
	}()
	for attempt := 0; attempt < 2; attempt++ {
		stored, err := addCertificateToStore(store, certificate.Raw)
		if err != nil {
			t.Fatalf("CurrentUser root add %d: %v", attempt+1, err)
		}
		if err := windows.CertFreeCertificateContext(stored); err != nil {
			t.Fatalf("release CurrentUser root context %d: %v", attempt+1, err)
		}
	}
	closeErr := windows.CertCloseStore(store, windows.CERT_CLOSE_STORE_CHECK_FLAG)
	storeClosed = true
	if closeErr != nil {
		t.Fatalf("close CurrentUser root store after add: %v", closeErr)
	}

	trusted, err := isCAIdentityTrusted(identity)
	if err != nil || !trusted {
		t.Fatalf("find exact certificate after CurrentUser root add: trusted=%t err=%v", trusted, err)
	}

	store, err = openCurrentUserRootStore()
	if err != nil {
		t.Fatal(err)
	}
	storeClosed = false
	stored, found, err := findCertificateByIdentity(store, identity)
	if err != nil || !found {
		t.Fatalf("find CurrentUser root certificate for delete: found=%t err=%v", found, err)
	}
	if err := windows.CertDeleteCertificateFromStore(stored); err != nil {
		t.Fatalf("delete exact CurrentUser root certificate: %v", err)
	}
	if stored, found, err = findCertificateByIdentity(store, identity); err != nil || found {
		if stored != nil {
			_ = windows.CertFreeCertificateContext(stored)
		}
		t.Fatalf("duplicate CurrentUser root certificate remained: found=%t err=%v", found, err)
	}
	closeErr = windows.CertCloseStore(store, windows.CERT_CLOSE_STORE_CHECK_FLAG)
	storeClosed = true
	if closeErr != nil {
		t.Fatalf("close CurrentUser root store after delete: %v", closeErr)
	}
}

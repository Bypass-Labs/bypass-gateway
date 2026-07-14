//go:build windows

package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	cryptUIWizNoUI                    = 0x0001
	cryptUIWizImportNoChangeDest      = 0x00010000
	cryptUIWizImportAllowCert         = 0x00020000
	cryptUIWizImportSubjectCert       = 2
	windowsCurrentUserRootRegistryKey = `Software\Microsoft\SystemCertificates\Root`
)

type cryptUIWizImportSource struct {
	Size          uint32
	SubjectChoice uint32
	Subject       uintptr
	Flags         uint32
	Password      *uint16
}

func TestWindowsRootProviderDiagnostic(t *testing.T) {
	if os.Getenv("WCF_TRUST_DIAGNOSTIC") != "1" {
		t.Skip("diagnostic runner only")
	}
	for _, variant := range []string{"localmachine"} {
		t.Run(variant, func(t *testing.T) {
			stateDir := t.TempDir()
			ca, err := LoadOrCreateCA(stateDir)
			if err != nil {
				t.Fatal(err)
			}
			identity, err := loadCACertificateIdentity(ca.CertPath())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := diagnosticDeleteIdentity(variant, identity); err != nil {
					t.Errorf("cleanup %s: %v", variant, err)
				}
			})

			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWindowsRootProviderDiagnosticChild$", "-test.v")
			cmd.Env = append(os.Environ(), "WCF_TRUST_DIAGNOSTIC_CHILD="+variant, "WCF_TRUST_DIAGNOSTIC_STATE="+stateDir)
			output, err := cmd.CombinedOutput()
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				t.Fatalf("%s timed out after 20s\n%s", variant, output)
			}
			if err != nil {
				t.Fatalf("%s failed: %v\n%s", variant, err, output)
			}
			t.Logf("%s completed:\n%s", variant, output)

			trusted, err := isCAIdentityTrusted(identity)
			if err != nil || !trusted {
				t.Fatalf("%s is not visible through normal logical Root: trusted=%t err=%v", variant, trusted, err)
			}
			if err := diagnosticVerifySystemChain(ca); err != nil {
				t.Fatalf("%s is not accepted by Windows system chain verification: %v", variant, err)
			}
			if err := diagnosticDeleteIdentity(variant, identity); err != nil {
				t.Fatalf("delete %s: %v", variant, err)
			}
			trusted, err = isCAIdentityTrusted(identity)
			if err != nil || trusted {
				t.Fatalf("%s remained in normal logical Root after exact delete: trusted=%t err=%v", variant, trusted, err)
			}
		})
	}
}

func TestWindowsRootProviderDiagnosticChild(t *testing.T) {
	variant := os.Getenv("WCF_TRUST_DIAGNOSTIC_CHILD")
	if variant == "" {
		t.Skip("diagnostic child only")
	}
	stateDir := os.Getenv("WCF_TRUST_DIAGNOSTIC_STATE")
	ca, err := LoadOrCreateCA(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := loadCACertificate(ca.CertPath())
	if err != nil {
		t.Fatal(err)
	}
	switch variant {
	case "localmachine":
		var store windows.Handle
		store, err = diagnosticOpenLocalMachineRootStore()
		if err == nil {
			var stored *windows.CertContext
			stored, err = addCertificateToStore(store, certificate.Raw)
			if stored != nil {
				_ = windows.CertFreeCertificateContext(stored)
			}
			_ = windows.CertCloseStore(store, 0)
		}
	case "cryptui":
		err = diagnosticCryptUIImport(certificate)
	case "registry":
		var store windows.Handle
		store, err = diagnosticOpenRegistryRootStore()
		if err == nil {
			var stored *windows.CertContext
			stored, err = addCertificateToStore(store, certificate.Raw)
			if stored != nil {
				_ = windows.CertFreeCertificateContext(stored)
			}
			_ = windows.CertCloseStore(store, 0)
		}
	default:
		err = fmt.Errorf("unknown diagnostic variant %q", variant)
	}
	if err != nil {
		t.Fatal(err)
	}
	trusted, err := isCAIdentityTrusted(caIdentityForCertificate(certificate))
	if err != nil || !trusted {
		t.Fatalf("normal logical Root verification: trusted=%t err=%v", trusted, err)
	}
}

func diagnosticCryptUIImport(certificate *x509.Certificate) error {
	store, err := openCurrentUserRootTrustStore()
	if err != nil {
		return err
	}
	defer windows.CertCloseStore(store, 0)
	context, err := windows.CertCreateCertificateContext(windows.X509_ASN_ENCODING, &certificate.Raw[0], uint32(len(certificate.Raw)))
	if err != nil {
		return err
	}
	defer windows.CertFreeCertificateContext(context)
	source := cryptUIWizImportSource{
		Size:          uint32(unsafe.Sizeof(cryptUIWizImportSource{})),
		SubjectChoice: cryptUIWizImportSubjectCert,
		Subject:       uintptr(unsafe.Pointer(context)),
	}
	proc := windows.NewLazySystemDLL("cryptui.dll").NewProc("CryptUIWizImport")
	result, _, callErr := proc.Call(
		cryptUIWizNoUI|cryptUIWizImportNoChangeDest|cryptUIWizImportAllowCert,
		0,
		0,
		uintptr(unsafe.Pointer(&source)),
		uintptr(store),
	)
	runtime.KeepAlive(source)
	runtime.KeepAlive(context)
	if result == 0 {
		return fmt.Errorf("CryptUIWizImport: %w", callErr)
	}
	return nil
}

func diagnosticOpenRegistryRootStore() (windows.Handle, error) {
	key, _, err := registry.CreateKey(registry.CURRENT_USER, windowsCurrentUserRootRegistryKey, registry.ALL_ACCESS)
	if err != nil {
		return 0, err
	}
	store, err := windows.CertOpenStore(uintptr(windows.CERT_STORE_PROV_REG), 0, 0, 0, uintptr(key))
	key.Close()
	if err != nil {
		return 0, err
	}
	return store, nil
}

func diagnosticDeleteRegistryIdentity(identity caCertificateIdentity) error {
	store, err := diagnosticOpenRegistryRootStore()
	if err != nil {
		return err
	}
	defer windows.CertCloseStore(store, 0)
	for {
		context, found, err := findCertificateByIdentity(store, identity)
		if err != nil || !found {
			return err
		}
		if err := windows.CertDeleteCertificateFromStore(context); err != nil {
			return err
		}
	}
}

func diagnosticOpenLocalMachineRootStore() (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString("Root")
	if err != nil {
		return 0, err
	}
	store, err := windows.CertOpenStore(
		uintptr(windows.CERT_STORE_PROV_SYSTEM_W),
		0,
		0,
		windows.CERT_SYSTEM_STORE_LOCAL_MACHINE|windows.CERT_STORE_OPEN_EXISTING_FLAG,
		uintptr(unsafe.Pointer(name)),
	)
	runtime.KeepAlive(name)
	return store, err
}

func diagnosticDeleteIdentity(variant string, identity caCertificateIdentity) error {
	if variant != "localmachine" {
		return diagnosticDeleteRegistryIdentity(identity)
	}
	store, err := diagnosticOpenLocalMachineRootStore()
	if err != nil {
		return err
	}
	defer windows.CertCloseStore(store, 0)
	for {
		context, found, err := findCertificateByIdentity(store, identity)
		if err != nil || !found {
			return err
		}
		if err := windows.CertDeleteCertificateFromStore(context); err != nil {
			return err
		}
	}
}

func diagnosticVerifySystemChain(ca *WFCA) error {
	leaf, err := ca.LeafCert("claude.ai")
	if err != nil {
		return err
	}
	certificate, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		return err
	}
	_, err = certificate.Verify(x509.VerifyOptions{DNSName: "claude.ai"})
	return err
}

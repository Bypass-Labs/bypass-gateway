//go:build windows

package main

import (
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestRequestHistoryWindowsFileACL(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "history-*")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := secureRequestHistoryFile(f); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(f.Name(), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	actual := sd.String()
	if !strings.HasPrefix(actual, "D:P") || !strings.Contains(actual, user.User.Sid.String()) || strings.Contains(actual, ";;;WD)") || strings.Contains(actual, ";;;BU)") || strings.Contains(actual, ";;;AU)") {
		t.Fatalf("unexpected history ACL: %s", actual)
	}
}

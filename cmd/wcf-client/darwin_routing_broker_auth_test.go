//go:build darwin

package main

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDarwinRoutingBrokerOwnerRecordParsingDoesNotRequireLiveAccount(t *testing.T) {
	payload := []byte("schema=2\n" +
		"user=deleted-user\n" +
		"uid=501\n" +
		"home=/Users/account-that-does-not-exist\n" +
		"generated_uid=" + darwinRoutingBrokerTestSetID + "\n" +
		"end=1\n")
	owner, err := parseDarwinRoutingBrokerInstallationOwner(payload)
	if err != nil {
		t.Fatal(err)
	}
	if owner.UserName != "deleted-user" || owner.UID != 501 ||
		owner.Home != "/Users/account-that-does-not-exist" ||
		owner.GeneratedUID != darwinRoutingBrokerTestSetID {
		t.Fatalf("unexpected structural owner: %+v", owner)
	}
}

func TestDarwinRoutingBrokerCurrentOwnerRecordBindsEveryAccountField(t *testing.T) {
	owner := darwinRoutingBrokerInstallationOwner{
		UserName: "alice", UID: 501, Home: "/Users/alice",
		GeneratedUID: darwinRoutingBrokerTestSetID,
	}
	canonical := fmt.Sprintf(
		"UniqueID: 501\nGeneratedUID: %s\nRecordName: alice\nNFSHomeDirectory: /Users/alice\n",
		owner.GeneratedUID,
	)
	if err := validateDarwinRoutingBrokerCurrentOwnerRecord(owner, []byte(canonical)); err != nil {
		t.Fatal(err)
	}
	tests := map[string]string{
		"generated uid": strings.Replace(canonical, owner.GeneratedUID,
			"22222222-2222-2222-2222-222222222222", 1),
		"numeric uid": strings.Replace(canonical, "UniqueID: 501", "UniqueID: 502", 1),
		"home":        strings.Replace(canonical, "/Users/alice", "/Users/mallory", 1),
		"record name": strings.Replace(canonical, "RecordName: alice", "RecordName: mallory", 1),
		"duplicate": strings.Replace(canonical, "UniqueID: 501",
			"GeneratedUID: "+owner.GeneratedUID, 1),
	}
	for name, payload := range tests {
		name, payload := name, payload
		t.Run(name, func(t *testing.T) {
			if err := validateDarwinRoutingBrokerCurrentOwnerRecord(owner, []byte(payload)); err == nil {
				t.Fatal("changed account binding was accepted")
			}
		})
	}
}

type darwinRoutingBrokerFakeKernelIdentity struct {
	peer       darwinRoutingBrokerSocketPeer
	peerErr    error
	paths      []string
	pathErr    error
	statuses   []uint32
	statusErr  error
	hashes     [][20]byte
	hashErr    error
	current    [20]byte
	currentErr error
}

func (kernel *darwinRoutingBrokerFakeKernelIdentity) SocketPeer(net.Conn) (darwinRoutingBrokerSocketPeer, error) {
	return kernel.peer, kernel.peerErr
}

func (kernel *darwinRoutingBrokerFakeKernelIdentity) ProcessPath(darwinRoutingBrokerAuditToken) (string, error) {
	if kernel.pathErr != nil || len(kernel.paths) == 0 {
		return "", kernel.pathErr
	}
	result := kernel.paths[0]
	if len(kernel.paths) > 1 {
		kernel.paths = kernel.paths[1:]
	}
	return result, nil
}

func (kernel *darwinRoutingBrokerFakeKernelIdentity) ProcessCodeStatus(darwinRoutingBrokerAuditToken) (uint32, error) {
	if kernel.statusErr != nil || len(kernel.statuses) == 0 {
		return 0, kernel.statusErr
	}
	result := kernel.statuses[0]
	if len(kernel.statuses) > 1 {
		kernel.statuses = kernel.statuses[1:]
	}
	return result, nil
}

func (kernel *darwinRoutingBrokerFakeKernelIdentity) ProcessCDHash(darwinRoutingBrokerAuditToken) ([20]byte, error) {
	if kernel.hashErr != nil || len(kernel.hashes) == 0 {
		return [20]byte{}, kernel.hashErr
	}
	result := kernel.hashes[0]
	if len(kernel.hashes) > 1 {
		kernel.hashes = kernel.hashes[1:]
	}
	return result, nil
}

func (kernel *darwinRoutingBrokerFakeKernelIdentity) CurrentProcessCDHash() ([20]byte, error) {
	return kernel.current, kernel.currentErr
}

func darwinRoutingBrokerValidFakeAuthenticator() (*darwinRoutingBrokerNativePeerAuthenticator,
	*darwinRoutingBrokerFakeKernelIdentity,
) {
	var cdHash [20]byte
	for index := range cdHash {
		cdHash[index] = byte(index + 1)
	}
	token := darwinRoutingBrokerAuditToken{}
	token.Value[1] = 501
	token.Value[5] = 4242
	token.Value[7] = 77
	status := uint32(darwinCodeSignValid | darwinCodeSignRuntime | darwinCodeSignSigned)
	kernel := &darwinRoutingBrokerFakeKernelIdentity{
		peer:     darwinRoutingBrokerSocketPeer{UID: 501, Token: token},
		paths:    []string{darwinRoutingBrokerInstalledExecutable, darwinRoutingBrokerInstalledExecutable},
		statuses: []uint32{status, status},
		hashes:   [][20]byte{cdHash, cdHash},
		current:  cdHash,
	}
	authenticator := &darwinRoutingBrokerNativePeerAuthenticator{
		kernel: kernel, installedPath: darwinRoutingBrokerInstalledExecutable, brokerCDHash: cdHash,
		validateInstalledPath: func(string) error { return nil },
		installationOwner: darwinRoutingBrokerInstallationOwner{
			UserName: "alice", UID: 501, Home: "/Users/alice",
			GeneratedUID: darwinRoutingBrokerTestSetID,
		},
		validateOwner: func(darwinRoutingBrokerInstallationOwner) error { return nil },
	}
	return authenticator, kernel
}

func TestDarwinRoutingBrokerPeerAuthenticationBindsOwnerPathAndCode(t *testing.T) {
	authenticator, _ := darwinRoutingBrokerValidFakeAuthenticator()
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	identity, err := authenticator.Authenticate(server, 501)
	if err != nil {
		t.Fatal(err)
	}
	if identity.UID != 501 || identity.PID != 4242 || identity.PIDVersion != 77 ||
		darwinRoutingBrokerZeroCDHash(identity.CDHash) {
		t.Fatalf("unexpected authenticated identity: %+v", identity)
	}
}

func TestDarwinRoutingBrokerPeerAuthenticationRejectsEveryAuthorityMismatch(t *testing.T) {
	tests := map[string]func(*darwinRoutingBrokerNativePeerAuthenticator, *darwinRoutingBrokerFakeKernelIdentity){
		"socket uid": func(_ *darwinRoutingBrokerNativePeerAuthenticator, kernel *darwinRoutingBrokerFakeKernelIdentity) {
			kernel.peer.UID = 502
		},
		"token uid": func(_ *darwinRoutingBrokerNativePeerAuthenticator, kernel *darwinRoutingBrokerFakeKernelIdentity) {
			kernel.peer.Token.Value[1] = 502
		},
		"pid": func(_ *darwinRoutingBrokerNativePeerAuthenticator, kernel *darwinRoutingBrokerFakeKernelIdentity) {
			kernel.peer.Token.Value[5] = 0
		},
		"pid version": func(_ *darwinRoutingBrokerNativePeerAuthenticator, kernel *darwinRoutingBrokerFakeKernelIdentity) {
			kernel.peer.Token.Value[7] = 0
		},
		"path": func(_ *darwinRoutingBrokerNativePeerAuthenticator, kernel *darwinRoutingBrokerFakeKernelIdentity) {
			kernel.paths[0] = "/tmp/copied-wcf-client"
		},
		"path race": func(_ *darwinRoutingBrokerNativePeerAuthenticator, kernel *darwinRoutingBrokerFakeKernelIdentity) {
			kernel.paths[1] = "/tmp/replaced-wcf-client"
		},
		"unsigned": func(_ *darwinRoutingBrokerNativePeerAuthenticator, kernel *darwinRoutingBrokerFakeKernelIdentity) {
			kernel.statuses[0] &^= darwinCodeSignSigned
		},
		"not runtime": func(_ *darwinRoutingBrokerNativePeerAuthenticator, kernel *darwinRoutingBrokerFakeKernelIdentity) {
			kernel.statuses[0] &^= darwinCodeSignRuntime
		},
		"invalid": func(_ *darwinRoutingBrokerNativePeerAuthenticator, kernel *darwinRoutingBrokerFakeKernelIdentity) {
			kernel.statuses[0] &^= darwinCodeSignValid
		},
		"debugged": func(_ *darwinRoutingBrokerNativePeerAuthenticator, kernel *darwinRoutingBrokerFakeKernelIdentity) {
			kernel.statuses[0] |= darwinCodeSignDebugged
		},
		"status race": func(_ *darwinRoutingBrokerNativePeerAuthenticator, kernel *darwinRoutingBrokerFakeKernelIdentity) {
			kernel.statuses[1] |= darwinCodeSignDebugged
		},
		"zero hash": func(_ *darwinRoutingBrokerNativePeerAuthenticator, kernel *darwinRoutingBrokerFakeKernelIdentity) {
			kernel.hashes[0] = [20]byte{}
		},
		"different hash": func(_ *darwinRoutingBrokerNativePeerAuthenticator, kernel *darwinRoutingBrokerFakeKernelIdentity) {
			kernel.hashes[0][0] ^= 0xff
		},
		"hash race": func(_ *darwinRoutingBrokerNativePeerAuthenticator, kernel *darwinRoutingBrokerFakeKernelIdentity) {
			kernel.hashes[1][0] ^= 0xff
		},
		"unsafe installed path": func(authenticator *darwinRoutingBrokerNativePeerAuthenticator, _ *darwinRoutingBrokerFakeKernelIdentity) {
			authenticator.validateInstalledPath = func(string) error { return errors.New("unsafe") }
		},
		"stable account identity": func(authenticator *darwinRoutingBrokerNativePeerAuthenticator, _ *darwinRoutingBrokerFakeKernelIdentity) {
			authenticator.validateOwner = func(darwinRoutingBrokerInstallationOwner) error {
				return errors.New("generated uid changed")
			}
		},
	}
	for name, mutate := range tests {
		name, mutate := name, mutate
		t.Run(name, func(t *testing.T) {
			authenticator, kernel := darwinRoutingBrokerValidFakeAuthenticator()
			mutate(authenticator, kernel)
			server, client := net.Pipe()
			defer server.Close()
			defer client.Close()
			if identity, err := authenticator.Authenticate(server, 501); err == nil {
				t.Fatalf("authority mismatch accepted: %+v", identity)
			}
		})
	}
}

func TestDarwinRoutingBrokerKernelAuditTokenPathIsPIDVersionBound(t *testing.T) {
	directory, err := os.MkdirTemp("/tmp", "wcf-broker-auth-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(directory)
	socket := filepath.Join(directory, "peer.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	kernel := darwinRoutingBrokerNativeKernelIdentity{}
	peer, err := kernel.SocketPeer(server)
	if err != nil {
		t.Fatal(err)
	}
	if peer.UID != uint32(os.Getuid()) || peer.Token.effectiveUID() != uint32(os.Geteuid()) ||
		peer.Token.processID() != int32(os.Getpid()) || peer.Token.processVersion() == 0 {
		t.Fatalf("unexpected native audit identity: %+v", peer)
	}
	path, err := kernel.ProcessPath(peer.Token)
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		t.Fatal(err)
	}
	if path != executable {
		t.Fatalf("audit path = %q, executable = %q", path, executable)
	}
	peerHash, err := kernel.ProcessCDHash(peer.Token)
	if err != nil {
		t.Fatal(err)
	}
	selfHash, err := kernel.CurrentProcessCDHash()
	if err != nil {
		t.Fatal(err)
	}
	if darwinRoutingBrokerZeroCDHash(peerHash) || !bytes.Equal(peerHash[:], selfHash[:]) {
		t.Fatalf("native code identities differ: peer=%x self=%x", peerHash, selfHash)
	}
	if _, err := kernel.ProcessCodeStatus(peer.Token); err != nil {
		t.Fatal(err)
	}
}

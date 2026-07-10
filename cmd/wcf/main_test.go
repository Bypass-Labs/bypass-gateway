package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type stubServicer struct {
	statusErr error
	stopErr   error
	stops     int
}

func (*stubServicer) Install(string, *wcfConfig) error { return nil }
func (*stubServicer) Start() error                     { return nil }
func (s *stubServicer) Stop() error {
	s.stops++
	return s.stopErr
}
func (s *stubServicer) Status() (string, error) { return "test", s.statusErr }
func (*stubServicer) Logs() error               { return nil }
func (*stubServicer) Uninstall() error          { return nil }

func TestConfirmServiceStartedRequiresManagedServiceAndHealth(t *testing.T) {
	health := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer health.Close()

	cfg := &wcfConfig{ListenAddr: strings.TrimPrefix(health.URL, "http://")}
	inactive := &stubServicer{statusErr: errServiceInactive}
	if err := confirmServiceStartedWithin(inactive, cfg, 0, 0); err == nil || !strings.Contains(err.Error(), "did not become active") {
		t.Fatalf("inactive service with unrelated healthy listener returned %v", err)
	}

	active := &stubServicer{}
	if err := confirmServiceStartedWithin(active, cfg, time.Second, 0); err != nil {
		t.Fatalf("active service with healthy listener: %v", err)
	}
}

func TestConfirmServiceStartedSurfacesStatusFailure(t *testing.T) {
	want := errors.New("systemctl unavailable")
	err := confirmServiceStartedWithin(
		&stubServicer{statusErr: want},
		&wcfConfig{ListenAddr: "127.0.0.1:1"},
		0,
		0,
	)
	if !errors.Is(err, want) {
		t.Fatalf("error = %v, want wrapped status error", err)
	}
}

func TestStopServiceIfRunning(t *testing.T) {
	active := &stubServicer{}
	wasRunning, err := stopServiceIfRunning(active)
	if err != nil || !wasRunning || active.stops != 1 {
		t.Fatalf("active: running=%v stops=%d err=%v", wasRunning, active.stops, err)
	}

	inactive := &stubServicer{statusErr: errServiceInactive}
	wasRunning, err = stopServiceIfRunning(inactive)
	if err != nil || wasRunning || inactive.stops != 0 {
		t.Fatalf("inactive: running=%v stops=%d err=%v", wasRunning, inactive.stops, err)
	}
}

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aifw/aifw/internal/setup"
)

func TestAuthConfigReportsSetupAssistantCapability(t *testing.T) {
	for _, tt := range []struct {
		name    string
		handler *setup.Handler
		want    bool
	}{
		{name: "unavailable", want: false},
		{name: "available", handler: &setup.Handler{}, want: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			server := &demoServer{rt: &demoRuntime{setupHandler: tt.handler}}
			request := httptest.NewRequest(http.MethodGet, "/api/auth/config", nil)
			response := httptest.NewRecorder()
			server.handleAuthConfig(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", response.Code)
			}
			var config map[string]any
			if err := json.NewDecoder(response.Body).Decode(&config); err != nil {
				t.Fatal(err)
			}
			if got, _ := config["setupAssistant"].(bool); got != tt.want {
				t.Fatalf("setupAssistant = %v, want %v", got, tt.want)
			}
		})
	}
}

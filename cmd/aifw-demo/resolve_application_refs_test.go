package main

import (
	"reflect"
	"testing"
)

// A customer adding a custom application (which gets an opaque generated ID)
// must be able to scope a rule to it by the domain or display name they know,
// not only the ID. resolveApplicationRefs canonicalizes those to the stored ID.
func TestResolveApplicationRefs(t *testing.T) {
	tools := []MonitoredTool{
		{ID: "chatgpt", Domain: "chatgpt.com", Name: "ChatGPT"},
		{ID: "e81a442c-e0a7-4e0d-bda9-238e721f505c", Domain: "acme-internal-ai.example", Name: "Acme Internal AI"},
	}
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{"id passthrough", []string{"chatgpt"}, []string{"chatgpt"}},
		{"custom by domain", []string{"acme-internal-ai.example"}, []string{"e81a442c-e0a7-4e0d-bda9-238e721f505c"}},
		{"custom by name (case-insensitive)", []string{"acme internal ai"}, []string{"e81a442c-e0a7-4e0d-bda9-238e721f505c"}},
		{"custom by id", []string{"e81a442c-e0a7-4e0d-bda9-238e721f505c"}, []string{"e81a442c-e0a7-4e0d-bda9-238e721f505c"}},
		{"mixed", []string{"ChatGPT", "acme-internal-ai.example"}, []string{"chatgpt", "e81a442c-e0a7-4e0d-bda9-238e721f505c"}},
		{"unknown passthrough", []string{"not-a-real-app"}, []string{"not-a-real-app"}},
		{"blank dropped", []string{"  ", "chatgpt"}, []string{"chatgpt"}},
	}
	for _, tc := range cases {
		if got := resolveApplicationRefs(tc.in, tools); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: resolveApplicationRefs(%v) = %v, want %v", tc.name, tc.in, got, tc.want)
		}
	}
}
